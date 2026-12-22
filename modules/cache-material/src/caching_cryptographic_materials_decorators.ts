// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

import {
  GetEncryptionMaterials,
  GetDecryptMaterials,
  DecryptionMaterial,
  SupportedAlgorithmSuites,
  EncryptionRequest,
  EncryptionMaterial,
  MaterialsManager,
  DecryptionRequest,
  needs,
  readOnlyProperty,
  Keyring,
  cloneMaterial,
} from '@aws-crypto/material-management'
import { Maximum } from '@aws-crypto/serialize'
import {
  CryptographicMaterialsCache,
  Entry,
} from './cryptographic_materials_cache'
import { CryptographicMaterialsCacheKeyHelpersInterface } from './build_cryptographic_materials_cache_key_helpers'
import { SHARED_REQUESTS, batchesByCache } from './shared_requests'

export function decorateProperties<S extends SupportedAlgorithmSuites>(
  obj: CachingMaterialsManager<S>,
  input: CachingMaterialsManagerDecorateInput<S>
) {
  const {
    cache,
    backingMaterialsManager,
    maxAge,
    maxBytesEncrypted,
    maxMessagesEncrypted,
    partition,
  } = input

  /* Precondition: A caching material manager needs a cache. */
  needs(cache, 'You must provide a cache.')
  /* Precondition: A caching material manager needs a way to get material. */
  needs(backingMaterialsManager, 'You must provide a backing material source.')
  /* Precondition: You *can not* cache something forever. */
  needs(maxAge > 0, 'You must configure a maxAge')
  /* Precondition: maxBytesEncrypted must be inside bounds.  i.e. positive and not more than the maximum. */
  needs(
    !maxBytesEncrypted ||
      (maxBytesEncrypted > 0 &&
        Maximum.BYTES_PER_CACHED_KEY_LIMIT >= maxBytesEncrypted),
    'maxBytesEncrypted is outside of bounds.'
  )
  /* Precondition: maxMessagesEncrypted must be inside bounds.  i.e. positive and not more than the maximum. */
  needs(
    !maxMessagesEncrypted ||
      (maxMessagesEncrypted > 0 &&
        Maximum.MESSAGES_PER_CACHED_KEY_LIMIT >= maxMessagesEncrypted),
    'maxMessagesEncrypted is outside of bounds.'
  )
  /* Precondition: partition must be a string. */
  needs(
    partition && typeof partition === 'string',
    'partition must be a string.'
  )

  readOnlyProperty(obj, '_cache', cache)
  readOnlyProperty(obj, '_backingMaterialsManager', backingMaterialsManager)
  readOnlyProperty(obj, '_maxAge', maxAge)
  readOnlyProperty(
    obj,
    '_maxBytesEncrypted',
    maxBytesEncrypted || Maximum.BYTES_PER_CACHED_KEY_LIMIT
  )
  readOnlyProperty(
    obj,
    '_maxMessagesEncrypted',
    maxMessagesEncrypted || Maximum.MESSAGES_PER_CACHED_KEY_LIMIT
  )
  readOnlyProperty(obj, '_partition', partition)
}

export function getEncryptionMaterials<S extends SupportedAlgorithmSuites>({
  buildEncryptionMaterialCacheKey,
}: CryptographicMaterialsCacheKeyHelpersInterface<S>): GetEncryptionMaterials<S> {
  return async function getEncryptionMaterials(
    this: CachingMaterialsManager<S>,
    request: EncryptionRequest<S>
  ): Promise<EncryptionMaterial<S>> {
    const { suite, encryptionContext, plaintextLength, commitmentPolicy } =
      request

    /* Check for early return (Postcondition): If I can not cache the EncryptionMaterial, do not even look. */
    if (
      (suite && !suite.cacheSafe) ||
      typeof plaintextLength !== 'number' ||
      plaintextLength < 0
    ) {
      const material =
        await this._backingMaterialsManager.getEncryptionMaterials(request)
      return material
    }

    const cacheKey = await buildEncryptionMaterialCacheKey(this._partition, {
      suite,
      encryptionContext,
    })
    const fetch = async () =>
      this._backingMaterialsManager
        /* The cache reuses this data key for other messages,
         * so don't pass this message's plaintextLength to the backing materials manager.
         */
        .getEncryptionMaterials({ suite, encryptionContext, commitmentPolicy })

    // If the request this caller waited on fails or is stuck, it tries once more.
    // `retry` is false on that second try: a second failure throws, and a second stuck request is waited on.
    const getShared = async (
      retry: boolean
    ): Promise<EncryptionMaterial<S>> => {
      /* Check for early return (Postcondition): If I have a valid EncryptionMaterial, return it. */
      const entry = this._cache.getEncryptionMaterial(cacheKey, plaintextLength)
      if (entry && !this._cacheEntryHasExceededLimits(entry)) {
        return cloneResponse(entry.response)
      } else {
        this._cache.del(cacheKey)
      }

      // Another caller may already be requesting a data key for this cache entry.
      // Wait for that one if it can also encrypt this message without going over the limits.
      const joinable = findBatch<EncryptionMaterial<S>>(
        this._cache,
        cacheKey,
        (b) => canJoin(this, b, plaintextLength)
      )
      if (joinable) {
        const outcome = await joinBatch(joinable, plaintextLength, retry)
        if ('material' in outcome) return outcome.material
        if ('error' in outcome && !retry) throw outcome.error
        if ('error' in outcome || 'stuck' in outcome) {
          // The failed request already removed itself, and a stuck one no longer takes new callers,
          // so the first waiting caller to get here starts a new request and the others wait on that one.
          return getShared(false)
        }
        // The other caller's data key isn't cache safe, so this message can't use it.
        // Make a separate request.
        return cacheEncryptionMaterial(
          this,
          cacheKey,
          await fetch(),
          plaintextLength
        )
      }

      const batch = startBatch<EncryptionMaterial<S>>(
        this._cache,
        cacheKey,
        this,
        plaintextLength
      )
      let release: Outcome<EncryptionMaterial<S>> = { unshareable: true }
      try {
        const material = await fetch()

        // Not cache safe: return it without caching.
        // The waiting callers can't use it, so each makes its own request.
        if (!material.suite.cacheSafe) return material

        const used = {
          response: material,
          now: cacheNow(this._cache),
          messagesEncrypted: batch.messages,
          bytesEncrypted: batch.bytes,
        }
        // This is true only if this message alone is larger than maxBytesEncrypted,
        // because canJoin turns away any caller that would go over the limits.
        // So no one is waiting; return the data key without caching it.
        if (this._cacheEntryHasExceededLimits(used)) return material

        // Clone for every caller before caching.
        // Reading the entry back below can find it past maxAge and evict it,
        // and eviction zeroes this data key, so a later clone would throw.
        const clones = batch.members.map(() => cloneResponse(material))
        const mine = cloneResponse(material)
        this._cache.putEncryptionMaterial(
          cacheKey,
          material,
          plaintextLength,
          this._maxAge
        )
        // getEncryptionMaterial also adds to the entry's message and byte counts.
        // Call it once per waiting caller so the cached entry counts their messages too.
        for (const member of batch.members) {
          this._cache.getEncryptionMaterial(cacheKey, member.plaintextLength)
        }
        batch.members.forEach((member, i) =>
          member.settle({ material: clones[i] })
        )
        return mine
      } catch (error) {
        release = { error }
        throw error
      } finally {
        // Tell the callers still waiting how this request ended:
        // - on an error, they retry once
        // - if they can't use this data key, they each make their own request
        // After a success they already have the data key, so this does nothing.
        closeBatch(this._cache, cacheKey, batch)
        settleMembers(batch, release)
      }
    }
    return getShared(true)
  }
}

function cacheEncryptionMaterial<S extends SupportedAlgorithmSuites>(
  cmm: CachingMaterialsManager<S>,
  cacheKey: string,
  material: EncryptionMaterial<S>,
  plaintextLength: number
): EncryptionMaterial<S> {
  /* Check for early return (Postcondition): If I can not cache the EncryptionMaterial, just return it. */
  if (!material.suite.cacheSafe) return material

  const testEntry = {
    response: material,
    now: cacheNow(cmm._cache),
    messagesEncrypted: 1,
    bytesEncrypted: plaintextLength,
  }
  /* One message can be larger than maxBytesEncrypted by itself.
   * Return the data key for it, but don't cache it.
   */
  if (!cmm._cacheEntryHasExceededLimits(testEntry)) {
    cmm._cache.putEncryptionMaterial(
      cacheKey,
      material,
      plaintextLength,
      cmm._maxAge
    )
    return cloneResponse(material)
  } else {
    /* Postcondition: If the material has exceeded limits it MUST NOT be cloned.
     * A clone would leave a second copy of the unencrypted data key for GC to clean up.
     */
    return material
  }
}

export function decryptMaterials<S extends SupportedAlgorithmSuites>({
  buildDecryptionMaterialCacheKey,
}: CryptographicMaterialsCacheKeyHelpersInterface<S>): GetDecryptMaterials<S> {
  return async function decryptMaterials(
    this: CachingMaterialsManager<S>,
    request: DecryptionRequest<S>
  ): Promise<DecryptionMaterial<S>> {
    const { suite } = request
    /* Check for early return (Postcondition): If I can not cache the DecryptionMaterial, do not even look. */
    if (!suite.cacheSafe) {
      const material = await this._backingMaterialsManager.decryptMaterials(
        request
      )
      return material
    }

    const cacheKey = await buildDecryptionMaterialCacheKey(
      this._partition,
      request
    )
    // If the request this caller waited on fails or is stuck, it tries once more.
    // `retry` is false on that second try: a second failure throws, and a second stuck request is waited on.
    const getShared = async (
      retry: boolean
    ): Promise<DecryptionMaterial<S>> => {
      /* Check for early return (Postcondition): If I have a valid DecryptionMaterial, return it. */
      const entry = this._cache.getDecryptionMaterial(cacheKey)
      if (entry && !this._cacheEntryHasExceededLimits(entry)) {
        return cloneResponse(entry.response)
      } else {
        this._cache.del(cacheKey)
      }

      const joinable = findBatch<DecryptionMaterial<S>>(
        this._cache,
        cacheKey,
        isRecent
      )
      if (joinable) {
        const outcome = await joinBatch(joinable, 0, retry)
        if ('material' in outcome) return outcome.material
        if ('error' in outcome && !retry) throw outcome.error
        // The failed request already removed itself, and a stuck one no longer takes new callers,
        // so the first waiting caller to get here starts a new request and the others wait on that one.
        return getShared(false)
      }

      const batch = startBatch<DecryptionMaterial<S>>(
        this._cache,
        cacheKey,
        this,
        0
      )
      let release: Outcome<DecryptionMaterial<S>> = { unshareable: true }
      try {
        const material = await this._backingMaterialsManager.decryptMaterials(
          request
        )
        // Clone for every caller before caching, with no await in between.
        // Once cached, another put can evict the entry, and eviction zeroes this data key.
        const clones = batch.members.map(() => cloneResponse(material))
        const mine = cloneResponse(material)
        this._cache.putDecryptionMaterial(cacheKey, material, this._maxAge)
        batch.members.forEach((member, i) =>
          member.settle({ material: clones[i] })
        )
        return mine
      } catch (error) {
        release = { error }
        throw error
      } finally {
        // If the request failed, tell the callers still waiting so they retry once.
        // After a success they already have the material, so this does nothing.
        closeBatch(this._cache, cacheKey, batch)
        settleMembers(batch, release)
      }
    }
    return getShared(true)
  }
}

// One request to the backing materials manager, and the callers waiting on it.
interface Batch<M> {
  startedAt: number
  // Messages and bytes counted against the data key before it exists:
  // the caller that made the request and every caller that joined it.
  // canJoin checks these against the limits.
  messages: number
  bytes: number
  requester: CachingMaterialsManager<any>
  members: Member<M>[]
  // Set once the request is older than inFlightTTL and treated as stuck.
  expired: boolean
  // Releases the callers that can stop waiting once the request expires.
  timer?: ReturnType<typeof setTimeout>
}

interface Member<M> {
  plaintextLength: number
  // False on a caller's second try, so it waits however long the request takes,
  // as it would on a request of its own.
  canLeave: boolean
  settle: (outcome: Outcome<M>) => void
}

// What a waiting caller gets back:
// - the material
// - the request's error
// - `unshareable`, when the data key can't be used for other messages
// - `stuck`, when the request is still running after inFlightTTL
type Outcome<M> =
  | { material: M }
  | { error: unknown }
  | { unshareable: true }
  | { stuck: true }

function findBatch<M>(
  cache: CryptographicMaterialsCache<any>,
  cacheKey: string,
  predicate: (batch: Batch<M>) => boolean
): Batch<M> | undefined {
  const batches = batchesByCache.get(cache)?.get(cacheKey)
  return batches?.find(predicate)
}

function isRecent(batch: Batch<any>) {
  return (
    !batch.expired &&
    Date.now() < batch.startedAt + SHARED_REQUESTS.graceInterval
  )
}

/* The request may come from another caching materials manager that shares this cache.
 * Join only if this caller's message stays within both managers' limits.
 */
function canJoin<S extends SupportedAlgorithmSuites>(
  cmm: CachingMaterialsManager<S>,
  batch: Batch<any>,
  plaintextLength: number
) {
  if (!isRecent(batch)) return false
  const next = {
    response: undefined as any,
    now: cacheNow(cmm._cache),
    messagesEncrypted: batch.messages + 1,
    bytesEncrypted: batch.bytes + plaintextLength,
  }
  return (
    !cmm._cacheEntryHasExceededLimits(next) &&
    !batch.requester._cacheEntryHasExceededLimits(next)
  )
}

/* Call this right after findBatch finds nothing, with no await in between.
 * Otherwise callers arriving at the same time each start their own request.
 */
function startBatch<M>(
  cache: CryptographicMaterialsCache<any>,
  cacheKey: string,
  requester: CachingMaterialsManager<any>,
  plaintextLength: number
): Batch<M> {
  const byKey = batchesByCache.get(cache) || new Map<string, Batch<any>[]>()
  batchesByCache.set(cache, byKey)
  // A request that hangs never removes itself.
  // This drops it when the next request for this key starts.
  const batches = (byKey.get(cacheKey) || []).filter(isRecent)
  byKey.set(cacheKey, batches)
  const batch: Batch<M> = {
    startedAt: Date.now(),
    messages: 1,
    bytes: plaintextLength,
    requester,
    members: [],
    expired: false,
  }
  batches.push(batch)
  return batch
}

function closeBatch<M>(
  cache: CryptographicMaterialsCache<any>,
  cacheKey: string,
  batch: Batch<M>
) {
  if (batch.timer !== undefined) clearTimeout(batch.timer)
  const byKey = batchesByCache.get(cache)
  const batches = byKey?.get(cacheKey)
  if (!byKey || !batches) return
  const index = batches.indexOf(batch)
  if (index !== -1) batches.splice(index, 1)
  if (!batches.length) byKey.delete(cacheKey)
}

/* Counts this caller's message against the request now, before the data key exists,
 * so canJoin sees it when the next caller arrives.
 */
async function joinBatch<M>(
  batch: Batch<M>,
  plaintextLength: number,
  canLeave: boolean
): Promise<Outcome<M>> {
  batch.messages += 1
  batch.bytes += plaintextLength
  if (canLeave && batch.timer === undefined) {
    batch.timer = setTimeout(
      () => expireBatch(batch),
      // Capped, so a wall clock that steps back can't stretch the wait.
      Math.min(
        SHARED_REQUESTS.inFlightTTL,
        batch.startedAt + SHARED_REQUESTS.inFlightTTL - Date.now()
      )
    )
    // Don't keep a Node.js process alive just to release waiting callers.
    ;(batch.timer as any).unref?.()
  }
  return new Promise<Outcome<M>>((settle) =>
    batch.members.push({ plaintextLength, canLeave, settle })
  )
}

/* A request still running after inFlightTTL is treated as stuck.
 * Without this, every caller that joined it would wait as long as it does.
 * The callers on their first try stop waiting and share a new request.
 * If this request finishes later, the cached entry doesn't count their messages.
 */
function expireBatch<M>(batch: Batch<M>) {
  batch.expired = true
  const leaving = batch.members.filter((member) => member.canLeave)
  batch.members = batch.members.filter((member) => !member.canLeave)
  for (const member of leaving) member.settle({ stuck: true })
}

function settleMembers<M>(batch: Batch<M>, outcome: Outcome<M>) {
  for (const member of batch.members) member.settle(outcome)
}

export function cacheEntryHasExceededLimits<
  S extends SupportedAlgorithmSuites
>(): CacheEntryHasExceededLimits<S> {
  return function cacheEntryHasExceededLimits(
    this: CachingMaterialsManager<S>,
    { now, messagesEncrypted, bytesEncrypted }: Entry<S>
  ): boolean {
    const age = cacheNow(this._cache) - now
    return (
      age > this._maxAge ||
      messagesEncrypted > this._maxMessagesEncrypted ||
      bytesEncrypted > this._maxBytesEncrypted
    )
  }
}

/* The time by the cache's clock, so that an entry's age and its creation time come from the same clock. */
export function cacheNow<S extends SupportedAlgorithmSuites>(
  cache: CryptographicMaterialsCache<S>
): number {
  return cache.now ? cache.now() : Date.now()
}

/**
 * I need to clone the underlying material.
 * Because when the Encryption SDK is done with material, it will zero it out.
 * Plucking off the material and cloning just that and then returning the rest of the response
 * can just be handled in one place.
 * @param material EncryptionMaterial|DecryptionMaterial
 * @return EncryptionMaterial|DecryptionMaterial
 */
function cloneResponse<
  S extends SupportedAlgorithmSuites,
  M extends EncryptionMaterial<S> | DecryptionMaterial<S>
>(material: M): M {
  return cloneMaterial(material)
}

export interface CachingMaterialsManagerInput<
  S extends SupportedAlgorithmSuites
> extends Readonly<{
    cache: CryptographicMaterialsCache<S>
    backingMaterials: MaterialsManager<S> | Keyring<S>
    partition?: string
    maxBytesEncrypted?: number
    maxMessagesEncrypted?: number
    maxAge: number
  }> {}

export interface CachingMaterialsManagerDecorateInput<
  S extends SupportedAlgorithmSuites
> extends CachingMaterialsManagerInput<S> {
  backingMaterialsManager: MaterialsManager<S>
  partition: string
}

export interface CachingMaterialsManager<S extends SupportedAlgorithmSuites>
  extends MaterialsManager<S> {
  readonly _partition: string
  readonly _cache: CryptographicMaterialsCache<S>
  readonly _backingMaterialsManager: MaterialsManager<S>
  readonly _maxBytesEncrypted: number
  readonly _maxMessagesEncrypted: number
  readonly _maxAge: number

  _cacheEntryHasExceededLimits: CacheEntryHasExceededLimits<S>
}

export interface CacheEntryHasExceededLimits<
  S extends SupportedAlgorithmSuites
> {
  (entry: Entry<S>): boolean
}
