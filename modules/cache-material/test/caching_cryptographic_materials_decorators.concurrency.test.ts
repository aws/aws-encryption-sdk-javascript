// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

/* eslint-env mocha */

import { expect } from 'chai'
import {
  cacheEntryHasExceededLimits,
  decorateProperties,
  getEncryptionMaterials,
  decryptMaterials,
} from '../src/caching_cryptographic_materials_decorators'
import { SHARED_REQUESTS, batchesByCache } from '../src/shared_requests'
import { getLocalCryptographicMaterialsCache } from '../src/get_local_cryptographic_materials_cache'
import { buildCryptographicMaterialsCacheKeyHelpers } from '../src/build_cryptographic_materials_cache_key_helpers'
import { createHash, randomBytes } from 'crypto'
import {
  NodeAlgorithmSuite,
  AlgorithmSuiteIdentifier,
  KeyringTraceFlag,
  EncryptedDataKey,
  NodeEncryptionMaterial,
  NodeDecryptionMaterial,
  unwrapDataKey,
} from '@aws-crypto/material-management'

const suite = new NodeAlgorithmSuite(
  AlgorithmSuiteIdentifier.ALG_AES128_GCM_IV12_TAG16_HKDF_SHA256
)
const uncacheableSuite = new NodeAlgorithmSuite(
  AlgorithmSuiteIdentifier.ALG_AES128_GCM_IV12_TAG16
)
const edk = new EncryptedDataKey({
  providerId: 'keyNamespace',
  providerInfo: 'keyName',
  encryptedDataKey: new Uint8Array([1]),
})
const trace = { keyNamespace: 'keyNamespace', keyName: 'keyName' }

const cacheKeyHelpers = buildCryptographicMaterialsCacheKeyHelpers(
  (input: string) => Buffer.from(input, 'utf8'),
  (input: Uint8Array) => Buffer.from(input).toString('utf8'),
  async (...data: (Uint8Array | string)[]) =>
    data
      .map((item) =>
        typeof item === 'string' ? Buffer.from(item, 'hex') : item
      )
      .reduce((hash, item) => hash.update(item), createHash('sha512'))
      .digest()
)

// A short grace interval, so the hang tests run in milliseconds.
const FAST = { graceInterval: 20, inFlightTTL: 40 }
const DEFAULT = { ...SHARED_REQUESTS }

// A backing materials manager that takes 5 ms per request and returns a new data key each time.
// `outcomes` decides each call in order: 'ok', 'fail', 'hang',
// 'slow' (succeeds after graceInterval but before inFlightTTL),
// or 'late' (succeeds after inFlightTTL); later calls use the last one.
function slowBackingMaterialsManager({
  outcomes = ['ok'] as ('ok' | 'fail' | 'hang' | 'slow' | 'late')[],
  materialSuite = suite,
} = {}) {
  const calls = { encrypt: 0, decrypt: 0, active: 0, peak: 0 }
  let n = 0
  const respond = async () => {
    const outcome = outcomes[Math.min(n++, outcomes.length - 1)]
    if (outcome === 'hang') await new Promise<never>(() => undefined)
    if (outcome === 'slow') {
      await new Promise((resolve) =>
        setTimeout(resolve, (FAST.graceInterval + FAST.inFlightTTL) / 2)
      )
    }
    if (outcome === 'late') {
      await new Promise((resolve) => setTimeout(resolve, 2 * FAST.inFlightTTL))
    }
    calls.active += 1
    calls.peak = Math.max(calls.peak, calls.active)
    await new Promise((resolve) => setTimeout(resolve, 5))
    calls.active -= 1
    if (outcome === 'fail')
      throw new Error('backing materials manager unavailable')
  }
  return {
    calls,
    async getEncryptionMaterials() {
      calls.encrypt += 1
      await respond()
      return new NodeEncryptionMaterial(materialSuite, {})
        .setUnencryptedDataKey(randomBytes(16), {
          ...trace,
          flags: KeyringTraceFlag.WRAPPING_KEY_GENERATED_DATA_KEY,
        })
        .addEncryptedDataKey(
          edk,
          KeyringTraceFlag.WRAPPING_KEY_ENCRYPTED_DATA_KEY
        )
    },
    async decryptMaterials() {
      calls.decrypt += 1
      await respond()
      return new NodeDecryptionMaterial(suite, {}).setUnencryptedDataKey(
        randomBytes(16),
        { ...trace, flags: KeyringTraceFlag.WRAPPING_KEY_DECRYPTED_DATA_KEY }
      )
    },
  }
}

function cachingCMM(
  backing: any,
  {
    maxMessagesEncrypted = 1000,
    maxBytesEncrypted = 1000,
    cache = getLocalCryptographicMaterialsCache(100) as any,
  } = {}
) {
  const cmm = {
    _cacheEntryHasExceededLimits: cacheEntryHasExceededLimits(),
    getEncryptionMaterials: getEncryptionMaterials(cacheKeyHelpers),
    decryptMaterials: decryptMaterials(cacheKeyHelpers),
  } as any
  decorateProperties(cmm, {
    cache,
    backingMaterials: backing,
    backingMaterialsManager: backing,
    partition: 'partition',
    maxAge: 1000 * 60,
    maxBytesEncrypted,
    maxMessagesEncrypted,
  })
  return cmm
}

const encryptRequest = { suite, encryptionContext: {}, plaintextLength: 1 }
const decryptRequest = {
  suite,
  encryptionContext: {},
  encryptedDataKeys: [edk],
}

function startEncrypts(cmm: any, lengths: number[], request: any = {}) {
  return lengths.map(async (plaintextLength) =>
    cmm.getEncryptionMaterials({
      ...encryptRequest,
      ...request,
      plaintextLength,
    })
  )
}

async function encryptConcurrently(cmm: any, lengths: number[], request?: any) {
  return Promise.all(startEncrypts(cmm, lengths, request))
}

const times = (count: number, length = 1) =>
  Array.from({ length: count }, () => length)

// Messages and bytes encrypted under each distinct data key.
function usageByDataKey(materials: any[], lengths: number[]) {
  const usage = new Map<string, { messages: number; bytes: number }>()
  materials.forEach((material, i) => {
    const dataKey = Buffer.from(
      unwrapDataKey(material.getUnencryptedDataKey())
    ).toString('hex')
    const entry = usage.get(dataKey) || { messages: 0, bytes: 0 }
    entry.messages += 1
    entry.bytes += lengths[i]
    usage.set(dataKey, entry)
  })
  return [...usage.values()]
}

describe('caching materials manager: concurrent cache misses', () => {
  beforeEach(() => Object.assign(SHARED_REQUESTS, FAST))
  afterEach(() => Object.assign(SHARED_REQUESTS, DEFAULT))

  it('concurrent encrypts share data keys without exceeding maxMessagesEncrypted', async () => {
    const backing = slowBackingMaterialsManager()
    const cmm = cachingCMM(backing, { maxMessagesEncrypted: 5 })

    const materials = await encryptConcurrently(cmm, times(10))

    expect(backing.calls.encrypt).to.equal(2)
    expect(backing.calls.peak).to.equal(2)
    expect(
      usageByDataKey(materials, times(10)).map((u) => u.messages)
    ).to.deep.equal([5, 5])

    // The cached data key already encrypted 5 messages, so the next one needs a new data key.
    await cmm.getEncryptionMaterials(encryptRequest)
    expect(backing.calls.encrypt).to.equal(3)
  })

  it('callers stop joining a request once it would exceed the limits of the manager that made it', async () => {
    const backing = slowBackingMaterialsManager()
    const cache = getLocalCryptographicMaterialsCache(100)
    const strict = cachingCMM(backing, { cache, maxMessagesEncrypted: 2 })
    const loose = cachingCMM(backing, { cache, maxMessagesEncrypted: 10 })

    // strict's data key can encrypt only 2 messages, so loose's 5 callers share a second request.
    await Promise.all([
      ...startEncrypts(strict, times(2)),
      ...startEncrypts(loose, times(5)),
    ])

    expect(backing.calls.encrypt).to.equal(2)
  })

  it('concurrent encrypts share data keys without exceeding maxBytesEncrypted', async () => {
    const backing = slowBackingMaterialsManager()
    const cmm = cachingCMM(backing, { maxBytesEncrypted: 10 })

    const materials = await encryptConcurrently(cmm, times(10, 3))

    expect(backing.calls.encrypt).to.equal(4)
    expect(
      usageByDataKey(materials, times(10, 3)).map((u) => u.bytes)
    ).to.deep.equal([9, 9, 9, 3])
  })

  it('a warm entry serves callers until its limit, then one request serves the rest', async () => {
    const backing = slowBackingMaterialsManager()
    const cmm = cachingCMM(backing, { maxMessagesEncrypted: 5 })
    const warm = await cmm.getEncryptionMaterials(encryptRequest)

    const materials = await encryptConcurrently(cmm, times(10))

    expect(backing.calls.encrypt).to.equal(3)
    for (const { messages } of usageByDataKey(
      [warm, ...materials],
      times(11)
    )) {
      expect(messages).to.be.at.most(5)
    }
  })

  it('concurrent decrypts share one backing request', async () => {
    const backing = slowBackingMaterialsManager()
    const cmm = cachingCMM(backing)

    await Promise.all(
      Array.from({ length: 10 }, async () =>
        cmm.decryptMaterials(decryptRequest)
      )
    )

    expect(backing.calls.decrypt).to.equal(1)
  })

  it('serves every waiting caller even when the cache evicts the entry at once', async () => {
    const backing = slowBackingMaterialsManager()
    const cache = getLocalCryptographicMaterialsCache(1)
    // A cache that deletes each entry one microtask after it is put.
    const evictingCache = {
      ...cache,
      putEncryptionMaterial(...args: [string, any, number, number?]) {
        cache.putEncryptionMaterial(...args)
        queueMicrotask(() => cache.del(args[0]))
      },
    }
    const cmm = cachingCMM(backing, { cache: evictingCache })

    const materials = await encryptConcurrently(cmm, times(10))

    expect(materials).to.have.lengthOf(10)
    expect(backing.calls.encrypt).to.equal(1)
  })

  it('serves every waiting caller when counting their messages evicts the entry', async () => {
    const backing = slowBackingMaterialsManager()
    const cache = getLocalCryptographicMaterialsCache(100)
    // A cache that evicts an entry, zeroing its data key, the first time it is read back,
    // as it does when the entry is past maxAge.
    const expiringCache = {
      ...cache,
      getEncryptionMaterial(key: string, plaintextLength: number) {
        const entry = cache.getEncryptionMaterial(key, plaintextLength)
        cache.del(key)
        return entry
      },
    }
    const cmm = cachingCMM(backing, { cache: expiringCache })

    const materials = await encryptConcurrently(cmm, times(10))

    expect(usageByDataKey(materials, times(10))).to.have.lengthOf(1)
    expect(backing.calls.encrypt).to.equal(1)
  })

  it('serves a shared decrypt when another put evicts its entry before callers resume', async () => {
    // Both backing requests finish in the same tick, so the second put runs
    // before the first request's callers get their copies.
    let release = () => {}
    const gate = new Promise<void>((resolve) => (release = resolve))
    const backing = {
      async decryptMaterials() {
        await gate
        return new NodeDecryptionMaterial(suite, {}).setUnencryptedDataKey(
          randomBytes(16),
          { ...trace, flags: KeyringTraceFlag.WRAPPING_KEY_DECRYPTED_DATA_KEY }
        )
      },
    }
    // A cache with room for one entry, so the second put evicts the first and zeroes its data key.
    const cmm = cachingCMM(backing, {
      cache: getLocalCryptographicMaterialsCache(1),
    })

    const decrypts = [{ a: '1' }, { a: '2' }].flatMap((encryptionContext) =>
      Array.from({ length: 2 }, async () =>
        cmm.decryptMaterials({ ...decryptRequest, encryptionContext })
      )
    )
    await new Promise((resolve) => setTimeout(resolve, 1))
    release()

    for (const material of await Promise.all(decrypts)) {
      expect(material.hasUnencryptedDataKey).to.equal(true)
    }
  })

  it('waiting callers share one retry when the shared request fails', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['fail', 'ok'] })
    const cmm = cachingCMM(backing)

    const results = await Promise.allSettled(startEncrypts(cmm, times(10)))

    // Only the caller whose request failed sees the error.
    expect(results.filter((r) => r.status === 'rejected')).to.have.lengthOf(1)
    expect(backing.calls.encrypt).to.equal(2)
  })

  it('waiting callers get the error when the shared retry also fails', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['fail'] })
    const cmm = cachingCMM(backing)

    const results = await Promise.allSettled(startEncrypts(cmm, times(10)))

    for (const result of results) expect(result.status).to.equal('rejected')
    expect(backing.calls.encrypt).to.equal(2)
  })

  it('waiting decrypts share one retry when the shared request fails', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['fail', 'ok'] })
    const cmm = cachingCMM(backing)

    const results = await Promise.allSettled(
      Array.from({ length: 5 }, async () =>
        cmm.decryptMaterials(decryptRequest)
      )
    )

    expect(results.filter((r) => r.status === 'rejected')).to.have.lengthOf(1)
    expect(backing.calls.decrypt).to.equal(2)
  })

  it('starts another request for new callers once one hangs past graceInterval', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['hang', 'ok'] })
    const cmm = cachingCMM(backing)

    startEncrypts(cmm, times(1))
    await new Promise((resolve) => setTimeout(resolve, FAST.graceInterval + 5))
    const materials = await encryptConcurrently(cmm, times(5))

    expect(materials).to.have.lengthOf(5)
    expect(backing.calls.encrypt).to.equal(2)
  })

  it('releases every waiting caller when the response is malformed', async () => {
    // Without a suite, reading the response throws before the waiting callers get it.
    const malformed = {
      async getEncryptionMaterials() {
        await new Promise((resolve) => setTimeout(resolve, 5))
        return {}
      },
      async decryptMaterials() {
        await new Promise((resolve) => setTimeout(resolve, 5))
        return {}
      },
    }
    const cmm = cachingCMM(malformed)

    const encrypts = await Promise.allSettled(startEncrypts(cmm, times(3)))
    const decrypts = await Promise.allSettled(
      Array.from({ length: 3 }, async () =>
        cmm.decryptMaterials(decryptRequest)
      )
    )

    for (const result of [...encrypts, ...decrypts]) {
      expect(result.status).to.equal('rejected')
    }
  })

  it('forgets a cache key once its requests finish', async () => {
    const backing = slowBackingMaterialsManager()
    const cache = getLocalCryptographicMaterialsCache(100)
    const cmm = cachingCMM(backing, { cache, maxMessagesEncrypted: 2 })

    await encryptConcurrently(cmm, times(5))
    await Promise.all(
      Array.from({ length: 5 }, async () =>
        cmm.decryptMaterials(decryptRequest)
      )
    )
    await Promise.allSettled(
      startEncrypts(
        cachingCMM(slowBackingMaterialsManager({ outcomes: ['fail'] }), {
          cache,
        }),
        times(3),
        { encryptionContext: { a: 'b' } }
      )
    )

    expect(batchesByCache.get(cache)?.size).to.equal(0)
  })

  it('forgets a request that never settles once a newer one starts', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['hang', 'ok'] })
    const cache = getLocalCryptographicMaterialsCache(100)
    const cmm = cachingCMM(backing, { cache })

    startEncrypts(cmm, times(1))
    await new Promise((resolve) => setTimeout(resolve, FAST.graceInterval + 5))
    await encryptConcurrently(cmm, times(3))

    expect(batchesByCache.get(cache)?.size).to.equal(0)
  })

  it('callers waiting on a stuck encrypt share a new request after inFlightTTL', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['hang', 'ok'] })
    const cmm = cachingCMM(backing)

    const [stuck, ...waiting] = startEncrypts(cmm, times(5))
    const materials = await Promise.all(waiting)

    expect(materials).to.have.lengthOf(4)
    expect(usageByDataKey(materials, times(4))).to.have.lengthOf(1)
    expect(backing.calls.encrypt).to.equal(2)
    // Only the caller that made the stuck request is still waiting.
    expect(await Promise.race([stuck, 'pending'])).to.equal('pending')
  })

  it('callers waiting on a stuck decrypt share a new request after inFlightTTL', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['hang', 'ok'] })
    const cmm = cachingCMM(backing)

    const [, ...waiting] = Array.from({ length: 5 }, async () =>
      cmm.decryptMaterials(decryptRequest)
    )
    const materials = await Promise.all(waiting)

    expect(materials).to.have.lengthOf(4)
    expect(backing.calls.decrypt).to.equal(2)
  })

  it('callers waiting on a slow request that is not stuck keep waiting for it', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['slow', 'ok'] })
    const cmm = cachingCMM(backing)

    const materials = await encryptConcurrently(cmm, times(5))

    expect(usageByDataKey(materials, times(5))).to.have.lengthOf(1)
    expect(backing.calls.encrypt).to.equal(1)
  })

  it('callers on their second try keep waiting on a stuck request', async () => {
    // The first request fails, the shared retry hangs, and a third request succeeds.
    const backing = slowBackingMaterialsManager({
      outcomes: ['fail', 'hang', 'ok'],
    })
    const cmm = cachingCMM(backing)
    const status = async (p: Promise<unknown>) =>
      p.then(
        () => 'ok',
        () => 'rejected'
      )

    const secondTries = startEncrypts(cmm, times(5)).map(status)
    // A caller on its first try joins the hanging retry.
    await new Promise((resolve) => setTimeout(resolve, 10))
    const [firstTry] = startEncrypts(cmm, times(1)).map(status)
    await new Promise((resolve) => setTimeout(resolve, 2 * FAST.inFlightTTL))

    // Only the first-try caller leaves the stuck retry, and its new request succeeds.
    expect(await Promise.race([firstTry, 'pending'])).to.equal('ok')
    expect(
      await Promise.all(
        secondTries.map(async (r) => Promise.race([r, 'pending']))
      )
    ).to.deep.equal(['rejected', 'pending', 'pending', 'pending', 'pending'])
    expect(backing.calls.encrypt).to.equal(3)
  })

  it('a stuck request that finishes late does not count the callers that left it', async () => {
    const backing = slowBackingMaterialsManager({ outcomes: ['late', 'ok'] })
    const cmm = cachingCMM(backing, { maxMessagesEncrypted: 5 })

    // Four callers leave the late request and share a second one.
    const first = await encryptConcurrently(cmm, times(5))
    expect(usageByDataKey(first, times(5))).to.have.lengthOf(2)
    // The late data key is cached last, replacing the second one,
    // and counts only the caller that requested it, so it can encrypt four more messages.
    const materials = await encryptConcurrently(cmm, times(4))

    expect(usageByDataKey(materials, times(4))).to.have.lengthOf(1)
    expect(backing.calls.encrypt).to.equal(2)
  })

  describe('requests run in parallel when the response cannot serve another caller', () => {
    const uncached = {
      'plaintextLength exceeds maxBytesEncrypted': {
        backing: {},
        cmm: { maxBytesEncrypted: 10 },
        length: 11,
        request: {},
        peak: 10,
      },
      'the backing suite is not cache safe': {
        backing: { materialSuite: uncacheableSuite },
        cmm: {},
        length: 1,
        request: { suite: undefined },
        // The first response reveals the suite is not cache safe,
        // so the other 9 requests start after it, in parallel.
        peak: 9,
      },
    }

    for (const [
      name,
      { backing: options, cmm: limits, length, request, peak },
    ] of Object.entries(uncached)) {
      it(name, async () => {
        const backing = slowBackingMaterialsManager(options)
        const cmm = cachingCMM(backing, limits)

        const materials = await encryptConcurrently(
          cmm,
          times(10, length),
          request
        )

        expect(backing.calls.encrypt).to.equal(10)
        expect(backing.calls.peak).to.equal(peak)
        expect(usageByDataKey(materials, times(10, length))).to.have.lengthOf(
          10
        )
      })
    }
  })
})
