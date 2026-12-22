// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

import {
  NodeAlgorithmSuite,
  NodeBranchKeyMaterial,
} from '@aws-crypto/material-management'
import { CryptographicMaterialsCache } from '@aws-crypto/cache-material'

/* Concurrent cache misses for the same branch key share one keystore fetch.
 * If that fetch fails, or is still running after inFlightTTL, the callers waiting on it share one retry,
 * so a failing or stuck keystore gets one more call from them, not one per caller.
 */

export const SHARED_FETCHES = {
  // New callers don't join a fetch older than this; they start a new one.
  graceInterval: 1000, // milliseconds
  // A fetch still running after this is treated as stuck:
  // the callers waiting on it stop waiting and share a new fetch.
  // Keep it at least graceInterval. The defaults match the MPL's StormTrackingCache.
  inFlightTTL: 10000, // milliseconds
}

interface SharedFetch {
  startedAt: number
  members: Member[]
  // Set once the fetch is older than inFlightTTL and treated as stuck.
  expired: boolean
  // Releases the callers that can stop waiting once the fetch expires.
  timer?: ReturnType<typeof setTimeout>
}
interface Member {
  // False on a caller's second try, so it waits however long the fetch takes,
  // as it would on a fetch of its own.
  canLeave: boolean
  settle: (outcome: SharedOutcome) => void
}
// `stuck` means the fetch is still running after inFlightTTL.
type SharedOutcome =
  | { material: NodeBranchKeyMaterial }
  | { error: unknown }
  | { stuck: true }

/* Fetches in progress, by cache and then by cache entry id.
 * Keyed by cache, so keyrings that share a cache also share fetches.
 * Each entry id holds a list, so a stuck fetch that finishes late removes only itself,
 * not a newer fetch for the same entry.
 */
const sharedFetches = new WeakMap<
  CryptographicMaterialsCache<NodeAlgorithmSuite>,
  Map<string, SharedFetch[]>
>()

export function sharedFetchesFor(
  cmc: CryptographicMaterialsCache<NodeAlgorithmSuite>
) {
  return sharedFetches.get(cmc)
}

function isRecent(fetch: SharedFetch) {
  return (
    !fetch.expired &&
    Date.now() < fetch.startedAt + SHARED_FETCHES.graceInterval
  )
}

async function join(fetch: SharedFetch, canLeave: boolean) {
  if (canLeave && fetch.timer === undefined) {
    fetch.timer = setTimeout(
      () => expire(fetch),
      // Capped, so a wall clock that steps back can't stretch the wait.
      Math.min(
        SHARED_FETCHES.inFlightTTL,
        fetch.startedAt + SHARED_FETCHES.inFlightTTL - Date.now()
      )
    )
    // Don't keep the process alive just to release waiting callers.
    fetch.timer.unref()
  }
  return new Promise<SharedOutcome>((settle) =>
    fetch.members.push({ canLeave, settle })
  )
}

/* A fetch still running after inFlightTTL is treated as stuck.
 * Without this, every caller that joined it would wait as long as it does.
 * The callers on their first try stop waiting and share a new fetch.
 */
function expire(fetch: SharedFetch) {
  fetch.expired = true
  const leaving = fetch.members.filter((member) => member.canLeave)
  fetch.members = fetch.members.filter((member) => !member.canLeave)
  for (const member of leaving) member.settle({ stuck: true })
}

/* Return the cached branch key materials, fetch them,
 * or wait on another caller's fetch of the same entry.
 * Returns a copy with its own buffer (see deepCopyBranchKeyMaterial).
 * If the fetch this caller waited on fails or is stuck, it tries once more.
 * `retry` is false on that second try: a second failure throws, and a second stuck fetch is waited on.
 */
export async function sharedFetch(
  cmc: CryptographicMaterialsCache<NodeAlgorithmSuite>,
  cacheEntryId: string,
  {
    lookUp,
    fetch,
    put,
  }: {
    // A copy of the cached branch key materials, or undefined on a miss.
    lookUp: () => NodeBranchKeyMaterial | undefined
    fetch: () => Promise<NodeBranchKeyMaterial>
    put: (material: NodeBranchKeyMaterial) => void
  },
  retry = true
): Promise<NodeBranchKeyMaterial> {
  const cached = lookUp()
  if (cached) return cached

  const byId = sharedFetches.get(cmc) || new Map<string, SharedFetch[]>()
  sharedFetches.set(cmc, byId)
  // A fetch that hangs never removes itself.
  // This drops it when the next fetch for this entry starts.
  const fetches = (byId.get(cacheEntryId) || []).filter(isRecent)
  const current = fetches[fetches.length - 1]

  if (current) {
    const outcome = await join(current, retry)
    if ('material' in outcome) return outcome.material
    if ('error' in outcome && !retry) throw outcome.error
    // The failed fetch already removed itself, and a stuck one no longer takes new callers,
    // so the first waiting caller to get here starts a new fetch and the others wait on that one.
    return sharedFetch(cmc, cacheEntryId, { lookUp, fetch, put }, false)
  }

  const mine: SharedFetch = {
    startedAt: Date.now(),
    members: [],
    expired: false,
  }
  fetches.push(mine)
  byId.set(cacheEntryId, fetches)
  const close = () => {
    if (mine.timer !== undefined) clearTimeout(mine.timer)
    const list = byId.get(cacheEntryId)
    if (!list) return
    const index = list.indexOf(mine)
    if (index !== -1) list.splice(index, 1)
    if (!list.length) byId.delete(cacheEntryId)
  }

  let failure: SharedOutcome = { error: undefined }
  try {
    const material = await fetch()
    // Copy before put: once cached, an eviction can zero the material's buffer.
    for (const member of mine.members) {
      member.settle({ material: deepCopyBranchKeyMaterial(material) })
    }
    put(material)
    return deepCopyBranchKeyMaterial(material)
  } catch (error) {
    failure = { error }
    throw error
  } finally {
    // If the fetch failed, tell the callers still waiting so they retry once.
    // After a success they already have the material, so this does nothing.
    close()
    for (const member of mine.members) member.settle(failure)
  }
}

/* The cache zeroes a material's buffer when it evicts it.
 * Callers derive keys from the branch key after getBranchKeyMaterials returns,
 * so they need their own buffer, or an eviction can zero the key mid-use (#1691).
 */
export function deepCopyBranchKeyMaterial(
  material: NodeBranchKeyMaterial
): NodeBranchKeyMaterial {
  return new NodeBranchKeyMaterial(
    Buffer.from(material.branchKey()),
    material.branchKeyIdentifier,
    material.branchKeyVersion.toString('utf-8'),
    { ...material.encryptionContext }
  )
}
