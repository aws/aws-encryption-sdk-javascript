// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

import { CryptographicMaterialsCache } from './cryptographic_materials_cache'

/* Concurrent cache misses for the same entry share one request to the backing materials manager.
 * If that request fails, or is still running after inFlightTTL, the callers waiting on it share one retry,
 * so a failing or stuck backing materials manager gets one more call from them, not one per caller.
 */

export const SHARED_REQUESTS = {
  // New callers don't join a request older than this; they start a new one.
  graceInterval: 1000, // milliseconds
  // A request still running after this is treated as stuck:
  // the callers waiting on it stop waiting and share a new request.
  // Keep it at least graceInterval. The defaults match the MPL's StormTrackingCache.
  inFlightTTL: 10000, // milliseconds
}

// Requests in progress, by cache and then by cache key.
// Keyed by cache, so caching materials managers that share a cache also share requests.
export const batchesByCache = new WeakMap<
  CryptographicMaterialsCache<any>,
  Map<string, any[]>
>()
