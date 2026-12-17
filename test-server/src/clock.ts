// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

/* The time each test tells the server, which every cache the server makes reads.
 *
 * Each request carries the test's time in the Test-Server-Now header, in epoch milliseconds.
 * A test moves its time between calls, so a cache entry can expire without the test waiting.
 */

/* The header, as Node.js lower-cases it. */
export const TEST_SERVER_NOW_HEADER = 'test-server-now'

/* How far the latest request's time is ahead of Date.now, in milliseconds.
 * The server keeps this difference, not the time itself, so its clock keeps moving between requests. */
let offsetMillis = 0

/* Keep the time a request's header carries. A missing or unreadable header changes nothing. */
export function storeTestServerNow(
  header: string | string[] | undefined
): void {
  const value = Array.isArray(header) ? header[0] : header
  const millis = Number(value)
  if (value !== undefined && Number.isSafeInteger(millis) && millis > 0) {
    offsetMillis = millis - Date.now()
  }
}

/* The clock of every cache the server makes: Date.now plus how far the latest request's time was ahead of it. */
export function testServerNow(): number {
  return Date.now() + offsetMillis
}
