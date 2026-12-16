// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

/* The control endpoints that the aws-crypto-tools-commons coverage and
 * mutation tools call. They are not part of the Smithy model.
 *
 * POST /control/coverage, with a directory as the body: moves the V8 coverage
 * that Node gathered since the last call into that directory, and Node counts
 * from zero again. The commons PerTestCoverage listener calls it after each
 * test, so per_test_coverage.py can tell which library lines each test ran.
 * Node gathers coverage only when the orchestrator sets NODE_V8_COVERAGE, so
 * without it the endpoint answers 404.
 *
 * POST /control/mutant, with a mutant id as the body: turns that mutant on and
 * every other one off; 0 turns them all off. The commons mutation tool
 * (test-server-common/tools/mutation/js-schemata.js) builds every mutant into
 * one copy of the library, and each mutated spot runs its change only while
 * globalThis.__testserverMutant equals its id.
 */

import * as fs from 'fs'
import * as path from 'path'
import { takeCoverage } from 'v8'

/* The library's packages: build/src/control.js sits three levels below the
 * repository root. Only their scripts are kept, which is all the commons
 * coverage report reads, so each test's files stay small. */
const MODULES = path.resolve(__dirname, '../../../modules') + path.sep

function isLibraryScript(url: string): boolean {
  if (!url.startsWith('file://')) return false
  const file = decodeURIComponent(new URL(url).pathname)
  return file.startsWith(MODULES) && !file.includes('/node_modules/')
}

/* Returns false when Node is not gathering coverage. */
export function dumpCoverage(target: string): boolean {
  const source = process.env.NODE_V8_COVERAGE
  if (!source) return false
  // Node makes the directory only when it first writes there.
  fs.mkdirSync(source, { recursive: true })
  const before = new Set(fs.readdirSync(source))
  takeCoverage()
  fs.mkdirSync(target, { recursive: true })
  for (const name of fs.readdirSync(source)) {
    if (before.has(name)) continue
    const file = path.join(source, name)
    const data = JSON.parse(fs.readFileSync(file, 'utf8'))
    data.result = data.result.filter((script: { url: string }) =>
      isLibraryScript(script.url)
    )
    fs.writeFileSync(path.join(target, name), JSON.stringify(data))
    fs.unlinkSync(file)
  }
  return true
}

export function setMutant(body: string): void {
  const id = Number(body.trim())
  if (!Number.isInteger(id) || id < 0) {
    throw new Error(`a mutant id is a whole number, not ${body}`)
  }
  ;(globalThis as { __testserverMutant?: number }).__testserverMutant = id
}
