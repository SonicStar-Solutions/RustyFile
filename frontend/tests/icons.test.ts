import test from 'node:test'
import assert from 'node:assert/strict'
import { Page } from 'iconoir-react'
import { getFileIcon } from '../src/lib/icons.ts'

test('prototype property extensions return the default icon', () => {
  for (const extension of [
    'constructor',
    '__proto__',
    'valueOf',
    'toString',
    'hasOwnProperty',
  ]) {
    assert.equal(
      getFileIcon({ is_dir: false, extension, mime_type: null }),
      Page,
      `extension ${extension}`,
    )
  }
})

test('known extensions still map to their icon', () => {
  assert.notEqual(
    getFileIcon({ is_dir: false, extension: 'rs', mime_type: null }),
    Page,
  )
})
