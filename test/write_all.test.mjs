// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";

import { writeAllSync } from "../dist/write_all.js";

test("write_all: retries short writes and rejects zero progress", () => {
  const source = Buffer.from("abcdefgh");
  const target = Buffer.alloc(source.length);
  let position = 0;
  writeAllSync(0, source, (_fd, buffer, offset, length) => {
    const count = Math.min(3, length);
    buffer.copy(target, position, offset, offset + count);
    position += count;
    return count;
  });
  assert.equal(position, source.length);
  assert.deepEqual(target, source);
  assert.throws(() => writeAllSync(0, source, () => 0), /short write/);
});
