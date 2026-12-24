// SPDX-License-Identifier: Apache-2.0
// Write every byte to a file descriptor; fs.writeSync may return a short count.
import * as fs from "node:fs";

export type WriteBytes = (
  fd: number,
  buffer: Buffer,
  offset: number,
  length: number,
) => number;

export function writeAllSync(
  fd: number,
  data: Uint8Array | string,
  write: WriteBytes = (fd, buffer, offset, length) =>
    fs.writeSync(fd, buffer, offset, length),
): void {
  const buffer =
    typeof data === "string"
      ? Buffer.from(data, "utf8")
      : Buffer.isBuffer(data)
        ? data
        : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  let offset = 0;
  while (offset < buffer.length) {
    const written = write(fd, buffer, offset, buffer.length - offset);
    if (!Number.isInteger(written) || written <= 0) {
      throw new Error("short write to file descriptor");
    }
    offset += written;
  }
}
