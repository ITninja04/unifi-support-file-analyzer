/** Bounded zstd decompression for smemcap snapshots, shared by every module
 * that reads them (procaudit, memory, cpu). Moved out of procaudit.ts so a
 * decompression-bomb snapshot is stopped by the same cap no matter which
 * analysis touches it.
 */
// The original depended on the optional `zstandard` package and degraded
// gracefully when it was absent; here zstd support ships inside node:zlib, but
// the namespace import keeps the same degrade path on a runtime without it.
import * as zlib from "node:zlib";

export const zstdDecompressSync:
  | ((buf: Buffer, opts?: { maxOutputLength?: number }) => Buffer)
  | undefined = (zlib as any).zstdDecompressSync;

/** End offset of the zstd frame starting at `off`, or null when the frame (or
 * even its magic) runs past the end of the buffer. The caller hands such a
 * tail to the decompressor, which is silent on a truncated-but-plausible frame
 * and throws on definitive garbage - the same split the original's streaming
 * reader made. A non-frame magic also returns null for the same reason: the
 * decompressor's own "Unknown frame descriptor" is the ZstdError equivalent. */
function zstdFrameEnd(buf: Buffer, off: number): number | null {
  if (off + 4 > buf.length) return null;
  const magic = buf.readUInt32LE(off);
  if ((magic & 0xfffffff0) === 0x184d2a50) {
    // skippable frame: 4-byte magic, 4-byte little-endian size, payload
    if (off + 8 > buf.length) return null;
    const end = off + 8 + buf.readUInt32LE(off + 4);
    return end <= buf.length ? end : null;
  }
  if (magic !== 0xfd2fb528) return null;
  let p = off + 4;
  if (p >= buf.length) return null;
  const fhd = buf[p]!; // frame header descriptor
  p += 1;
  const fcsFlag = fhd >> 6;
  const singleSegment = (fhd & 0x20) !== 0;
  if (!singleSegment) p += 1; // window descriptor
  p += [0, 1, 2, 4][fhd & 0x03]!; // dictionary id
  p += fcsFlag === 0 ? (singleSegment ? 1 : 0) : [0, 2, 4, 8][fcsFlag]!; // content size
  while (true) { // blocks: 3-byte little-endian header, then payload
    if (p + 3 > buf.length) return null;
    const bh = buf[p]! | (buf[p + 1]! << 8) | (buf[p + 2]! << 16);
    p += 3;
    p += ((bh >> 1) & 3) === 1 ? 1 : bh >> 3; // an RLE block stores one byte
    if (bh & 1) break; // last block
  }
  if (fhd & 0x04) p += 4; // content checksum
  return p <= buf.length ? p : null;
}

/** Cap on the total decompressed size of one .zst memory snapshot. Real
 * smemcap snapshots decompress to a few tens of megabytes; zstd can expand a
 * few kilobytes of hostile input into terabytes, so anything past this is a
 * decompression bomb (or corruption), not data worth buffering. */
export const MAX_SNAPSHOT_DECOMPRESSED_BYTES = 1024 ** 3; // 1 GiB

/** Decompress every zstd frame in the buffer, the way the original's
 * streaming reader did: frames concatenate, a truncated final frame yields
 * what it can, and trailing garbage throws so the snapshot is skipped rather
 * than half-read. zstdDecompressSync alone stops silently after the first
 * frame, which would both hide appended frames and count a garbage-suffixed
 * snapshot the original refused.
 *
 * `maxBytes` caps the total decompressed size. The running total is checked
 * as frames accumulate, and each frame's own decompression is bounded with
 * maxOutputLength so even a single bomb frame cannot materialize past the
 * cap before the check runs. Exceeding it throws, which every snapshot loop
 * treats exactly like any other unreadable snapshot: skipped, counted in the
 * report's skipped/error tally, and absent from snapshot_count. Exported,
 * parameter included, so tests can exercise the cap without a real 1 GiB
 * payload; production callers use the default. */
export function zstdDecompressAll(
  raw: Buffer,
  maxBytes: number = MAX_SNAPSHOT_DECOMPRESSED_BYTES,
): Buffer {
  const parts: Buffer[] = [];
  let total = 0;
  let off = 0;
  while (off < raw.length) {
    const end = zstdFrameEnd(raw, off);
    const chunk = end === null ? raw.subarray(off) : raw.subarray(off, end);
    // One byte past the remaining budget is allowed through: enough for the
    // total check below to see the overrun, never enough to buffer the bomb.
    const part = zstdDecompressSync!(chunk, {
      maxOutputLength: maxBytes - total + 1,
    });
    total += part.length;
    if (total > maxBytes) {
      throw new Error(
        `decompressed size exceeds the ${maxBytes}-byte snapshot cap`);
    }
    parts.push(part);
    if (end === null) break;
    off = end;
  }
  return parts.length === 1 ? parts[0]! : Buffer.concat(parts);
}
