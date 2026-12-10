/** Tests for the shared bounded zstd decompression (analyzer/zstd.ts).
 *
 * The helper moved here out of procaudit.ts so that every reader of the same
 * smemcap snapshots — the process audit, the memory trends, the CPU history —
 * is bounded by one cap. The cap behaviour itself is pinned where the helper
 * now lives, and one end-to-end check proves the memory analysis skips an
 * over-cap snapshot the way it skips any other unreadable one, instead of
 * buffering the bomb or crashing.
 *
 * Run: bun test tests/zstd.test.ts
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { zstdCompressSync } from "node:zlib";

import { openLog } from "../analyzer/logutil.ts";
import { getMemoryTrends } from "../analyzer/memory.ts";
import {
  MAX_SNAPSHOT_DECOMPRESSED_BYTES,
  zstdDecompressAll,
} from "../analyzer/zstd.ts";

const NUL = String.fromCharCode(0);

describe("zstdDecompressAll cap", () => {
  // The cap parameter exists so these tests can inject a small budget; the
  // exported constant is what production callers get by default.
  test("production default is 1 GiB", () => {
    expect(MAX_SNAPSHOT_DECOMPRESSED_BYTES).toBe(1024 ** 3);
  });

  test("a single frame expanding past the cap throws instead of buffering", () => {
    const bomb = zstdCompressSync(Buffer.alloc(1_000_000));
    expect(bomb.length).toBeLessThan(1024);
    // The throw must be the decompressor's own maxOutputLength RangeError -
    // proof the per-frame bound stopped it mid-stream, before the bomb was
    // ever materialized.
    let err: unknown;
    try {
      zstdDecompressAll(bomb, 64 * 1024);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(RangeError);
    expect(String(err)).not.toMatch(/snapshot cap/);
  });

  test("frames accumulate against the cap even when each is under it", () => {
    const frame = zstdCompressSync(Buffer.alloc(40_000, 7));
    const twoFrames = Buffer.concat([frame, frame]);
    expect(() => zstdDecompressAll(twoFrames, 79_999)).toThrow(/snapshot cap/);
    expect(zstdDecompressAll(twoFrames, 80_000).length).toBe(80_000);
  });

  test("concatenated frames decompress whole under the production default", () => {
    const a = Buffer.from("first frame\n");
    const b = Buffer.from("second frame\n");
    const joined = Buffer.concat([zstdCompressSync(a), zstdCompressSync(b)]);
    expect(zstdDecompressAll(joined).equals(Buffer.concat([a, b]))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// A minimal ustar writer, enough to fabricate one smemcap snapshot for the
// memory analysis (the same shape procaudit's tests build).
// ---------------------------------------------------------------------------

function tarHeader(name: string, size: number): Buffer {
  const buf = Buffer.alloc(512);
  buf.write(name, 0, 100, "utf-8");
  buf.write("0000644" + NUL, 100); // mode
  buf.write("0000000" + NUL, 108); // uid
  buf.write("0000000" + NUL, 116); // gid
  buf.write(size.toString(8).padStart(11, "0") + NUL, 124); // size
  buf.write("00000000000" + NUL, 136); // mtime
  buf.write("        ", 148); // chksum: spaces while summing
  buf.write("0", 156); // typeflag: regular file
  buf.write("ustar", 257);
  buf.write("00", 263);
  let sum = 0;
  for (const b of buf) sum += b;
  buf.write(sum.toString(8).padStart(6, "0") + NUL + " ", 148);
  return buf;
}

function makeTar(entries: readonly [string, Buffer][]): Buffer {
  const parts: Buffer[] = [];
  for (const [name, data] of entries) {
    parts.push(tarHeader(name, data.length), data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) parts.push(Buffer.alloc(pad));
  }
  parts.push(Buffer.alloc(1024)); // end-of-archive marker
  return Buffer.concat(parts);
}

function makeStat(pid: string, comm: string): string {
  const fields = new Array<string>(30).fill("0");
  fields[0] = "S";
  fields[1] = "1"; // ppid
  fields[11] = "10"; // utime
  fields[12] = "5"; // stime
  fields[17] = "1"; // threads
  fields[19] = "1000"; // starttime
  fields[21] = "500"; // rss in pages
  return `${pid} (${comm}) ` + fields.join(" ") + "\n";
}

const MEMINFO =
  "MemTotal:        4040828 kB\n" +
  "MemFree:          500000 kB\n" +
  "MemAvailable:    1800000 kB\n" +
  "SwapTotal:       1000000 kB\n" +
  "SwapFree:         900000 kB\n";

function writeSnapshot(snapdir: string, stamp: string): void {
  const raw = zstdCompressSync(makeTar([
    ["meminfo", Buffer.from(MEMINFO)],
    ["100/stat", Buffer.from(makeStat("100", "unifi"))],
    ["100/cmdline", Buffer.from("/usr/lib/unifi/bin/unifi")],
  ]));
  writeFileSync(join(snapdir, `smemcap_${stamp}_regular.zst`), raw);
}

describe("an over-cap snapshot is skipped by the memory analysis, never fatal", () => {
  let td: string;
  let res: Record<string, any>;

  beforeAll(async () => {
    td = mkdtempSync(join(tmpdir(), "zstd-memtrends-"));
    const snapdir = join(td, "system/var/log/mem_snapshot");
    mkdirSync(snapdir, { recursive: true });
    for (let i = 1; i <= 3; i++) {
      writeSnapshot(snapdir, `20260824_0${i}1701`);
    }
    // ~200 KB pledged from a few hundred compressed bytes: over the injected
    // 64 KiB cap, without a real 1 GiB payload. Named to sort FIRST so the
    // mem_total re-read of the last snapshot still sees a good one.
    writeFileSync(join(snapdir, "smemcap_20260824_001701_regular.zst"),
      zstdCompressSync(Buffer.alloc(200_000)));
    res = await getMemoryTrends(td, null, 64 * 1024);
  });
  afterAll(() => rmSync(td, { recursive: true, force: true }));

  test("analysis completes and counts only the readable snapshots", () => {
    expect(res.snapshot_count).toBe(3);
  });
  test("the skip is reported as a parse error, not silent", () => {
    expect(res.parse_errors).toBe(1);
  });
  test("series from the readable snapshots are unaffected", () => {
    expect(res.mem_available_kb).toEqual([1800000, 1800000, 1800000]);
    expect(res.mem_total_kb).toBe(4040828);
    expect(res.processes.length).toBeGreaterThan(0);
  });
});

describe("streamed .zst logs are bounded by the same cap", () => {
  // openLog decompresses .zst rotations as a stream, so its cap lives in a
  // byte-counting wrapper rather than maxOutputLength; the budget is injected
  // small here the same way the one-shot helper's is.
  let td: string;
  const GOOD_LINE = "2026-08-27T13:51:24+01:00 kernel: link is up\n";

  beforeAll(() => {
    td = mkdtempSync(join(tmpdir(), "zstd-logcap-"));
    // ~200 KB of newline-free output from a few hundred compressed bytes:
    // exactly the shape that also defeats any per-line bound
    writeFileSync(join(td, "boom.log.zst"),
      zstdCompressSync(Buffer.alloc(200_000, 0x41)));
    writeFileSync(join(td, "ok.log.zst"),
      zstdCompressSync(Buffer.from(GOOD_LINE)));
  });
  afterAll(() => rmSync(td, { recursive: true, force: true }));

  test("iteration throws at the cap instead of buffering the bomb", async () => {
    let err: unknown;
    let yielded = 0;
    try {
      for await (const line of openLog(join(td, "boom.log.zst"), 64 * 1024)) {
        yielded += line.length;
      }
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(Error);
    expect(String(err)).toMatch(new RegExp(`exceeds the ${64 * 1024}-byte cap`));
    // nothing past the cap was ever handed to a consumer
    expect(yielded).toBeLessThanOrEqual(64 * 1024);
  });

  test("the throw carries no zlib code, so log readers skip, never crash", async () => {
    // gclog treats ZSTD_error_*-coded throws as fatal (Python parity); the
    // cap must not look like one, or a bomb rotation would kill the analysis
    // instead of being skipped like any other unreadable file.
    let err: unknown;
    try {
      for await (const _ of openLog(join(td, "boom.log.zst"), 64 * 1024)) { /* drain */ }
    } catch (e) {
      err = e;
    }
    expect((err as { code?: unknown }).code).toBeUndefined();
  });

  test("a log under the cap streams intact", async () => {
    const lines: string[] = [];
    for await (const line of openLog(join(td, "ok.log.zst"), 64 * 1024)) {
      lines.push(line);
    }
    expect(lines).toEqual([GOOD_LINE]);
  });

  test("the production default leaves real rotations readable", async () => {
    let total = 0;
    for await (const line of openLog(join(td, "boom.log.zst"))) {
      total += line.length;
    }
    expect(total).toBe(200_000);
  });
});
