/** Helpers for reading plain/gzip/zstd logs and normalizing their timestamps.
 *
 * UniFi syslog lines carry an explicit UTC offset that changes across DST
 * (+00:00 in winter, +01:00 in BST for a UK device). Comparing naive local
 * timestamps across that boundary silently shifts every interval by an hour
 * and can reorder events, so every timestamp here is normalized to UTC.
 *
 * Filenames inside the bundle (memory snapshots, bootlog dirs) carry local
 * wall clock with no offset, so `OffsetMap` recovers the offset that was in
 * effect on that date from the surrounding log lines.
 *
 * Timestamps are represented as epoch milliseconds (UTC) throughout; a naive
 * local wall-clock reading is carried as "milliseconds as if it were UTC"
 * until an OffsetMap converts it. `isoUtc` renders the same string Python's
 * datetime.isoformat() produced, so cached analyses and the UI see identical
 * values across the two implementations.
 */
import { createReadStream } from "node:fs";
import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { createGunzip, createZstdDecompress } from "node:zlib";
import { MAX_SNAPSHOT_DECOMPRESSED_BYTES } from "./zstd.ts";

// Three timestamp dialects appear across one bundle and all three must parse,
// or whole log families silently drop out of every time-based analysis:
//   syslog/kernel   2026-08-27T13:51:24+01:00
//   Java app logs   [2026-08-27T11:57:25,960+01:00]   (bracketed, comma millis)
//   Java GC backup  [2026-03-20T23:43:53.686+0000]    (offset without a colon)
export const TS_RE =
  /^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:[.,]\d+)?([+-]\d{2}:?\d{2}|Z)?/;

const DAY_MS = 86_400_000;

/** The zstd stream, re-yielded under a running byte cap - the streaming
 * counterpart of zstd.ts's bounded one-shot decompression, sharing its 1 GiB
 * default. zstd expands a few kilobytes of hostile input into terabytes, and
 * without this a bomb rotation (worse, one with no newlines) grows openLog's
 * buffers without bound. gzip needs no twin here only because its format
 * caps expansion near 1032:1, so the compressed file itself must already be
 * huge before its output can be. The throw is a plain Error carrying no zlib
 * code: every log reader's existing catch treats it like any other unreadable
 * rotation (skipped, analysis continues), and gclog's ZSTD_error_*
 * crash-parity check cannot mistake it for a data error. */
async function* boundedZstd(
  stream: AsyncIterable<Uint8Array>,
  maxBytes: number,
  path: string,
): AsyncGenerator<Uint8Array> {
  let total = 0;
  for await (const chunk of stream) {
    total += chunk.byteLength;
    if (total > maxBytes) {
      throw new Error(
        `${path}: decompressed size exceeds the ${maxBytes}-byte cap`);
    }
    yield chunk;
  }
}

function byteStream(path: string, maxZstdBytes: number): AsyncIterable<Uint8Array> {
  // The stream is only created when iteration starts, so open errors surface
  // where callers already expect read errors.
  const raw = createReadStream(path);
  if (path.endsWith(".gz")) return raw.pipe(createGunzip()) as AsyncIterable<Uint8Array>;
  if (path.endsWith(".zst")) {
    return boundedZstd(
      raw.pipe(createZstdDecompress()) as AsyncIterable<Uint8Array>,
      maxZstdBytes, path);
  }
  return raw as unknown as AsyncIterable<Uint8Array>;
}

/** Yield text lines from a log file, transparently decompressing.
 *
 * Lines keep their trailing "\n" (the final line may lack one), matching
 * Python text-file iteration, and CRLF / lone CR are normalized to "\n" the
 * way universal newlines did. The encoding is fixed at UTF-8 with invalid
 * bytes replaced, never left to the platform: a UniFi device writes UTF-8,
 * and reading the same log differently through gzip and as a plain file made
 * a rotation and the live log it came from disagree about their own contents.
 *
 * `maxZstdBytes` bounds a .zst log's decompressed size (see boundedZstd);
 * production callers use the default cap, and the parameter exists so tests
 * can hit the cap without a real 1 GiB payload.
 */
export async function* openLog(
  path: string,
  maxZstdBytes: number = MAX_SNAPSHOT_DECOMPRESSED_BYTES,
): AsyncGenerator<string> {
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let buf = "";
  const out: string[] = [];
  const split = (final: boolean) => {
    let start = 0;
    for (let i = 0; i < buf.length; i++) {
      const c = buf.charCodeAt(i);
      if (c === 10) {
        out.push(buf.slice(start, i) + "\n");
        start = i + 1;
      } else if (c === 13) {
        // A CR at the end of the buffer may be half of a CRLF whose LF is in
        // the next chunk; hold it until more bytes arrive.
        if (i + 1 === buf.length && !final) break;
        out.push(buf.slice(start, i) + "\n");
        if (i + 1 < buf.length && buf.charCodeAt(i + 1) === 10) i++;
        start = i + 1;
      }
    }
    buf = buf.slice(start);
  };
  for await (const chunk of byteStream(path, maxZstdBytes)) {
    buf += decoder.decode(chunk, { stream: true });
    split(false);
    if (out.length) {
      yield* out;
      out.length = 0;
    }
  }
  buf += decoder.decode();
  split(true);
  if (buf) out.push(buf);
  yield* out;
}

/** Read a whole log into one string (decompressing), for small files. */
export async function readLogText(path: string): Promise<string> {
  let text = "";
  for await (const line of openLog(path)) text += line;
  return text;
}

/** timedelta-in-ms for '+01:00', '+0000' or 'Z'; null if absent. */
export function offsetFrom(off: string | null | undefined): number | null {
  if (!off) return null;
  if (off === "Z") return 0;
  const body = off.slice(1).replace(":", "");
  const sign = off[0] === "+" ? 1 : -1;
  return sign * (Number(body.slice(0, 2)) * 3_600_000 + Number(body.slice(2, 4)) * 60_000);
}

/** Epoch-ms UTC timestamp from a syslog line, or null.
 *
 * A line with no offset is assumed UTC; callers that need local-wall-clock
 * semantics should go through `OffsetMap`. Impossible dates (month 13) are
 * rejected rather than rolled over, matching strptime, so a corrupt line
 * cannot smear a bogus timestamp into an analysis.
 */
export function parseTs(line: string): number | null {
  const m = TS_RE.exec(line);
  if (!m) return null;
  const b = m[1]!;
  const y = +b.slice(0, 4), mo = +b.slice(5, 7), d = +b.slice(8, 10);
  const h = +b.slice(11, 13), mi = +b.slice(14, 16), s = +b.slice(17, 19);
  const ms = Date.UTC(y, mo - 1, d, h, mi, s);
  const dt = new Date(ms);
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 ||
      dt.getUTCDate() !== d || dt.getUTCHours() !== h ||
      dt.getUTCMinutes() !== mi || dt.getUTCSeconds() !== s) return null;
  const off = offsetFrom(m[2]);
  return ms - (off ?? 0);
}

/** UTC offset (ms) declared by a syslog line, or null. */
export function parseOffset(line: string): number | null {
  const m = TS_RE.exec(line);
  return m ? offsetFrom(m[2]) : null;
}

/** "YYYY-MM-DD" for an epoch-ms instant, read as UTC. */
export function isoDate(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/** The string Python's datetime.isoformat() gave for an aware-UTC value:
 * "2026-08-27T13:51:24+00:00", with a six-digit fraction only when the value
 * is not a whole second. Keeping the exact shape means cached analyses,
 * comparisons and the UI cannot tell the implementations apart.
 */
export function isoUtc(ms: number): string {
  const whole = Math.floor(ms / 1000) * 1000;
  const frac = ms - whole;
  const base = new Date(whole).toISOString().slice(0, 19);
  return frac ? `${base}.${String(frac).padStart(3, "0")}000+00:00` : `${base}+00:00`;
}

/** Epoch ms from an ISO string this tool wrote (fromisoformat equivalent). */
export function fromIso(s: string): number {
  return Date.parse(s);
}

/** Local UTC offset in effect per calendar date, learned from log lines. */
export class OffsetMap {
  private votes = new Map<string, Map<number, number>>();
  private resolved = new Map<string, number>();
  private defaultOff = 0;

  observe(line: string, ts: number | null): void {
    const off = parseOffset(line);
    if (off !== null && ts !== null) {
      const localDate = isoDate(ts + off);
      let counter = this.votes.get(localDate);
      if (!counter) this.votes.set(localDate, (counter = new Map()));
      counter.set(off, (counter.get(off) ?? 0) + 1);
    }
  }

  finalize(): this {
    for (const [d, counter] of this.votes) {
      // Most common offset for the date; on a tie the first observed wins,
      // like Counter.most_common.
      let best: number | null = null, bestCount = -1;
      for (const [off, count] of counter) {
        if (count > bestCount) { best = off; bestCount = count; }
      }
      if (best !== null) this.resolved.set(d, best);
    }
    if (this.resolved.size) {
      const maxDate = [...this.resolved.keys()].reduce((a, b) => (a > b ? a : b));
      this.defaultOff = this.resolved.get(maxDate)!;
    }
    return this;
  }

  offsetFor(localMs: number): number {
    const d = isoDate(localMs);
    const exact = this.resolved.get(d);
    if (exact !== undefined) return exact;
    if (!this.resolved.size) return this.defaultOff;
    // nearest known date
    const target = Date.parse(d) / DAY_MS;
    let nearest = 0, nearestDist = Infinity;
    for (const k of this.resolved.keys()) {
      const dist = Math.abs(Date.parse(k) / DAY_MS - target);
      if (dist < nearestDist) { nearestDist = dist; nearest = this.resolved.get(k)!; }
    }
    return nearest;
  }

  /** Interpret a naive local wall-clock time (ms-as-if-UTC) as real UTC ms. */
  toUtc(localNaiveMs: number): number {
    return localNaiveMs - this.offsetFor(localNaiveMs);
  }
}

/** Learn local UTC offsets per date from the longest-running log. */
export async function buildOffsetMap(root: string): Promise<OffsetMap> {
  const om = new OffsetMap();
  const logdir = join(root, "system/var/log");
  for (const base of ["kern.log", "messages"]) {
    for (const f of rotatedSeries(logdir, base)) {
      try {
        for await (const line of openLog(f)) {
          const ts = parseTs(line);
          if (ts !== null) om.observe(line, ts);
        }
      } catch {
        continue;
      }
    }
  }
  return om.finalize();
}

export const ROTATION_RE =
  "(?:\\.\\d+)?(?:-\\d{4,})?(?:\\.(?:gz|zst|bz2|xz))?(?:\\.(?:backup|old|bak))?";

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Every retained rotation of a log, oldest first.
 *
 * Beyond the usual `base.1`, `base.2.gz` numbering, UniFi leaves dated
 * archives behind such as `gc.log.1-2026040217.backup`. Those hold the oldest
 * history in the bundle, so missing them quietly truncates how far back any
 * analysis can see.
 */
export function rotatedSeries(directory: string, base: string): string[] {
  let names: string[];
  try {
    if (!statSync(directory).isDirectory()) return [];
    names = readdirSync(directory);
  } catch {
    return [];
  }
  const pat = new RegExp("^" + escapeRe(base) + ROTATION_RE + "$");
  const files = names
    .filter((n) => {
      if (!pat.test(n)) return false;
      try {
        return statSync(join(directory, n)).isFile();
      } catch {
        return false;
      }
    })
    // Directory order is OS-dependent; sorting names first makes the stable
    // sort below fully deterministic across platforms.
    .sort();

  const order = (name: string): [number, number] => {
    // dated archives predate every numbered rotation; among numbered ones a
    // higher suffix is older, and the bare name is the live (newest) file
    const dated = /-(\d{8,})/.exec(name);
    if (dated) return [0, +dated[1]!];
    const m = /\.(\d+)/.exec(name.slice(base.length));
    return [1, -(m ? +m[1]! : 0)];
  };
  return files
    .map((n) => ({ n, k: order(n) }))
    .sort((a, b) => a.k[0] - b.k[0] || a.k[1] - b.k[1])
    .map(({ n }) => join(directory, n));
}
