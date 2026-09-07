/** Per-process CPU history reconstructed from the hourly memory snapshots.
 *
 * The support file contains no CPU time series of its own - `top` is a single
 * instant at capture time, and there is no /proc/stat capture. But every
 * smemcap snapshot stores each process's /proc/<pid>/stat, which carries the
 * cumulative utime/stime tick counters. Differencing those between consecutive
 * hourly snapshots recovers the average CPU each process actually used over
 * every hour, which is what a runaway loop shows up in.
 *
 * Three things make a naive difference wrong:
 *
 *   * Counters are cumulative *per process*, so they reset when a process
 *     restarts. A pid alone is not an identity - pids are reused. Each sample is
 *     keyed by (pid, starttime) and a mismatch is treated as a new process
 *     rather than a negative delta.
 *
 *   * They also reset across a reboot, so any interval spanning a boot is
 *     dropped instead of producing a huge bogus spike.
 *
 *   * A snapshot's `starttime` field counts ticks since ITS OWN boot, so
 *     converting it to wall clock requires the boot preceding that snapshot, not
 *     the most recent one.
 */
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync, readdirSync } from "node:fs";
import { join } from "node:path";

import { OffsetMap, isoUtc } from "./logutil.ts";
import { zstdDecompressAll, zstdDecompressSync } from "./zstd.ts";

export const SNAP_RE = /smemcap_(\d{8})_(\d{6})_/;
export const NAME_RE = /\((.*?)\)/s;

export const USER_HZ = 100; // CONFIG_HZ=100 on this platform
export const DEFAULT_CORES = 4;
export const TOP_PROCESSES = 12;

// a process holding at least this much of one core, for this many consecutive
// hours, is behaving like a loop rather than doing bursty work
export const LOOP_PCT_OF_CORE = 85.0;
export const LOOP_MIN_INTERVALS = 2;

/** round(x, ndigits) the way Python does it: decimal rounding of the EXACT
 * binary value, ties to even. toFixed resolves an exact half upward instead
 * (0.25 -> "0.3" where Python gives 0.2), and hourly tick sums divided by a
 * 3600-second interval land on exact quarters often enough for the difference
 * to show up in emitted percentages. Scaling by 2 until the value is an
 * integer loses nothing (it only shifts the exponent), so the BigInt division
 * below sees the true value of the double, not a decimal approximation. The
 * result comes back through a decimal STRING because that is one correctly
 * rounded conversion; Number(q) / 10**ndigits would round twice and miss by
 * one ulp once q passes 2**53.
 */
function pyRound(x: number, ndigits: number): number {
  if (!Number.isFinite(x)) return x;
  const neg = x < 0;
  if (neg) x = -x;
  let k = 0;
  while (!Number.isInteger(x)) {
    x *= 2;
    k += 1;
  }
  const scaled = BigInt(x) * 10n ** BigInt(ndigits);
  let q = scaled >> BigInt(k);
  if (k > 0) {
    const r = scaled - (q << BigInt(k));
    const half = 1n << BigInt(k - 1);
    if (r > half || (r === half && (q & 1n) === 1n)) q += 1n;
  }
  const qs = q.toString().padStart(ndigits + 1, "0");
  const out = Number(qs.slice(0, qs.length - ndigits) + "." + qs.slice(qs.length - ndigits));
  return neg ? -out : out;
}

// Python's str whitespace (what no-argument split() and strip() eat): the
// ASCII run \t-\r, the \x1c-\x1f file/group/record/unit separators, \x85
// (NEL) and the Unicode Zs/Zl/Zp spaces. JS \s and trim() disagree in BOTH
// directions - they skip the separators and NEL but add \ufeff, which Python
// keeps - and /proc text in a corrupt snapshot really does contain \x1c-class
// bytes, so the exact set decides which stat fields a sample yields.
const PY_STR_WS = "\\t\\n\\x0b\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const PY_WS_RUN = new RegExp(`[${PY_STR_WS}]+`);
const PY_STRIP_RE = new RegExp(`^[${PY_STR_WS}]+|[${PY_STR_WS}]+$`, "g");
// int() strips its own, smaller set: the same minus \x1c-\x1f.
const PY_INT_STRIP_RE = new RegExp(
  `^[${PY_STR_WS.replace("\\x1c-\\x1f", "")}]+|[${PY_STR_WS.replace("\\x1c-\\x1f", "")}]+$`, "g");

/** str.strip() with no argument. */
function pyStrip(s: string): string {
  return s.replace(PY_STRIP_RE, "");
}

/** Python int(): optional sign, digits (with single underscores allowed
 * between them), surrounding whitespace, nothing else. parseInt would accept
 * "123garbage", but a corrupt stat field must fail here exactly the way
 * int() raised ValueError there, so the sample is skipped rather than
 * half-parsed. Returns null on failure.
 */
function pyInt(s: string): number | null {
  const t = s.replace(PY_INT_STRIP_RE, "");
  return /^[+-]?\d+(?:_\d+)*$/.test(t) ? Number(t.replace(/_/g, "")) : null;
}

/** str.split() with no argument: strip, then split on whitespace runs;
 * an empty/blank string yields [] where "".split(/\s+/) would yield [""]. */
function pySplit(s: string): string[] {
  const t = pyStrip(s);
  return t ? t.split(PY_WS_RUN) : [];
}

/** strptime("%Y%m%d%H%M%S") on the 14 digits from a snapshot filename:
 * impossible dates (month 13, Feb 30) throw rather than roll over, exactly as
 * strptime raised ValueError - including that this happens OUTSIDE the
 * per-snapshot error net, so a calendar-invalid filename aborts the whole
 * analysis just as it did before (a known defect, fixed in a later commit).
 * Returns naive wall-clock ms carried "as if UTC" for OffsetMap to convert.
 */
function _strptime14(s: string): number {
  const y = +s.slice(0, 4), mo = +s.slice(4, 6), d = +s.slice(6, 8);
  const h = +s.slice(8, 10), mi = +s.slice(10, 12), sec = +s.slice(12, 14);
  // datetime supports years 1-9999; "0000" parses under %Y but the datetime
  // constructor raised ValueError, and the Date round-trip below would
  // happily represent year 0, so it needs its own rejection.
  if (y === 0) throw new Error("year 0 is out of range");
  // setUTCFullYear keeps years 0-99 literal where Date.UTC would remap them
  // to 19xx and make the round-trip check pass on the wrong century.
  const dt = new Date(0);
  dt.setUTCFullYear(y, mo - 1, d);
  dt.setUTCHours(h, mi, sec, 0);
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 ||
      dt.getUTCDate() !== d || dt.getUTCHours() !== h ||
      dt.getUTCMinutes() !== mi || dt.getUTCSeconds() !== sec) {
    throw new Error(`time data '${s}' does not match format '%Y%m%d%H%M%S'`);
  }
  return dt.getTime();
}

function _snapTime(name: string): number | null {
  const m = SNAP_RE.exec(name);
  return m ? _strptime14(m[1]! + m[2]!) : null;
}

/** First `chars` characters of a file decoded as UTF-8 with invalid bytes
 * replaced and newlines normalized (read_text()'s universal newlines turn
 * "\r\n" and lone "\r" into "\n" BEFORE the slice counts characters, so the
 * translation happens here too). The Python version read the WHOLE file and
 * sliced afterwards; kern.log reaches hundreds of megabytes, so this reads
 * only 4 bytes per wanted character - enough because every surviving
 * character costs at most 3 input bytes (a 3-byte BMP sequence, a 2-byte
 * CRLF pair, or 2 bytes per astral half) - and decodes just that window.
 */
function _headText(path: string, chars: number): string {
  const fd = openSync(path, "r");
  try {
    const buf = Buffer.alloc(chars * 4);
    let n = 0;
    while (n < buf.length) {
      const got = readSync(fd, buf, n, buf.length - n, n);
      if (!got) break;
      n += got;
    }
    // A multi-byte sequence cut at the window edge decodes to U+FFFD, but it
    // can only land at an index past `chars`, so the slice discards it.
    // ignoreBOM: TextDecoder strips a leading EF BB BF by default; Python's
    // utf-8 codec (unlike utf-8-sig) keeps the U+FEFF in the text.
    return new TextDecoder("utf-8", { fatal: false, ignoreBOM: true })
      .decode(buf.subarray(0, n))
      .replace(/\r\n?/g, "\n")
      .slice(0, chars);
  } finally {
    closeSync(fd);
  }
}

export function detectCores(root: string): number {
  for (const rel of ["system/kernel/dmesg", "system/var/log/kern.log"]) {
    const p = join(root, rel);
    if (!existsSync(p)) continue;
    let head: string;
    try {
      head = _headText(p, 400_000);
    } catch {
      continue;
    }
    const m = /SMP: Total of (\d+) processors/.exec(head);
    if (m) return parseInt(m[1]!, 10);
    const cpus = [...head.matchAll(/CPU(\d+): Booted secondary processor/g)]
      .map((c) => parseInt(c[1]!, 10));
    if (cpus.length) return Math.max(...cpus) + 1;
  }
  return DEFAULT_CORES;
}

// ---------------------------------------------------------------------------
// Minimal tar reading. A smemcap snapshot is a plain ustar archive and only
// two member shapes are ever consumed here ("<pid>/stat", "<pid>/cmdline"),
// so the 512-byte headers are parsed directly instead of pulling in a
// streaming tar library for an in-memory buffer. The semantics tarfile gave
// the Python version are preserved deliberately:
//   * only regular files are kept (isfile()), and the old V7 convention of a
//     type-0 name ending in "/" counts as a directory, not a file;
//   * a duplicate member name keeps the LAST member's data but the FIRST
//     occurrence's position in iteration order ({m.name: m} dict semantics);
//   * an empty input or a bad FIRST header throws (tarfile raised ReadError
//     while opening), and an all-zero FIRST block is an EMPTY archive, not
//     an error;
//   * mid-archive, an all-zero block, a truncated tail, or a corrupt header
//     silently ENDS the archive and keeps every member already parsed -
//     tarfile's next() stops iterating there rather than raising;
//   * BUT a member whose (padded) data region runs past EOF throws: tarfile
//     probes one byte at the next header's offset-1 before reading it and
//     raised ReadError("unexpected end of data"), so a snapshot cut off
//     mid-member is dropped WHOLE - a half-read snapshot would fabricate
//     deltas;
//   * known dataless types (links, dirs, devices, fifos) do not advance past
//     a data region even when their size field is nonzero, matching how
//     tarfile computes the next header offset.
// ---------------------------------------------------------------------------

type TarMember = { start: number; size: number };

/** Octal tar number field, with int(s, 8)'s exact grammar (sign, an
 * optional "0o"/"0O" prefix and single underscores between digits included);
 * GNU base-256 when the first byte is the 0x80 (positive) or 0xff (negative)
 * marker, any other high byte failing as tarfile's strict ASCII decode did. */
function _nti(block: Uint8Array, off: number, len: number): number {
  const first = block[off]!;
  if (first === 0x80 || first === 0xff) {
    let n = 0;
    for (let i = 1; i < len; i++) n = n * 256 + block[off + i]!;
    return first === 0xff ? -(256 ** (len - 1) - n) : n;
  }
  let s = "";
  for (let i = 0; i < len; i++) {
    const c = block[off + i]!;
    if (c === 0) break;
    // tarfile decodes the field with STRICT ascii before str.strip() runs,
    // so a high byte fails here even when it is \x85 or \xa0 - both in the
    // whitespace set the strip below would otherwise eat.
    if (c > 0x7f) throw new Error("invalid tar header number field");
    s += String.fromCharCode(c);
  }
  s = pyStrip(s); // str.strip(), which also eats the \x1c-\x1f separators
  if (s === "") return 0;
  // int(s, 8) grammar: optional sign, then an optional "0o"/"0O" prefix
  // (a single underscore may follow it), then octal digits with single
  // underscores between them.
  if (!/^[+-]?(?:0[oO]_?)?[0-7]+(?:_[0-7]+)*$/.test(s)) {
    throw new Error("invalid tar header number field");
  }
  return parseInt(s.replace(/_/g, "").replace(/^([+-]?)0[oO]/, "$1"), 8);
}

/** Header checksum over the block with the chksum field read as spaces;
 * both the unsigned and the (historical) signed sum are accepted, exactly
 * the two variants tarfile's calc_chksums tolerates.
 */
function _checksumOk(block: Uint8Array): boolean {
  const stored = _nti(block, 148, 8);
  let unsigned = 0, signed = 0;
  for (let i = 0; i < 512; i++) {
    const b = i >= 148 && i < 156 ? 0x20 : block[i]!;
    unsigned += b;
    signed += b < 128 ? b : b - 256;
  }
  return stored === unsigned || stored === signed;
}

function _nulTrim(bytes: Uint8Array): Uint8Array {
  const i = bytes.indexOf(0);
  return i === -1 ? bytes : bytes.subarray(0, i);
}

/** {name: member} for the regular files in an in-memory tar. */
function _tarMembers(raw: Uint8Array): Map<string, TarMember> {
  const members = new Map<string, TarMember>();
  // ignoreBOM: a name starting with EF BB BF keeps its U+FEFF, as Python's
  // utf-8 decode does (TextDecoder would silently strip it by default).
  const dec = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
  let off = 0;
  let pad = 0; // data-region bytes skipped for the previous member
  while (true) {
    // tarfile seeks to offset-1 and probes one byte before each header read,
    // but only when the previous member moved the offset (pad != 0); running
    // past EOF there is the "unexpected end of data" that voids the archive.
    if (pad !== 0 && (off - 1 < 0 || off - 1 >= raw.length)) {
      throw new Error("unexpected end of data");
    }
    if (off + 512 > raw.length) {
      // tarfile raised ReadError only when the FIRST header was missing or
      // short; a truncated tail after one good header just ends the archive
      if (off === 0) {
        throw new Error(raw.length === 0 ? "empty file" : "truncated header");
      }
      break;
    }
    const block = raw.subarray(off, off + 512);
    let zero = true;
    for (let i = 0; i < 512; i++) if (block[i] !== 0) { zero = false; break; }
    // end-of-archive marker; an all-zero FIRST block is how tarfile sees an
    // EMPTY archive (firstmember None), not an error
    if (zero) break;
    let name: string, size: number, typeflag: number;
    try {
      if (!_checksumOk(block)) throw new Error("bad tar header checksum");
      name = dec.decode(_nulTrim(block.subarray(0, 100)));
      // mode, uid, gid, mtime, devmajor and devminor are parsed - and so
      // validated - by tarfile even though nothing here uses them; a garbage
      // field ends the archive exactly where tarfile stopped
      _nti(block, 100, 8); _nti(block, 108, 8); _nti(block, 116, 8);
      size = _nti(block, 124, 12);
      _nti(block, 136, 12); _nti(block, 329, 8); _nti(block, 337, 8);
      typeflag = block[156]!;
      // tarfile's _block() refuses a negative data region ("invalid offset" -
      // the offset can therefore never move backward), so any member that
      // advances past data - regular, unknown, or a GNU/pax pseudo-member -
      // is a corrupt header when its size is negative; the dataless types
      // '1'-'6' never compute a data region and sail through.
      if (size < 0 && !(typeflag >= 0x31 && typeflag <= 0x36)) {
        throw new Error("invalid offset");
      }
      // tarfile applies the ustar prefix field whenever it is non-empty
      // (except on the GNU long-name/sparse pseudo-members), without checking
      // the magic - mirrored here, quirks included
      if (typeflag !== 0x4c && typeflag !== 0x4b && typeflag !== 0x53) {
        const prefix = dec.decode(_nulTrim(block.subarray(345, 500)));
        if (prefix) name = prefix + "/" + name;
      }
    } catch (e) {
      // a corrupt header mid-archive silently ends iteration in tarfile;
      // only at offset 0 did it surface as ReadError
      if (off === 0) throw e;
      break;
    }
    const start = off + 512;
    // regular file typeflags: '0', NUL (old tar), '7' (contiguous); a NUL
    // type with a name ending "/" is the old V7 spelling of a directory
    const isReg = (typeflag === 0x30 || typeflag === 0 || typeflag === 0x37) &&
      !(typeflag === 0 && name.endsWith("/"));
    if (isReg) members.set(name, { start, size });
    // known dataless types '1'-'6' never advance past data blocks; everything
    // else (regular files and unrecognized typeflags alike) does
    const dataless = typeflag >= 0x31 && typeflag <= 0x36;
    pad = dataless ? 0 : Math.ceil(size / 512) * 512;
    off = start + pad;
  }
  return members;
}

function _memberData(raw: Uint8Array, m: TarMember): Uint8Array {
  // members whose data overruns EOF never get this far (the walk above threw)
  return raw.subarray(m.start, Math.min(m.start + m.size, raw.length));
}

type Proc = readonly [label: string, cpuTicks: number, threads: number];

/** {(pid, starttime): (name, cpu_ticks, threads)} for one snapshot.
 * The composite key is carried as the string "pid:starttime".
 *
 * Decompression is bounded by the shared snapshot cap: a snapshot expanding
 * past it throws from zstdDecompressAll, and the caller's per-snapshot catch
 * skips it the same way it skips a corrupt zstd or tar.
 */
function _readSnapshot(path: string): Map<string, Proc> {
  const raw = zstdDecompressAll(readFileSync(path));
  const procs = new Map<string, Proc>();
  const members = _tarMembers(raw);
  // ignoreBOM: bytes.decode() keeps a leading U+FEFF; TextDecoder's default
  // would strip it from every stat/cmdline decode.
  const dec = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
  for (const [name, member] of members) {
    if (!name.endsWith("/stat")) continue;
    const pid = name.split("/")[0]!;
    if (!/^\d+$/.test(pid)) continue;
    const stat = dec.decode(_memberData(raw, member));
    const nm = NAME_RE.exec(stat);
    // the comm field may contain spaces/parens, so split after the last ')'
    const paren = stat.lastIndexOf(")");
    const after = pySplit(paren === -1 ? stat : stat.slice(paren + 1));
    if (after.length < 20) continue;
    const utime = pyInt(after[11]!), stime = pyInt(after[12]!);
    const threads = pyInt(after[17]!), starttime = pyInt(after[19]!);
    if (utime === null || stime === null || threads === null || starttime === null) continue;
    let label = nm ? nm[1]! : "?";
    const cmdM = members.get(`${pid}/cmdline`);
    if (cmdM) {
      const args = pyStrip(
        dec.decode(Uint8Array.from(_memberData(raw, cmdM), (b) => (b === 0 ? 0x20 : b))));
      if (args) {
        const first = pySplit(args)[0]!;
        const exe = first.slice(first.lastIndexOf("/") + 1);
        // spread before slicing: exe[:40] counts code points, not UTF-16 units
        if (exe && !exe.startsWith("-")) label = [...exe].slice(0, 40).join("");
      }
    }
    procs.set(`${pid}:${starttime}`, [label, utime + stime, threads]);
  }
  return procs;
}

export async function getCpuHistory(
  root: string,
  offsets: OffsetMap | null = null,
  bootTimes: number[] | null = null,
): Promise<Record<string, any>> {
  // The Python version's zstandard dependency was optional; Bun's node:zlib
  // carries zstd, but a runtime without it degrades with the same soft error
  // instead of crashing the whole analysis.
  if (typeof zstdDecompressSync !== "function") {
    return { error: "zstandard module not installed" };
  }
  const snapdir = join(root, "system/var/log/mem_snapshot");
  let isDir = false;
  try {
    isDir = statSync(snapdir).isDirectory();
  } catch {
    isDir = false;
  }
  if (!isDir) return { error: "no memory snapshots in this bundle" };

  const cores = detectCores(root);
  const boots = [...(bootTimes ?? [])].sort((a, b) => a - b);
  const snaps = readdirSync(snapdir)
    .filter((n) => n.startsWith("smemcap_") && n.endsWith(".zst"))
    .sort();

  const samples: Array<[number, Map<string, Proc>]> = []; // (time, procs)
  for (const name of snaps) {
    const naive = _snapTime(name);
    if (naive === null) continue;
    const t = offsets !== null ? offsets.toUtc(naive) : naive;
    try {
      samples.push([t, _readSnapshot(join(snapdir, name))]);
    } catch {
      continue; // unreadable, corrupt zstd, or corrupt tar: skip the snapshot
    }
  }

  const bootBetween = (a: number, b: number): boolean =>
    boots.some((bt) => a < bt && bt <= b);

  const times: string[] = [];
  const totals: number[] = [];
  const series = new Map<string, Map<string, number>>();    // name -> {iso: pct}
  const threadsAt = new Map<string, Map<string, number>>(); // name -> {iso: threads}
  let skipped = 0;

  for (let i = 0; i + 1 < samples.length; i++) {
    const [t0, p0] = samples[i]!;
    const [t1, p1] = samples[i + 1]!;
    const dt = (t1 - t0) / 1000;
    if (dt <= 0) continue;
    if (bootBetween(t0, t1)) {
      skipped += 1;
      continue;
    }
    const agg = new Map<string, number>();
    const thr = new Map<string, number>();
    for (const [key, [name, ticks, nthreads]] of p1) {
      const prev = p0.get(key);
      if (prev === undefined) continue; // started during this interval; no baseline
      const delta = ticks - prev[1];
      if (delta < 0) continue;
      agg.set(name, (agg.get(name) ?? 0) + delta);
      thr.set(name, (thr.get(name) ?? 0) + nthreads);
    }
    const iso = isoUtc(t1);
    times.push(iso);
    let sumTicks = 0;
    for (const v of agg.values()) sumTicks += v;
    totals.push(pyRound(sumTicks / USER_HZ / dt * 100, 1));
    for (const [name, ticks] of agg) {
      let m = series.get(name);
      if (!m) series.set(name, (m = new Map()));
      m.set(iso, pyRound(ticks / USER_HZ / dt * 100, 1));
    }
    for (const [name, n] of thr) {
      let m = threadsAt.get(name);
      if (!m) threadsAt.set(name, (m = new Map()));
      m.set(iso, n);
    }
  }

  if (!times.length) {
    return { error: "not enough usable snapshots to derive CPU history", cores };
  }

  // Wall-clock start of each JVM run, for anchoring the GC log's uptime-based
  // timeline. `starttime` counts ticks since the snapshot's OWN boot, so it
  // must be added to the boot preceding that snapshot.
  const jvmStarts = new Set<number>();
  for (const [t, procs] of samples) {
    let boot: number | null = null;
    for (const b of boots) if (b <= t) boot = b; // last boot at or before t
    if (boot === null) continue;
    for (const [key, [name]] of procs) {
      if (name === "unifi" || name === "java") {
        const starttime = Number(key.slice(key.indexOf(":") + 1));
        // timedelta(seconds=starttime / USER_HZ) resolves to whole
        // microseconds; with USER_HZ=100 that is exactly starttime*10 ms, so
        // integer math here equals the Python float path. The floor mirrors
        // .replace(microsecond=0) truncating the sub-second part of the sum.
        jvmStarts.add(Math.floor((boot + starttime * 10) / 1000) * 1000);
      }
    }
  }

  const ranked = [...series.entries()]
    .map(([name, vals]) => {
      let mx = -Infinity;
      for (const v of vals.values()) if (v > mx) mx = v;
      return { name, vals, mx };
    })
    .sort((a, b) => b.mx - a.mx); // stable: ties keep first-seen order

  const processes: Record<string, any>[] = [];
  for (const { name, vals } of ranked.slice(0, TOP_PROCESSES)) {
    const pcts = times.map((iso) => {
      const v = vals.get(iso);
      return v === undefined ? null : v;
    });
    const present = pcts.filter((v): v is number => v !== null);
    let run = 0, bestRun = 0;
    let bestEnd: string | null = null;
    for (const iso of times) {
      const v = vals.get(iso);
      if (v !== undefined && v >= LOOP_PCT_OF_CORE) {
        run += 1;
        if (run > bestRun) {
          bestRun = run;
          bestEnd = iso;
        }
      } else {
        run = 0;
      }
    }
    let peak = present[0]!, sum = 0;
    for (const v of present) {
      if (v > peak) peak = v;
      sum += v;
    }
    const tvals = threadsAt.get(name);
    // max(values or [0]): the 0 is only the EMPTY-map fallback - a non-empty
    // map wins outright, even when a crafted stat made every sum negative.
    let peakThreads = 0;
    if (tvals && tvals.size) {
      peakThreads = -Infinity;
      for (const v of tvals.values()) if (v > peakThreads) peakThreads = v;
    }
    processes.push({
      name,
      pct: pcts,
      peak_pct: peak,
      mean_pct: pyRound(sum / present.length, 1),
      last_pct: present[present.length - 1]!,
      sustained_intervals: bestRun,
      sustained_until: bestEnd,
      peak_threads: peakThreads,
    });
  }

  // a loop is a process pegged near or above a full core for consecutive hours
  const loops = processes.filter((p) => p.sustained_intervals >= LOOP_MIN_INTERVALS);
  loops.sort((a, b) => b.peak_pct - a.peak_pct);

  const capacity = cores * 100;
  const saturated: Array<[string, number]> = [];
  for (let i = 0; i < times.length; i++) {
    if (totals[i]! >= capacity * 0.75) saturated.push([times[i]!, totals[i]!]);
  }

  let peakTotal = totals[0]!;
  for (const v of totals) if (v > peakTotal) peakTotal = v;

  return {
    times,
    cores,
    capacity_pct: capacity,
    total_pct: totals,
    processes,
    loops,
    peak_total_pct: peakTotal,
    saturated_intervals: saturated.length,
    saturated_from: saturated.length ? saturated[0]![0] : null,
    saturated_to: saturated.length ? saturated[saturated.length - 1]![0] : null,
    intervals_skipped_over_boot: skipped,
    loop_threshold_pct: LOOP_PCT_OF_CORE,
    jvm_starts: [...jvmStarts].sort((a, b) => a - b).map((d) => isoUtc(d)),
  };
}
