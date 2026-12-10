/** Memory trend analysis from hourly mem_snapshot captures.
 *
 * smemcap_*.zst are zstd-compressed tar archives (smem capture format) holding
 * /proc/meminfo plus per-PID stat/cmdline. We build MemAvailable/swap series and
 * per-process memory in use series, then flag leak-like growth.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { OffsetMap, isoUtc } from "./logutil.ts";
import {
  MAX_SNAPSHOT_DECOMPRESSED_BYTES, zstdDecompressAll, zstdDecompressSync,
} from "./zstd.ts";

export const SNAP_RE = /smemcap_(\d{8})_(\d{6})_/;
export const PAGE_KB = 4; // AL324 uses 4k pages

export const TOP_PROCESSES = 12;

const DEC = new TextDecoder("utf-8", { fatal: false });

/** round(x, ndigits) the way Python does it: decimal rounding of the EXACT
 * binary value, ties to even. toFixed resolves an exact half upward instead
 * (0.25 -> "0.3" where Python gives 0.2), and fitted slopes land on exact
 * quarters often enough with synthetic data for the difference to show up in
 * emitted numbers. Scaling by 2 until the value is an integer loses nothing
 * (it only shifts the exponent), so the BigInt division below sees the true
 * value of the double, not a decimal approximation.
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
  const out = Number(q) / 10 ** ndigits;
  return neg ? -out : out;
}

/** Python int(): optional sign, digits (with single underscores allowed
 * between them), surrounding whitespace, nothing else. parseInt would accept
 * "123garbage", but a corrupt stat field must fail here exactly the way
 * int() raised ValueError there. Returns null on failure; the caller turns
 * that into a throw, because in this module the failure aborts the whole
 * snapshot rather than one line.
 */
function pyInt(s: string): number | null {
  const t = s.trim();
  return /^[+-]?\d+(?:_\d+)*$/.test(t) ? Number(t.replace(/_/g, "")) : null;
}

/** str.split() with no argument: trim, then split on whitespace runs;
 * an empty/blank string yields [] where "".split(/\s+/) would yield [""]. */
function pySplit(s: string): string[] {
  const t = s.trim();
  return t ? t.split(/\s+/) : [];
}

/** str.splitlines(): no trailing empty element when the text ends with a
 * newline ("a\n" gives ["a"], where split(/\n/) would give ["a", ""]). */
function pySplitlines(s: string): string[] {
  const lines = s.split(/\r\n|\r|\n/);
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/** s[:n] by CODE POINTS, the unit Python slices by. .slice cuts UTF-16 units,
 * so a 4-byte UTF-8 character in a cmdline (one Python character, two JS
 * units) could be cut in half and put a lone surrogate into the JSON name. */
function pyCut(s: string, n: number): string {
  let out = "";
  let count = 0;
  for (const ch of s) {
    if (count++ >= n) break;
    out += ch;
  }
  return out;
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
  // setUTCFullYear keeps years 0-99 literal where Date.UTC would remap them
  // to 19xx and make the round-trip check pass on the wrong century.
  const dt = new Date(0);
  dt.setUTCFullYear(y, mo - 1, d);
  dt.setUTCHours(h, mi, sec, 0);
  // y < 1: datetime.MINYEAR is 1, so "0000..." raised where JS Date is happy.
  if (y < 1 || dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 ||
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

function _parseMeminfoBytes(data: Uint8Array): Map<string, number> {
  const out = new Map<string, number>();
  for (const line of pySplitlines(DEC.decode(data))) {
    const m = /^(\w+):\s+(\d+)\s*kB/.exec(line);
    if (m) out.set(m[1]!, Number(m[2]!));
  }
  return out;
}

function _procName(cmdline: Uint8Array, stat: Uint8Array): string {
  const args = DEC
    .decode(Uint8Array.from(cmdline, (b) => (b === 0 ? 0x20 : b)))
    .trim();
  if (args) {
    const parts = pySplit(args);
    const first = parts[0]!;
    const exe = first.slice(first.lastIndexOf("/") + 1);
    // java/node/python: use a more telling arg if present
    if (["java", "node", "python", "python3", "sh", "bash"].includes(exe)) {
      for (const a of parts.slice(1)) {
        const tail = a.slice(a.lastIndexOf("/") + 1);
        if (tail.endsWith(".jar") || tail.endsWith(".js") ||
            tail.endsWith(".py") || a.toLowerCase().includes("unifi")) {
          return `${exe}:${pyCut(tail, 30)}`;
        }
      }
    }
    return pyCut(exe, 40);
  }
  // [^\n] rather than ".": a bytes-mode "." matched every byte but \n,
  // including \r, where a JS "." would also refuse \r and U+2028/U+2029
  const m = /\(([^\n]*?)\)/.exec(DEC.decode(stat));
  return m ? pyCut(m[1]!, 40) : "?";
}

// ---------------------------------------------------------------------------
// Minimal tar reading. A smemcap snapshot is a plain ustar archive and only
// three member shapes are ever consumed ("meminfo", "<pid>/stat",
// "<pid>/cmdline"), so the 512-byte headers are parsed directly instead of
// pulling in a streaming tar library for an in-memory buffer. The semantics
// tarfile gave the Python version are preserved deliberately:
//   * only regular files are kept (isfile()), and the old V7 convention of a
//     type-0 name ending in "/" counts as a directory, not a file - decided
//     on the BARE name, before any ustar prefix is applied, as frombuf does;
//   * a duplicate member name keeps the LAST member's data but the FIRST
//     occurrence's position in iteration order ({m.name: m} dict semantics);
//   * an empty input or a bad FIRST header throws (tarfile raised ReadError
//     while opening), which the caller counts as a parse error;
//   * mid-archive, an all-zero block, a header cut short by EOF, or a corrupt
//     header silently ENDS the archive and keeps every member already parsed
//     (tarfile's next() stops iterating there rather than raising) - but a
//     member whose data region, padding included, runs past EOF throws:
//     tarfile hit that when advancing to the next header and raised
//     ReadError("unexpected end of data"), so that snapshot contributes
//     NOTHING and IS counted in parse_errors;
//   * known dataless types (links, dirs, devices, fifos) do not advance past
//     a data region even when their size field is nonzero, matching how
//     tarfile computes the next header offset.
// ---------------------------------------------------------------------------

type TarMember = { start: number; size: number };

/** Octal tar number field; GNU base-256 for oversize values. tarfile's nti
 * takes the base-256 branch only for a first byte of exactly 0x80 (positive)
 * or 0xFF (negative two's complement); anything else falls through to the
 * ASCII branch: a strict-ASCII decode up to the first NUL (any high byte
 * invalidates the header), str.strip(), then int(s, 8)'s exact grammar -
 * sign, optional 0o/0O prefix, single underscores between digits. */
function _nti(block: Uint8Array, off: number, len: number): number {
  const b0 = block[off]!;
  if (b0 === 0x80 || b0 === 0xff) {
    let n = 0;
    for (let i = 1; i < len; i++) n = n * 256 + block[off + i]!;
    return b0 === 0xff ? n - 256 ** (len - 1) : n;
  }
  let s = "";
  for (let i = 0; i < len; i++) {
    const c = block[off + i]!;
    if (c === 0) break;
    // nts decodes strict ASCII: a high byte is an invalid header even when
    // (like 0xA0, non-breaking space) a Unicode-aware trim would eat it
    if (c >= 0x80) throw new Error("invalid tar header number field");
    s += String.fromCharCode(c);
  }
  // str.strip()'s ASCII whitespace includes the \x1c-\x1f separators .trim()
  // would keep (and keeping them here would reject a header tarfile accepted)
  s = s.replace(/^[\t\n\x0b\f\r\x1c-\x1f ]+|[\t\n\x0b\f\r\x1c-\x1f ]+$/g, "");
  if (s === "") return 0;
  if (!/^[+-]?(?:0[oO](?:_?[0-7])+|[0-7](?:_?[0-7])*)$/.test(s)) {
    throw new Error("invalid tar header number field");
  }
  const n = parseInt(s.replace(/^[+-]?(?:0[oO])?/, "").replace(/_/g, ""), 8);
  return s.startsWith("-") ? -n : n;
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
  let off = 0;
  while (true) {
    if (off > raw.length) {
      // the previous member's data region (padding included) runs past EOF:
      // tarfile hit this advancing to the next header and raised
      // ReadError("unexpected end of data"), so the whole snapshot is a
      // parse error - a half-read snapshot would misstate every series
      throw new Error("unexpected end of data");
    }
    if (off + 512 > raw.length) {
      // tarfile raised ReadError only when the FIRST header was missing or
      // short; a header cut short after one good member just ends the archive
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
      name = DEC.decode(_nulTrim(block.subarray(0, 100)));
      size = _nti(block, 124, 12);
      // frombuf parses every numeric field (mode, uid, gid, mtime, devmajor,
      // devminor); a bad octal in ANY of them invalidates the whole header,
      // even the fields this analysis never uses
      for (const [o, l] of [[100, 8], [108, 8], [116, 8], [136, 12],
                            [329, 8], [337, 8]] as const) {
        _nti(block, o, l);
      }
      typeflag = block[156]!;
      // the old V7 convention: a type-0 name ending "/" is a directory, and
      // frombuf decides that from the BARE name, before the prefix is applied
      if (typeflag === 0 && name.endsWith("/")) typeflag = 0x35; // DIRTYPE
      // tarfile applies the ustar prefix field whenever it is non-empty
      // (except on the GNU long-name/-link/sparse pseudo-members), without
      // checking the magic - mirrored here, quirks included
      if (typeflag !== 0x4c && typeflag !== 0x4b && typeflag !== 0x53) {
        const prefix = DEC.decode(_nulTrim(block.subarray(345, 500)));
        if (prefix) name = prefix + "/" + name;
      }
    } catch (e) {
      // a corrupt header mid-archive silently ends iteration in tarfile;
      // only at offset 0 did it surface as ReadError
      if (off === 0) throw e;
      break;
    }
    const start = off + 512;
    // regular file typeflags: '0', NUL (old tar), '7' (contiguous)
    const isReg = typeflag === 0x30 || typeflag === 0 || typeflag === 0x37;
    if (isReg) members.set(name, { start, size });
    // known dataless types '1'-'6' never advance past data blocks; everything
    // else (regular files and unrecognized typeflags alike) does
    const dataless = typeflag >= 0x31 && typeflag <= 0x36;
    off = dataless ? start : start + Math.ceil(size / 512) * 512;
  }
  return members;
}

function _memberData(raw: Uint8Array, m: TarMember): Uint8Array {
  // every member that survives _tarMembers has its full data region inside
  // raw (a truncated region aborts the parse), so the clamp is inert insurance
  return raw.subarray(m.start, Math.min(m.start + m.size, raw.length));
}

/** Return [meminfo map, {proc_name: rss_kb}].
 *
 * Decompression is bounded: a snapshot expanding past `maxBytes` throws from
 * zstdDecompressAll, and the caller's per-snapshot catch turns that into the
 * same skipped-and-counted outcome as any corrupt or unreadable snapshot.
 */
function _readSnapshot(
  path: string,
  maxBytes: number = MAX_SNAPSHOT_DECOMPRESSED_BYTES,
): [Map<string, number>, Map<string, number>] {
  const raw = zstdDecompressAll(readFileSync(path), maxBytes);
  let meminfo = new Map<string, number>();
  const procs = new Map<string, number>();
  const members = _tarMembers(raw);
  const mi = members.get("meminfo");
  if (mi) meminfo = _parseMeminfoBytes(_memberData(raw, mi));
  const pidSet = new Set<string>();
  for (const n of members.keys()) {
    if (!n.includes("/")) continue;
    const head = n.split("/")[0]!;
    if (/^\d+$/.test(head)) pidSet.add(head);
  }
  const pids = [...pidSet].sort(); // string sort, like sorted() over str pids
  for (const pid of pids) {
    const statM = members.get(`${pid}/stat`);
    if (!statM) continue;
    const stat = _memberData(raw, statM);
    const cmdM = members.get(`${pid}/cmdline`);
    const cmdline = cmdM ? _memberData(raw, cmdM) : new Uint8Array(0);
    // stat field 24 (1-indexed) = rss in pages; name in parens may
    // contain spaces, so split after the closing paren
    const statText = DEC.decode(stat);
    const paren = statText.lastIndexOf(")");
    const after = pySplit(paren === -1 ? statText : statText.slice(paren + 1));
    if (after.length >= 22) {
      const pages = pyInt(after[21]!);
      // int() raised ValueError here, and the only net is the caller's
      // per-snapshot catch: one bad rss field skips the WHOLE snapshot and
      // counts it in parse_errors (the CPU module skips just the line)
      if (pages === null) {
        throw new Error(`invalid literal for int(): ${after[21]!}`);
      }
      const rssKb = pages * PAGE_KB;
      const name = _procName(cmdline, stat);
      procs.set(name, (procs.get(name) ?? 0) + rssKb);
    }
  }
  return [meminfo, procs];
}

/** Least-squares fit over (epoch-ms, kb) points.
 *
 * Returns [slope_kb_per_day, r2, window_days]. r2 matters because these
 * windows are short - a few days of hourly snapshots will happily produce a
 * dramatic-looking slope out of ordinary sawtooth churn, so callers should
 * require a decent fit before calling anything a leak.
 */
function _fit(times: number[], values: number[]): [number, number, number] {
  if (values.length < 6) return [0.0, 0.0, 0.0];
  const t0 = times[0]!;
  // total_seconds()/86400: divide to seconds first so the float path is the
  // same two exact divisions Python performed
  const xs = times.map((t) => (t - t0) / 1000 / 86400);
  const window = xs[xs.length - 1]! - xs[0]!;
  const n = xs.length;
  let sx = 0, sy = 0;
  for (const x of xs) sx += x;
  for (const y of values) sy += y;
  const mx = sx / n, my = sy / n;
  let denom = 0;
  for (const x of xs) denom += (x - mx) ** 2;
  if (denom === 0) return [0.0, 0.0, window];
  let sxy = 0;
  for (let i = 0; i < n; i++) sxy += (xs[i]! - mx) * (values[i]! - my);
  const slope = sxy / denom;
  const intercept = my - slope * mx;
  let ssTot = 0;
  for (const y of values) ssTot += (y - my) ** 2;
  let ssRes = 0;
  for (let i = 0; i < n; i++) {
    ssRes += (values[i]! - (slope * xs[i]! + intercept)) ** 2;
  }
  const r2 = ssTot > 0 ? 1 - ssRes / ssTot : 0.0;
  return [slope, r2, window];
}

/** Build memory series. Snapshot filenames carry naive local wall clock, so
 * `offsets` (shared with the log analysis) converts them to UTC - without it
 * the series would sit an hour off the reboot timeline across a DST change.
 *
 * `maxSnapshotBytes` bounds each snapshot's decompressed size; production
 * callers use the default cap, and the parameter exists so tests can hit the
 * cap without a real 1 GiB payload. An over-cap snapshot is skipped and
 * counted in parse_errors, like any other unreadable snapshot.
 */
export async function getMemoryTrends(
  root: string,
  offsets: OffsetMap | null = null,
  maxSnapshotBytes: number = MAX_SNAPSHOT_DECOMPRESSED_BYTES,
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
  const snaps = isDir
    ? readdirSync(snapdir)
        .filter((n) => n.startsWith("smemcap_") && n.endsWith(".zst"))
        .sort()
    : [];

  const times: number[] = [];
  const memAvail: number[] = [];
  const memFree: number[] = [];
  const swapUsed: number[] = [];
  const procSeries = new Map<string, Map<string, number>>(); // name -> {iso_time: rss_kb}
  let errors = 0;
  for (const name of snaps) {
    const naive = _snapTime(name);
    if (naive === null) continue;
    const t = offsets !== null ? offsets.toUtc(naive) : naive;
    let meminfo: Map<string, number>, procs: Map<string, number>;
    try {
      [meminfo, procs] = _readSnapshot(join(snapdir, name), maxSnapshotBytes);
    } catch {
      // unreadable file, corrupt zstd, corrupt tar, or a bad stat field
      errors += 1;
      continue;
    }
    if (!meminfo.size) continue;
    const iso = isoUtc(t);
    times.push(t);
    memAvail.push(meminfo.get("MemAvailable") ?? 0);
    memFree.push(meminfo.get("MemFree") ?? 0);
    swapUsed.push((meminfo.get("SwapTotal") ?? 0) - (meminfo.get("SwapFree") ?? 0));
    for (const [pname, rss] of procs) {
      let m = procSeries.get(pname);
      if (!m) procSeries.set(pname, (m = new Map()));
      m.set(iso, rss);
    }
  }

  // top processes by peak memory in use
  const top = [...procSeries.entries()]
    .map(([name, series]) => {
      let mx = -Infinity;
      for (const v of series.values()) if (v > mx) mx = v;
      return { name, series, mx };
    })
    .sort((a, b) => b.mx - a.mx) // stable: ties keep first-seen order
    .slice(0, TOP_PROCESSES);
  const isoTimes = times.map((t) => isoUtc(t));
  const topOut: Record<string, any>[] = [];
  for (const { name, series } of top) {
    const vals: (number | null)[] = isoTimes.map((iso) => {
      const v = series.get(iso);
      return v === undefined ? null : v;
    });
    const ptTimes: number[] = [];
    const ptVals: number[] = [];
    for (let i = 0; i < times.length; i++) {
      if (vals[i] !== null) {
        ptTimes.push(times[i]!);
        ptVals.push(vals[i] as number);
      }
    }
    const [slope, r2] = _fit(ptTimes, ptVals);
    const present = vals.filter((v): v is number => v !== null);
    let peak = present[0]!;
    for (const v of present) if (v > peak) peak = v;
    topOut.push({
      name,
      rss_kb: vals,
      peak_kb: peak,
      first_kb: present[0]!,
      last_kb: present[present.length - 1]!,
      slope_kb_per_day: pyRound(slope, 1),
      r2: pyRound(r2, 3),
      samples: present.length,
    });
  }

  let memTotal: number | null = null;
  if (snaps.length && times.length) {
    // grab MemTotal from the last successful snapshot parse
    // (in truth this re-reads snaps[-1] whether or not it was the snapshot
    // that parsed - kept as-is for parity; fixed in a later commit)
    try {
      const [mi] = _readSnapshot(join(snapdir, snaps[snaps.length - 1]!), maxSnapshotBytes);
      memTotal = mi.get("MemTotal") ?? null;
    } catch {
      // leave mem_total null, exactly the silent `pass` this replaced
    }
  }

  const [availSlope, availR2, windowDays] =
    times.length ? _fit(times, memAvail) : [0, 0, 0];
  return {
    times: isoTimes,
    mem_total_kb: memTotal,
    mem_available_kb: memAvail,
    mem_free_kb: memFree,
    swap_used_kb: swapUsed,
    avail_slope_kb_per_day: pyRound(availSlope, 1),
    avail_r2: pyRound(availR2, 3),
    window_days: pyRound(windowDays, 2),
    processes: topOut,
    snapshot_count: times.length,
    parse_errors: errors,
  };
}
