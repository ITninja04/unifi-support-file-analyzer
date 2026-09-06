/** Java GC log analysis for the UniFi Network application.
 *
 * When the controller's heap fills up, the Network application does not fail cleanly - it enters
 * a collection death spiral: back-to-back Full GCs, each reclaiming almost
 * nothing, with the parallel collector threads saturating every core. From the
 * outside that looks exactly like a CPU loop and takes the whole gateway down
 * with it, so this is usually the explanation for a UDM Pro pegged at ~100% CPU
 * with no obvious runaway process.
 *
 * GC log timestamps are seconds since JVM start, so they are converted to wall
 * clock using the Network application's own start offset recorded in the process snapshots
 * (`starttime`, ticks since that session's boot) plus that boot's wall time.
 */
import { closeSync, openSync, readSync } from "node:fs";
import { basename, join } from "node:path";

import { isoUtc, openLog, parseTs, rotatedSeries } from "./logutil.ts";

// The JVM stamps GC logs one of two ways depending on how it was launched, and
// both appear in a single bundle - the live logs count seconds since JVM start,
// while archived ones carry absolute wall clock. Parsing only the first form
// silently discards the oldest history there is.
//   [503910.102s] GC(86994) Pause Full GC (Collect on allocation) 346M->342M 841.316ms
//   [2026-03-20T23:43:56.739+0000] GC(0) Pause Young (Allocation Failure) 33M->6M(123M) 13.359ms
// (GC kind names are ASCII, where JS's \w and Python's Unicode \w agree.)
const _BODY =
  "GC\\((?<n>\\d+)\\)\\s+" +
  "(?<kind>Pause\\s+[\\w ]+?)\\s*(?:\\((?<cause>[^)]*)\\))?\\s+" +
  "(?<before>[\\d.]+)(?<bu>[KMG])->(?<after>[\\d.]+)(?<au>[KMG])" +
  "(?:\\((?<heap>[\\d.]+)(?<hu>[KMG])\\))?\\s+(?<ms>[\\d.]+)ms";

export const UPTIME_RE = new RegExp("\\[(?<up>\\d+(?:\\.\\d+)?)s\\]\\s+" + _BODY);
export const WALL_RE = new RegExp(
  "\\[(?<ts>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:[.,]\\d+)?" +
    "(?:[+-]\\d{2}:?\\d{2}|Z)?)\\]\\s+" +
    _BODY,
);

export const UNIT: Record<string, number> = { K: 1 / 1024, M: 1.0, G: 1024.0 }; // normalize to MB

// a window is the problem when GC eats this much wall time while freeing this little
export const SPIRAL_MIN_GC_FRACTION = 0.5;
export const SPIRAL_MAX_RECLAIM_FRAC = 0.15;
export const SPIRAL_WINDOW = 40; // consecutive collections examined together

export const GC_SOURCES: Array<[string, string]> = [["unifi/logs", "gc.log"]];

/** round(x, ndigits) the way Python does it: decimal rounding of the EXACT
 * binary value, ties to even. toFixed resolves an exact half upward instead
 * (0.25 -> "0.3" where Python gives 0.2), and GC-time sums divided by window
 * spans land on exact halves often enough for the difference to show up in
 * emitted fractions. Scaling by 2 until the value is an integer loses nothing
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

/** Python round() on a float: nearest integer, exact halves to even. */
function roundHalfEven(x: number): number {
  const f = Math.floor(x);
  const diff = x - f;
  if (diff > 0.5) return f + 1;
  if (diff < 0.5) return f;
  return f % 2 === 0 ? f : f + 1;
}

/** `(<aware-UTC datetime at baseMs> + timedelta(seconds=s)).isoformat()`.
 *
 * timedelta splits a float seconds argument into its whole part (exact) and
 * rounds the fraction to integer MICROSECONDS, ties to even; isoformat then
 * prints a six-digit fraction whenever the microseconds are non-zero. Bucket
 * midpoints are arbitrary floats (span/400), so their walls routinely carry
 * microseconds that plain ms arithmetic plus `isoUtc` cannot render - this
 * helper works in integer microseconds end to end so the emitted strings stay
 * byte-identical to the Python version's.
 */
function isoAt(baseMs: number, seconds: number): string {
  const whole = Math.trunc(seconds); // math.modf's integer part (toward zero)
  const us = roundHalfEven((seconds - whole) * 1e6);
  // base instants are whole-second epochs and spans are far below 2**53 us,
  // so every term below is an exactly-represented integer
  const totalUs = baseMs * 1000 + whole * 1e6 + us;
  const usPart = ((totalUs % 1_000_000) + 1_000_000) % 1_000_000;
  const base = new Date((totalUs - usPart) / 1000).toISOString().slice(0, 19);
  return usPart ? `${base}.${String(usPart).padStart(6, "0")}+00:00` : `${base}+00:00`;
}

/** Python's float() raised ValueError on a multi-dot numeral and match.group()
 * raised IndexError on a group the pattern lacks, and neither was in the
 * OSError/RuntimeError net around file parsing - both crashed the whole
 * analysis. These classes keep those crash paths distinguishable from a merely
 * unreadable file so the port fails the same way. (A known defect, ported
 * faithfully; fixed in a later commit.)
 */
class PyValueError extends Error {}
class PyIndexError extends Error {}

function pyFloat(s: string): number {
  const v = Number(s);
  if (Number.isNaN(v)) throw new PyValueError(`could not convert string to float: '${s}'`);
  return v;
}

/** m.group(name): the capture, undefined when the group did not participate,
 * and Python's IndexError when the pattern has no such group at all - which
 * happens when a WALL_RE line carries a calendar-impossible date, parseTs
 * rejects it, and the wall-is-null branch reaches for "up".
 */
function pyGroup(m: RegExpExecArray, name: string): string {
  const groups = m.groups ?? {};
  if (!(name in groups)) throw new PyIndexError(`no such group: '${name}'`);
  return groups[name]!;
}

/** Whether the file begins with the two-byte gzip magic (\x1f\x8b). */
function hasGzipMagic(path: string): boolean {
  try {
    const fd = openSync(path, "r");
    try {
      const buf = new Uint8Array(2);
      const n = readSync(fd, buf, 0, 2, 0);
      return n === 2 && buf[0] === 0x1f && buf[1] === 0x8b;
    } finally {
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

/** Whether this caught error is one Python's `except (OSError, RuntimeError)`
 * net around file parsing would NOT have caught, so the analysis must crash
 * rather than skip the file. Two decompression failures fell outside that net:
 *
 * - a truncated gzip stream raised EOFError ("Compressed file ended before the
 *   end-of-stream marker was reached"). Bun's zlib reports that as Z_BUF_ERROR
 *   ("unexpected end of file") - but Z_BUF_ERROR also covers cases Python
 *   swallowed as BadGzipFile (an OSError): an empty file, or one shorter than
 *   the two-byte magic. Python raised EOFError only once a full magic had been
 *   read, so the magic check reproduces the split. (Residual divergence: a
 *   complete member followed by a single stray 0x1f byte was BadGzipFile in
 *   Python but is indistinguishable from truncation here.)
 * - any zstd data error raised zstandard.ZstdError (plain Exception). Bun tags
 *   those with ZSTD_error_* codes.
 *
 * A known defect ported faithfully - the crash is the parity; fixed in a later
 * commit.
 */
function escapesPythonNet(path: string, e: unknown): boolean {
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code !== "string") return false;
  if (code.startsWith("ZSTD_error_")) return true;
  return code === "Z_BUF_ERROR" && path.endsWith(".gz") && hasGzipMagic(path);
}

/** " ".join(s.split()): collapse runs of whitespace, trimming the ends. */
function collapseWs(s: string): string {
  return s.trim().split(/\s+/).join(" ");
}

type GcEvent = {
  uptime_s: number | null;
  wall: number | null; // epoch ms UTC
  n: number;
  kind: string;
  cause: string;
  before_mb: number;
  after_mb: number;
  freed_mb: number;
  heap_mb: number | null;
  ms: number;
  source: string;
};

/** Events from one GC log, in whichever timestamp dialect it uses.
 *
 * Wall-clock-stamped events get `wall` directly and need no anchoring;
 * uptime-stamped ones carry `uptime_s` and are placed on the clock later.
 */
async function parseFile(path: string): Promise<GcEvent[]> {
  const out: GcEvent[] = [];
  try {
    for await (const line of openLog(path)) {
      let m = UPTIME_RE.exec(line);
      let wall: number | null = null;
      if (m === null) {
        m = WALL_RE.exec(line);
        if (m === null) continue;
        wall = parseTs(pyGroup(m, "ts"));
      }
      const before = pyFloat(pyGroup(m, "before")) * UNIT[pyGroup(m, "bu")]!;
      const after = pyFloat(pyGroup(m, "after")) * UNIT[pyGroup(m, "au")]!;
      out.push({
        uptime_s: wall === null ? pyFloat(pyGroup(m, "up")) : null,
        wall,
        n: Number(pyGroup(m, "n")),
        kind: collapseWs(pyGroup(m, "kind")),
        cause: (m.groups!.cause ?? "").trim(),
        before_mb: before,
        after_mb: after,
        freed_mb: before - after,
        heap_mb: m.groups!.heap ? pyFloat(m.groups!.heap) * UNIT[m.groups!.hu!]! : null,
        ms: pyFloat(pyGroup(m, "ms")),
        source: basename(path),
      });
    }
  } catch (e) {
    // Python swallowed only OSError/RuntimeError (unreadable or corrupt
    // files); its ValueError/IndexError crash paths propagated, so they do
    // here too - as did gzip truncation (EOFError) and zstd data errors
    // (ZstdError), which escapesPythonNet identifies from Bun's error codes.
    if (e instanceof PyValueError || e instanceof PyIndexError) throw e;
    if (escapesPythonNet(path, e)) throw e;
    return [];
  }
  return out;
}

/** Split into JVM runs. A drop in the collection counter (or in the clock)
 * means the Network application restarted and a new run's entries follow. */
function sessions(events: GcEvent[], key: (e: GcEvent) => number): GcEvent[][] {
  const runs: GcEvent[][] = [];
  let cur: GcEvent[] = [];
  for (const e of events) {
    if (cur.length && (key(e) < key(cur[cur.length - 1]!) || e.n < cur[cur.length - 1]!.n)) {
      runs.push(cur);
      cur = [];
    }
    cur.push(e);
  }
  if (cur.length) runs.push(cur);
  return runs;
}

/** Seconds from the run's start for each event, whichever dialect it uses. */
function elapsed(run: GcEvent[]): number[] {
  if (run[0]!.wall !== null) {
    const t0 = run[0]!.wall;
    return run.map((e) => (e.wall! - t0) / 1000);
  }
  const u0 = run[0]!.uptime_s!;
  return run.map((e) => e.uptime_s! - u0);
}

/** Contiguous stretches where collection dominates wall time and frees little.
 *
 * Window sums come from prefix arrays rather than being recomputed per step.
 * Summing each candidate window directly is O(n squared), and with 85,000
 * collections in one run that alone took 40 seconds of a 60 second analysis.
 */
function spiralWindows(run: GcEvent[], el: number[]): Record<string, any>[] {
  const spirals: Record<string, any>[] = [];
  const n = run.length;
  if (n <= SPIRAL_WINDOW) return spirals;

  // cumulative[i] is the total over run[:i], so any window sum is one
  // subtraction regardless of how wide the window grows
  const cumMs = new Array<number>(n + 1).fill(0.0);
  const cumFreed = new Array<number>(n + 1).fill(0.0);
  for (let idx = 0; idx < n; idx++) {
    cumMs[idx + 1] = cumMs[idx]! + run[idx]!.ms;
    cumFreed[idx + 1] = cumFreed[idx]! + run[idx]!.freed_mb;
  }

  // milliseconds collected over run[a:b]
  const msBetween = (a: number, b: number) => cumMs[b]! - cumMs[a]!;
  const freedBetween = (a: number, b: number) => cumFreed[b]! - cumFreed[a]!;
  // max of before_mb over run[a:b], without spreading a large slice onto the
  // argument stack
  const peakBefore = (a: number, b: number) => {
    let peak = run[a]!.before_mb;
    for (let k = a + 1; k < b; k++) if (run[k]!.before_mb > peak) peak = run[k]!.before_mb;
    return peak;
  };

  let i = 0;
  while (i < n - SPIRAL_WINDOW) {
    const end = i + SPIRAL_WINDOW;
    let span = el[end - 1]! - el[i]!;
    if (span <= 0) {
      i += 1;
      continue;
    }
    const frac = msBetween(i, end) / 1000 / span;
    const peakHeap = peakBefore(i, end) || 1;
    const reclaim = freedBetween(i, end) / SPIRAL_WINDOW / peakHeap;
    if (frac >= SPIRAL_MIN_GC_FRACTION && reclaim <= SPIRAL_MAX_RECLAIM_FRAC) {
      let j = end;
      while (j < n) {
        const span2 = el[j]! - el[i]!;
        if (span2 <= 0 || msBetween(i, j + 1) / 1000 / span2 < SPIRAL_MIN_GC_FRACTION) break;
        j += 1;
      }
      const width = j - i;
      span = el[j - 1]! - el[i]!;
      let fullCount = 0;
      for (let k = i; k < j; k++) if (run[k]!.kind.includes("Full")) fullCount += 1;
      spirals.push({
        from_elapsed_s: el[i],
        to_elapsed_s: el[j - 1],
        duration_s: span,
        collections: width,
        gc_time_fraction: span ? pyRound(msBetween(i, j) / 1000 / span, 3) : null,
        mean_freed_mb: pyRound(freedBetween(i, j) / width, 1),
        peak_heap_mb: pyRound(peakBefore(i, j), 1),
        full_gc_count: fullCount,
        _i: i,
        _j: j,
      });
      i = j;
    } else {
      i += Math.max(1, Math.floor(SPIRAL_WINDOW / 4));
    }
  }
  return spirals;
}

/** Summarize one JVM run, placing it on the wall clock where possible. */
function runStats(run: GcEvent[], el: number[], anchor: number | null): Record<string, any> {
  const span = el[el.length - 1]! - el[0]!;
  const full = run.filter((e) => e.kind.includes("Full"));
  let gcMs = 0.0;
  for (const e of run) gcMs += e.ms;
  const gcS = gcMs / 1000;

  const wallAt = (i: number): string | null => {
    if (run[i]!.wall !== null) return isoUtc(run[i]!.wall!);
    if (anchor !== null) return isoAt(anchor, run[i]!.uptime_s!);
    return null;
  };

  const spirals = spiralWindows(run, el);
  for (const s of spirals) {
    s.from_wall = wallAt(s._i);
    s.to_wall = wallAt(Math.min(s._j, run.length - 1));
    delete s._i;
    delete s._j;
  }
  spirals.sort((a, b) => b.duration_s - a.duration_s);

  // the final stretch is what the crash actually looked like
  const tailFrom = el[el.length - 1]! - 3600;
  const tail: Array<[GcEvent, number]> = [];
  for (let k = 0; k < run.length; k++) if (el[k]! >= tailFrom) tail.push([run[k]!, el[k]!]);
  let finalHour: Record<string, any> | null = null;
  if (tail.length > 1) {
    const tspan = tail[tail.length - 1]![1] - tail[0]![1];
    if (tspan > 0) {
      let tMs = 0.0, tFreed = 0.0, tHeap = 0.0, tFull = 0;
      for (const [e] of tail) {
        tMs += e.ms;
        tFreed += e.freed_mb;
        tHeap += e.before_mb;
        if (e.kind.includes("Full")) tFull += 1;
      }
      finalHour = {
        collections: tail.length,
        full_gc_count: tFull,
        gc_time_fraction: pyRound(tMs / 1000 / tspan, 3),
        mean_freed_mb: pyRound(tFreed / tail.length, 1),
        mean_heap_mb: pyRound(tHeap / tail.length, 1),
      };
    }
  }

  // bucketed timeline for charting
  const buckets: Record<string, any>[] = [];
  if (span > 0) {
    const BUCKET = Math.max(60.0, span / 400);
    let curEnd = el[0]! + BUCKET;
    let accMs = 0.0, accN = 0, accFreed = 0.0, accHeap = 0.0;
    for (let k = 0; k < run.length; k++) {
      const e = run[k]!;
      const t = el[k]!;
      while (t > curEnd) {
        const mid = curEnd - BUCKET / 2;
        buckets.push({
          elapsed_s: mid,
          wall:
            anchor !== null && run[0]!.wall === null
              ? isoAt(anchor, run[0]!.uptime_s! + (mid - el[0]!))
              : run[0]!.wall !== null
                ? isoAt(run[0]!.wall, mid - el[0]!)
                : null,
          gc_fraction: pyRound(Math.min(accMs / 1000 / BUCKET, 1.0), 3),
          collections: accN,
          heap_mb: pyRound(accHeap, 1),
          freed_mb: accN ? pyRound(accFreed / accN, 1) : 0,
        });
        curEnd += BUCKET;
        accMs = 0.0;
        accN = 0;
        accFreed = 0.0;
        accHeap = 0.0;
      }
      accMs += e.ms;
      accN += 1;
      accFreed += e.freed_mb;
      accHeap = Math.max(accHeap, e.before_mb);
    }
    // (the trailing partial bucket is never flushed - a known defect kept for
    // parity, fixed in a later commit)
  }

  let peakBefore = run[0]!.before_mb;
  for (const e of run) if (e.before_mb > peakBefore) peakBefore = e.before_mb;
  const heapCaps: number[] = [];
  for (const e of run) if (e.heap_mb) heapCaps.push(e.heap_mb);
  let heapCeiling: number | null = null;
  if (heapCaps.length) {
    heapCeiling = heapCaps[0]!;
    for (const v of heapCaps) if (v > heapCeiling) heapCeiling = v;
  }
  let fullFreed = 0.0;
  for (const e of full) fullFreed += e.freed_mb;

  const lastLines: Record<string, any>[] = [];
  for (let i = Math.max(0, run.length - 12); i < run.length; i++) {
    lastLines.push({
      wall: wallAt(i),
      kind: run[i]!.kind,
      before_mb: pyRound(run[i]!.before_mb, 1),
      after_mb: pyRound(run[i]!.after_mb, 1),
      ms: run[i]!.ms,
    });
  }

  return {
    start_wall: wallAt(0),
    end_wall: wallAt(run.length - 1),
    anchored: run[0]!.wall !== null || anchor !== null,
    clock: run[0]!.wall !== null ? "absolute" : "uptime",
    sources: [...new Set(run.map((e) => e.source))].sort(),
    collectors: [...new Set(run.map((e) => e.kind))].sort().slice(0, 4),
    span_s: span,
    collections: run.length,
    full_gc_count: full.length,
    gc_time_s: pyRound(gcS, 1),
    gc_time_fraction: span ? pyRound(gcS / span, 3) : null,
    peak_heap_mb: pyRound(peakBefore, 1),
    heap_ceiling_mb: heapCeiling !== null ? pyRound(heapCeiling, 1) : null,
    mean_full_freed_mb: full.length ? pyRound(fullFreed / full.length, 1) : null,
    spirals: spirals.slice(0, 6),
    worst_spiral: spirals.length ? spirals[0] : null,
    final_hour: finalHour,
    buckets,
    last_lines: lastLines,
  };
}

/** Analyze every JVM run retained in the bundle, not just the newest.
 *
 * jvmStarts: wall-clock JVM start times (epoch ms) from the process snapshots,
 * used to place uptime-stamped runs on the real clock. Snapshots only cover
 * the last few days, so older runs may stay unanchored - they are still
 * reported, with `anchored` false, rather than dropped.
 */
export async function analyzeGc(
  root: string,
  jvmStarts: number[] | null = null,
): Promise<Record<string, any>> {
  const events: GcEvent[] = [];
  for (const [reldir, base] of GC_SOURCES) {
    for (const f of rotatedSeries(join(root, reldir), base)) {
      // push one by one: a single run can hold 85,000 events, and spreading
      // that many arguments onto the call stack overflows it
      for (const e of await parseFile(f)) events.push(e);
    }
  }
  if (!events.length) return { available: false };

  const wallEv = events.filter((e) => e.wall !== null).sort((a, b) => a.wall! - b.wall!);
  const upEv = events.filter((e) => e.wall === null).sort((a, b) => a.uptime_s! - b.uptime_s!);

  const runs = wallEv.length ? sessions(wallEv, (e) => e.wall!) : [];
  const upRuns = upEv.length ? sessions(upEv, (e) => e.uptime_s!) : [];

  // Pair uptime-stamped runs with observed JVM starts, longest-running first
  // against most-recent start. Only the last few days of snapshots exist, so
  // older runs simply go unanchored.
  const starts = [...(jvmStarts ?? [])].sort((a, b) => b - a);
  const ordered = [...upRuns].sort(
    (a, b) =>
      (b[b.length - 1]!.uptime_s! - b[0]!.uptime_s!) -
      (a[a.length - 1]!.uptime_s! - a[0]!.uptime_s!),
  );
  const anchors = new Map<GcEvent[], number | null>(); // keyed by run identity, as id(r) was
  ordered.forEach((r, i) => anchors.set(r, i < starts.length ? starts[i]! : null));

  const summaries = runs.map((r) => runStats(r, elapsed(r), null));
  for (const r of upRuns) summaries.push(runStats(r, elapsed(r), anchors.get(r) ?? null));

  // newest first, with unanchored (undatable) runs after dated ones
  summaries.sort((a, b) => {
    const ka = a.end_wall !== null ? 1 : 0;
    const kb = b.end_wall !== null ? 1 : 0;
    if (ka !== kb) return kb - ka;
    const sa = a.end_wall ?? "";
    const sb = b.end_wall ?? "";
    return sa < sb ? 1 : sa > sb ? -1 : 0;
  });
  summaries.forEach((s, i) => {
    s.id = i;
  });

  const spiralled = summaries.filter((s) => s.worst_spiral && s.worst_spiral.duration_s >= 600);
  // max() keeps the FIRST maximal element on ties, so only a strictly longer
  // spiral displaces the running best
  let worstRun = summaries[0]!;
  let worstDur: number = worstRun.worst_spiral ? worstRun.worst_spiral.duration_s : 0;
  for (const s of summaries) {
    const d: number = s.worst_spiral ? s.worst_spiral.duration_s : 0;
    if (d > worstDur) {
      worstRun = s;
      worstDur = d;
    }
  }

  const startWalls = summaries.map((s) => s.start_wall).filter((w): w is string => !!w);
  const endWalls = summaries.map((s) => s.end_wall).filter((w): w is string => !!w);
  const out: Record<string, any> = { ...worstRun };
  Object.assign(out, {
    available: true,
    runs: summaries,
    run_count: summaries.length,
    spiralled_run_count: spiralled.length,
    worst_run_id: worstRun.id,
    run_end_wall: worstRun.end_wall,
    history_from: startWalls.length ? startWalls.reduce((a, b) => (b < a ? b : a)) : null,
    history_to: endWalls.length ? endWalls.reduce((a, b) => (b > a ? b : a)) : null,
  });
  return out;
}
