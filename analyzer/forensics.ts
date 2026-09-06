/** What was happening in the hours before each restart.
 *
 * The Reboots tab answers "when, and was it orderly". This answers the harder
 * question: what does the evidence say went wrong beforehand, and do the
 * restarts fall into groups.
 *
 * That grouping is the point. On the device this was built for, checking every
 * restart against the controller's own error log showed roughly a third had
 * the Network application stalling beforehand and the rest were completely
 * quiet, so there was more than one thing wrong. A per-restart view makes that
 * visible; a list of dates does not.
 *
 * Evidence is gathered per restart from whatever covers that date: warning
 * signs in the logs, the memory trend, processor load, and the state of the
 * Network application's memory housekeeping. Restarts are then sorted into a
 * small number of named patterns, always with the evidence attached, and
 * always with "not enough was being recorded" as an honest outcome rather
 * than a guess.
 *
 * Timestamps here are NAIVE wall-clock values: an incoming ISO string (from
 * the other analyses) has any UTC offset stripped rather than applied,
 * exactly as fromisoformat(...).replace(tzinfo=None) did in the original.
 * They are held as "milliseconds as if the wall clock were UTC", so the
 * timedelta arithmetic becomes plain number arithmetic without ever shifting
 * the clock, and the hour keys line up with the log scanner's histograms.
 */

const HOUR_MS = 3_600_000;

// How far back to look for what led up to a restart.
export const LOOKBACK = 6 * HOUR_MS;
// A short window either side, for things that happen right at the restart.
export const EDGE = 20 * 60_000;

// Log signatures that point at a specific pattern rather than general noise.
export const STALL_KEYS = ["heap_pressure"];
export const HARDWARE_KEYS = ["io_error", "fs_error", "thermal"];
export const KERNEL_KEYS = ["kernel_panic", "lockup", "hung_task", "oom_kill"];
export const WATCHDOG_KEYS = ["watchdog"];

// Enough stall lines in the lookback to call the controller unwell.
export const STALL_LINE_THRESHOLD = 40;

// The shapes fromisoformat accepts among the strings this pipeline writes:
// a date, an optional single-character separator plus time (seconds and an
// any-length fraction optional), and an optional UTC offset or Z (uppercase
// only — fromisoformat rejects a lowercase z). One quirk is kept: the
// fraction marker "." or "," may carry ZERO digits after the hour, minute,
// or second when a tzinfo follows ("12:34:56.Z", "T12.+00:00"), though never
// at end-of-string and never inside the offset — the lookaheads encode that
// without capturing, so group numbers are stable. The offset is matched only
// to be DISCARDED — see the module comment above — but its components are
// captured so the one bound fromisoformat does enforce (strictly less than
// 24 hours in total; minutes and seconds above 59 merely roll over) can
// reject the same strings here.
const ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})(?:.(\d{2})(?::(\d{2})(?::(\d{2})(?:[.,](?:(\d+)|(?=Z|[+-])))?|[.,](?=Z|[+-]))?|[.,](?=Z|[+-]))?(?:Z|[+-](\d{2})(?::?(\d{2}))?(?::?(\d{2}(?:[.,]\d+)?))?)?)?$/;

function daysInMonth(y: number, m: number): number {
  if (m === 2) return y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28;
  return [31, 0, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1]!;
}

/** fromisoformat, minus the timezone: parse an ISO timestamp and drop any
 * offset, keeping the wall-clock reading. Returns naive milliseconds, or
 * null for anything empty or unparseable — a bad string must degrade to
 * "no timestamp", never abort the analysis. Impossible dates (month 13,
 * hour 24) are rejected the way fromisoformat raised on them.
 */
function _dt(value: any): number | null {
  if (!value) return null;
  if (typeof value !== "string") return null;
  const m = ISO_RE.exec(value);
  if (!m) return null;
  const y = +m[1]!, mo = +m[2]!, d = +m[3]!;
  const h = m[4] !== undefined ? +m[4] : 0;
  const mi = m[5] !== undefined ? +m[5] : 0;
  const s = m[6] !== undefined ? +m[6] : 0;
  if (y < 1 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) ||
      h > 23 || mi > 59 || s > 59) return null;
  if (m[8] !== undefined) {
    // The offset is about to be thrown away, but an impossible one (24 hours
    // or more) made fromisoformat raise, so it must yield null here too.
    const off = +m[8] * 3600 + (m[9] !== undefined ? +m[9] * 60 : 0) +
      (m[10] !== undefined ? parseFloat(m[10].replace(",", ".")) : 0);
    if (off >= 86400) return null;
  }
  let ms = Date.UTC(y, mo - 1, d, h, mi, s);
  if (y < 100) {
    // Date.UTC maps years 0-99 onto 1900-1999; put the real year back.
    const t = new Date(ms);
    t.setUTCFullYear(y);
    ms = t.getTime();
  }
  // Fractional seconds: digits beyond microseconds are dropped, like Python.
  if (m[7] !== undefined) ms += Number(m[7].slice(0, 6).padEnd(6, "0")) / 1000;
  return ms;
}

function _inWindow(when: number | null, start: number, end: number): boolean {
  return when !== null && start <= when && when <= end;
}

/** Values whose timestamp falls in a window.
 * The two lists are walked in lockstep and, like zip(), a length mismatch
 * truncates to the shorter of the two.
 */
function _seriesAt(times: any[], values: any[], start: number, end: number): any[] {
  const out: any[] = [];
  const n = Math.min(times.length, values.length);
  for (let i = 0; i < n; i++) {
    const d = _dt(times[i]);
    const v = values[i];
    if (d !== null && start <= d && d <= end && v !== null && v !== undefined) {
      out.push(v);
    }
  }
  return out;
}

/** cur.isoformat()[:13] — the zero-padded "YYYY-MM-DDTHH" bucket the log
 * scanner keys its per-hour histograms by. */
function hourKey(ms: number): string {
  return new Date(ms).toISOString().slice(0, 13);
}

/** when.date().isoformat() — "YYYY-MM-DD" of a naive-ms instant. The ms can
 * carry a sub-millisecond fraction (microsecond timestamps), and Date()
 * truncates toward ZERO where the calendar floors — before 1970 that rounds
 * a late-night instant into the next day — so floor explicitly. */
function isoDay(ms: number): string {
  return new Date(Math.floor(ms)).toISOString().slice(0, 10);
}

/** f"{x:.Nf}" the way Python renders it: decimal rounding of the EXACT
 * binary value, ties to even. toFixed resolves an exact half upward instead
 * (2.5 -> "3" where Python gives "2"), and the divisions below land on exact
 * halves often enough — integer KB over 1024, spans over round windows — for
 * the difference to show in evidence strings. Scaling by 2 until the value
 * is an integer loses nothing (it only shifts the exponent), so the BigInt
 * arithmetic sees the true value of the double, not a decimal approximation.
 */
function pyFixed(x: number, ndigits: number): string {
  if (!Number.isFinite(x)) return String(x);
  const neg = x < 0 || Object.is(x, -0);
  let ax = Math.abs(x);
  let k = 0;
  while (!Number.isInteger(ax)) {
    ax *= 2;
    k += 1;
  }
  const scaled = BigInt(ax) * 10n ** BigInt(ndigits);
  let q = scaled >> BigInt(k);
  if (k > 0) {
    const r = scaled - (q << BigInt(k));
    const half = 1n << BigInt(k - 1);
    if (r > half || (r === half && (q & 1n) === 1n)) q += 1n;
  }
  let s = q.toString();
  if (ndigits > 0) {
    s = s.padStart(ndigits + 1, "0");
    s = s.slice(0, -ndigits) + "." + s.slice(-ndigits);
  }
  return neg ? "-" + s : s;
}

// procaudit is accepted for signature parity with the pipeline; it is not
// (yet) consulted, exactly as in the original.
export function analyzeReboots(
  boots: any,
  logscan: any,
  memory: any,
  cpu: any,
  gc: any,
  procaudit: any = null,
): Record<string, any> {
  const reboots: any[] = [];
  const bootList: any[] = boots.boots || [];
  const times = bootList.map((b: any) => _dt(b.time));

  // Every sample line the scanner kept, so each restart can be given the
  // specific lines that preceded it rather than a bare count.
  const samples: Array<[number, string, any, any, any]> = [];
  for (const pattern of logscan.patterns || []) {
    for (const s of pattern.samples || []) {
      const d = _dt(s.time);
      if (d !== null) {
        samples.push([d, pattern.key, pattern.severity, pattern.title, s]);
      }
    }
  }

  // Per-hour counts for every signature. The kept sample lines are capped at
  // a few dozen per signature, so counting those would leave almost every
  // restart looking unexamined; these histograms cover the whole history and
  // reach back as far as the logs themselves.
  const hoursByKey = new Map<string, Record<string, number>>();
  for (const p of logscan.patterns || []) hoursByKey.set(p.key, p.hours || {});
  const metaByKey = new Map<string, any>();
  for (const p of logscan.patterns || []) metaByKey.set(p.key, p);

  const countInWindow = (key: string, start: number, end: number): number => {
    let total = 0;
    let cur = Math.floor(start / HOUR_MS) * HOUR_MS; // truncated to the hour
    const hours = hoursByKey.get(key) || {};
    while (cur <= end) {
      total += hours[hourKey(cur)] ?? 0;
      cur += HOUR_MS;
    }
    return total;
  };

  // Which dates the logs reach at all, so "no cause found" can be told apart
  // from "nothing was being recorded".
  const allHours = new Set<string>();
  for (const hours of hoursByKey.values()) {
    for (const h of Object.keys(hours)) allHours.add(h);
  }
  const logDays = new Set<string>();
  for (const h of allHours) logDays.add(h.slice(0, 10));

  const logsCover = (when: number): boolean => logDays.has(isoDay(when));

  const memTimes: any[] = memory.times || [];
  const cpuTimes: any[] = cpu.times || [];
  const gcRuns: any[] = gc.runs || [];

  for (let idx = 0; idx < bootList.length; idx++) {
    const boot = bootList[idx];
    const when = times[idx];
    if (when === null || when === undefined) continue;
    const start = when - LOOKBACK;
    const end = when + EDGE;
    const evidence: any[] = [];
    const signals = new Set<string>();

    // 1. warning signs in the logs, counted exactly over the window
    const byKey = new Map<string, any>();
    for (const [key, meta] of metaByKey) {
      const n = countInWindow(key, start, end);
      if (!n) continue;
      const lines = samples
        .filter(([d, k]) => k === key && start <= d && d <= end)
        .slice(0, 3)
        .map(([, , , , s]) => ({
          time: s.time ?? null,
          file: s.file ?? null,
          line: s.line ?? null,
        }));
      byKey.set(key, {
        key,
        severity: meta.severity,
        title: meta.title,
        count: n,
        lines,
      });
    }

    // stable, most-frequent first; ties keep the scanner's pattern order
    for (const [key, rec] of [...byKey.entries()].sort(
      (a, b) => b[1].count - a[1].count,
    )) {
      evidence.push({ kind: "log", ...rec });
      if (KERNEL_KEYS.includes(key)) signals.add("kernel");
      else if (HARDWARE_KEYS.includes(key)) signals.add("hardware");
      else if (WATCHDOG_KEYS.includes(key)) signals.add("watchdog");
      else if (STALL_KEYS.includes(key) && rec.count >= 1) signals.add("stall");
      else if (key === "controller_stall" && rec.count >= STALL_LINE_THRESHOLD) {
        signals.add("stall");
      }
    }

    // 2. the Network application's memory housekeeping around this restart
    for (const run of gcRuns) {
      const rEnd = _dt(run.end_wall);
      const worst = run.worst_spiral || {};
      if (rEnd !== null && start <= rEnd && rEnd <= end &&
          (worst.duration_s ?? 0) >= 600) {
        signals.add("stall");
        evidence.push({
          kind: "controller",
          title: "Network application was stuck collecting memory",
          detail:
            `For ${pyFixed(worst.duration_s / 3600, 1)} hours before this ` +
            `restart it spent ${pyFixed(worst.gc_time_fraction * 100, 0)}% of ` +
            "its time tidying memory and freeing almost none " +
            `(${pyFixed(worst.mean_freed_mb, 1)} MB per attempt against a ` +
            `${pyFixed(worst.peak_heap_mb, 0)} MB working set).`,
        });
      }
    }

    // 3. processor load, where the snapshots reach back this far
    const cpuWindow = _seriesAt(cpuTimes, cpu.total_pct || [], start, end);
    if (cpuWindow.length) {
      let peak = cpuWindow[0]!;
      for (const v of cpuWindow) if (v > peak) peak = v;
      const capacity = cpu.capacity_pct || 400;
      if (peak >= capacity * 0.75) {
        signals.add("cpu");
        evidence.push({
          kind: "cpu",
          title: `Processor was ${pyFixed((peak / capacity) * 100, 0)}% busy ` +
                 "before the restart",
          detail: `Peak of ${pyFixed(peak, 0)}% against ${capacity}% total ` +
                  `across ${"cores" in cpu ? cpu.cores : "?"} cores.`,
        });
      }
      for (const proc of cpu.processes || []) {
        const vals = _seriesAt(cpuTimes, proc.pct || [], start, end);
        if (vals.length) {
          let m = vals[0]!;
          for (const v of vals) if (v > m) m = v;
          if (m >= 150) {
            evidence.push({
              kind: "cpu",
              title: `'${proc.name}' was using ` +
                     `${pyFixed(m, 0)}% of a processor core`,
              detail: "More than one core's worth, sustained into " +
                      "the restart.",
            });
            break;
          }
        }
      }
    }

    // 4. free memory, same caveat about how far snapshots reach
    const avail = _seriesAt(
      memTimes, memory.mem_available_kb || [], start, end,
    );
    const total = memory.mem_total_kb || 0;
    if (avail.length && total) {
      let minAvail = avail[0]!;
      for (const v of avail) if (v < minAvail) minAvail = v;
      const low = minAvail / total;
      if (low < 0.15) {
        signals.add("memory");
        evidence.push({
          kind: "memory",
          title: `Free memory fell to ${pyFixed(low * 100, 0)}% before the restart`,
          detail: `${pyFixed(minAvail / 1024, 0)} MB available of ` +
                  `${pyFixed(total / 1024, 0)} MB.`,
        });
      }
    }

    // "covered" means something was actually writing logs then, so silence
    // is meaningful rather than just an absence of records.
    const covered =
      byKey.size > 0 || cpuWindow.length > 0 || avail.length > 0 ||
      logsCover(when);

    // Name the pattern. Order matters: the most specific explanation that
    // the evidence actually supports wins.
    let pattern: string;
    let confidence: string;
    if (signals.has("kernel")) {
      pattern = "Kernel fault"; confidence = "high";
    } else if (signals.has("hardware")) {
      pattern = "Storage or thermal fault"; confidence = "high";
    } else if (signals.has("stall")) {
      pattern = "Network application stalled"; confidence = "high";
    } else if (signals.has("cpu") && signals.has("memory")) {
      pattern = "Resource exhaustion"; confidence = "medium";
    } else if (signals.has("cpu")) {
      pattern = "Processor saturated"; confidence = "medium";
    } else if (signals.has("memory")) {
      pattern = "Memory pressure"; confidence = "medium";
    } else if (signals.has("watchdog")) {
      pattern = "Watchdog intervened"; confidence = "medium";
    } else if (boot.cause === "clean" && covered) {
      pattern = "Orderly restart, no fault found"; confidence = "medium";
    } else if (!covered) {
      pattern = "Nothing was being recorded"; confidence = "none";
    } else {
      pattern = "No cause found in what was recorded"; confidence = "low";
    }

    const uptime = boot.uptime_s ?? null;
    reboots.push({
      time: boot.time,
      cause: boot.cause ?? null,
      uptime_s: uptime,
      pattern,
      confidence,
      signals: [...signals].sort(),
      evidence: evidence.slice(0, 8),
      evidence_count: evidence.length,
      window_hours: LOOKBACK / HOUR_MS,
      current: "current" in boot ? boot.current : false,
    });
  }

  // newest first, comparing the original ISO strings; a stable sort keeps
  // equal timestamps in their original order like list.sort did
  reboots.sort((a, b) => (a.time < b.time ? 1 : a.time > b.time ? -1 : 0));

  const groups = new Map<string, string[]>();
  for (const r of reboots) {
    let g = groups.get(r.pattern);
    if (!g) groups.set(r.pattern, (g = []));
    g.push(r.time);
  }
  const grouped = [...groups.entries()]
    .map(([k, v]) => ({ pattern: k, count: v.length, times: v }))
    .sort((a, b) => b.count - a.count); // stable: ties keep first-seen order

  let explained = 0;
  for (const g of grouped) {
    if (g.pattern !== "Nothing was being recorded" &&
        g.pattern !== "No cause found in what was recorded") {
      explained += g.count;
    }
  }
  return {
    reboots,
    groups: grouped,
    total: reboots.length,
    explained,
    window_hours: LOOKBACK / HOUR_MS,
    stall_threshold: STALL_LINE_THRESHOLD,
  };
}
