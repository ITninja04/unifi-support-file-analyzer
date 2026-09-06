/** Compare two support files from the same device.
 *
 * One support file is a snapshot. The question that actually matters after
 * changing something is whether it helped, and that needs two: restart
 * frequency, memory growth, processor load, the Network application's memory
 * housekeeping, and whether anything new appeared.
 *
 * Everything here works off the stored analysis of each bundle, so comparing
 * is cheap and needs no re-reading of the originals.
 *
 * A note on lookups: the stored analyses are plain JSON, so a missing key
 * reads as `undefined` here where the original's dict.get() gave None. Every
 * value that is EMITTED is normalized with `?? null`, because JSON.stringify
 * silently drops undefined-valued keys and the UI contract is "key present,
 * value null".
 */

/** Python's round(x, 1): round the exact double value to one decimal, ties
 * to even. toFixed also rounds the exact value but breaks ties away from
 * zero — and the only doubles that ARE exact ties at one decimal are the
 * dyadic quarter fractions (.25/.75; every other written ".x5" is already
 * stored slightly off the tie). So resolve the quarter fractions to the even
 * tenth by hand and let toFixed handle everything else.
 */
function round1(x: number): number {
  if (!Number.isFinite(x)) return x;
  const quarters = x * 4;
  if (Number.isInteger(quarters) && Math.abs(quarters % 2) === 1) {
    // 10 * (odd/4) is a half-integer, exactly representable, so floor is safe.
    const tenths = Math.floor(x * 10);
    return (tenths % 2 === 0 ? tenths : tenths + 1) / 10;
  }
  return Number(x.toFixed(1));
}

/** Describe a change, or null when either side is missing. */
function delta(
  before: number | null | undefined,
  after: number | null | undefined,
  lowerIsBetter = true,
  pct = false,
): Record<string, any> | null {
  if (before == null || after == null) return null;
  const change = after - before;
  let direction: string;
  if (lowerIsBetter) {
    direction = change < 0 ? "better" : change > 0 ? "worse" : "same";
  } else {
    direction = change < 0 ? "worse" : change > 0 ? "better" : "same";
  }
  const out: Record<string, any> = { before, after, change, direction };
  // `before` must be non-zero for the percentage — division-by-zero guard.
  if (pct && before) out.change_pct = (change / Math.abs(before)) * 100;
  return out;
}

/** Compare analysis `a` (older) with analysis `b` (newer). */
export function compare(a: Record<string, any>, b: Record<string, any>): Record<string, any> {
  const aBoots = a.boots ?? {};
  const bBoots = b.boots ?? {};
  // `|| {}` (not `??`): the original replaced an empty stats dict too.
  const aStats = aBoots.stats || {};
  const bStats = bBoots.stats || {};
  const aMem = a.memory ?? {};
  const bMem = b.memory ?? {};
  const aCpu = a.cpu ?? {};
  const bCpu = b.cpu ?? {};
  const aGc = a.gc ?? {};
  const bGc = b.gc ?? {};

  const metrics: Record<string, any>[] = [];

  const add = (
    label: string,
    before: number | null | undefined,
    after: number | null | undefined,
    lowerIsBetter = true,
    unit = "",
    note: string | null = null,
    pct = false,
  ): void => {
    const d = delta(before, after, lowerIsBetter, pct);
    if (d) {
      Object.assign(d, { label, unit, note });
      metrics.push(d);
    }
  };

  add("Restarts in the last 30 days", aStats.reboots_last_30d,
    bStats.reboots_last_30d);
  add("Unexpected restarts in the last 30 days", aStats.unclean_last_30d,
    bStats.unclean_last_30d);
  add("Median time between restarts", aStats.median_uptime_s,
    bStats.median_uptime_s, false, "seconds");
  add("Free memory at capture", a.overview?.memory?.available_kb,
    b.overview?.memory?.available_kb,
    false, "kB");
  add("Memory trend", aMem.avail_slope_kb_per_day,
    bMem.avail_slope_kb_per_day, false,
    "kB per day",
    "Free memory gained or lost per day. Negative means it is draining.");
  add("Peak processor load", aCpu.peak_total_pct,
    bCpu.peak_total_pct, true, "%");
  add("Hours near full processor load", aCpu.saturated_intervals,
    bCpu.saturated_intervals, true, "hours");

  if (aGc.available && bGc.available) {
    add("Time the Network application spent tidying memory",
      round1((aGc.gc_time_fraction || 0) * 100),
      round1((bGc.gc_time_fraction || 0) * 100), true, "%",
      "Above roughly 20 percent means it is struggling for room.");
    add("Runs where it got stuck tidying memory",
      aGc.spiralled_run_count, bGc.spiralled_run_count);
    add("Largest working set", aGc.peak_heap_mb,
      bGc.peak_heap_mb, true, "MB");
  }

  // processes that appeared or disappeared between the two captures
  const names = (analysis: Record<string, any>): Set<string> => {
    const procs: Record<string, any>[] = (analysis.procaudit ?? {}).processes || [];
    return new Set(procs.filter((p) => !p.kernel_thread).map((p) => p.comm));
  };
  const aNames = names(a);
  const bNames = names(b);
  const appeared = [...bNames].filter((n) => !aNames.has(n)).sort();
  const gone = [...aNames].filter((n) => !bNames.has(n)).sort();

  // findings that are new in the later capture
  const titles = (analysis: Record<string, any>): Set<string> => {
    const found: Record<string, any>[] = (analysis.findings ?? {}).findings || [];
    return new Set(found.filter((f) => ["critical", "major"].includes(f.severity))
      .map((f) => f.title));
  };
  const aTitles = titles(a);
  const bTitles = titles(b);
  const newFindings = [...bTitles].filter((t) => !aTitles.has(t)).sort();
  const fixedFindings = [...aTitles].filter((t) => !bTitles.has(t)).sort();

  const firmwareChanged = (a.overview?.firmware ?? null)
    !== (b.overview?.firmware ?? null);

  let better = 0;
  let worse = 0;
  for (const m of metrics) {
    if (m.direction === "better") better += 1;
    else if (m.direction === "worse") worse += 1;
  }
  let verdict: string;
  if (worse > better) {
    verdict = "Worse overall";
  } else if (better > worse) {
    verdict = "Better overall";
  } else {
    verdict = "About the same";
  }

  // "Captured" is read off the last boot record — the boots module appends a
  // capture-time entry, so its timestamp is when the support file was taken.
  // (The original guarded a copy-pasted b-side expression for `a.captured`
  // behind a constant-false conditional; only the a-side branch was live and
  // only it is ported.)
  const aBootList: Record<string, any>[] =
    aBoots.boots?.length ? aBoots.boots : [{}];
  const bBootList: Record<string, any>[] =
    bBoots.boots?.length ? bBoots.boots : [{}];
  return {
    a: { id: a.id ?? null, firmware: a.overview?.firmware ?? null,
      captured: aBootList.at(-1)!.time ?? null },
    b: { id: b.id ?? null, firmware: b.overview?.firmware ?? null,
      captured: bBootList.at(-1)!.time ?? null },
    metrics,
    verdict,
    better,
    worse,
    processes_appeared: appeared.slice(0, 25),
    processes_gone: gone.slice(0, 25),
    new_findings: newFindings.slice(0, 15),
    fixed_findings: fixedFindings.slice(0, 15),
    firmware_changed: firmwareChanged,
    same_device: (a.overview?.device?.serial ?? null)
      === (b.overview?.device?.serial ?? null),
  };
}
