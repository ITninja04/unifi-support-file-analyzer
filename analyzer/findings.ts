/** Findings engine: turn parsed data into a ranked list of diagnostics.
 *
 * Every finding states the evidence it rests on. Where the bundle cannot support
 * a conclusion (rotated-away logs, too short a trend window), that limitation is
 * itself reported rather than papered over with a confident-sounding guess.
 */

// Null prototype so bracket lookups behave like Python dict.get for ANY key:
// on a literal-prototyped object, an unexpected severity such as "toString"
// would find an inherited member and bypass the `?? 9` fallback.
export const SEV_RANK: Record<string, number> = Object.assign(
  Object.create(null),
  { critical: 0, major: 1, minor: 2, info: 3 },
);

export const WRITABLE_MOUNTS = [
  "/", "/var/log", "/mnt/.rwfs", "/data", "/volume1", "/srv",
];

// a per-process trend needs at least this much window and fit to be called out
export const LEAK_MIN_WINDOW_DAYS = 0.75;
export const LEAK_MIN_R2 = 0.55;
export const LEAK_MIN_KB_PER_DAY = 15 * 1024;

/** f"{x:.Nf}" the way Python does it: decimal rounding of the EXACT binary
 * value, ties to even. toFixed resolves an exact half upward instead
 * (2.25 -> "2.3" where Python gives "2.2"), and hour counts divided by 3600
 * or tick percentages land on exact quarters often enough for the difference
 * to show up in finding text. Scaling by 2 until the value is an integer
 * loses nothing (it only shifts the exponent), so the BigInt division below
 * sees the true value of the double, not a decimal approximation, and the
 * result string is built straight from the integer quotient so no second
 * float conversion can re-round it.
 */
function pyFixed(x: number, ndigits: number): string {
  if (Number.isNaN(x)) return "nan";
  if (!Number.isFinite(x)) return x > 0 ? "inf" : "-inf";
  const neg = x < 0 || Object.is(x, -0);
  let v = Math.abs(x);
  let k = 0;
  while (!Number.isInteger(v)) {
    v *= 2;
    k += 1;
  }
  const scaled = BigInt(v) * 10n ** BigInt(ndigits);
  let q = scaled >> BigInt(k);
  if (k > 0) {
    const r = scaled - (q << BigInt(k));
    const half = 1n << BigInt(k - 1);
    if (r > half || (r === half && (q & 1n) === 1n)) q += 1n;
  }
  let s = q.toString();
  if (ndigits > 0) {
    if (s.length <= ndigits) s = "0".repeat(ndigits - s.length + 1) + s;
    s = s.slice(0, -ndigits) + "." + s.slice(-ndigits);
  }
  return (neg ? "-" : "") + s;
}

/** f"{n:,}" for the integer counts interpolated below (GC attempt counts). */
function pyComma(n: number): string {
  const neg = n < 0;
  const s = Math.trunc(Math.abs(n))
    .toString()
    .replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return neg ? "-" + s : s;
}

/** Python str() for a value dropped bare into an f-string: None renders as
 * "None", everything else as its usual string form. Needed because several
 * `.get(...)` lookups below can legitimately come back empty. */
function pys(x: unknown): string {
  if (x === null || x === undefined) return "None";
  return String(x);
}

/** Python str() for a value that is a FLOAT on the Python side (load
 * averages, rounded percentages, the 85.0 loop threshold). Python renders
 * integral floats with a trailing ".0" ("85.0", "9.0") where a bare JS
 * template literal would emit "85"; the JSON contract keeps Python's form. */
function pyFloatStr(x: number | null | undefined): string {
  if (x === null || x === undefined) return "None";
  if (Number.isNaN(x)) return "nan";
  if (!Number.isFinite(x)) return x > 0 ? "inf" : "-inf";
  if (Number.isInteger(x)) return (Object.is(x, -0) ? "-0" : String(x)) + ".0";
  return String(x);
}

/** Python s[:n] counts CODE POINTS; String.prototype.slice counts UTF-16
 * code units, so an astral character (an emoji in a client hostname, say)
 * ahead of the cut would shift it. Used only for free-form log/command text;
 * ISO timestamps are ASCII and keep plain .slice. */
function pyCut(s: string, n: number): string {
  if (s.length <= n) return s; // <= n code units implies <= n code points
  let i = 0;
  for (let count = 0; i < s.length && count < n; count++) {
    i += s.codePointAt(i)! > 0xffff ? 2 : 1;
  }
  return s.slice(0, i);
}

function fmtDays(seconds: number | null | undefined): string {
  // Python truthiness: 0 and None both fall back to "?"
  return seconds != null && seconds !== 0
    ? pyFixed(seconds / 86400, 1) + "d"
    : "?";
}

function hm(iso: string | null | undefined): string {
  return iso ? iso.replaceAll("T", " ").slice(0, 16) + " UTC" : "?";
}

export interface Finding {
  severity: string;
  title: string;
  detail: string;
  evidence: any[];
}

export function buildFindings(
  ov: any,
  bt: any,
  mem: any,
  ls: any,
  ramoops: string,
  cp?: any,
  gc?: any,
  pa?: any,
  tp?: any,
): { findings: Finding[]; counts: Record<string, number> } {
  const f: Finding[] = [];
  const cpu = cp || {};
  const gcv = gc || {};
  const procaudit = pa || {};
  const tamper = tp || {};

  const add = (
    severity: string,
    title: string,
    detail: string,
    evidence?: any[] | null,
  ): void => {
    f.push({ severity, title, detail, evidence: evidence || [] });
  };

  // --- log integrity ------------------------------------------------------
  for (const issue of (tamper.issues ?? []).slice(0, 8)) {
    add(
      issue.severity,
      `Log integrity, ${issue.title} (${issue.file.split("/").pop()})`,
      issue.detail + " This is a prompt to look, not proof of tampering: " +
        "a logging service that stopped, a clock correction, or a manual " +
        "cleanup produces the same evidence.",
      issue.evidence
        ? [{ time: null, file: issue.file, line: issue.evidence }]
        : null,
    );
  }

  if (tamper.files_checked && !(tamper.issues ?? []).length) {
    add(
      "info",
      `Log timeline is self-consistent across ${pys(tamper.files_checked)} files`,
      "Rotations abut cleanly with no missing spans, and no unexplained " +
        "silence or out-of-order timestamps beyond what this platform does " +
        "normally. Note that file mtimes cannot corroborate this, the " +
        "support-file generator rewrites them all at capture time, so " +
        "'modified after writing' is not answerable from timestamps.",
    );
  }

  // --- process audit ------------------------------------------------------
  for (const entry of (procaudit.flagged ?? []).slice(0, 10)) {
    const worst = Math.min(
      ...entry.flags.map((fl: any) => SEV_RANK[fl.severity] ?? 9),
    );
    const sev = ["critical", "major", "minor", "info"][worst]!;
    const reasons = entry.flags.map((fl: any) => fl.title).join("; ");
    const where = entry.exe || "no executable mapping";
    add(
      sev,
      `Suspect process '${entry.comm}', ${reasons}`,
      `Running from ${where}` +
        (entry.user ? ` as ${entry.user}` : "") +
        `. Seen in ${pys(entry.snapshots)} snapshot(s) between ` +
        `${entry.first_seen.slice(0, 16)} and ${entry.last_seen.slice(0, 16)}` +
        (entry.listening && entry.listening.length
          ? `, listening on ${entry.listening.slice(0, 3).join(", ")}`
          : "") +
        `. Command line: ${pyCut(entry.cmdline, 200) || "(none)"}`,
      entry.flags.map((fl: any) => ({
        time: null,
        file: "process audit",
        line: fl.detail,
      })),
    );
  }

  for (const s of (procaudit.orphan_sockets ?? []).slice(0, 5)) {
    add(
      "major",
      `Listening socket with no matching process: ${s.program} on ` +
        `${s.addr}:${s.port}`,
      "A program is bound to a port but never appeared in any process " +
        "snapshot. Usually it simply started after the last snapshot, but a " +
        "listener with no visible process is also what a hidden service looks " +
        "like, worth confirming against the netstat output.",
    );
  }

  if (procaudit.total_processes && !(procaudit.flagged ?? []).length) {
    add(
      "info",
      `No suspect processes among ${pys(procaudit.total_processes)} seen`,
      `Every process across ${pys(procaudit.snapshot_count ?? 0)} snapshot(s) ran ` +
        `from a read-only system path, and ${pys(procaudit.kernel_threads ?? 0)} ` +
        "kernel threads were structurally genuine. Nothing was executing from " +
        "writable storage, running a deleted binary, impersonating a kernel " +
        "worker, or loading libraries from temporary storage.",
    );
  }

  // --- CPU loops -----------------------------------------------------------
  const cores = cpu.cores;
  for (const loop of (cpu.loops ?? []).slice(0, 4)) {
    const hours = loop.sustained_intervals;
    add(
      "critical",
      `'${loop.name}' ran away with the CPU, peaked at ` +
        `${pyFixed(loop.peak_pct, 0)}% of ${pys(cpu.capacity_pct)}%`,
      `It held at least ${pyFloatStr(cpu.loop_threshold_pct)}% of a core across ` +
        `${pys(hours)} consecutive snapshot interval(s), through ` +
        `${hm(loop.sustained_until)}, against a baseline mean of ` +
        `${pyFixed(loop.mean_pct, 0)}%. On ${pys(cores)} cores, ${pyFixed(loop.peak_pct, 0)}% means ` +
        `roughly ${pyFixed(loop.peak_pct / 100, 1)} of them were fully consumed, which ` +
        "starves everything else and presents as the device hanging.",
    );
  }

  if (cpu.saturated_intervals) {
    add(
      "major",
      `Total CPU was near saturation for ${pys(cpu.saturated_intervals)} hour(s)`,
      `System-wide usage stayed above 75% of the ${pys(cpu.capacity_pct)}% ` +
        `available from ${hm(cpu.saturated_from)} to ` +
        `${hm(cpu.saturated_to)}, peaking at ` +
        `${pyFloatStr(cpu.peak_total_pct)}%.`,
    );
  }

  // --- Network application memory cleanup ---------------------------------
  if (gcv.available) {
    const worst = gcv.worst_spiral;
    if (worst && worst.duration_s >= 600) {
      const hrs = worst.duration_s / 3600;
      add(
        "critical",
        "The UniFi Network application spent " +
          `${pyFixed(hrs, 1)} hours stuck tidying up its own memory`,
        `Between ${hm(worst.from_wall)} and ${hm(worst.to_wall)} it used ` +
          `${pyFixed(worst.gc_time_fraction * 100, 0)} percent of the available time ` +
          "trying to free memory, and got almost none back: " +
          `${pyComma(worst.full_gc_count)} attempts recovering about ` +
          `${pyFixed(worst.mean_freed_mb, 1)} MB each, against a working set stuck ` +
          `near ${pyFixed(worst.peak_heap_mb, 0)} MB. ` +
          "The application had run out of room to work in. Once that happens it " +
          "keeps retrying, each attempt uses every processor core, and the whole " +
          "gateway becomes unresponsive. It does not recover on its own: the " +
          "application has to be restarted, or given a larger memory allowance.",
      );
    }
    const fh = gcv.final_hour;
    if (fh && fh.gc_time_fraction >= 0.5) {
      add(
        "critical",
        "It was still stuck when the device restarted " +
          `(${pyFixed(fh.gc_time_fraction * 100, 0)} percent of the final hour spent ` +
          "trying to free memory)",
        `${pyComma(fh.full_gc_count)} attempts in that last hour, each recovering ` +
          `about ${pyFixed(fh.mean_freed_mb, 1)} MB against a ` +
          `${pyFixed(fh.mean_heap_mb, 0)} MB working set. The log ends at ` +
          `${hm(gcv.run_end_wall)}, just before the restart, so the restart ` +
          "interrupted the problem rather than following its resolution.",
      );
    }

    const runs = gcv.runs ?? [];
    const healthy = runs.filter(
      (r: any) =>
        !(((r.worst_spiral ?? {}).duration_s ?? 0) >= 600) &&
        (r.span_s ?? 0) >= 12 * 3600,
    );
    const spiralled = gcv.spiralled_run_count ?? 0;
    if (runs.length > 1 && healthy.length && spiralled) {
      // max(..., key=span_s): ties keep the FIRST candidate, like Python
      const h = healthy.reduce((a: any, b: any) => (b.span_s > a.span_s ? b : a));
      add(
        "major",
        "An earlier run of the same application was healthy, so this is a " +
          "change in behaviour rather than a permanent limitation",
        `The run starting ${(h.start_wall || "?").slice(0, 10)} lasted ` +
          `${pyFixed(h.span_s / 3600, 0)} hours and needed only ` +
          `${pyComma(h.full_gc_count)} full cleanup attempts, using ` +
          `${pyFixed((h.gc_time_fraction || 0) * 100, 1)} percent of its time on ` +
          `them, against a similar ${pyFixed(h.peak_heap_mb, 0)} MB working set` +
          (h.heap_ceiling_mb
            ? ` and a ${pyFixed(h.heap_ceiling_mb, 0)} MB limit`
            : "") +
          ". It used a different memory-management strategy " +
          `(${h.collectors.join(", ")}) from the run that failed ` +
          `(${(gcv.collectors ?? []).join(", ")}). Comparing the two runs on ` +
          "the Processor tab is the quickest way to see what changed: the " +
          "strategy, the memory limit, or simply how much data the controller " +
          "is now holding.",
      );
    }
    if (runs.length > 1) {
      add(
        "info",
        `${runs.length} separate runs of the Network application are on record, ` +
          `${pys(spiralled)} of which ran out of memory`,
        `They cover ${(gcv.history_from || "?").slice(0, 10)} to ` +
          `${(gcv.history_to || "?").slice(0, 10)}, but as separate windows rather ` +
          "than a continuous record. The periods in between were overwritten as " +
          "the logs rotated, so other restarts may have had the same problem " +
          "without leaving evidence.",
      );
    }

    if (
      (gcv.gc_time_fraction ?? 0) >= 0.25 &&
      !(worst && worst.duration_s >= 600)
    ) {
      add(
        "major",
        "The Network application spent " +
          `${pyFixed(gcv.gc_time_fraction * 100, 0)} percent of its life freeing memory`,
        `${pyComma(gcv.full_gc_count)} full attempts across the run. Sustained ` +
          "effort at this level means its memory allowance is too small for the " +
          "amount of data it is being asked to hold.",
      );
    }
  }

  // --- reboot pattern -----------------------------------------------------
  const stats = bt.stats || {};
  if (Object.keys(stats).length) {
    const total30 = stats.reboots_last_30d ?? 0;
    const unclean30 = stats.unclean_last_30d ?? 0;
    const unknown30 = stats.unknown_last_30d ?? 0;
    const median = stats.median_uptime_s;

    if (total30 >= 4) {
      add(
        "major",
        `${total30} reboots in the last 30 days`,
        `Median uptime across all ${pys(stats.count)} recorded boots is ` +
          `${fmtDays(median)}. A gateway rebooting this often has a persistent ` +
          "underlying fault rather than one-off glitches.",
      );
    } else if (total30 >= 2) {
      add(
        "minor",
        `${total30} reboots in the last 30 days`,
        `Median uptime is ${fmtDays(median)}.`,
      );
    }

    if (unclean30) {
      add(
        "critical",
        `${unclean30} unclean reboot(s) in the last 30 days`,
        "Logging ran right up to the reboot with no systemd shutdown cascade, " +
          "consistent with a hard hang, watchdog reset, or power loss.",
      );
    }

    const cleanRecent = stats.clean_count ?? 0;
    if (cleanRecent && !unclean30 && total30 >= 3) {
      add(
        "major",
        "Recent reboots were all software-ordered, not crashes",
        "Every classifiable reboot shows a complete systemd shutdown cascade, so " +
          "the device chose to reboot rather than locking up. That points at a " +
          "scheduled reboot, a firmware/app update, or a supervisor restarting the " +
          "system, not a kernel hang. Check the Reboots tab timing and any " +
          "auto-update or scheduled-reboot setting in the UniFi console.",
      );
    }

    if (unknown30) {
      add(
        "info",
        `${unknown30} recent reboot(s) could not be classified`,
        "The logs that carry the shutdown cascade had already rotated away for " +
          "these. Capturing a support file sooner after an incident preserves them.",
      );
    }

    const clsFrom = stats.classifiable_from;
    if (clsFrom) {
      add(
        "info",
        "Reboot causes are only determinable after " + `${clsFrom.slice(0, 10)}`,
        `Only ${(stats.cascade_sources ?? []).join("/")} carries the systemd ` +
          "shutdown cascade on this firmware, and it rotates faster than the kernel " +
          `log. Boots before ${clsFrom.slice(0, 10)} are reported as unknown rather than ` +
          "guessed at.",
      );
    }
  }

  // --- ramoops ------------------------------------------------------------
  if (ramoops) {
    const lowered = ramoops.toLowerCase();
    let crashed = false;
    for (const [marker, label] of [
      ["kernel panic", "kernel panic"],
      ["internal error: oops", "kernel oops"],
      ["bug: ", "kernel BUG"],
    ] as Array<[string, string]>) {
      if (lowered.includes(marker)) {
        add(
          "critical",
          `Ramoops captured a ${label}`,
          "The pre-reboot kernel console preserved a crash trace. See the " +
            "Ramoops tab for the backtrace.",
        );
        crashed = true;
        break;
      }
    }
    if (!crashed) {
      if (
        lowered.includes("restarting system") ||
        lowered.includes("systemd-shutdown")
      ) {
        add(
          "info",
          "Ramoops shows an ordered reboot, no kernel crash",
          "The last preserved pre-reboot console ends in a normal systemd " +
            "shutdown, so that reboot was commanded rather than a panic.",
        );
      }
    }
  }

  // --- log signatures -----------------------------------------------------
  for (const p of ls.patterns ?? []) {
    if (!p.count) {
      // every occurrence was part of a shutdown sequence
      if (
        p.shutdown_count &&
        (p.severity === "critical" || p.severity === "major")
      ) {
        add(
          "info",
          `${p.title}, only during shutdown ` +
            `(${pys(p.shutdown_count)} occurrence(s))`,
          "These all landed in the minutes before a reboot, which is what an " +
            "orderly teardown looks like. Reported for completeness; not " +
            "evidence of a fault.",
        );
      }
      continue;
    }
    const sample = p.samples && p.samples.length ? p.samples[0].line : "";
    const extra = p.shutdown_count
      ? ` A further ${pys(p.shutdown_count)} were during shutdown and are excluded.`
      : "";
    const groups = p.groups ?? {};
    const groupEntries = Object.entries(groups);
    const who = groupEntries.length
      ? " Concentrated on: " +
        groupEntries.slice(0, 4).map(([k, v]) => `${k} (${v})`).join(", ") +
        "."
      : "";
    let span = "";
    if (p.first_time && p.last_time) {
      span = ` Spanning ${p.first_time.slice(0, 10)} to ${p.last_time.slice(0, 10)}.`;
    }
    add(
      p.severity,
      `${p.title}, ${pys(p.count)} occurrence(s)`,
      `${who}${span}${extra} First sample: ${pyCut(sample, 180)}`,
      p.samples.slice(0, 5),
    );
  }

  // --- memory trends ------------------------------------------------------
  const window = mem.window_days ?? 0;
  const total = mem.mem_total_kb || 0;
  const slope = mem.avail_slope_kb_per_day ?? 0;
  const r2 = mem.avail_r2 ?? 0;

  if (window && window < 1.5) {
    add(
      "info",
      `Memory trend window is only ${pyFixed(window, 1)} days`,
      `${pys(mem.snapshot_count ?? 0)} hourly snapshots are retained, so slopes ` +
        "below are short-baseline estimates. Treat them as a direction to investigate, " +
        "not a firm leak rate.",
    );
  }

  if (total && slope < 0 && r2 >= 0.4 && window >= LEAK_MIN_WINDOW_DAYS) {
    const avail = mem.mem_available_kb ?? [];
    const pctPerDay = (-slope / total) * 100;
    const daysLeft =
      avail.length && slope < 0 ? avail[avail.length - 1] / -slope : null;
    const sev = pctPerDay > 1 ? "major" : "minor";
    add(
      sev,
      `Available memory trending down ~${pyFixed(-slope / 1024, 0)} MB/day ` +
        `(${pyFixed(pctPerDay, 1)}%/day)`,
      (daysLeft // Python truthiness again: a 0-day estimate drops the sentence
        ? `Extrapolating naively, headroom would exhaust in ~${pyFixed(daysLeft, 0)} days` +
          `, close to the observed ${fmtDays(stats.median_uptime_s)} median ` +
          "uptime. "
        : "") +
        `Fit quality r²=${pyFixed(r2, 2)} over ${pyFixed(window, 1)} days.`,
    );
  }

  for (const proc of mem.processes ?? []) {
    const s = proc.slope_kb_per_day;
    const pr2 = proc.r2 ?? 0;
    if (s >= LEAK_MIN_KB_PER_DAY && pr2 >= LEAK_MIN_R2 && window >= LEAK_MIN_WINDOW_DAYS) {
      const growth = proc.last_kb - proc.first_kb;
      add(
        "major",
        `'${proc.name}' memory in use growing ~${pyFixed(s / 1024, 0)} MB/day`,
        `Grew ${pyFixed(growth / 1024, 0)} MB across the ${pyFixed(window, 1)}-day window to a peak ` +
          `of ${pyFixed(proc.peak_kb / 1024, 0)} MB (r²=${pyFixed(pr2, 2)}). Sustained growth on a ` +
          "4 GB device is a leading cause of periodic hangs and forced reboots.",
      );
    }
  }

  const swap = mem.swap_used_kb ?? [];
  if (swap.length && Math.max(...swap) > 512 * 1024) {
    add(
      "minor",
      `Swap usage peaked at ${pyFixed(Math.max(...swap) / 1024 / 1024, 1)} GB`,
      "Sustained swapping on this platform degrades responsiveness badly and often " +
        "presents as a hang.",
    );
  }

  // --- storage ------------------------------------------------------------
  for (const row of ov.storage ?? []) {
    if (WRITABLE_MOUNTS.includes(row.mount) && row.use_pct >= 90) {
      const sev = row.use_pct >= 97 ? "critical" : "major";
      add(
        sev,
        `${row.mount} is ${row.use_pct}% full`,
        `${row.fs}: ${row.used} of ${row.size} used. A full writable ` +
          "filesystem can wedge logging, the database, and services.",
      );
    }
  }

  const smart = ov.smart ?? {};
  if (smart.health && smart.health !== "PASSED") {
    add(
      "critical",
      `SMART health: ${smart.health}`,
      `Disk ${pys(smart.model ?? "?")} reports failure.`,
    );
  }
  for (const attr of smart.attrs ?? []) {
    const raw = attr.raw;
    if (
      ["Reallocated_Sector_Ct", "Current_Pending_Sector",
        "Offline_Uncorrectable", "Reported_Uncorrect"].includes(attr.name) &&
      /^\d+$/.test(raw) && parseInt(raw, 10) > 0
    ) {
      add(
        "major",
        `SMART ${attr.name} = ${raw}`,
        `Disk ${pys(smart.model ?? "?")} has media defects. Failing storage under ` +
          "the UniFi database is a classic UDM Pro hang cause.",
      );
    }
    if (attr.name === "Wear_Leveling_Count" && attr.value <= 10) {
      add(
        "major",
        `SSD wear level critical (normalized ${pys(attr.value)})`,
        "The SSD is near the end of its rated write endurance.",
      );
    }
  }

  // --- capture-time snapshot ---------------------------------------------
  const snap = ov.snapshot || {};
  const uptime = snap.uptime ?? "";
  const freshBoot = uptime.includes("min");
  // Python names this local `mem`, which here would shadow the `mem` parameter
  const memNow = ov.memory ?? {};
  if (memNow.total_kb) {
    const pct = ((memNow.available_kb ?? 0) / memNow.total_kb) * 100;
    if (pct < 10) {
      add(
        "major",
        `Only ${pyFixed(pct, 0)}% memory available at capture time`,
        "The device was under memory pressure when this file was generated.",
      );
    }
  }
  const load = snap.load;
  if (load && load.length && load[0] > 8 && !freshBoot) {
    add(
      "minor",
      `High load average at capture: ${pyFloatStr(load[0])}`,
      "Sustained load well above core count.",
    );
  }
  if (freshBoot) {
    add(
      "info",
      `Captured ${uptime} after a reboot`,
      "Live counters here reflect startup activity, so the trend tabs are more " +
        "informative than the capture-time snapshot.",
    );
  }

  f.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  // null prototype: Python emits a counts key for ANY severity string, and on
  // a plain object `counts["__proto__"] = 1` would silently hit the setter
  // instead of creating the key.
  const counts: Record<string, number> = Object.create(null);
  for (const x of f) {
    counts[x.severity] = (counts[x.severity] ?? 0) + 1;
  }
  return { findings: f, counts };
}
