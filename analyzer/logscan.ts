/** Pattern scan across system and service logs for known failure signatures.
 *
 * Two kinds of noise dominate a naive grep of these logs and both are filtered here:
 *
 *   * Benign lines that merely contain a scary word - "al_thermal_probe: Thermal
 *     Sensor Loaded" at every boot, "watchdog did not stop!" during every orderly
 *     shutdown. Each pattern carries an explicit exclusion list.
 *
 *   * Real error lines that are simply what shutdown looks like. Every reboot
 *     produces a flurry of "Failed with result 'signal'/'timeout'" as services
 *     are torn down. Those are consequences of the reboot, not causes of it, so
 *     hits landing in the minutes before a boot are tagged `during_shutdown` and
 *     kept out of the headline counts.
 */
import { statSync } from "node:fs";
import { basename, join } from "node:path";

import { fromIso, isoUtc, openLog, parseTs, rotatedSeries } from "./logutil.ts";
import { mapFiles } from "./parallel.ts";
import { registerTask } from "./tasks.ts";

export const MAX_SAMPLES = 40;
// a hit this close before a boot is part of the reboot, not a cause of it
export const SHUTDOWN_NOISE_WINDOW = 10 * 60_000;

// Integrity tracking rides along on this pass rather than re-reading every log.
// ISO-8601 strings sort chronologically as plain text, so ordering is checked by
// string comparison and a timestamp is only really parsed when something looks
// wrong or the minute changes - parsing every line would dominate the runtime.
const TS_PREFIX_RE = /^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})/;
export const MAX_INTEGRITY_SAMPLES = 12;
// a silent stretch longer than this inside one file is worth explaining
export const GAP_THRESHOLD = 6 * 3_600_000;

/** Per-file timestamp-sequence state. Exported for the integrity tests
 * (the original tests imported logscan._Integrity the same way). */
export class Integrity {
  name: string;
  lines = 0;
  stamped = 0;
  first: string | null = null;
  last: string | null = null;
  private prev: string | null = null;
  private prevMin: string | null = null;
  private prevMinDt: number | null = null;
  backwards: Record<string, any>[] = [];
  gaps: Record<string, any>[] = [];
  // totals as well as samples: a file that goes out of order constantly
  // is exhibiting its normal character, not evidence of an edit
  backwardsTotal = 0;
  gapsTotal = 0;

  constructor(name: string) {
    this.name = name;
  }

  feed(line: string): void {
    this.lines += 1;
    const m = TS_PREFIX_RE.exec(line);
    if (!m) return;
    const s = m[1]!;
    this.stamped += 1;
    if (this.first === null) this.first = s;
    this.last = s;
    if (this.prev !== null && s < this.prev) {
      this.backwardsTotal += 1;
      if (this.backwards.length < MAX_INTEGRITY_SAMPLES) {
        this.backwards.push({ from: this.prev, to: s,
                              line: line.trim().slice(0, 200) });
      }
    }
    this.prev = s;
    const minute = s.slice(0, 16);
    if (minute !== this.prevMin) {
      const dt = parseTs(line);
      if (dt !== null) {
        if (this.prevMinDt !== null
            && dt - this.prevMinDt > GAP_THRESHOLD) {
          this.gapsTotal += 1;
        }
        if (this.prevMinDt !== null
            && dt - this.prevMinDt > GAP_THRESHOLD
            && this.gaps.length < MAX_INTEGRITY_SAMPLES) {
          this.gaps.push({
            from: isoUtc(this.prevMinDt),
            to: isoUtc(dt),
            seconds: (dt - this.prevMinDt) / 1000,
          });
        }
        this.prevMinDt = dt;
      }
      this.prevMin = minute;
    }
  }

  result(size: number): Record<string, any> {
    return { file: this.name, bytes: size, lines: this.lines,
             stamped_lines: this.stamped, first: this.first,
             last: this.last, backwards: this.backwards,
             backwards_total: this.backwardsTotal,
             gaps: this.gaps, gaps_total: this.gapsTotal };
  }
}

export const PATTERNS: [string, string, string, string | null, string][] = [
  // (key, severity, regex, exclusion regex or null, title)
  ["oom_kill", "critical",
   String.raw`Out of memory: Kill|invoked oom-killer|oom_reaper|Killed process \d+`, null,
   "Out-of-memory killer invoked"],
  ["kernel_panic", "critical",
   String.raw`Kernel panic|kernel BUG at|Internal error: Oops|Unable to handle kernel`, null,
   "Kernel panic / oops"],
  ["hung_task", "critical",
   String.raw`blocked for more than \d+ seconds|hung_task|task .* blocked`, null,
   "Hung task (kernel-level stall)"],
  ["lockup", "critical",
   String.raw`soft lockup|hard LOCKUP|rcu_sched detected stalls|rcu: INFO: rcu.*stall`, null,
   "CPU lockup / RCU stall"],
  ["fs_error", "critical",
   String.raw`EXT4-fs error|Remounting filesystem read-only|journal commit I/O error|` +
   String.raw`aborting journal`, null,
   "Filesystem error"],
  ["io_error", "critical",
   String.raw`I/O error, dev |blk_update_request: I/O error|` +
   String.raw`ata\d+.*(failed command|exception Emask)|medium error`, null,
   "Disk I/O error"],
  ["mem_alloc_fail", "major",
   String.raw`page allocation failure|allocation failed|Cannot allocate memory`, null,
   "Memory allocation failure"],
  ["segfault", "major",
   String.raw`segfault at |SIGSEGV|general protection fault`, null,
   "Process segfault"],
  ["service_fail", "major",
   String.raw`Failed with result '(?:signal|core-dump|oom-kill|timeout)'|` +
   String.raw`Main process exited.*(?:dumped core|signal)`, null,
   "Service killed or crashed"],
  ["restart_loop", "major",
   String.raw`restart counter is at ([5-9]|\d{2,})\b`, null,
   "Service restart loop"],
  ["watchdog", "major",
   String.raw`[Ww]atchdog.*(?:reset|timeout|fired|expired|triggered|BUG)|` +
   String.raw`Watchdog detected|emergency.*watchdog`,
   String.raw`watchdog did not stop|watchdog1?: watchdog did not|Set hardware watchdog|` +
   String.raw`bootup-invoker|watchdog-conf|Using hardware watchdog`,
   "Watchdog reset / timeout"],
  ["thermal", "major",
   String.raw`thermal.*(?:critical|shutdown|throttl|trip)|temperature above|overheat|` +
   String.raw`CPU temperature.*(?:high|critical)|thermal_zone.*critical`,
   String.raw`Thermal Sensor Loaded|al_thermal_probe|thermal_sys: Registered`,
   "Thermal throttling or overheat"],
  ["heap_pressure", "critical",
   String.raw`OutOfMemoryError|GC overhead limit exceeded|Java heap space|` +
   String.raw`unable to create (?:new )?native thread`, null,
   "Network application ran out of working memory"],
  ["mongo_issue", "minor",
   String.raw`MongoTimeoutException|MongoSocketException|MongoCommandException|` +
   String.raw`WiredTiger error|mongod.*(?:Fatal|aborting|unclean shutdown)`,
   // java stack-trace frames repeat the exception's package on every line
   String.raw`^\s+at |^\s+\.\.\. \d+ more`,
   "MongoDB (Network app database) issue"],
  ["controller_stall", "major",
   String.raw`could not acquire lock|before timeout|Execution failed, could not|` +
   String.raw`task .* rejected from|thread pool .* exhausted`, null,
   "Network application stalled or timed out"],
  ["nic_flap", "minor",
   String.raw`Link is Down|link down|NETDEV WATCHDOG|transmit queue \d+ timed out`, null,
   "Network interface flap"],
];

// per-pattern entity extraction, so a finding can say WHICH interface flapped
const GROUP_RES: Record<string, RegExp> = {
  nic_flap: /\b(eth\d+|br\d+|ppp\d+|wan\d*|lan\d*)\b/,
  service_fail: /\b([\w.-]+\.service)\b/,
  segfault: /^\S+ \S+ ([\w.-]+)\[\d+\]|(\w[\w.-]*)\[\d+\]: segfault/,
  restart_loop: /\b([\w.-]+\.service)\b/,
};

const LOG_SOURCES: [string, string][] = [
  ["system/var/log", "kern.log"],
  ["system/var/log", "messages"],
  ["system/var/log", "daemon.log"],
  ["system/var/log", "syslog"],
  ["system/var/log", "error"],
  ["unifi-core", "service.crash.log"],
  ["unifi-core", "system.log"],
  ["unifi/logs", "server.log"],
  ["unifi/logs", "mongod.log"],
];

/** Scan a single log file. Runs in a worker thread, so it takes and
 * returns plain data only and compiles its own patterns. */
export async function scanOne(
  task: [string, string, string, string[]],
): Promise<Record<string, any>> {
  const [pathStr, relname, family, bootIso] = task;
  const boots = bootIso.map((b) => fromIso(b));
  const compiled = PATTERNS.map(([k, sev, rx, ex, title]) =>
    [k, sev, new RegExp(rx), ex ? new RegExp(ex) : null, title] as const);

  // boots arrive sorted ascending, so once ts falls before a boot's shutdown
  // window it falls before every later boot's window too and the loop can stop
  const isShutdownNoise = (ts: number | null): boolean => {
    if (ts === null) return false;
    for (const b of boots) {
      if (b - SHUTDOWN_NOISE_WINDOW <= ts && ts <= b) return true;
      if (ts < b - SHUTDOWN_NOISE_WINDOW) break;
    }
    return false;
  };

  const local: Record<string, any> = {};
  for (const [k] of compiled) {
    // groups is keyed by text captured from log lines; a prototype-free object
    // keeps a process that happens to be called "constructor" (or any other
    // Object.prototype name) counting from 0 the way a Python dict would
    local[k] = { count: 0, shutdown_count: 0, samples: [], groups: Object.create(null),
                 hours: {}, first_time: null, last_time: null };
  }
  const integ = new Integrity(relname);
  let size: number;
  try {
    size = statSync(pathStr).size;
  } catch {
    size = 0;
  }
  try {
    for await (const line of openLog(pathStr)) {
      integ.feed(line);
      let ts: number | null = null;
      let parsed = false;
      for (const [k, , rx, ex] of compiled) {
        if (!rx.test(line)) continue;
        if (ex !== null && ex.test(line)) continue;
        if (!parsed) {
          ts = parseTs(line);
          parsed = true;
        }
        const h = local[k];
        if (isShutdownNoise(ts)) {
          h.shutdown_count += 1;
          continue;
        }
        h.count += 1;
        if (ts !== null) {
          const hour = isoUtc(ts).slice(0, 13);
          h.hours[hour] = (h.hours[hour] ?? 0) + 1;
        }
        const gre = GROUP_RES[k];
        if (gre) {
          const gm = gre.exec(line);
          if (gm) {
            // two alternates share one extraction regex; take whichever
            // capture group actually matched
            const g = gm.slice(1).find((x) => x);
            if (g) h.groups[g] = (h.groups[g] ?? 0) + 1;
          }
        }
        if (ts !== null) {
          const iso = isoUtc(ts);
          if (h.first_time === null || iso < h.first_time) h.first_time = iso;
          if (h.last_time === null || iso > h.last_time) h.last_time = iso;
        }
        if (h.samples.length < MAX_SAMPLES) {
          h.samples.push({
            time: ts !== null ? isoUtc(ts) : null,
            file: relname,
            line: line.trim().slice(0, 400),
          });
        }
      }
    }
  } catch {
    // decompression and read errors surface here; a file that cannot be read
    // drops out of the scan without killing the run
    return { relname, failed: true };
  }
  const rec = integ.result(size);
  rec.family = family;
  return { relname, failed: false, hits: local, integrity: rec };
}

export async function scanLogs(
  root: string,
  bootTimes?: number[] | null,
  workers?: number | null,
): Promise<Record<string, any>> {
  const sortedBoots = [...(bootTimes ?? [])].sort((a, b) => a - b);
  const bootIso = sortedBoots.map((b) => isoUtc(b));
  const hits: Record<string, any> = {};
  for (const [k, sev, , , title] of PATTERNS) {
    // groups accumulates line-derived keys, so it is prototype-free like its
    // per-file counterpart in scanOne (see the comment there)
    hits[k] = { key: k, severity: sev, title, count: 0,
                shutdown_count: 0, samples: [], files: {}, groups: Object.create(null),
                hours: {}, first_time: null, last_time: null };
  }

  const tasks: [string, string, string, string[]][] = [];
  for (const [reldir, base] of LOG_SOURCES) {
    for (const f of rotatedSeries(join(root, reldir), base)) {
      tasks.push([f, `${reldir}/${basename(f)}`, `${reldir}/${base}`, bootIso]);
    }
  }

  const integrity: Record<string, any>[] = [];
  for (const res of await mapFiles("logscan.scan_one", tasks, workers)) {
    if (res.failed) continue;
    integrity.push(res.integrity);
    const relname: string = res.relname;
    for (const [k, part] of Object.entries<any>(res.hits)) {
      if (!part.count && !part.shutdown_count) continue;
      const h = hits[k];
      h.count += part.count;
      h.shutdown_count += part.shutdown_count;
      if (part.count) h.files[relname] = part.count;
      for (const [g, n] of Object.entries<number>(part.groups)) {
        h.groups[g] = (h.groups[g] ?? 0) + n;
      }
      for (const [hour, n] of Object.entries<number>(part.hours)) {
        h.hours[hour] = (h.hours[hour] ?? 0) + n;
      }
      for (const key of ["first_time", "last_time"] as const) {
        const v = part[key];
        if (v === null || v === undefined) continue;
        const cur = h[key];
        if (cur === null || (key === "first_time" ? v < cur : v > cur)) {
          h[key] = v;
        }
      }
      const room = MAX_SAMPLES - h.samples.length;
      if (room > 0) h.samples.push(...part.samples.slice(0, room));
    }
  }

  const found = Object.values(hits)
    .filter((h) => h.count > 0 || h.shutdown_count > 0);
  for (const h of found) {
    h.groups = Object.fromEntries(
      Object.entries<number>(h.groups).sort((a, b) => b[1] - a[1]).slice(0, 8));
  }
  const sevRank: Record<string, number> = { critical: 0, major: 1, minor: 2 };
  found.sort((a, b) =>
    sevRank[a.severity]! - sevRank[b.severity]! || b.count - a.count);
  return { patterns: found,
           integrity,
           gap_threshold_hours: GAP_THRESHOLD / 3_600_000,
           shutdown_window_min: SHUTDOWN_NOISE_WINDOW / 60_000 };
}

registerTask("logscan.scan_one", scanOne);
