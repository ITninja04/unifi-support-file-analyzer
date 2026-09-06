/** Reboot forensics.
 *
 * Two independent traps make naive reboot analysis wrong on this platform:
 *
 * 1. Classifying a reboot needs two different log families. kern.log spans the
 *    whole retained history and marks every boot ("Booting Linux on physical
 *    CPU"), but the kernel never persists its own shutdown sequence there - by
 *    the time systemd tears down, syslog is gone and those messages survive only
 *    in ramoops. The systemd shutdown cascade ("Stopped target ...", "Reached
 *    target Reboot") lives in daemon.log/messages/syslog, which rotate far
 *    faster. So a reboot is only callable as unclean when the daemon-level logs
 *    actually cover the window before it; otherwise the honest answer is
 *    "unknown".
 *
 * 2. bootlog/ directory names are stamped at early boot before NTP sync, so they
 *    sit in a different clock domain than syslog (observed drifting by the whole
 *    UTC offset). Boot instants therefore come from kern.log markers, which share
 *    the clock with everything else we correlate against.
 */
import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { OffsetMap, fromIso, isoUtc, openLog, parseTs, rotatedSeries } from "./logutil.ts";

const BOOTLOG_RE = /^boot-(\d{14})-\w+$/;
const KERNEL_BOOT_RE = /Booting Linux on physical CPU/;

const SHUTDOWN_RE =
  /Stopped target |Reached target (?:Reboot|Power-Off|Shutdown)|systemd-shutdown|systemd\[1\]: Shutting down/;

const MINUTE_MS = 60_000;
const SHUTDOWN_WINDOW = 45 * MINUTE_MS;
const COVERAGE_TOLERANCE = 30 * MINUTE_MS;
// two kernel boot markers closer than this are the same boot logged twice
const BOOT_DEDUPE = 2 * MINUTE_MS;

const DAEMON_SOURCES: Array<[string, string]> =
  ["daemon.log", "messages", "syslog"].map((b) => ["system/var/log", b]);
const KERNEL_SOURCES: Array<[string, string]> = [["system/var/log", "kern.log"]];

/** Single pass: returns (all timestamps, shutdown ts, boot ts). */
export async function scanSources(
  root: string,
  sources: ReadonlyArray<readonly [string, string]>,
  offsets: OffsetMap | null = null,
  shutdown = false,
  boots = false,
): Promise<[number[], number[], number[]]> {
  const seen: number[] = [], shut: number[] = [], boot: number[] = [];
  for (const [reldir, base] of sources) {
    for (const f of rotatedSeries(join(root, reldir), base)) {
      try {
        for await (const line of openLog(f)) {
          const ts = parseTs(line);
          if (ts === null) continue;
          seen.push(ts);
          if (offsets !== null) offsets.observe(line, ts);
          if (shutdown && SHUTDOWN_RE.test(line)) shut.push(ts);
          if (boots && KERNEL_BOOT_RE.test(line)) boot.push(ts);
        }
      } catch {
        // unreadable or truncated rotation: keep what parsed, move on
        continue;
      }
    }
  }
  const asc = (a: number, b: number) => a - b;
  return [seen.sort(asc), shut.sort(asc), boot.sort(asc)];
}

function _dedupe(times: number[]): number[] {
  const out: number[] = [];
  for (const t of times) {
    if (!out.length || t - out[out.length - 1]! > BOOT_DEDUPE) out.push(t);
  }
  return out;
}

/** strptime("%Y%m%d%H%M%S") on a 14-digit capture: impossible dates (month 13,
 * Feb 30) are rejected with a throw rather than rolled over, exactly as
 * strptime raised ValueError, so a malformed bootlog name fails the same way.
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

/** Fallback boot instants from bootlog dir names (approximate clock). */
function _bootlogTimes(root: string, offsets: OffsetMap): number[] {
  const times: number[] = [];
  const d = join(root, "system/bootlog");
  let isDir = false;
  try {
    isDir = statSync(d).isDirectory();
  } catch {
    isDir = false;
  }
  if (isDir) {
    for (const name of readdirSync(d)) {
      const m = BOOTLOG_RE.exec(name);
      // _dtCheck: applying the learned offset can push a year-1/year-9999
      // instant past datetime.min/max, which raised OverflowError in to_utc
      if (m) times.push(_dtCheck(offsets.toUtc(_strptime14(m[1]!))));
    }
  }
  return times.sort((a, b) => a - b);
}

/** Python datetime arithmetic raises OverflowError the moment a result leaves
 * year 1..9999 (datetime.MINYEAR/MAXYEAR), where plain ms arithmetic would
 * happily keep going. A crafted bundle with a year-1 or year-9999 boot instant
 * made get_boots crash there, so the port must throw at the same sites rather
 * than emit an analysis Python never produced.
 */
const MIN_DT_MS = -62135596800000; // 0001-01-01T00:00:00 (datetime.min)
const MAX_DT_MS = 253402300799999; // 9999-12-31T23:59:59.999 (< datetime.max)

function _dtCheck(ms: number): number {
  if (ms < MIN_DT_MS || ms > MAX_DT_MS) {
    throw new Error("date value out of range");
  }
  return ms;
}

function _bisectLeft(a: number[], x: number): number {
  let lo = 0, hi = a.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (a[mid]! < x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

function _lastBefore(sortedTs: number[], t: number): number | null {
  const i = _bisectLeft(sortedTs, t);
  return i > 0 ? sortedTs[i - 1]! : null;
}

function _anyInWindow(sortedTs: number[], lo: number, hi: number): boolean {
  const i = _bisectLeft(sortedTs, lo);
  return i < sortedTs.length && sortedTs[i]! < hi;
}

export async function getBoots(
  root: string,
  offsets: OffsetMap | null = null,
): Promise<{ boots: Record<string, any>[]; stats: Record<string, any> }> {
  const ownOffsets = offsets == null;
  if (offsets == null) offsets = new OffsetMap();

  const [kernelSeen, , bootMarkers] = await scanSources(
    root, KERNEL_SOURCES, ownOffsets ? offsets : null, false, true);

  // Which log file actually carries the shutdown cascade differs by firmware
  // (here only daemon.log does, never messages), and each rotates on its own
  // schedule. Absence of a cascade is only evidence of an unclean reboot
  // inside the coverage of a source PROVEN to carry cascades - so determine
  // that empirically instead of assuming, and measure coverage there alone.
  const perSource = new Map<string, [number[], number[]]>();
  for (const src of DAEMON_SOURCES) {
    const [seen, shut] = await scanSources(
      root, [src], ownOffsets ? offsets : null, true);
    perSource.set(src[1], [seen, shut]);
  }

  const asc = (a: number, b: number) => a - b;
  const shutdowns = [...perSource.values()].flatMap(([, shut]) => shut).sort(asc);
  const cascadeSources = [...perSource.entries()]
    .filter(([, [, shut]]) => shut.length > 0)
    .map(([name]) => name);
  const cascadeSeen = [...perSource.entries()]
    .filter(([name]) => cascadeSources.includes(name))
    .flatMap(([, [seen]]) => seen)
    .sort(asc);
  const daemonSeen = [...perSource.values()].flatMap(([seen]) => seen).sort(asc);

  if (ownOffsets) offsets.finalize();

  let boots = _dedupe(bootMarkers);
  let bootSource = "kern.log";
  if (!boots.length) {
    boots = _dedupe(_bootlogTimes(root, offsets));
    bootSource = "bootlog directory names (approximate)";
  }

  const allSeen = [...kernelSeen, ...daemonSeen].sort(asc);

  const results: Record<string, any>[] = [];
  for (let i = 0; i < boots.length; i++) {
    const t = boots[i]!;
    const clean = _anyInWindow(
      shutdowns, _dtCheck(t - SHUTDOWN_WINDOW), _dtCheck(t + 2 * MINUTE_MS));
    const prevBoot = i > 0 ? boots[i - 1]! : null;

    // last thing the device said before coming back up, within this session
    let lastSeen = _lastBefore(allSeen, t);
    if (prevBoot !== null && lastSeen !== null && lastSeen < prevBoot) {
      lastSeen = null;
    }
    const gapS = lastSeen !== null ? (t - lastSeen) / 1000 : null;

    let cascadeLast = _lastBefore(cascadeSeen, t);
    if (prevBoot !== null && cascadeLast !== null && cascadeLast < prevBoot) {
      cascadeLast = null;
    }
    const cascadeCovered = cascadeLast !== null
      && t - cascadeLast <= SHUTDOWN_WINDOW + COVERAGE_TOLERANCE;

    let cause: string, confidence: string;
    if (clean) {
      cause = "clean";
      confidence = "shutdown cascade found before boot";
    } else if (cascadeCovered) {
      cause = "unclean";
      confidence = `${cascadeSources.join("/")} ran up to the reboot ` +
        "with no shutdown cascade";
    } else {
      cause = "unknown";
      confidence = "no shutdown-carrying log covers this window";
    }

    results.push({
      time: isoUtc(t),
      cause,
      confidence,
      last_log_before: lastSeen !== null ? isoUtc(lastSeen) : null,
      silent_gap_s: gapS,
      uptime_s: i + 1 < boots.length ? (boots[i + 1]! - t) / 1000 : null,
      current: i === boots.length - 1,
    });
  }

  // truthiness filter, as before: a 0.0 uptime would be dropped along with null
  const uptimes = results.filter((r) => r.uptime_s).map((r) => r.uptime_s as number);
  let stats: Record<string, any> = {};
  if (results.length) {
    const newest = boots[boots.length - 1]!;
    const last30 = results.filter(
      (r) => fromIso(r.time) > _dtCheck(newest - 30 * 86_400_000));
    stats = {
      count: results.length,
      boot_source: bootSource,
      clean_count: results.filter((r) => r.cause === "clean").length,
      unclean_count: results.filter((r) => r.cause === "unclean").length,
      unknown_count: results.filter((r) => r.cause === "unknown").length,
      reboots_last_30d: last30.length,
      unclean_last_30d: last30.filter((r) => r.cause === "unclean").length,
      unknown_last_30d: last30.filter((r) => r.cause === "unknown").length,
      first_boot: isoUtc(boots[0]!),
      last_boot: isoUtc(newest),
      cascade_sources: cascadeSources,
      classifiable_from: cascadeSeen.length ? isoUtc(cascadeSeen[0]!) : null,
      log_coverage_from: daemonSeen.length ? isoUtc(daemonSeen[0]!) : null,
    };
    if (uptimes.length) {
      stats.mean_uptime_s = uptimes.reduce((a, b) => a + b, 0) / uptimes.length;
      // upper median for even counts, as sorted(...)[len // 2] picked
      stats.median_uptime_s = [...uptimes].sort(asc)[Math.floor(uptimes.length / 2)];
      stats.min_uptime_s = Math.min(...uptimes);
      stats.max_uptime_s = Math.max(...uptimes);
    }
  }
  return { boots: results, stats };
}
