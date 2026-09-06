/** Log integrity: evidence that a log was altered after it was written.
 *
 * What is NOT available matters as much as what is. File mtimes are useless
 * here: the support-file generator copies the logs at capture time, so in a
 * real bundle 1,696 of 1,764 files carry an mtime inside the same four-minute
 * window and the handful that don't are tiny postgres logs. Any "modified
 * after creation" check built on mtime would be measuring the bundle's own
 * creation, not tampering.
 *
 * So everything here is content-based, and calibrated against a known-good
 * bundle so that the ordinary weirdness of these logs does not read as
 * tampering:
 *
 *   * Timestamps run backwards routinely during shutdown, when syslog-ng
 *     flushes buffered messages from several sources at once, and in threaded
 *     Java logs where two threads write within the same second. Only sizeable
 *     backwards jumps away from a reboot mean anything.
 *
 *   * Sparse logs are silent for a day at a time as a matter of course -
 *     kern.log averages ~119 lines/day - so a gap is only informative in a
 *     log that is normally dense, and then only if no reboot explains it.
 *
 *   * Rotations, by contrast, abut almost exactly: each file starts within a
 *     minute of where its predecessor stopped. That makes a real
 *     discontinuity across a rotation boundary the strongest single signal
 *     available.
 *
 * None of these prove tampering on their own; they mark places where the
 * record is not self-consistent and a human should look.
 *
 * Timestamps in this module are NAIVE wall-clock values: an incoming string
 * has any UTC offset stripped rather than applied, exactly as the original's
 * _naive() (d.replace(tzinfo=None)) did before every comparison. They are
 * held as "milliseconds as if the wall clock were UTC", so the timedelta
 * arithmetic becomes plain number arithmetic without ever shifting the clock.
 */

// Below this, a backwards step is thread interleaving or a buffer flush.
export const BACKWARDS_MIN_SECONDS = 60;
// More reordering than this in one file is that log's normal behaviour.
export const ROUTINE_REORDER_COUNT = 2;
// More long gaps than this means the log is simply bursty, not missing content.
export const ROUTINE_GAP_COUNT = 2;
// Reboots legitimately reorder and re-stamp log lines around them.
export const BOOT_WINDOW = 20 * 60_000; // ms; timedelta(minutes=20) originally
// A log must be at least this busy for silence to be meaningful.
export const DENSE_LINES_PER_DAY = 500;
// Rotations abut within a minute normally; this much daylight is a real break.
export const ROTATION_GAP_SECONDS = 3600;
export const ROTATION_OVERLAP_SECONDS = 300;
// A rotation far smaller than its siblings looks truncated.
export const SIZE_OUTLIER_FRACTION = 0.2;

export const ROT_NUM_RE = /\.(\d+)(?:\.(?:gz|zst|bz2|xz))?$/;

// The dashed-date head fromisoformat expects for every string this pipeline
// writes. Date shapes CPython 3.11 also accepts (basic "20260705", ISO-week
// "2026-W28-1") fall through to the strptime fallback and parse to null -
// the pipeline never emits them. The TIME part, by contrast, is not
// modelled by a regex at all: parseIsoTime below is a direct port of
// CPython 3.11's parse_isoformat_time/parse_hh_mm_ss_ff, quirks included,
// because a regex cannot soundly reproduce that parser (it tolerates one
// stray character between the time and the offset, reads a fourth
// ':'-separated field as fractional seconds, ignores trailing junk after a
// 6+-digit fraction when an offset follows, and accepts colon-less basic
// times), and a model that accepts strings CPython rejects would invent
// values here that the original never produced.
const ISO_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})/;

/** Exactly CPython's parse_digits: n digits starting at p, or null. */
function parseDigits(s: string, p: number, n: number): [number, number] | null {
  let v = 0;
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(p) - 48; // NaN past the end, which fails the test
    if (!(c >= 0 && c <= 9)) return null;
    v = v * 10 + c;
    p += 1;
  }
  return [p, v];
}

interface HMSF { h: number; mi: number; sec: number; us: number }

/** Port of CPython 3.11 parse_hh_mm_ss_ff over s[tstr:tstrEnd]. Returns the
 * C return value: 0 = parsed to the true end of the string, 1 = parsed but
 * the last consumed character was not the string terminator (the caller
 * decides whether that is legal), negative = malformed. Faithfully keeps the
 * quirks: after each 2-digit component ONE character is consumed as the
 * would-be separator and never validated if that lands exactly on tstrEnd
 * (so "23:09:060+05:30" swallows the stray "0"); a first separator that is
 * not ":" switches to colon-less basic mode ("2300", "230956"); a fourth
 * ":" after the seconds introduces the fraction just like "." or ","
 * ("12:00:00:123456" is 12:00:00.123456); only the first six fraction
 * digits are read and further digits are skipped, after which any leftover
 * junk merely yields rv=1.
 */
function parseHhMmSsFf(
  s: string, tstr: number, tstrEnd: number, out: HMSF,
): number {
  let p = tstr;
  const vals = [0, 0, 0];
  let hasSeparator = true;
  for (let i = 0; i < 3; i++) {
    const d = parseDigits(s, p, 2);
    if (d === null) return -3;
    p = d[0];
    vals[i] = d[1];
    const c = p < s.length ? s[p]! : "\0"; // C reads the NUL terminator
    p += 1;
    if (i === 0) hasSeparator = c === ":";
    if (p >= tstrEnd) {
      out.h = vals[0]!; out.mi = vals[1]!; out.sec = vals[2]!;
      return c !== "\0" ? 1 : 0;
    } else if (hasSeparator && c === ":") {
      continue; // on i == 2 this exits the loop into the fraction parse
    } else if (c === "." || c === ",") {
      break;
    } else if (!hasSeparator) {
      p -= 1; // basic mode: the character was a component digit, unread it
    } else {
      return -4; // malformed time separator
    }
  }
  out.h = vals[0]!; out.mi = vals[1]!; out.sec = vals[2]!;
  // Parse fractional components (reached via [.,] or a trailing ":").
  const lenRemains = tstrEnd - p;
  const toParse = lenRemains >= 6 ? 6 : lenRemains;
  const d = parseDigits(s, p, toParse);
  if (d === null) return -3;
  p = d[0];
  let us = d[1];
  if (toParse < 6) us *= [100000, 10000, 1000, 100, 10][toParse - 1]!;
  out.us = us;
  while (p < s.length && s.charCodeAt(p) >= 48 && s.charCodeAt(p) <= 57) {
    p += 1; // skip truncated fraction digits
  }
  return p < s.length ? 1 : 0; // C: *p != '\0'
}

/** Port of CPython 3.11 parse_isoformat_time for the substring after the
 * date separator: the offset begins at the FIRST 'Z'/'+'/'-' anywhere in it.
 * The offset is parsed only to be VALIDATED and then discarded (see the
 * module comment) - CPython rejects |offset| >= 24h and anything after a
 * lone 'Z', and both rejections must fall through to the strptime fallback
 * exactly as a ValueError did in the original.
 */
function parseIsoTime(s: string, start: number): HMSF | null {
  const pEnd = s.length;
  let tzpos = start;
  while (tzpos < pEnd && s[tzpos] !== "Z" && s[tzpos] !== "+" &&
         s[tzpos] !== "-") {
    tzpos += 1;
  }
  const out: HMSF = { h: 0, mi: 0, sec: 0, us: 0 };
  const rv = parseHhMmSsFf(s, start, tzpos, out);
  if (rv < 0) return null;
  if (tzpos === pEnd) {
    // No timezone, so anything left at the end of the string is an error.
    return rv === 1 ? null : out;
  }
  if (s[tzpos] === "Z") {
    return tzpos + 1 !== pEnd ? null : out;
  }
  const tz: HMSF = { h: 0, mi: 0, sec: 0, us: 0 };
  if (parseHhMmSsFf(s, tzpos + 1, pEnd, tz) !== 0) return null;
  // new_timezone: strictly between -24h and +24h, or ValueError.
  const offUs = (tz.h * 3600 + tz.mi * 60 + tz.sec) * 1_000_000 + tz.us;
  if (offUs >= 86_400_000_000) return null;
  return out;
}

// The strptime fallback: the original retried on s.replace(" ", "T")[:19]
// with "%Y-%m-%dT%H:%M:%S", i.e. truncate to seconds and tolerate a space
// separator (and, incidentally, any garbage past the 19th character).
// strptime's %m/%d/%H/%M/%S each accept one or two digits, and strptime
// compiles its format with re.IGNORECASE, so the literal "T" also matches a
// lowercase "t" separator - hence the /i flag.
const FALLBACK_RE =
  /^(\d{4})-(\d{1,2})-(\d{1,2})T(\d{1,2}):(\d{1,2}):(\d{1,2})$/i;

function daysInMonth(y: number, m: number): number {
  if (m === 2) return y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28;
  return [31, 0, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1]!;
}

/** Assemble naive wall-clock milliseconds from components, or null where the
 * datetime constructor would have raised (month 13, February 30, hour 24 -
 * both parse paths funnelled into ValueError -> None).
 */
function fromParts(
  y: number, mo: number, d: number, h: number, mi: number, s: number,
  us: number,
): number | null {
  if (y < 1 || mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) ||
      h > 23 || mi > 59 || s > 59) return null;
  let ms = Date.UTC(y, mo - 1, d, h, mi, s);
  if (y < 100) {
    // Date.UTC maps years 0-99 onto 1900-1999; put the real year back.
    const t = new Date(ms);
    t.setUTCFullYear(y);
    ms = t.getTime();
  }
  // Fractional seconds arrive as integer microseconds, already truncated.
  return ms + us / 1000;
}

/** _dt: fromisoformat with a strptime fallback, minus the timezone. The
 * original parsed to a datetime whose offset _naive() then threw away, so the
 * comparisons below are wall-clock, not instant-based; parsing straight to a
 * timezone-ignored epoch reproduces that (new Date(s) would APPLY the offset
 * and shift every delta). Returns naive milliseconds, or null for anything
 * empty or unparseable.
 */
function _dt(s: string | null | undefined): number | null {
  if (!s) return null;
  const m = ISO_DATE_RE.exec(s);
  if (m) {
    // Character 10 is the separator (ANY single character, exactly as
    // CPython skips it); the time parser owns everything after it.
    const t = s.length === 10
      ? { h: 0, mi: 0, sec: 0, us: 0 }
      : s.length > 10 ? parseIsoTime(s, 11) : null;
    if (t !== null) {
      const v = fromParts(+m[1]!, +m[2]!, +m[3]!, t.h, t.mi, t.sec, t.us);
      if (v !== null) return v;
    }
  }
  const f = FALLBACK_RE.exec(s.replace(/ /g, "T").slice(0, 19));
  if (f) {
    return fromParts(+f[1]!, +f[2]!, +f[3]!, +f[4]!, +f[5]!, +f[6]!, 0);
  }
  return null;
}

/** _naive: the original stripped tzinfo here; _dt above already discards the
 * offset while parsing, so this is the identity - kept so the call sites
 * read like the original. */
function _naive(d: number | null): number | null {
  return d;
}

function _nearBoot(when: number | null, boots: number[]): boolean {
  if (when === null) return false;
  const w = _naive(when)!;
  return boots.some(
    (b) => Math.abs((w - _naive(b)!) / 1000) <= BOOT_WINDOW / 1000);
}

function _rotationIndex(filename: string, base: string): number {
  void base; // unused in the original too; kept for signature parity
  const m = ROT_NUM_RE.exec(filename);
  if (m) return parseInt(m[1]!, 10);
  if (/-\d{8,}/.test(filename)) return 999; // dated archive: oldest
  return 0; // the live file
}

/** basename-ish: everything after the last "/", the whole string if none -
 * r["file"].rsplit("/", 1)[-1] in the original. */
function tail(p: string): string {
  return p.slice(p.lastIndexOf("/") + 1);
}

/** statistics.median: an even-length list gets the MEAN of the two middle
 * values (a float in Python), not either one of them. */
function median(values: number[]): number {
  const s = [...values].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 === 1 ? s[mid]! : (s[mid - 1]! + s[mid]!) / 2;
}

/** f"{x:.Nf}" the way Python renders it: decimal rounding of the EXACT
 * binary value, ties to even. toFixed resolves an exact half upward instead
 * (2.5 -> "3" where Python gives "2"), and the divisions below - gap seconds
 * over 3600, byte ratios - land on exact halves often enough for the
 * difference to show in issue text. Scaling by 2 until the value is an
 * integer loses nothing (it only shifts the exponent), so the BigInt
 * arithmetic sees the true value of the double, not a decimal approximation.
 * Non-finite values render as Python does ("inf", not "Infinity") - the
 * density of a sub-15-minute log really is float("inf") here.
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

/** f"{n:,}" for the integer byte counts interpolated below. */
function pyComma(n: number): string {
  const neg = n < 0;
  const s = Math.trunc(Math.abs(n))
    .toString()
    .replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return neg ? "-" + s : s;
}

/** f"{x:,.0f}": half-even round to a whole number, then thousands-group. */
function pyCommaFixed0(x: number): string {
  const s = pyFixed(x, 0);
  return s.startsWith("-")
    ? "-" + s.slice(1).replace(/\B(?=(\d{3})+(?!\d))/g, ",")
    : s.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

// `coverage` is accepted for signature parity with the pipeline; it is not
// consulted, exactly as in the original.
export function analyzeIntegrity(
  logscanResult: Record<string, any>,
  bootTimes?: number[] | null,
  coverage?: unknown,
): Record<string, any> {
  void coverage;
  const boots = [...(bootTimes || [])].sort((a, b) => a - b);
  const files: Record<string, any>[] = logscanResult["integrity"] || [];
  const issues: Record<string, any>[] = [];
  let checked = 0;

  const byFamily = new Map<string, Record<string, any>[]>();
  for (const rec of files) {
    if (!rec["stamped_lines"]) continue;
    checked += 1;
    const fam = "family" in rec ? rec["family"] : rec["file"];
    let group = byFamily.get(fam);
    if (group === undefined) byFamily.set(fam, (group = []));
    group.push(rec);
  }

  // ---- within-file anomalies ------------------------------------------
  for (const rec of files) {
    if (!rec["stamped_lines"]) continue;
    const first = _dt(rec["first"]);
    const last = _dt(rec["last"]);
    const spanDays = first !== null && last !== null
      ? (_naive(last)! - _naive(first)!) / 1000 / 86400
      : 0;
    const density = spanDays > 0.01 ? rec["lines"] / spanDays : Infinity;

    // A log that reorders constantly is showing its own character. On this
    // platform `messages` does so at every service teardown - syslog-ng
    // flushes a daemon's buffered lines as it exits - which happens far
    // more often than reboots and is entirely benign. Only an *isolated*
    // jump in an otherwise ordered file says anything.
    const routineReordering =
      (rec["backwards_total"] ?? 0) > ROUTINE_REORDER_COUNT;
    for (const b of (routineReordering ? [] : rec["backwards"] ?? [])) {
      const a = _dt(b["from"]);
      const z = _dt(b["to"]);
      if (a === null || z === null) continue;
      const delta = (_naive(a)! - _naive(z)!) / 1000;
      if (delta < BACKWARDS_MIN_SECONDS || _nearBoot(a, boots)) continue;
      issues.push({
        severity: "major",
        file: rec["file"],
        kind: "out-of-order timestamps",
        title: `Timestamps jump ${Math.trunc(delta)}s backwards, away from any reboot`,
        detail: `The line stamped ${b["to"]} follows one stamped ${b["from"]}. ` +
          "Log lines are appended in order, and the usual innocent " +
          "causes, a shutdown flush or two threads writing in the " +
          "same second, do not apply here: this is a " +
          `${Math.trunc(delta)}-second step with no reboot within ` +
          `${Math.trunc(BOOT_WINDOW / 1000 / 60)} minutes.`,
        evidence: b["line"],
      });
    }

    // Same logic for silence: a log with many long gaps is bursty by
    // nature (error.3 has twelve, spread across three months), so only a
    // rare gap in an otherwise continuous log is informative.
    const bursty = (rec["gaps_total"] ?? 0) > ROUTINE_GAP_COUNT;
    if (density >= DENSE_LINES_PER_DAY && !bursty) {
      for (const g of rec["gaps"] ?? []) {
        const gs = _dt(g["from"]);
        const ge = _dt(g["to"]);
        // Unlike the backwards-jump loop, unparsable gap timestamps are NOT
        // guarded here: the original's chained comparison evaluated
        // `_naive(gs) <= _naive(b)` first and `... <= _naive(ge)` only when
        // that held, and None in either spot raised TypeError once any boot
        // was present. Replicated as-is (known defect, fixed separately).
        if (boots.some((b) => {
          const gsN = _naive(gs);
          const geN = _naive(ge);
          const bN = _naive(b)!;
          if (gsN === null) {
            throw new TypeError("'<=' not supported between instances of " +
              "'NoneType' and 'datetime.datetime'");
          }
          if (!(gsN <= bN)) return false;
          if (geN === null) {
            throw new TypeError("'<=' not supported between instances of " +
              "'datetime.datetime' and 'NoneType'");
          }
          return bN <= geN;
        })) {
          continue; // the device was rebooting or off
        }
        issues.push({
          severity: "major",
          file: rec["file"],
          kind: "unexplained silence",
          title: `${pyFixed(g["seconds"] / 3600, 1)}h silent in a log averaging ` +
            `${pyFixed(density, 0)} lines/day`,
          detail: `Nothing written between ${g["from"].slice(0, 19)} and ` +
            `${g["to"].slice(0, 19)}, and no reboot falls inside that window. ` +
            "A busy log going quiet is what deleting a block of " +
            "entries looks like, though a stopped logging service " +
            "produces the same shape.",
          evidence: null,
        });
      }
    }
  }

  // ---- rotation continuity --------------------------------------------
  for (const [family, recs] of byFamily) {
    const base = tail(family);
    const ordered = [...recs].sort((r1, r2) =>
      _rotationIndex(tail(r2["file"]), base) -
      _rotationIndex(tail(r1["file"]), base)); // oldest first
    for (let i = 0; i + 1 < ordered.length; i++) {
      const older = ordered[i]!;
      const newer = ordered[i + 1]!;
      const end = _dt(older["last"]);
      const start = _dt(newer["first"]);
      if (end === null || start === null) continue;
      const delta = (_naive(start)! - _naive(end)!) / 1000;
      if (delta > ROTATION_GAP_SECONDS) {
        if (boots.some(
            (b) => _naive(end)! <= _naive(b)! && _naive(b)! <= _naive(start)!)) {
          continue;
        }
        issues.push({
          severity: "major",
          file: newer["file"],
          kind: "rotation discontinuity",
          title: `${pyFixed(delta / 3600, 1)}h missing across a rotation boundary`,
          detail: `${older["file"]} ends at ${older["last"]} but ` +
            `${newer["file"]} does not start until ${newer["first"]}. ` +
            "Rotations normally abut within a minute, so this is a " +
            "hole in an otherwise continuous record with no reboot " +
            "to explain it.",
          evidence: null,
        });
      } else if (delta < -ROTATION_OVERLAP_SECONDS) {
        issues.push({
          severity: "minor",
          file: newer["file"],
          kind: "rotation overlap",
          title: `Rotations overlap by ${pyFixed(Math.abs(delta) / 60, 0)} minutes`,
          detail: `${newer["file"]} begins at ${newer["first"]}, before ` +
            `${older["file"]} ends at ${older["last"]}. Duplicated or ` +
            "re-inserted content produces this.",
          evidence: null,
        });
      }
    }

    // numbering holes: .1 and .3 present, .2 gone
    const nums = recs
      .map((r) => _rotationIndex(tail(r["file"]), base))
      .sort((a, b) => a - b)
      .filter((n) => 0 < n && n < 999);
    if (nums.length) {
      const missing: number[] = [];
      for (let n = 1; n < Math.max(...nums); n++) {
        if (!nums.includes(n)) missing.push(n);
      }
      if (missing.length) {
        issues.push({
          severity: "minor",
          file: family,
          kind: "missing rotation",
          title: `Rotation number(s) ${missing.join(", ")} absent`,
          detail: `${base}.${missing[0]} is missing while higher-numbered ` +
            "rotations are present. Retention policy usually removes " +
            "the oldest first, so a hole in the middle is unusual.",
          evidence: null,
        });
      }
    }

    // a rotation far smaller than its siblings (the live file is exempt -
    // it is partial by definition)
    const sizes = recs
      .filter((r) => {
        const idx = _rotationIndex(tail(r["file"]), base);
        return idx !== 0 && idx !== 999 && r["bytes"];
      })
      .map((r) => r["bytes"] as number);
    if (sizes.length >= 3) {
      const med = median(sizes);
      for (const r of recs) {
        const idx = _rotationIndex(tail(r["file"]), base);
        if (idx === 0 || idx === 999 || !r["bytes"]) continue;
        if (med && r["bytes"] < med * SIZE_OUTLIER_FRACTION) {
          issues.push({
            severity: "minor",
            file: r["file"],
            kind: "size outlier",
            title: `Rotation is ${pyFixed((r["bytes"] / med) * 100, 0)}% the size ` +
              "of its siblings",
            detail: `${pyComma(r["bytes"])} bytes against a median of ` +
              `${pyCommaFixed0(med)} for this log's other rotations. ` +
              "Rotation is size-triggered, so siblings are " +
              "normally comparable; a small one can mean content " +
              "was removed after it was rotated.",
            evidence: null,
          });
        }
      }
    }
  }

  const rank: Record<string, number> = { critical: 0, major: 1, minor: 2 };
  issues.sort(
    (a, b) => (rank[a["severity"]] ?? 9) - (rank[b["severity"]] ?? 9));
  const counts: Record<string, number> = {};
  for (const s of ["critical", "major", "minor"]) {
    const n = issues.reduce(
      (acc, i) => acc + (i["severity"] === s ? 1 : 0), 0);
    if (issues.some((i) => i["severity"] === s)) counts[s] = n;
  }
  return {
    issues,
    files_checked: checked,
    counts,
    mtime_usable: false,
    notes: [
      "File mtimes cannot be used: the support-file generator rewrites them " +
        "at capture time, so they describe when the bundle was made, not when " +
        "a log was last touched.",
      "Backwards timestamps within a minute, near a reboot, or in a log " +
        "that reorders routinely are normal - syslog-ng flushes a daemon's " +
        "buffered lines whenever it exits - and are excluded.",
      `Silence is only reported for logs averaging ${DENSE_LINES_PER_DAY}+ ` +
        "lines/day that are not habitually bursty, and never when a reboot " +
        "falls inside the gap.",
    ],
  };
}
