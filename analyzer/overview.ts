/** Device overview: hardware, firmware, current memory/load/storage/SMART state. */
import { readFile } from "node:fs/promises";
import { join } from "node:path";

// ---------------------------------------------------------------------------
// Small parity helpers. The JSON this module emits is compared byte-for-byte
// against the Python implementation, so string/number handling follows
// Python's semantics rather than the JavaScript defaults where they differ.

/** Python's str[:limit]: the limit counts characters (code points), not the
 * UTF-16 units String.prototype.slice counts. A surrogate pair is one
 * character to Python but two units here, so a plain slice could cut a
 * different amount of text (or split a pair in half).
 */
function sliceChars(text: string, limit: number): string {
  // Code points never outnumber UTF-16 units, so a short-enough string needs
  // no walk at all.
  if (text.length <= limit) return text;
  let units = 0;
  for (let points = 0; points < limit && units < text.length; points++) {
    const cp = text.codePointAt(units)!;
    units += cp > 0xffff ? 2 : 1;
  }
  return text.slice(0, units);
}

/** Python's str.splitlines(): unlike split(/\n/), a trailing newline does not
 * produce a final empty element.
 */
function splitlines(text: string): string[] {
  const lines = text.split(/\r\n|\r|\n/);
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/** Python's str.split() with no separator: runs of whitespace, no empties. */
function pySplit(s: string): string[] {
  const t = s.trim();
  return t ? t.split(/\s+/) : [];
}

/** Python's int(str): parses an optionally signed decimal integer and THROWS
 * on anything else — Number() would quietly return NaN, which JSON renders as
 * null, silently changing a failure mode the Python version surfaced.
 * (Python also allows single underscores between digits.)
 */
function pyInt(s: string): number {
  const t = s.trim();
  if (!/^[+-]?\d+(_\d+)*$/.test(t)) {
    throw new Error(`invalid literal for int() with base 10: '${s}'`);
  }
  return Number(t.replace(/_/g, ""));
}

/** Python's float(str) for regex-captured [\d.]+ text: throws where Python
 * threw ("1.2.3", "."), instead of Number()'s silent NaN.
 */
function pyFloat(s: string): number {
  const n = Number(s);
  if (Number.isNaN(n)) {
    throw new Error(`could not convert string to float: '${s}'`);
  }
  return n;
}

/** Read a text file, UTF-8 with invalid bytes replaced, truncated to `limit`
 * characters (a post-decode character count, not bytes). Any filesystem error
 * degrades to "" so a sparse bundle still yields a partial overview.
 *
 * Path.read_text opens in universal-newlines mode: \r\n and lone \r are
 * translated to \n BEFORE the [:limit] slice, so translate first — otherwise
 * CRLF input would truncate at a different content boundary and downstream
 * regexes would see \r characters the Python code never saw.
 */
async function _read(p: string, limit = 200_000): Promise<string> {
  try {
    const raw = await readFile(p, { encoding: "utf-8" });
    return sliceChars(raw.replace(/\r\n?/g, "\n"), limit);
  } catch {
    return "";
  }
}

export function parseKv(text: string, sep = "="): Record<string, string> {
  // Null prototype: a literal "__proto__" key must be stored like any other
  // (on a plain object the assignment hits the prototype setter and the key
  // is silently dropped; Python's dict keeps it).
  const out: Record<string, string> = Object.create(null);
  for (const line of splitlines(text)) {
    // str.partition(sep): split on the FIRST occurrence only. Python's
    // partition raises on an empty separator ("" is "in" every line, so it
    // throws on the first line, but empty text still yields {}).
    const i = line.indexOf(sep);
    if (i !== -1) {
      if (sep === "") throw new Error("empty separator");
      out[line.slice(0, i).trim()] = line.slice(i + sep.length).trim();
    }
  }
  return out;
}

export function parseMeminfo(text: string): Record<string, number> {
  // Null prototype for the same "__proto__" reason as parseKv (\w+ matches it).
  const out: Record<string, number> = Object.create(null);
  for (const line of splitlines(text)) {
    const m = /^(\w+):\s+(\d+)\s*kB/.exec(line);
    if (m) out[m[1]!] = pyInt(m[2]!);
  }
  return out;
}

export interface DfRow {
  fs: string;
  size: string;
  used: string;
  avail: string;
  use_pct: number;
  mount: string;
}

export function parseDf(text: string): DfRow[] {
  const rows: DfRow[] = [];
  for (const line of splitlines(text).slice(1)) {
    const parts = pySplit(line);
    if (parts.length >= 6 && parts[4]!.endsWith("%")) {
      rows.push({
        fs: parts[0]!, size: parts[1]!, used: parts[2]!,
        avail: parts[3]!, use_pct: pyInt(parts[4]!.replace(/%+$/, "")),
        mount: parts[5]!,
      });
    }
  }
  return rows;
}

export function parseSmart(text: string): Record<string, any> {
  const info: Record<string, any> = { attrs: [] };
  for (const line of splitlines(text)) {
    if (line.startsWith("Device Model:")) {
      // str.split(":", 1)[1] — everything after the FIRST colon.
      info.model = line.slice(line.indexOf(":") + 1).trim();
    } else if (line.includes("overall-health self-assessment")) {
      // str.rsplit(":", 1)[1] — everything after the LAST colon; a line with
      // no colon raised IndexError in Python, so it throws here too.
      const i = line.lastIndexOf(":");
      if (i === -1) throw new Error("list index out of range");
      info.health = line.slice(i + 1).trim();
    }
    const m =
      /^\s*(\d+)\s+(\w+)\s+0x[0-9a-f]+\s+(\d+)\s+(\d+)\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(\S+)/.exec(line);
    if (m) {
      info.attrs.push({
        id: pyInt(m[1]!), name: m[2]!,
        value: pyInt(m[3]!), worst: pyInt(m[4]!),
        thresh: pyInt(m[5]!), raw: m[6]!,
      });
    }
  }
  return info;
}

export function parseTopHeader(text: string): Record<string, any> {
  const out: Record<string, any> = {};
  // Python's "." matches every character except \n (including \r, U+2028,
  // U+2029); JS "." excludes all four, so spell it [^\n] for exact parity.
  let m =
    /top - ([\d:]+) up ([^,]+(?:, *\d+ min)?),[^\n]*load average: ([\d.]+), ([\d.]+), ([\d.]+)/.exec(text);
  if (m) {
    out.time = m[1]!;
    out.uptime = m[2]!.trim();
    out.load = [pyFloat(m[3]!), pyFloat(m[4]!), pyFloat(m[5]!)];
  }
  m = /(\d+) total,\s+(\d+) running/.exec(text);
  if (m) out.tasks_total = pyInt(m[1]!);
  return out;
}

export async function getOverview(root: string): Promise<Record<string, any>> {
  const hal = parseKv(await _read(join(root, "system/kernel/ubnthal.system.info")));
  const meminfo = parseMeminfo(await _read(join(root, "system/memory/meminfo")));
  const version = (await _read(join(root, "system/system-version"))).trim();
  const top = parseTopHeader(await _read(join(root, "system/process/top"), 2000));
  const df = parseDf(await _read(join(root, "system/storage/df")));
  const smart = parseSmart(await _read(join(root, "system/storage/smartctl-sda")));
  let kernel = "";
  const m = /Linux version (\S+)/.exec(await _read(join(root, "system/kernel/dmesg"), 5000));
  if (m) kernel = m[1]!;

  const memTotal = meminfo["MemTotal"] ?? 0;
  const memAvail = meminfo["MemAvailable"] ?? 0;
  const swapTotal = meminfo["SwapTotal"] ?? 0;
  const swapFree = meminfo["SwapFree"] ?? 0;

  // int(hal.get("ramsize", 0) or 0): a missing key and an empty value both
  // fall back to 0; any other text must parse as an integer (or throw, as
  // Python's int() did).
  const ramsize = hal["ramsize"];
  return {
    device: {
      name: hal["name"] ?? "Unknown",
      shortname: hal["shortname"] ?? "",
      serial: hal["serialno"] ?? "",
      cpu: hal["cpu"] ?? "",
      board_rev: hal["boardrevision"] ?? "",
      mfg_week: hal["mfgweek"] ?? "",
      ram_bytes: ramsize ? pyInt(ramsize) : 0,
    },
    firmware: version,
    kernel,
    snapshot: top,
    memory: {
      total_kb: memTotal,
      available_kb: memAvail,
      free_kb: meminfo["MemFree"] ?? 0,
      cached_kb: meminfo["Cached"] ?? 0,
      swap_total_kb: swapTotal,
      swap_used_kb: swapTotal - swapFree,
    },
    storage: df,
    smart,
  };
}
