/** How far back each log family actually reaches.
 *
 * Every analysis in this tool is bounded by retention, and the bounds differ
 * wildly between sources in the same bundle: the kernel log may hold eight
 * months while the log carrying systemd's shutdown cascade holds two weeks,
 * and the memory snapshots only three days. Without this, an empty result
 * reads as "nothing happened" when it really means "nobody was writing that
 * down yet".
 */
import { closeSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { basename, join } from "node:path";

import { fromIso, isoUtc, openLog, parseTs, rotatedSeries } from "./logutil.ts";

export const FAMILIES: [string, string, string][] = [
  ["Kernel", "system/var/log", "kern.log"],
  ["System messages", "system/var/log", "messages"],
  ["Daemon / shutdown", "system/var/log", "daemon.log"],
  ["Syslog", "system/var/log", "syslog"],
  ["Errors", "system/var/log", "error"],
  ["Network app (server)", "unifi/logs", "server.log"],
  ["Network app (tasks)", "unifi/logs", "tasks.log"],
  ["MongoDB", "unifi/logs", "mongod.log"],
  ["UniFi OS core", "unifi-core", "system.log"],
  ["UniFi OS crashes", "unifi-core", "service.crash.log"],
];

export const TAIL_BYTES = 200_000;

export const EDGE_LINES = 400;

/** Split decoded text into lines the way Python's readlines() counts them:
 * universal newlines (\r\n and lone \r become line breaks) and no phantom
 * empty line after a trailing newline. Line endings themselves are dropped —
 * parseTs only ever looks at the start of a line.
 */
function splitLines(text: string): string[] {
  const lines = text.split(/\r\n|\r|\n/);
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/** Number of COMPLETE lines (universal-newline terminators) in `text`.
 * A lone trailing \r counts as one; if the matching \n arrives in the next
 * chunk the caller recounts over the full text, so the total stays right.
 */
function countLines(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10) n++;
    else if (c === 13) {
      n++;
      if (i + 1 < text.length && text.charCodeAt(i + 1) === 10) i++;
    }
  }
  return n;
}

/** The first EDGE_LINES lines of an uncompressed file.
 *
 * Python read these with EDGE_LINES readline() calls on a text handle; here
 * bytes are pulled in chunks and decoded incrementally (a multi-byte UTF-8
 * character can straddle a chunk boundary) until EDGE_LINES complete lines
 * exist or the file ends. `ignoreBOM` keeps a leading U+FEFF in the text like
 * Python's plain utf-8 codec does, so a BOM-prefixed first line stays
 * unparseable in both implementations.
 */
function readHeadLines(path: string): string[] {
  const fd = openSync(path, "r");
  try {
    const decoder = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
    const chunk = Buffer.alloc(65536);
    let text = "";
    let pos = 0;
    while (countLines(text) < EDGE_LINES) {
      const n = readSync(fd, chunk, 0, chunk.length, pos);
      if (n === 0) {
        text += decoder.decode();
        break;
      }
      pos += n;
      text += decoder.decode(chunk.subarray(0, n), { stream: true });
    }
    // Past EOF Python's readline() returned '' — harmless, parseTs('') is
    // null — so a short file simply yields fewer entries here.
    return text.split(/\r\n|\r|\n/).slice(0, EDGE_LINES);
  } finally {
    closeSync(fd);
  }
}

/** Read `length` bytes starting at byte `offset` of a file. */
function readAt(path: string, offset: number, length: number): Buffer {
  const fd = openSync(path, "r");
  try {
    const buf = Buffer.alloc(length);
    let got = 0;
    while (got < length) {
      const n = readSync(fd, buf, got, length - got, offset + got);
      if (n === 0) break;
      got += n;
    }
    return buf.subarray(0, got);
  } finally {
    closeSync(fd);
  }
}

/** Python's round(x, 1): the EXACT binary value of x rounded to one decimal
 * with ties to even. JS Math.round/toFixed round halves away from zero, which
 * diverges on spans landing exactly on .x5 days (e.g. exactly six hours:
 * round(0.25, 1) is 0.2 in Python, Math.round(2.5)/10 is 0.3). Decompose the
 * double and decide the tie in exact integer arithmetic instead.
 */
function round1(x: number): number {
  if (!Number.isFinite(x)) return x;
  const view = new DataView(new ArrayBuffer(8));
  view.setFloat64(0, Math.abs(x));
  const bits = view.getBigUint64(0);
  const expBits = Number((bits >> 52n) & 0x7ffn);
  const mantBits = bits & 0xfffffffffffffn;
  const mant = expBits === 0 ? mantBits : mantBits | (1n << 52n);
  const exp = (expBits === 0 ? 1 : expBits) - 1075;
  // |x| = mant * 2^exp exactly, so 10*|x| = num / den exactly.
  let num = 10n * mant;
  let den = 1n;
  if (exp >= 0) num <<= BigInt(exp);
  else den = 1n << BigInt(-exp);
  let k = num / den; // floor — everything is non-negative here
  const twiceRem = (num - k * den) * 2n;
  if (twiceRem > den || (twiceRem === den && (k & 1n) === 1n)) k += 1n;
  const out = Number(k) / 10;
  return x < 0 ? -out : out;
}

/** First and last parseable timestamps, parsing only the two ends.
 *
 * Timestamping every line of every rotation is what makes a coverage pass
 * slow; only the edges are needed, and non-timestamped lines (Java stack
 * traces, banners) mean the very first and last lines often are not enough.
 */
async function scanEdges(
  linesIter: AsyncIterable<string>,
): Promise<[number | null, number | null]> {
  let first: number | null = null;
  const head: string[] = [];
  // deque(maxlen=EDGE_LINES) equivalent: a fixed-size ring, tailPos being the
  // next slot to overwrite (= the oldest entry) once the ring is full.
  const tail: string[] = [];
  let tailPos = 0;
  let i = 0;
  for await (const line of linesIter) {
    if (i < EDGE_LINES) head.push(line);
    if (tail.length < EDGE_LINES) tail.push(line);
    else {
      tail[tailPos] = line;
      tailPos = (tailPos + 1) % EDGE_LINES;
    }
    i++;
  }
  for (const line of head) {
    const ts = parseTs(line);
    if (ts !== null) {
      first = ts;
      break;
    }
  }
  let last: number | null = null;
  for (let j = 0; j < tail.length; j++) {
    // walk the ring newest-first: the newest entry sits just before tailPos
    const idx = (((tailPos - 1 - j) % tail.length) + tail.length) % tail.length;
    const ts = parseTs(tail[idx]!);
    if (ts !== null) {
      last = ts;
      break;
    }
  }
  return [first, last];
}

/** First and last parseable timestamps in a log file. */
async function firstLast(path: string): Promise<[number | null, number | null]> {
  if (!path.endsWith(".gz") && !path.endsWith(".zst")) {
    try {
      const size = statSync(path).size;
      let head: string[];
      let tail: string[];
      if (size > TAIL_BYTES) {
        head = readHeadLines(path);
        // Python seeked the text handle to size - TAIL_BYTES and discarded
        // one readline() as the partial line; reading the same region as raw
        // bytes and dropping the first split entry lands on identical lines
        // (a seek mid-character only garbles that discarded fragment).
        const buf = readAt(path, size - TAIL_BYTES, TAIL_BYTES);
        tail = splitLines(buf.toString("utf8")).slice(1).slice(-EDGE_LINES);
      } else {
        // No seek in Python when the file fits the tail budget: readlines()
        // continued from where the head reads stopped, so the tail is the
        // lines AFTER the first EDGE_LINES — empty for a short file — not
        // the last EDGE_LINES of the whole file.
        const lines = splitLines(readFileSync(path).toString("utf8"));
        head = lines.slice(0, EDGE_LINES);
        tail = lines.slice(EDGE_LINES).slice(-EDGE_LINES);
      }
      let first: number | null = null;
      for (const line of head) {
        const ts = parseTs(line);
        if (ts !== null) {
          first = ts;
          break;
        }
      }
      let last: number | null = null;
      for (let i = tail.length - 1; i >= 0; i--) {
        const ts = parseTs(tail[i]!);
        if (ts !== null) {
          last = ts;
          break;
        }
      }
      return [first, last];
    } catch {
      return [null, null];
    }
  }
  try {
    return await scanEdges(openLog(path));
  } catch {
    return [null, null];
  }
}

export async function getCoverage(
  root: string,
  memory?: any,
  cpu?: any,
  gc?: any,
  boots?: any,
): Promise<Record<string, any>> {
  const rows: Record<string, any>[] = [];
  for (const [label, reldir, base] of FAMILIES) {
    const files = rotatedSeries(join(root, reldir), base);
    if (!files.length) continue;
    let first: number | null = null;
    let last: number | null = null;
    let total = 0;
    for (const f of files) {
      try {
        total += statSync(f).size;
      } catch {
        // ignore files that vanish or cannot be stat'ed
      }
      const [a, b] = await firstLast(f);
      if (a !== null && (first === null || a < first)) first = a;
      if (b !== null && (last === null || b > last)) last = b;
    }
    rows.push({
      label,
      path: `${reldir}/${base}`,
      files: files.length,
      filenames: files.map((f) => basename(f)),
      bytes: total,
      from: first !== null ? isoUtc(first) : null,
      to: last !== null ? isoUtc(last) : null,
      days:
        first !== null && last !== null
          ? round1((last - first) / 1000 / 86400)
          : null,
      note:
        first !== null
          ? null
          : "This log carries no parseable timestamps, so its entries cannot be " +
            "placed on the timeline, open it from Browse files to read it directly.",
    });
  }

  // derived series, whose retention is set by snapshot count rather than logs
  const addDerived = (
    label: string,
    path: string,
    first: string | null | undefined,
    last: string | null | undefined,
    note: string,
    count?: number | null,
  ): void => {
    let days: number | null = null;
    if (first && last) {
      days = round1((fromIso(last) - fromIso(first)) / 1000 / 86400);
    }
    rows.push({
      label,
      path,
      files: count || 0,
      filenames: [],
      bytes: 0,
      from: first ?? null,
      to: last ?? null,
      days,
      note,
    });
  };

  if (memory && (memory.times ?? []).length) {
    addDerived(
      "Memory snapshots",
      "system/var/log/mem_snapshot",
      memory.times[0],
      memory.times[memory.times.length - 1],
      "Hourly captures; the oldest are deleted as new ones arrive, so " +
        "this is the hard limit on memory and CPU trend history.",
      memory.snapshot_count,
    );
  }
  if (cpu && (cpu.times ?? []).length) {
    addDerived(
      "CPU history (derived)",
      "from memory snapshots",
      cpu.times[0],
      cpu.times[cpu.times.length - 1],
      "Derived by differencing snapshot CPU counters, so it can never " +
        "reach further back than the snapshots themselves.",
      cpu.times.length,
    );
  }
  if (gc && gc.available) {
    addDerived(
      "Network app memory logs",
      "unifi/logs/gc.log*",
      gc.history_from,
      gc.history_to,
      `${gc.run_count ?? 0} separate run(s) of the Network ` +
        "application are on record, including dated archives. The gaps " +
        "between them were overwritten as the logs rotated.",
      gc.run_count,
    );
  }
  if (boots && (boots.stats ?? {}).first_boot) {
    const st = boots.stats;
    addDerived(
      "Boot history",
      "system/var/log/kern.log",
      st.first_boot,
      st.last_boot,
      "Boot markers survive as long as the kernel log; reboot CAUSES " +
        `are only determinable from ${(st.classifiable_from || "?").slice(0, 10)}.`,
      st.count,
    );
  }

  const dated = rows.filter((r) => r["from"]);
  let oldest: string | null = null;
  for (const r of dated) {
    // ISO strings min/max the same as their instants; ties keep the first,
    // like Python's min()/max() over an iterable
    if (oldest === null || r["from"] < oldest) oldest = r["from"];
  }
  let newest: string | null = null;
  for (const r of dated) {
    if (r["to"] && (newest === null || r["to"] > newest)) newest = r["to"];
  }
  return {
    sources: rows,
    oldest,
    newest,
  };
}
