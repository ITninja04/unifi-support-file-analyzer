/** The full-analysis pipeline over one extracted bundle.
 *
 * Separated from the HTTP layer so it can run as a worker task: the whole
 * pass takes seconds of pure computation, and on Bun's single-threaded event
 * loop that would stop the server answering anything else meanwhile.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import * as bundle from "./bundle.ts";
import { buildOffsetMap, fromIso, openLog } from "./logutil.ts";
import { registerTask } from "./tasks.ts";
import { compare } from "./compare.ts";
import { getOverview } from "./overview.ts";
import { getBoots } from "./boots.ts";
import { getMemoryTrends } from "./memory.ts";
import { getCpuHistory } from "./cpu.ts";
import { analyzeGc } from "./gclog.ts";
import { scanLogs } from "./logscan.ts";
import { getCoverage } from "./coverage.ts";
import { analyzeIntegrity } from "./tamper.ts";
import { auditProcesses } from "./procaudit.ts";
import { analyzeReboots } from "./forensics.ts";
import { analyzeLan } from "./lan.ts";
import { buildFindings } from "./findings.ts";

export async function analyze(bid: string, force = false): Promise<any> {
  const cached = force ? null : bundle.cacheGet(bid, "analysis");
  if (cached) return cached;
  const root = bundle.bundleRoot(bid);
  const offsets = await buildOffsetMap(root);
  const ov = await getOverview(root);
  const bt = await getBoots(root, offsets);
  const mem = await getMemoryTrends(root, offsets);
  const bootTimes: number[] = bt.boots.map((b: any) => fromIso(b.time));
  const cp = await getCpuHistory(root, offsets, bootTimes);
  const gc = await analyzeGc(root, (cp.jvm_starts ?? []).map((s: string) => fromIso(s)));
  const ls = await scanLogs(root, bootTimes);
  const cov = await getCoverage(root, mem, cp, gc, bt);
  const tp = analyzeIntegrity(ls, bootTimes, cov);
  const pa = await auditProcesses(root, offsets, bootTimes);
  const fx = analyzeReboots(bt, ls, mem, cp, gc, pa);
  const ln = await analyzeLan(root);
  const ramoopsFile = join(root, "system/kernel/ramoops/console-ramoops-0");
  const ramoops = existsSync(ramoopsFile)
    ? readFileSync(ramoopsFile, { encoding: "utf-8" })
    : "";
  const fd = buildFindings(ov, bt, mem, ls, ramoops, cp, gc, pa, tp);
  const result = {
    id: bid, overview: ov, boots: bt, memory: mem, cpu: cp,
    gc, logscan: ls, coverage: cov, procaudit: pa,
    tamper: tp, forensics: fx, lan: ln,
    findings: fd,
    has_ramoops: Boolean(ramoops),
  };
  return bundle.cachePut(bid, "analysis", result);
}

// Upper bound on what the file viewer will return in one response, so a large
// `tail` cannot ask the server to hold an entire log in memory again.
export const MAX_TAIL_LINES = 100_000;

/** The file-viewer read: last `tail` lines of one bundle file, filtered.
 *
 * Streamed through a bounded ring buffer rather than read whole. Only the
 * last `tail` lines are ever returned, but reading everything first held the
 * entire file in memory, and the kernel log in a support bundle reaches
 * hundreds of megabytes. The count still covers every matching line.
 */
export async function fileTail(bid: string, path: string, tail: number, q: string): Promise<string> {
  const root = bundle.bundleRoot(bid);
  const p = bundle.safeJoin(root, path); // throws ValueError on escape
  if (!existsSync(p) || !statNonDir(p)) throw new bundle.NotFoundError("No such file");
  tail = Math.max(1, Math.min(tail, MAX_TAIL_LINES));
  const ql = q ? q.toLowerCase() : "";
  const kept: string[] = new Array(tail);
  let total = 0;
  for await (const line of openLog(p)) {
    if (ql && !line.toLowerCase().includes(ql)) continue;
    kept[total % tail] = line;
    total += 1;
  }
  const n = Math.min(total, tail);
  const lines: string[] = new Array(n);
  for (let i = 0; i < n; i++) lines[i] = kept[(total - n + i) % tail]!;
  const header =
    `### ${path}, showing ${n} of ${total} lines` +
    (q ? ` matching '${q}'` : "") + "\n";
  return header + lines.join("");
}

function statNonDir(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

registerTask("analysis", ({ bid, force }: { bid: string; force?: boolean }) =>
  analyze(bid, Boolean(force)));
registerTask("compare", async ({ a, b }: { a: string; b: string }) =>
  compare(await analyze(a), await analyze(b)));
registerTask("file.tail", ({ bid, path, tail, q }: { bid: string; path: string; tail: number; q: string }) =>
  fileTail(bid, path, tail, q));
