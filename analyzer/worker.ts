/** Worker entry: executes one named task per message.
 *
 * Tasks self-register when their module is imported, so the worker's job is
 * to import the task-bearing modules and dispatch. A module that fails to
 * import leaves its names unregistered; the caller sees "Unknown task" and
 * parallel.ts falls back to running the work inline, where the real import
 * error surfaces — a worker cannot silently absorb a broken module.
 */
import { TASKS } from "./tasks.ts";

declare var self: Worker;

const ready = (async () => {
  // analysis.ts pulls in every analysis module (registering their per-file
  // tasks on the way); pii and sanitise are listed on their own so a broken
  // sibling cannot take their tasks down with it.
  for (const m of ["./analysis.ts", "./pii.ts", "./logscan.ts", "./sanitise.ts"]) {
    try {
      await import(m);
    } catch {
      /* surfaces as Unknown task -> inline fallback -> real error */
    }
  }
})();

self.onmessage = async (e: MessageEvent) => {
  const { task, arg } = e.data as { task: string; arg: any };
  await ready;
  try {
    const fn = TASKS[task];
    if (!fn) throw new Error(`Unknown task: ${task}`);
    postMessage({ ok: true, result: await fn(arg) });
  } catch (err: any) {
    postMessage({ ok: false, error: String(err?.stack || err) });
  }
};
