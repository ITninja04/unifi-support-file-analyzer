/** Run per-file work across CPU cores.
 *
 * Scanning logs is dominated by regular-expression matching, which is pure
 * computation on Bun's single JavaScript thread, so Workers are what actually
 * help. Every task below is one file, and files are independent, which is the
 * case worker pools handle well.
 *
 * Functions do not cross the worker boundary; a task NAME does, looked up in
 * the registry in tasks.ts on the worker side, and arguments and results must
 * be structured-clone-safe (plain JSON: strings, numbers, arrays, objects).
 *
 * Anything can go wrong when spawning workers (a restricted sandbox, an
 * unusual embedding) so every failure falls back to running the work in this
 * thread. A slower answer is always better than no answer.
 */
import { availableParallelism } from "node:os";

// Leave a couple of cores for the rest of the machine, and do not spin up
// more workers than there are files to hand them.
export const MAX_WORKERS_CAP = 12;

export function workerCount(nItems?: number | null, override?: number | null): number {
  if (override) return Math.max(1, Math.floor(override));
  const env = process.env.ANALYZER_WORKERS;
  if (env && /^\d+$/.test(env) && Number(env) > 0) return Number(env);
  const cores = availableParallelism() || 2;
  let n = Math.min(MAX_WORKERS_CAP, Math.max(1, cores - 2));
  if (nItems != null) n = Math.min(n, Math.max(1, nItems));
  return n;
}

async function runInline(task: string, items: any[]): Promise<any[]> {
  // Imported lazily: tasks.ts imports the modules that call mapFiles, and a
  // static import here would close that cycle.
  const { TASKS } = await import("./tasks.ts");
  const fn = TASKS[task];
  if (!fn) throw new Error(`Unknown task: ${task}`);
  const out: any[] = [];
  for (const item of items) out.push(await fn(item));
  return out;
}

function runPool(task: string, items: any[], n: number): Promise<any[]> {
  const results = new Array(items.length);
  let next = 0;
  const workerUrl = new URL("./worker.ts", import.meta.url);
  const one = () =>
    new Promise<void>((done, fail) => {
      const w = new Worker(workerUrl);
      const finish = (err?: Error) => {
        w.terminate();
        err ? fail(err) : done();
      };
      w.onerror = (e: any) => finish(new Error(String(e?.message ?? e)));
      const feed = () => {
        if (next >= items.length) return finish();
        const i = next++;
        w.onmessage = (e: MessageEvent) => {
          const { ok, result, error } = e.data;
          if (!ok) return finish(new Error(error));
          results[i] = result;
          feed();
        };
        w.postMessage({ task, arg: items[i] });
      };
      feed();
    });
  return Promise.all(
    Array.from({ length: Math.min(n, items.length) }, one),
  ).then(() => results);
}

/** Apply the named task to every item, in parallel when that is possible.
 *
 * Results come back in the order the items were given, so callers can merge
 * deterministically and two runs over one bundle agree.
 */
export async function mapFiles(task: string, items: any[], workers?: number | null): Promise<any[]> {
  items = [...items];
  if (!items.length) return [];
  const n = workerCount(items.length, workers);
  if (n <= 1 || items.length === 1) return runInline(task, items);
  try {
    return await runPool(task, items, n);
  } catch {
    // sandboxes and worker-spawn failures land here; a task that genuinely
    // throws will throw again inline, which is the error the caller should see
    return runInline(task, items);
  }
}

/** Run one named task in a single worker, off the server's event loop, so a
 * long analysis cannot stop the server answering anything else meanwhile.
 * Falls back to running inline, where the task's real error type survives.
 */
export async function runTask(task: string, arg: any): Promise<any> {
  try {
    const [result] = await runPool(task, [arg], 1);
    return result;
  } catch {
    const [result] = await runInline(task, [arg]);
    return result;
  }
}
