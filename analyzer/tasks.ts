/** The registry of functions a worker message may invoke, by name.
 *
 * Modules register their own worker-visible functions at import time
 * (`registerTask("pii.scan_one", scanOne)` at the bottom of pii.ts), so any
 * code path that imports a module — the server, a test, the worker's loader —
 * gets that module's tasks with it, and nothing here decides what code runs.
 */
export const TASKS: Record<string, (arg: any) => any | Promise<any>> = {};

export function registerTask(name: string, fn: (arg: any) => any | Promise<any>): void {
  TASKS[name] = fn;
}
