#!/usr/bin/env bun
/** Start the UniFi Support File Analyzer on Windows, macOS or Linux.
 *
 *     bun run.ts [support-file.tgz ...]
 *
 * Imports any support files given (or any .tgz sitting next to this script),
 * starts the local server and opens a browser. Nothing leaves the machine.
 *
 * The Python version needed a virtual environment and a relaunch dance to be
 * importable; Bun runs TypeScript directly and dependencies arrive with
 * `bun install`, so starting is just starting.
 */
import { existsSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

import { extractBundle } from "./analyzer/bundle.ts";
import { createServer } from "./analyzer/app.ts";

// import.meta.dir, not a file URL's pathname, which is "/D:/a/..." on
// Windows and resolves to a doubled drive letter (see analyzer/bundle.ts).
const HERE = import.meta.dir;
const PORT = Number(process.env.PORT || "8077");
const URL_ = `http://127.0.0.1:${PORT}`;

function openBrowser(url: string): void {
  // Fire and forget, like webbrowser.open: a machine with no browser still
  // gets a working server and a printed URL.
  const cmd = process.platform === "darwin" ? ["open", url]
    : process.platform === "win32" ? ["cmd", "/c", "start", "", url]
    : ["xdg-open", url];
  try {
    Bun.spawn({ cmd, stdout: "ignore", stderr: "ignore" });
  } catch {
    /* no browser is fine */
  }
}

async function importBundles(args: string[]): Promise<void> {
  const targets = args.length
    ? args
    : readdirSync(HERE).filter((n) => n.endsWith(".tgz")).sort().map((n) => join(HERE, n));
  for (const t of targets) {
    const p = resolve(t);
    if (existsSync(p) && statSync(p).isFile()) {
      console.log(`Importing ${join(p).split(/[\\/]/).pop()} ...`);
      try {
        await extractBundle(p);
      } catch (e) {
        console.log(`  could not import: ${e instanceof Error ? e.message : e}`);
      }
    }
  }
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const checkOnly = argv.includes("--check");
  const args = argv.filter((a) => a !== "--check");

  if (checkOnly) {
    // Used by CI, which otherwise never exercises startup the way a person
    // does: the test suites import the modules directly and so never find
    // out whether starting the program works at all on a given platform.
    const srv = createServer(0); // any free port
    console.log(`OK: bun ${Bun.version}, server answered on ${srv.url}`);
    const res = await fetch(new globalThis.URL("/api/bundles", srv.url));
    if (!res.ok) throw new Error(`self-check failed: ${res.status}`);
    console.log(`    /api/bundles -> ${res.status}`);
    srv.stop(true);
    return;
  }

  await importBundles(args);

  const server = createServer(PORT);
  console.log(`Analyzer running at ${URL_}`);
  console.log("Press Ctrl+C to stop.");
  setTimeout(() => openBrowser(URL_), 1500);
  await new Promise(() => server); // serve until interrupted
}

await main();
