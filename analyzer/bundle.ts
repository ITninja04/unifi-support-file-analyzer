/** Bundle workspace management: extraction, discovery, and analysis caching. */
import {
  existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync,
  writeFileSync,
} from "node:fs";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import * as tar from "tar";

// import.meta.dir, not new URL(...).pathname: a file URL's pathname is
// "/D:/a/..." on Windows, and resolve() on that doubles the drive letter
// into "D:\D:\a\..." — every data/ path breaks. Caught by CI's Windows leg.
const PROJECT = resolve(import.meta.dir, "..");
export const DATA_DIR = join(PROJECT, "data");
export const BUNDLES_DIR = join(DATA_DIR, "bundles");
export const UPLOADS_DIR = join(DATA_DIR, "uploads");
export const EXPORTS_DIR = join(DATA_DIR, "exports");

/** Raised where Python raised FileNotFoundError; the server maps it to 404. */
export class NotFoundError extends Error {}
/** Raised for bad archives and escaped paths; the server maps it to 400. */
export class ValueError extends Error {}

/** Whether target is root itself or sits underneath it.
 *
 * Comparing paths as strings is not enough. Two bundles named "support-123"
 * and "support-1234" are siblings, yet the text of the second starts with the
 * text of the first, so a startswith check reports one as living inside the
 * other and lets a "../" path walk between them. `relative` decides on path
 * components instead.
 */
function isWithin(target: string, root: string): boolean {
  if (target === root) return true;
  const rel = relative(root, target);
  // A child yields a plain relative path; an escape yields "..", "../…", or
  // (across Windows drives) an absolute path.
  return rel !== "" && rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel);
}

/** Extract the regular files in the archive, and nothing else.
 *
 * Symbolic and hard links are dropped rather than merely skipped over: a link
 * named "x" pointing at "../../.." followed by a member "x/payload" turns
 * into a write outside dest entirely. Device nodes and FIFOs are dropped for
 * the same reason a diagnostic bundle has no business creating them.
 *
 * Containment is checked over every member before anything is written, and a
 * traversal attempt fails the whole extraction rather than silently thinning
 * the archive, so a hostile file cannot half-import as a plausible bundle.
 */
async function safeExtract(tgzPath: string, dest: string): Promise<void> {
  dest = realpathSync(dest);
  const contained = (p: string): boolean => isWithin(resolve(dest, p), dest);
  // Violations are collected rather than thrown here: an exception from
  // inside tar's entry callback escapes its promise and wedges the stream,
  // so the verdict is delivered only after the listing pass settles.
  const blocked: string[] = [];
  await tar.t({
    file: tgzPath,
    onReadEntry: (entry) => {
      if (entry.type === "SymbolicLink" || entry.type === "Link") return;
      if (!contained(entry.path)) blocked.push(entry.path);
    },
  });
  if (blocked.length) {
    throw new ValueError(`Blocked path traversal in archive: ${blocked[0]}`);
  }
  await tar.x({
    file: tgzPath,
    cwd: dest,
    filter: (p, entry) => {
      const t = (entry as tar.ReadEntry).type;
      return (t === "File" || t === "Directory") && contained(p);
    },
  });
}

export function bundleIdFromFilename(filename: string): string {
  let base = basename(filename);
  base = base.replace(/\.(tgz|tar\.gz|tar)$/i, "");
  base = base.replace(/[^A-Za-z0-9._-]/g, "_");
  // Dots survive the character filter, so a name of ONLY dots ("..", or
  // "..tgz" which strips to ".") would name the bundles directory itself or
  // its parent. The Python version let that through, and its DELETE endpoint
  // could be steered into removing all of data/ — found in the audit that
  // preceded this port. An id must never be a path component with meaning.
  if (/^\.+$/.test(base)) base = base.replace(/\./g, "_");
  return base;
}

/** Extract a support tgz into the bundles dir; returns the bundle id. */
export async function extractBundle(tgzPath: string): Promise<string> {
  const bid = bundleIdFromFilename(basename(tgzPath));
  const dest = join(BUNDLES_DIR, bid);
  if (existsSync(dest) && existsSync(join(dest, ".extracted"))) return bid;
  mkdirSync(dest, { recursive: true });
  try {
    await safeExtract(tgzPath, dest);
  } catch (e) {
    if (e instanceof ValueError) throw e;
    throw new ValueError(String(e instanceof Error ? e.message : e));
  }
  writeFileSync(join(dest, ".extracted"), "ok", { encoding: "utf-8" });
  return bid;
}

/** Root of the extracted support tree (handles single top-level dir). */
export function bundleRoot(bid: string): string {
  const base = join(BUNDLES_DIR, bid);
  if (!existsSync(base)) throw new NotFoundError(`No such bundle: ${bid}`);
  // Only directories decide this. An earlier version counted every entry, so
  // writing an export file next to the extracted tree made the bundle look
  // like it had two roots and every path lookup silently moved up one level.
  const dirs = readdirSync(base).filter((name) => {
    if (name === "cache" || name.startsWith(".")) return false;
    try {
      return statSync(join(base, name)).isDirectory();
    } catch {
      return false;
    }
  });
  if (dirs.length === 1) return join(base, dirs[0]!);
  return base;
}

export function listBundles(): { id: string }[] {
  const out: { id: string }[] = [];
  if (existsSync(BUNDLES_DIR)) {
    for (const name of readdirSync(BUNDLES_DIR).sort()) {
      const p = join(BUNDLES_DIR, name);
      try {
        if (statSync(p).isDirectory() && existsSync(join(p, ".extracted"))) {
          out.push({ id: name });
        }
      } catch {
        continue;
      }
    }
  }
  return out;
}

export function cacheGet(bid: string, key: string): any {
  const f = join(BUNDLES_DIR, bid, "cache", `${key}.json`);
  if (existsSync(f)) {
    try {
      return JSON.parse(readFileSync(f, { encoding: "utf-8" }));
    } catch {
      return null;
    }
  }
  return null;
}

export function cachePut<T>(bid: string, key: string, value: T): T {
  const d = join(BUNDLES_DIR, bid, "cache");
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, `${key}.json`), JSON.stringify(value), { encoding: "utf-8" });
  return value;
}

/** Resolve rel under root, refusing escapes. */
export function safeJoin(root: string, rel: string): string {
  root = realpathSync(root);
  let target = resolve(root, rel);
  // The extracted tree holds no symlinks (extraction drops them), but resolve
  // anything that does exist so a link could not be used to step outside.
  try {
    target = realpathSync(target);
  } catch {
    /* not existing yet is fine; the textual path is what gets checked */
  }
  if (!isWithin(target, root)) throw new ValueError("Path escapes bundle root");
  return target;
}
