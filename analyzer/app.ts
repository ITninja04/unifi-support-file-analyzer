/** Local web app for analyzing UniFi support files.
 *
 * Binds 127.0.0.1 only; there is no auth because there is no remote access.
 * Heavy endpoints (analysis, privacy scan, sanitised export, file tail) run
 * as worker tasks via runTask so the event loop keeps answering while they
 * compute — the Bun equivalent of FastAPI handing sync endpoints to its
 * worker threads.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join, resolve } from "node:path";

import * as bundle from "./bundle.ts";
import { MAX_TAIL_LINES } from "./analysis.ts";
import { runTask } from "./parallel.ts";

// import.meta.dir, not a file URL's pathname, which is "/D:/a/..." on
// Windows and resolves to a doubled drive letter (see bundle.ts).
const BASE = resolve(import.meta.dir, "..");
const STATIC = join(BASE, "static");

// Revealed scans hold real secrets, so they are kept in memory for the life
// of the process and never written to data/ - the extracted bundle already
// sits on disk, and concentrating every secret from it into one cache file is
// a risk worth not adding. The cost is that a restart re-runs the scan.
const REVEALED_CACHE = new Map<string, any>();

class HttpError extends Error {
  constructor(public status: number, public detail: string) {
    super(detail);
  }
}

function json(data: any, status = 200): Response {
  return Response.json(data, { status });
}

function text(body: string, status = 200): Response {
  return new Response(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

/** FastAPI parsed ?refresh=true|1|on|yes as boolean true; keep that. */
function boolParam(v: string | null): boolean {
  return v !== null && ["true", "1", "on", "yes"].includes(v.toLowerCase());
}

/** A bundle id as this app creates them: no separators, no dot-dot. A real id
 * round-trips unchanged; anything a router might let through percent-encoded
 * (`..%2f`) is flattened before it can name a path outside data/bundles/.
 */
function cleanBid(raw: string): string {
  return bundle.bundleIdFromFilename(decodeURIComponent(raw));
}

/** Reject requests whose Host is not a loopback name.
 *
 * The server only listens on 127.0.0.1, but a hostile web page can still
 * reach it two ways: DNS rebinding (a domain the page controls resolving to
 * 127.0.0.1, which puts that domain in Host) and plain cross-site requests.
 * Every browser sends Host, so pinning it to loopback closes the first, and
 * costs a legitimate user nothing. The Python version lacked this check; the
 * audit that preceded this port flagged it.
 */
function hostAllowed(req: Request): boolean {
  const host = (req.headers.get("host") ?? "").toLowerCase().replace(/:\d+$/, "");
  return host === "127.0.0.1" || host === "localhost" || host === "[::1]";
}

function mapError(e: unknown): Response {
  if (e instanceof HttpError) return json({ detail: e.detail }, e.status);
  if (e instanceof bundle.NotFoundError) return json({ detail: e.message }, 404);
  if (e instanceof bundle.ValueError) return json({ detail: e.message }, 400);
  console.error(e);
  return json({ detail: "Internal error" }, 500);
}

async function handleUpload(req: Request): Promise<Response> {
  const form = await req.formData();
  const f = form.get("file");
  if (!(f instanceof File)) throw new HttpError(400, "No file uploaded");
  mkdirSync(bundle.UPLOADS_DIR, { recursive: true });
  const dest = join(bundle.UPLOADS_DIR, basename(f.name || "upload.tgz"));
  await Bun.write(dest, f);
  try {
    return json({ id: await bundle.extractBundle(dest) });
  } catch (e) {
    if (e instanceof bundle.ValueError) {
      throw new HttpError(400, `Could not extract archive: ${e.message}`);
    }
    throw e;
  }
}

async function handleImportPath(req: Request): Promise<Response> {
  const payload = (await req.json().catch(() => ({}))) as { path?: string };
  let p = payload.path ?? "";
  if (p === "~" || p.startsWith("~/")) p = join(homedir(), p.slice(1));
  if (!existsSync(p) || !statSync(p).isFile()) {
    throw new HttpError(400, `Not a file: ${p}`);
  }
  try {
    return json({ id: await bundle.extractBundle(p) });
  } catch (e) {
    if (e instanceof bundle.ValueError) {
      throw new HttpError(400, `Could not extract archive: ${e.message}`);
    }
    throw e;
  }
}

async function handlePii(bid: string, url: URL): Promise<Response> {
  // Deliberately separate from the main analysis: this reads every byte of
  // every text file in the bundle, so it runs only when asked for.
  // `only_cached` lets the UI show an earlier result on load without kicking
  // off a long scan just because the tab was opened.
  const refresh = boolParam(url.searchParams.get("refresh"));
  const onlyCached = boolParam(url.searchParams.get("only_cached"));
  const reveal = boolParam(url.searchParams.get("reveal"));
  if (reveal) {
    const cached = refresh ? null : REVEALED_CACHE.get(bid);
    if (cached) return json(cached);
    if (onlyCached) return json({ pending: true });
  } else {
    const cached = refresh ? null : bundle.cacheGet(bid, "pii");
    if (cached) return json(cached);
    if (onlyCached) return json({ pending: true });
  }
  bundle.bundleRoot(bid); // 404 before starting a long scan
  const result = await runTask("pii.scan", { bid, reveal });
  if (reveal) {
    REVEALED_CACHE.set(bid, result);
    return json(result);
  }
  return json(bundle.cachePut(bid, "pii", result));
}

async function handleSanitise(bid: string, req: Request): Promise<Response> {
  // This rewrites every text file in the bundle, including compressed
  // rotations, so it takes about as long as the privacy scan.
  const payload = (await req.json().catch(() => ({}))) as { keep?: string[] };
  const keep = payload?.keep ?? [];
  bundle.bundleRoot(bid);
  mkdirSync(bundle.EXPORTS_DIR, { recursive: true });
  const report = await runTask("sanitise.export", { bid, keep });
  report.download = `/api/bundle/${bid}/sanitised-file`;
  bundle.cachePut(bid, "sanitise", report);
  return json(report);
}

async function handleFile(bid: string, url: URL): Promise<Response> {
  const path = url.searchParams.get("path") ?? "";
  const tailRaw = Number(url.searchParams.get("tail") ?? "3000");
  const tail = Number.isFinite(tailRaw)
    ? Math.max(1, Math.min(Math.trunc(tailRaw), MAX_TAIL_LINES)) : 3000;
  const q = url.searchParams.get("q") ?? "";
  try {
    return text(await runTask("file.tail", { bid, path, tail, q }));
  } catch (e) {
    if (e instanceof bundle.ValueError) throw new HttpError(400, "Invalid path");
    if (e instanceof bundle.NotFoundError) throw e;
    throw new HttpError(400, `Could not read: ${e instanceof Error ? e.message : e}`);
  }
}

function handleStatic(pathname: string): Response | Promise<Response> {
  // Containment the same way safe_join does it: the URL is decoded, resolved
  // under static/, and anything that escapes is refused.
  const rel = decodeURIComponent(pathname.replace(/^\/static\/?/, ""));
  let target: string;
  try {
    target = bundle.safeJoin(STATIC, rel);
  } catch {
    return json({ detail: "Not Found" }, 404);
  }
  if (!existsSync(target) || !statSync(target).isFile()) {
    return json({ detail: "Not Found" }, 404);
  }
  return new Response(Bun.file(target));
}

export function createServer(port: number) {
  type Handler = (req: any) => Response | Promise<Response>;
  const routes: Record<string, Handler | Record<string, Handler>> = {
      "/": () => new Response(Bun.file(join(STATIC, "index.html")), {
        headers: { "content-type": "text/html; charset=utf-8" },
      }),
      "/api/bundles": { GET: () => json(bundle.listBundles()) },
      "/api/upload": { POST: (req: Request) => handleUpload(req).catch(mapError) },
      "/api/import-path": { POST: (req: Request) => handleImportPath(req).catch(mapError) },
      "/api/compare": {
        GET: async (req: Request) => {
          const url = new URL(req.url);
          const a = url.searchParams.get("a"), b = url.searchParams.get("b");
          if (!a || !b) return json({ detail: "a and b are required" }, 400);
          try {
            // Compare two analysed bundles. Both come from cache when
            // available, so this is cheap; a first analysis is not. The ids
            // are normalized like every other bid before touching paths.
            return json(await runTask("compare", { a: cleanBid(a), b: cleanBid(b) }));
          } catch (e) {
            return mapError(e);
          }
        },
      },
      "/api/bundle/:bid/analysis": {
        GET: async (req: any) => {
          const url = new URL(req.url);
          try {
            return json(await runTask("analysis", {
              bid: cleanBid(req.params.bid),
              force: boolParam(url.searchParams.get("refresh")),
            }));
          } catch (e) {
            return mapError(e);
          }
        },
      },
      "/api/bundle/:bid/pii": {
        GET: (req: any) => handlePii(cleanBid(req.params.bid), new URL(req.url)).catch(mapError),
      },
      "/api/bundle/:bid/sanitise": {
        GET: (req: any) => json(bundle.cacheGet(cleanBid(req.params.bid), "sanitise") ?? { pending: true }),
        POST: (req: any) => handleSanitise(cleanBid(req.params.bid), req).catch(mapError),
      },
      "/api/bundle/:bid/sanitised-file": {
        GET: (req: any) => {
          const path = join(bundle.EXPORTS_DIR, `${cleanBid(req.params.bid)}-sanitised.tgz`);
          if (!existsSync(path) || !statSync(path).isFile()) {
            return json({ detail: "No cleaned copy has been made yet" }, 404);
          }
          return new Response(Bun.file(path), {
            headers: {
              "content-type": "application/gzip",
              "content-disposition": `attachment; filename="${basename(path)}"`,
            },
          });
        },
      },
      "/api/bundle/:bid/ramoops": {
        GET: (req: any) => {
          try {
            const root = bundle.bundleRoot(cleanBid(req.params.bid));
            const p = join(root, "system/kernel/ramoops/console-ramoops-0");
            if (!existsSync(p)) {
              return json({ detail: "No ramoops capture in this bundle" }, 404);
            }
            return text(readFileSync(p, { encoding: "utf-8" }));
          } catch (e) {
            return mapError(e);
          }
        },
      },
      "/api/bundle/:bid/files": {
        GET: (req: any) => {
          try {
            const root = bundle.bundleRoot(cleanBid(req.params.bid));
            const out: { path: string; size: number }[] = [];
            const walk = (dir: string, rel: string) => {
              for (const name of readdirSync(dir).sort()) {
                const p = join(dir, name);
                const r = rel ? `${rel}/${name}` : name;
                const st = statSync(p);
                if (st.isDirectory()) walk(p, r);
                else if (st.isFile()) out.push({ path: r, size: st.size });
              }
            };
            walk(root, "");
            out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
            return json(out);
          } catch (e) {
            return mapError(e);
          }
        },
      },
      "/api/bundle/:bid/file": {
        GET: (req: any) => handleFile(cleanBid(req.params.bid), new URL(req.url)).catch(mapError),
      },
      "/api/bundle/:bid": {
        DELETE: (req: any) => {
          // cleanBid already forbids separators, and the audit of the Python
          // version showed why belt alone is not enough: its equivalent
          // passed ".." through and rmtree'd all of data/. Belt and braces:
          // the resolved target must sit strictly INSIDE data/bundles/.
          const bid = cleanBid(req.params.bid);
          let d: string;
          try {
            d = bundle.safeJoin(bundle.BUNDLES_DIR, bid);
          } catch {
            return json({ detail: "Invalid bundle id" }, 400);
          }
          if (d === bundle.BUNDLES_DIR || !existsSync(d)) return json({ ok: true });
          rmSync(d, { recursive: true, force: true });
          return json({ ok: true });
        },
      },
      "/static/*": (req: Request) => handleStatic(new URL(req.url).pathname),
  };

  // Every route, including static files, sits behind the loopback Host
  // check; wrapping here keeps the check impossible to forget on a new route.
  const forbidden = () => json({ detail: "Forbidden: non-local Host" }, 403);
  const guard = (h: Handler): Handler => (req) => (hostAllowed(req) ? h(req) : forbidden());
  const guarded: typeof routes = {};
  for (const [path, entry] of Object.entries(routes)) {
    guarded[path] = typeof entry === "function"
      ? guard(entry)
      : Object.fromEntries(Object.entries(entry).map(([m, h]) => [m, guard(h)]));
  }

  return Bun.serve({
    hostname: "127.0.0.1",
    port,
    // A support file runs to a few hundred megabytes; the default 128 MB
    // body cap would reject real uploads.
    maxRequestBodySize: 4 * 1024 * 1024 * 1024,
    // The longest allowed quiet stretch while a worker computes. 255 s is
    // the widest this knob goes; the analyses themselves run off-loop.
    idleTimeout: 255,
    routes: guarded as any,
    fetch(req) {
      if (!hostAllowed(req)) return forbidden();
      return json({ detail: "Not Found" }, 404);
    },
  });
}
