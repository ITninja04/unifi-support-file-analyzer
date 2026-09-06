/** Tests for archive extraction and path containment.
 *
 * These cover the two ways a support file can reach outside the directory it
 * is supposed to occupy, and one way the analyzer can read the wrong bundle:
 *
 *   * A tar member whose path climbs out of the destination.
 *
 *   * A tar member that is a symbolic or hard link. This is the subtle one.
 *     It is not enough to skip past links while checking the archive; if the
 *     extraction that follows still creates them, a link named "x" pointing
 *     at "../.." followed by a member "x/payload" writes wherever the link
 *     led. Windows is accidentally spared, because creating a symlink there
 *     needs a privilege the process does not hold, so this has to be tested
 *     for what the archive is asked to do rather than what lands on disk.
 *
 *   * Containment tested as text rather than as paths. "support-1234" is a
 *     sibling of "support-123", not a child, but its name starts with the
 *     same characters, and a startswith check cannot tell those two apart.
 *
 * The hostile archives are written byte-by-byte rather than through a tar
 * library: a well-behaved writer refuses to record a "../" member or a
 * device node, which is exactly what an attacker would not do.
 *
 * Extraction goes through the public extractBundle (the Python test reached
 * the private _safe_extract), so fixtures land under data/bundles/ and are
 * removed afterwards.
 *
 * Run: bun test tests/bundle.test.ts
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync,
  statSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import {
  BUNDLES_DIR, DATA_DIR, NotFoundError, ValueError, bundleIdFromFilename,
  bundleRoot, extractBundle, safeJoin,
} from "../analyzer/bundle.ts";

// Unique per run so a leftover data/bundles/<bid> from an aborted run cannot
// satisfy the ".extracted" short-circuit and mask what this run extracts.
const RUN = `${process.pid.toString(36)}${Date.now().toString(36)}`;

/** One member of a hand-written tar archive. */
interface TarEntry {
  name: string;
  data?: string;
  /** ustar typeflag: "0" file, "1" hardlink, "2" symlink, "3" char device. */
  type?: string;
  linkname?: string;
}

/** A 512-byte ustar header. Written by hand so the archive can hold members
 * (a "../" path, a link, a device node) that a well-behaved tar writer would
 * refuse to create — the whole point of these fixtures.
 */
function tarHeader(e: TarEntry, size: number): Uint8Array {
  const buf = new Uint8Array(512);
  const put = (s: string, off: number, len: number): void => {
    for (let i = 0; i < s.length && i < len; i++) buf[off + i] = s.charCodeAt(i);
  };
  const octal = (n: number, len: number): string =>
    n.toString(8).padStart(len - 1, "0") + "\0";
  put(e.name, 0, 100);
  put(octal(0o644, 8), 100, 8); // mode
  put(octal(0, 8), 108, 8); // uid
  put(octal(0, 8), 116, 8); // gid
  put(octal(size, 12), 124, 12);
  put(octal(0, 12), 136, 12); // mtime
  put("        ", 148, 8); // chksum: spaces while summing, per the spec
  put(e.type ?? "0", 156, 1);
  if (e.linkname) put(e.linkname, 157, 100);
  put("ustar\0", 257, 6);
  put("00", 263, 2);
  if (e.type === "3" || e.type === "4") {
    put(octal(1, 8), 329, 8); // devmajor
    put(octal(3, 8), 337, 8); // devminor
  }
  let sum = 0;
  for (const b of buf) sum += b;
  put(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8);
  return buf;
}

/** Build a .tgz from entries; link-typed members carry no data, like the
 * Python fixture builder (`ti.size = len(data)` only for regular files).
 */
function makeTgz(entries: TarEntry[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const e of entries) {
    const data = e.linkname !== undefined || e.data === undefined
      ? new Uint8Array(0)
      : new TextEncoder().encode(e.data);
    parts.push(tarHeader(e, data.length));
    if (data.length) {
      const padded = new Uint8Array(Math.ceil(data.length / 512) * 512);
      padded.set(data);
      parts.push(padded);
    }
  }
  parts.push(new Uint8Array(1024)); // end-of-archive blocks
  const total = parts.reduce((n, p) => n + p.length, 0);
  const all = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    all.set(p, off);
    off += p.length;
  }
  return Bun.gzipSync(all);
}

let td: string;
const madeBundles: string[] = [];

beforeAll(() => {
  td = mkdtempSync(join(tmpdir(), "bundle-test-"));
  // A failed earlier run must not make "nothing landed outside" vacuously
  // false, so clear the escape target before extracting anything.
  rmSync(join(DATA_DIR, "outside"), { recursive: true, force: true });
});

afterAll(() => {
  rmSync(td, { recursive: true, force: true });
  for (const bid of madeBundles) {
    rmSync(join(BUNDLES_DIR, bid), { recursive: true, force: true });
  }
  rmSync(join(DATA_DIR, "outside"), { recursive: true, force: true });
});

/** Write the archive, remember its bundle dir for cleanup, return its path. */
function writeArc(name: string, entries: TarEntry[]): string {
  const arc = join(td, name);
  writeFileSync(arc, makeTgz(entries));
  madeBundles.push(bundleIdFromFilename(basename(arc)));
  return arc;
}

describe("a symlink member is never created", () => {
  const arcName = `test-symlink-${RUN}.tgz`;
  let bid: string;
  let refused = false;

  beforeAll(async () => {
    const arc = writeArc(arcName, [
      { name: "escape", type: "2", linkname: "../../outside" },
      { name: "escape/payload.txt", data: "pwned\n" },
      { name: "real.txt", data: "legitimate\n" },
    ]);
    bid = bundleIdFromFilename(arcName);
    try {
      await extractBundle(arc);
    } catch (e) {
      // refusing outright is also an acceptable outcome
      if (e instanceof ValueError) refused = true;
      else throw e;
    }
  });

  test("no symlink is written", () => {
    let isLink = false;
    try {
      isLink = lstatSync(join(BUNDLES_DIR, bid, "escape")).isSymbolicLink();
    } catch {
      /* not existing at all is fine too */
    }
    expect(isLink).toBe(false);
  });

  test("nothing lands outside the destination", () => {
    // dest/escape -> ../../outside resolves to data/outside; had the link
    // been honoured, the payload would sit there.
    expect(existsSync(join(DATA_DIR, "outside"))).toBe(false);
  });

  test("the ordinary file is still extracted", () => {
    expect(refused).toBe(false);
    expect(statSync(join(BUNDLES_DIR, bid, "real.txt")).isFile()).toBe(true);
  });
});

describe("a member climbing out of the destination is refused", () => {
  const arcName = `test-traverse-${RUN}.tgz`;
  let refused = false;

  beforeAll(async () => {
    const arc = writeArc(arcName, [{ name: "../evil.txt", data: "pwned\n" }]);
    try {
      await extractBundle(arc);
    } catch (e) {
      // Python accepted ValueError or tarfile.TarError; extractBundle folds
      // every archive failure into ValueError.
      if (e instanceof ValueError) refused = true;
      else throw e;
    }
  });

  test("extraction is refused or contained", () => {
    // "../evil.txt" from data/bundles/<bid> resolves to data/bundles/evil.txt.
    const escaped = existsSync(join(BUNDLES_DIR, "evil.txt"));
    expect(refused || !escaped).toBe(true);
    // Stronger than the Python either/or: nothing may escape even if the
    // archive was refused only partway through.
    expect(escaped).toBe(false);
  });
});

describe("a hard link member is never created", () => {
  const arcName = `test-hardlink-${RUN}.tgz`;
  let bid: string;

  beforeAll(async () => {
    const arc = writeArc(arcName, [
      { name: "target.txt", data: "data\n" },
      { name: "alias.txt", type: "1", linkname: "target.txt" },
    ]);
    bid = await extractBundle(arc);
  });

  test("hard link is dropped", () => {
    expect(existsSync(join(BUNDLES_DIR, bid, "alias.txt"))).toBe(false);
  });

  test("its target is still extracted", () => {
    expect(statSync(join(BUNDLES_DIR, bid, "target.txt")).isFile()).toBe(true);
  });

  test("bundleRoot stays at the base when no single top-level dir exists", () => {
    expect(bundleRoot(bid)).toBe(join(BUNDLES_DIR, bid));
  });
});

describe("a device node member is never created", () => {
  const arcName = `test-devnode-${RUN}.tgz`;
  let bid: string;

  beforeAll(async () => {
    const arc = writeArc(arcName, [
      { name: "sneaky-dev", type: "3", linkname: undefined },
      { name: "ok.txt", data: "fine\n" },
    ]);
    bid = await extractBundle(arc);
  });

  test("the device node is dropped", () => {
    expect(existsSync(join(BUNDLES_DIR, bid, "sneaky-dev"))).toBe(false);
  });

  test("the ordinary file beside it is still extracted", () => {
    expect(statSync(join(BUNDLES_DIR, bid, "ok.txt")).isFile()).toBe(true);
  });
});

describe("containment is a path question, not a string one", () => {
  let root: string;

  beforeAll(() => {
    root = join(td, "bundles", "support-123");
    const sibling = join(td, "bundles", "support-1234");
    mkdirSync(root, { recursive: true });
    mkdirSync(sibling, { recursive: true });
    writeFileSync(join(sibling, "secret.txt"), "other bundle", "utf-8");
    writeFileSync(join(root, "own.txt"), "mine", "utf-8");
  });

  test("a sibling with a shared name prefix is refused", () => {
    expect(() => safeJoin(root, "../support-1234/secret.txt")).toThrow(ValueError);
  });

  for (const rel of ["../../etc/passwd", "..", "../support-1234"]) {
    test(`${JSON.stringify(rel)} is refused`, () => {
      expect(() => safeJoin(root, rel)).toThrow(ValueError);
    });
  }

  test("a file inside the bundle is allowed", () => {
    expect(readFileSync(safeJoin(root, "own.txt"), "utf-8")).toBe("mine");
  });
});

describe("bundle lookup errors", () => {
  test("bundleRoot raises NotFoundError for an unknown id", () => {
    expect(() => bundleRoot(`no-such-bundle-${RUN}`)).toThrow(NotFoundError);
  });
});
