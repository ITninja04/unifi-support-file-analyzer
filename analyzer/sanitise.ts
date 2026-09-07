/** Write a copy of a support file with the private parts taken out.
 *
 * The Privacy tab tells you what a support file would reveal. This produces a
 * version you can actually send, keeping everything a support engineer needs
 * and replacing what they do not.
 *
 * The important decision is that identifiers are *replaced consistently*
 * rather than blanked. If every hardware address became XX:XX:XX:XX:XX:XX the
 * file would be safe and useless, because tracing one device through a log is
 * most of what diagnosis is. Instead each distinct value gets its own
 * stand-in, reused everywhere it appears, so a device can still be followed
 * from one line to the next while nothing real leaves the machine. Stand-ins
 * are drawn from ranges reserved by standards bodies for documentation, so
 * nobody can mistake one for a real address or accidentally route to it.
 *
 * Secrets are different: passwords, keys and tokens are simply removed, since
 * correlating one occurrence of a password with another has no diagnostic
 * value.
 *
 * Private network addresses are kept as they are. 10.x and 192.168.x say
 * nothing about you, and stripping them would destroy the topology the logs
 * describe.
 */
import {
  chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync,
  readdirSync, renameSync, rmSync, statSync, utimesSync, writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { gunzipSync, gzipSync, zstdCompressSync, zstdDecompressSync } from "node:zlib";
import * as tar from "tar";

import { EXPORTS_DIR, bundleRoot } from "./bundle.ts";
import { mapFiles } from "./parallel.ts";
import {
  BOILERPLATE_CONTEXT, EMPTY_VALUES, EXPRESSION_VALUE, IPV6_SHAPE_RE, PATTERNS,
  SKIP_PARTS, SKIP_SUFFIXES, SOURCE_FILE_SUFFIX, SYSTEMD_STATUS,
  SYSTEMD_UNIT_SUFFIX, isPublicIp, isPublicIpv6, looksBinary, registrableDomain,
} from "./pii.ts";
import { registerTask } from "./tasks.ts";
import { MAX_SNAPSHOT_DECOMPRESSED_BYTES } from "./zstd.ts";

// Ranges set aside by standards bodies for documentation and examples, so a
// replacement can never be confused with, or routed to, something real.
export const DOC_IPV4_PREFIX = "203.0.113.";          // RFC 5737 TEST-NET-3
export const DOC_IPV6_PREFIX = "2001:db8::";          // RFC 3849 documentation prefix
export const DOC_MAC_PREFIX = "00:00:5e:00:53:";      // RFC 7042 documentation range
export const DOC_DOMAIN_SUFFIX = ".invalid";          // RFC 2606
export const DOC_EMAIL_DOMAIN = "example.invalid";

export const REDACTED = "[removed by sanitiser]";

// Which categories are replaced consistently, and which are simply removed.
export const PSEUDONYMISE: readonly string[] = [
  "public_ip", "public_ipv6", "mac_address", "email", "domain", "hostname",
];
export const REMOVE: readonly string[] = [
  "credential_field", "password_hash", "jwt", "totp_seed",
];

// Names people give their own machines are among the most personal things in a
// support file ("DeskPC", "Speaker", "Robot-Vac"), and no general pattern
// can find them. They are read from where the gateway records them instead: the
// lease table and the name cache.
// (These carry the /g flag because they are only driven through matchAll,
// which works on a private copy and leaves lastIndex alone. The lookbehind
// stands in for the original's multiline ^, which matched only after \n —
// the /m flag would also match after U+2028 and U+2029, which survive the
// newline folding these sources are read with.)
export const LEASE_NAME_RE = /(?<=^|\n)\d+\s+[0-9a-f:]{17}\s+\S+\s+(\S+)/g;
export const DNSCACHE_NAME_RE = /(?<=^|\n)\[Entry\]\s*:\s*([^,.]+)/g;
export const HOSTNAME_SOURCES: readonly string[] = [
  "system/udapi-config/dnsmasq.lease",
  "system/var/log/dns-cache-db.log",
];
// Too short or too generic to replace safely without mangling ordinary words.
export const HOSTNAME_MIN = 3;
export const HOSTNAME_SKIP = new Set([
  "*", "-", "unknown", "localhost", "none", "null", "udm",
  "udmpro", "gateway", "router", "switch", "ap",
]);

export const PRIVATE_KEY_BLOCK = new RegExp(
  "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----.*?" +
  "-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
  "gs");

type Tables = Record<string, Record<string, string>>;

/** re.sub with a callable: replace every match, handing the callback the whole
 * match object (index and named groups included), which String.replace does
 * not expose in a usable shape. matchAll works on a private copy of the
 * pattern, so the shared /g regexes stay safe to reuse across calls. */
function reSub(rx: RegExp, fn: (m: RegExpMatchArray) => string, s: string): string {
  let out = "";
  let last = 0;
  for (const m of s.matchAll(rx)) {
    out += s.slice(last, m.index!) + fn(m);
    last = m.index! + m[0]!.length;
  }
  return out + s.slice(last);
}

/** re.escape for the characters that mean something in a JS pattern. */
function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Python str.splitlines breaks on more than \n: \r and \r\n, and the rarer
// \v \f \x1c \x1d \x1e \x85 \u2028 \u2029. Segmentation matters here because
// the guards below use line-relative offsets (the email pass looks at the
// character before a match), and the second pass reassembles files from these
// pieces, so keepends must hand every terminator back verbatim.
const LINE_BREAKS = new Set([0x0a, 0x0b, 0x0c, 0x0d, 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029]);

function splitLines(text: string, keepends = false): string[] {
  const out: string[] = [];
  let start = 0;
  let i = 0;
  while (i < text.length) {
    if (LINE_BREAKS.has(text.charCodeAt(i))) {
      let end = i + 1;
      if (text.charCodeAt(i) === 0x0d && end < text.length && text.charCodeAt(end) === 0x0a) {
        end += 1; // \r\n is one terminator, not two
      }
      out.push(keepends ? text.slice(start, end) : text.slice(start, i));
      start = end;
      i = end;
    } else {
      i += 1;
    }
  }
  if (start < text.length) out.push(text.slice(start));
  return out;
}

/** sorted(values, key=str.lower): code-point order on the lowercased value,
 * stable for ties. localeCompare would order differently per machine. */
function sortedByLower(values: Iterable<string>): string[] {
  return [...values].sort((a, b) => {
    const al = a.toLowerCase();
    const bl = b.toLowerCase();
    return al < bl ? -1 : al > bl ? 1 : 0;
  });
}

export class Mapper {
  /** Holds the one stand-in chosen for each real value.
   *
   * The table is built in the parent before any file is rewritten. Letting
   * each worker invent its own stand-ins would break the guarantee that
   * matters most: one real value must appear as the same stand-in everywhere,
   * or following a device through the logs stops working. It would also let
   * two different real values collide on one stand-in, which silently merges
   * two machines into one.
   */
  maps: Tables;

  constructor(tables?: Tables | null) {
    // "tables or default" in the original: an empty table set falls back to
    // the default too, so keep that truthiness rather than a null check.
    this.maps = tables && Object.keys(tables).length
      ? tables
      : { public_ip: {}, public_ipv6: {}, mac_address: {},
          email: {}, domain: {}, hostname: {} };
  }

  /** Assign stand-ins to every distinct value, in a stable order. */
  static fromValues(collected: Record<string, Iterable<string>>): Mapper {
    const maps: Tables = {};
    for (const [kind, values] of Object.entries(collected)) {
      const table: Record<string, string> = {};
      // Keyed in lower case, because lookups are. Addresses arrive
      // lower-cased already; device names keep their original case, and
      // keying on that made every lookup miss silently.
      let n = 0;
      for (const real of sortedByLower(values)) {
        n += 1;
        // defineProperty, not plain assignment: a device named "__proto__"
        // must land in the table as an ordinary key. Assignment would hit the
        // prototype setter instead, silently dropping the entry, and that name
        // would never be counted or replaced.
        Object.defineProperty(table, real.toLowerCase(), {
          value: makeStandin(kind, n),
          enumerable: true, writable: true, configurable: true,
        });
      }
      maps[kind] = table;
    }
    for (const kind of ["public_ip", "public_ipv6", "mac_address",
                        "email", "domain", "hostname"]) {
      maps[kind] ??= {};
    }
    return new Mapper(maps);
  }

  publicIp(v: string): string {
    return this.maps["public_ip"]![v.toLowerCase()] ?? v;
  }

  publicIpv6(v: string): string {
    return this.maps["public_ipv6"]![v.toLowerCase()] ?? v;
  }

  mac(v: string): string {
    return this.maps["mac_address"]![v.toLowerCase()] ?? v;
  }

  email(v: string): string {
    return this.maps["email"]![v.toLowerCase()] ?? v;
  }

  domain(v: string): string {
    return this.maps["domain"]![v.toLowerCase()] ?? v;
  }

  hostname(v: string): string {
    return this.maps["hostname"]![v.toLowerCase()] ?? v;
  }

  counts(): Record<string, number> {
    return Object.fromEntries(
      Object.entries(this.maps).map(([k, v]) => [k, Object.keys(v).length]));
  }
}

function makeStandin(kind: string, n: number): string {
  if (kind === "public_ip") {
    // RFC 5737 sets aside three blocks for documentation. Beyond those,
    // RFC 2544's benchmarking range is also never routed on the internet,
    // which keeps large networks collision-free.
    const blocks = ["192.0.2.", "198.51.100.", "203.0.113."];
    if (n <= blocks.length * 254) {
      const block = Math.floor((n - 1) / 254);
      const host = (n - 1) % 254;
      return `${blocks[block]}${host + 1}`;
    }
    const i = n - blocks.length * 254;
    return `198.18.${Math.floor(i / 254) % 256}.${(i % 254) + 1}`;
  }
  if (kind === "public_ipv6") {
    // RFC 3849's 2001:db8::/32 exists for exactly this, and its 2^96 host
    // addresses cannot run out: the counter simply becomes the low hextets.
    if (n <= 0xffff) {
      return `${DOC_IPV6_PREFIX}${n.toString(16)}`;
    }
    return `${DOC_IPV6_PREFIX}${(n >>> 16).toString(16)}:` +
      `${(n & 0xffff).toString(16).padStart(4, "0")}`;
  }
  if (kind === "mac_address") {
    // The RFC 7042 documentation block 00:00:5e:00:53:00–ff holds exactly
    // 256 addresses, so the first 256 distinct values land there. Beyond
    // that, stand-ins come from 06:00:53:xx:xx:xx: the second-lowest bit of
    // the first byte marks a locally-administered address, which no
    // factory-assigned interface can carry, so overflow stand-ins can never
    // collide with real hardware either. (An earlier version drifted out of
    // the documentation block from the very first value, landing in the live
    // IANA 00:00:5e block — VRRP's virtual-MAC range included.)
    if (n <= 256) {
      return `${DOC_MAC_PREFIX}${(n - 1).toString(16).padStart(2, "0")}`;
    }
    const i = n - 257;
    const b3 = ((i >> 16) & 0xff).toString(16).padStart(2, "0");
    const b4 = ((i >> 8) & 0xff).toString(16).padStart(2, "0");
    const b5 = (i & 0xff).toString(16).padStart(2, "0");
    return `06:00:53:${b3}:${b4}:${b5}`;
  }
  if (kind === "email") {
    return `person${n}@${DOC_EMAIL_DOMAIN}`;
  }
  if (kind === "hostname") {
    return `device${n}`;
  }
  return `domain${n}${DOC_DOMAIN_SUFFIX}`;
}

// Names are keyed on their registrable part (pii.registrableDomain, shared so
// the scan and this export agree on what that is), not on the full match. The
// pattern that finds names will happily swallow a whole hyphenated identifier
// around one, as in the monitor name "gre1-mon1-198.51.100.7-ping.ui.com",
// and keying on the full match would make the table depend on text that
// earlier passes have already rewritten.

/** Whether this file's contents can be cleaned.
 *
 * Compressed logs count. Copying them through untouched was the single
 * biggest hole in an earlier version: 307 of 1,764 files in one bundle are
 * .gz or .zst rotations of exactly the logs that carry addresses and
 * hostnames, so leaving them alone meant the export was not sanitised at all.
 */
function isTextFile(path: string, rel: string): boolean {
  const name = basename(path);
  if (SKIP_SUFFIXES.some((s) => name.endsWith(s)) ||
      SKIP_PARTS.some((s) => ("/" + rel).includes(s))) {
    return false;
  }
  if (name.endsWith(".gz") || name.endsWith(".zst")) {
    return true;
  }
  return !looksBinary(path);
}

// UTF-8 with invalid bytes replaced by U+FFFD (errors="replace"), stated
// explicitly, and with the BOM kept as a character the way a plain UTF-8
// decode keeps it — the default TextDecoder silently swallows one, and then
// the round-tripped file is a byte shorter than the original said it was.
const DECODER = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });

// Bun's zstdDecompressSync stops at the end of the first zstd frame and
// silently drops whatever follows. The original's zstandard reader decoded
// every frame in the file, skipped skippable frames, raised ZstdError the
// moment it saw bytes that could not begin a frame — the callers catch that
// and fail open — and returned what it had decoded so far when the file
// simply ended early. The walk below reproduces all four behaviors; sizing a
// frame means parsing its block headers (RFC 8878), because the one-shot API
// does not report how much of its input it consumed.
const ZSTD_MAGIC = 0xfd2fb528;      // regular frame (bytes 28 b5 2f fd on disk)
const ZSTD_SKIP_MAGIC = 0x184d2a50; // skippable frame; the low nibble varies

/** Whether the last, incomplete bytes of a file could still have grown into a
 * frame magic. The reference decoder treats such a tail as truncation (decode
 * what came before, no error) and anything else as garbage (error). */
function zstdMagicPrefix(buf: Buffer, o: number): boolean {
  const reg = [0x28, 0xb5, 0x2f, 0xfd];
  const skip = [0x50, 0x2a, 0x4d, 0x18];
  let isReg = true;
  let isSkip = true;
  for (let i = 0; o + i < buf.length && i < 4; i++) {
    const b = buf[o + i]!;
    isReg &&= b === reg[i];
    isSkip &&= i === 0 ? (b & 0xf0) === skip[0]! : b === skip[i];
  }
  return isReg || isSkip;
}

/** One past the final byte of the regular frame starting at o: the header,
 * then blocks each led by a 3-byte little-endian header, then an optional
 * checksum. Past the end of the buffer means the frame was cut short. */
function zstdFrameEnd(buf: Buffer, o: number): number {
  o += 4; // magic
  if (o >= buf.length) return buf.length + 1;
  const fhd = buf[o]!;
  o += 1;
  const singleSegment = (fhd >> 5) & 1;
  if (!singleSegment) o += 1;                 // window descriptor
  o += [0, 1, 2, 4][fhd & 3]!;                // dictionary id
  o += [singleSegment, 2, 4, 8][fhd >> 6]!;   // frame content size
  for (;;) {
    if (o + 3 > buf.length) return buf.length + 1;
    const h = buf[o]! | (buf[o + 1]! << 8) | (buf[o + 2]! << 16);
    o += 3;
    o += ((h >> 1) & 3) === 1 ? 1 : h >> 3;   // an RLE block stores one byte
    if (h & 1) break;                         // last block
  }
  if ((fhd >> 2) & 1) o += 4;                 // content checksum
  return o;
}

/** `maxBytes` caps the total decompressed size, the same way the snapshot
 * readers' shared zstd.ts helper does: each frame's decompression is bounded
 * with maxOutputLength and the running total is checked as frames accumulate,
 * so even a single bomb frame cannot materialize past the cap. Both overrun
 * throws (the decompressor's own RangeError and the total-check Error below)
 * carry none of the zlib codes failsWholeExport treats as fatal, so an
 * over-cap member fails open into the existing unreadable path: omitted from
 * the export and reported, never buffered and never fatal to the export. */
function zstdDecompressAll(
  buf: Buffer,
  maxBytes: number = MAX_SNAPSHOT_DECOMPRESSED_BYTES,
): Buffer {
  const parts: Buffer[] = [];
  let total = 0;
  let o = 0;
  while (o < buf.length) {
    if (buf.length - o < 4) {
      if (!zstdMagicPrefix(buf, o)) {
        throw new Error("zstd decompress error: Unknown frame descriptor");
      }
      break;                                  // ended inside a would-be magic
    }
    const magic = buf.readUInt32LE(o);
    if ((magic & 0xfffffff0) === ZSTD_SKIP_MAGIC) {
      if (buf.length - o < 8) break;          // ended inside the size field
      o += 8 + buf.readUInt32LE(o + 4);       // magic, size, skipped content
      continue;
    }
    if (magic !== ZSTD_MAGIC) {
      throw new Error("zstd decompress error: Unknown frame descriptor");
    }
    const end = zstdFrameEnd(buf, o);
    // One byte past the remaining budget is allowed through: enough for the
    // total check below to see the overrun, never enough to buffer the bomb.
    const part = zstdDecompressSync(buf.subarray(o, Math.min(end, buf.length)), {
      maxOutputLength: maxBytes - total + 1,
    });
    total += part.length;
    if (total > maxBytes) {
      throw new Error(`zstd decompress error: decompressed size exceeds the ${maxBytes}-byte cap`);
    }
    parts.push(part);
    if (end > buf.length) break;              // final frame cut short
    o = end;
  }
  return parts.length === 1 ? parts[0]! : Buffer.concat(parts);
}

/** Text of a file, decompressing .gz and .zst.
 *
 * UTF-8 throughout, stated explicitly: leaving encoding to the platform made
 * the branches below disagree with each other on Windows in the original.
 * The plain branch was a text-mode read, which folds \r\n and lone \r to \n
 * before any pattern sees them; the compressed branches decode raw bytes and
 * keep their terminators, and that asymmetry is preserved.
 */
function readAny(path: string, maxZstdBytes?: number): string {
  if (path.endsWith(".gz")) {
    return DECODER.decode(gunzipSync(readFileSync(path)));
  }
  if (path.endsWith(".zst")) {
    return DECODER.decode(zstdDecompressAll(readFileSync(path), maxZstdBytes));
  }
  return DECODER.decode(readFileSync(path)).replace(/\r\n|\r/g, "\n");
}

/** Write text back in the same form the original used, so the cleaned
 * bundle still looks like a support file to whatever reads it next.
 *
 * Both halves of the round trip have to name the same encoding. Without it
 * the original raised UnicodeEncodeError on Windows and lost the export:
 * reading picked up cp1252, any byte undefined in that encoding (0x81 and
 * 0x90 among them, ordinary enough in a kernel hexdump) became U+FFFD, and
 * cp1252 has no way to write U+FFFD back out. Here the encode is always
 * UTF-8, where a lone surrogate is the only unwritable thing and costs one
 * replacement character rather than the whole file.
 */
function writeAny(path: string, text: string): void {
  if (path.endsWith(".gz")) {
    writeFileSync(path, gzipSync(Buffer.from(text, "utf-8"), { level: 9 }));
    return;
  }
  if (path.endsWith(".zst")) {
    writeFileSync(path, zstdCompressSync(Buffer.from(text, "utf-8")));
    return;
  }
  writeFileSync(path, text);
}

/** Whether a read failure must fail the whole export rather than fail open.
 * The original's guard was except (OSError, RuntimeError, ZstdError):
 * corruption gzip itself could diagnose (bad magic, unknown method, bad CRC,
 * bad length) raised BadGzipFile, an OSError, and failed open — the file was
 * copied through verbatim — but a truncated stream raised EOFError and a
 * deflate stream the decoder could not parse raised zlib.error, and neither
 * is covered by that tuple, so both failed the whole export instead. zlib
 * reports truncation here, and only truncation, as Z_BUF_ERROR; the
 * wrapper-level checks that became BadGzipFile keep the fixed Z_DATA_ERROR
 * messages listed below, and every other Z_DATA_ERROR message is the deflate
 * decoder's own diagnosis, which is zlib.error's territory. "unknown header
 * flags set" and "header crc mismatch" are rejections the original's reader
 * never made (it ignored both header fields), so they fail open as the
 * nearest reachable behavior. (Known defect, ported as-is: every half of
 * that split is questionable, and fixing it would make this run differ
 * observably from the original.)
 */
const GZIP_FAIL_OPEN_MESSAGES = new Set([
  "incorrect header check",     // BadGzipFile: not a gzipped file
  "unknown compression method", // BadGzipFile: unknown compression method
  "incorrect data check",       // BadGzipFile: CRC check failed
  "incorrect length check",     // BadGzipFile: incorrect length of data produced
  "unknown header flags set",   // reserved FLG bits: ignored by the original
  "header crc mismatch",        // FHCRC: read and discarded by the original
]);

function failsWholeExport(e: unknown): boolean {
  const err = e as { code?: unknown; message?: unknown } | null;
  if (err?.code === "Z_BUF_ERROR") return true; // EOFError parity
  return err?.code === "Z_DATA_ERROR" &&
    !GZIP_FAIL_OPEN_MESSAGES.has(String(err.message)); // zlib.error parity
}

/** shutil.copy2: contents plus permission bits and timestamps, so a member
 * that is copied rather than cleaned stays byte- and date-identical. */
function copy2(src: string, dst: string): void {
  copyFileSync(src, dst);
  try {
    const st = statSync(src);
    chmodSync(dst, st.mode);
    utimesSync(dst, st.atime, st.mtime);
  } catch {
    /* metadata is best-effort; the contents made it */
  }
}

/** First pass: every distinct value this file contains that will be
 * replaced. Runs in a worker. The optional trailing element caps a .zst
 * member's decompressed size; absent, the production default applies. */
export function collectOne(
  task: [string, string, string[]] | [string, string, string[], number],
): Record<string, string[]> {
  const [srcStr, rel, keep, maxZstdBytes] = task;
  const found: Record<string, Set<string>> = {
    public_ip: new Set(), public_ipv6: new Set(), mac_address: new Set(),
    email: new Set(), domain: new Set(),
  };
  const empty = (): Record<string, string[]> =>
    Object.fromEntries(Object.keys(found).map((k) => [k, []]));
  if (!isTextFile(srcStr, rel)) {
    return empty();
  }
  let text: string;
  try {
    text = readAny(srcStr, maxZstdBytes);
  } catch (e) {
    if (failsWholeExport(e)) throw e;
    return empty();
  }

  for (const line of splitLines(text)) {
    if (!keep.includes("public_ip")) {
      for (const m of line.matchAll(PATTERNS["public_ip"]![2])) {
        if (isPublicIp(m[0]!)) {
          found["public_ip"]!.add(m[0]!.toLowerCase());
        }
      }
    }
    if (!keep.includes("public_ipv6")) {
      for (const m of line.matchAll(PATTERNS["public_ipv6"]![2])) {
        if (isPublicIpv6(m[0]!)) {
          found["public_ipv6"]!.add(m[0]!.toLowerCase());
        }
      }
    }
    if (!keep.includes("mac_address")) {
      for (const m of line.matchAll(PATTERNS["mac_address"]![2])) {
        found["mac_address"]!.add(m[0]!.toLowerCase());
      }
    }
    if (!keep.includes("email")) {
      for (const m of line.matchAll(PATTERNS["email"]![2])) {
        const v = m[0]!;
        if (SYSTEMD_UNIT_SUFFIX.some((s) => v.toLowerCase().endsWith(s))) {
          continue;
        }
        if (m.index! > 0 && "/\\".includes(line[m.index! - 1]!)) {
          continue;
        }
        if (BOILERPLATE_CONTEXT.test(line)) {
          continue;
        }
        found["email"]!.add(v.toLowerCase());
      }
    }
    if (!keep.includes("domain")) {
      for (const m of line.matchAll(PATTERNS["domain"]![2])) {
        found["domain"]!.add(registrableDomain(m[0]!));
      }
    }
  }
  return Object.fromEntries(
    Object.entries(found).map(([k, v]) => [k, [...v].sort()]));
}

interface Extras {
  mac_alt?: Record<string, string>;
  hostname_re?: RegExp | null;
}

/** Apply every enabled rule to one line of text. */
function redactLine(
  line: string,
  mapper: Mapper,
  keep: readonly string[],
  extras?: Extras | null,
): [string, boolean] {
  extras = extras || {};
  let changed = false;

  if (!keep.includes("credential_field")) {
    const cred = (m: RegExpMatchArray): string => {
      const val = m.groups!["v"]!.trim();
      const k = m.groups!["k"]!;
      const kl = k.toLowerCase();
      if (EMPTY_VALUES.test(val) || SYSTEMD_STATUS.test(val)) {
        return m[0]!;
      }
      if (SYSTEMD_UNIT_SUFFIX.some((s) => kl.endsWith(s)) ||
          SOURCE_FILE_SUFFIX.some((s) => kl.endsWith(s))) {
        return m[0]!;
      }
      if (EXPRESSION_VALUE.test(val)) {
        return m[0]!;
      }
      return m[0]!.replaceAll(m.groups!["v"]!, REDACTED);
    };
    const nw = reSub(PATTERNS["credential_field"]![2], cred, line);
    changed ||= nw !== line;
    line = nw;
  }

  for (const key of ["password_hash", "jwt", "totp_seed"]) {
    if (keep.includes(key)) {
      continue;
    }
    const nw = reSub(PATTERNS[key]![2], () => REDACTED, line);
    changed ||= nw !== line;
    line = nw;
  }

  if (!keep.includes("email")) {
    const email = (m: RegExpMatchArray): string => {
      const v = m[0]!;
      if (SYSTEMD_UNIT_SUFFIX.some((s) => v.toLowerCase().endsWith(s)) ||
          [".png", ".js", ".css", ".ts"].some((s) => v.endsWith(s))) {
        return v;
      }
      if (m.index! > 0 && "/\\".includes(line[m.index! - 1]!)) {
        return v;
      }
      if (BOILERPLATE_CONTEXT.test(line)) {
        return v;
      }
      return mapper.email(v);
    };
    const nw = reSub(PATTERNS["email"]![2], email, line);
    changed ||= nw !== line;
    line = nw;
  }

  if (!keep.includes("public_ip")) {
    const ip = (m: RegExpMatchArray): string => {
      const v = m[0]!;
      return isPublicIp(v) ? mapper.publicIp(v) : v;
    };
    const nw = reSub(PATTERNS["public_ip"]![2], ip, line);
    changed ||= nw !== line;
    line = nw;
  }

  if (!keep.includes("public_ipv6")) {
    const ip6 = (m: RegExpMatchArray): string => {
      const v = m[0]!;
      return isPublicIpv6(v) ? mapper.publicIpv6(v) : v;
    };
    const nw = reSub(PATTERNS["public_ipv6"]![2], ip6, line);
    changed ||= nw !== line;
    line = nw;
  }

  if (!keep.includes("mac_address")) {
    const nw = reSub(PATTERNS["mac_address"]![2], (m) => mapper.mac(m[0]!), line);
    changed ||= nw !== line;
    line = nw;
  }

  if (!keep.includes("domain")) {
    const dom = (m: RegExpMatchArray): string => {
      const v = m[0]!;
      const reg = registrableDomain(v);
      const fake = mapper.domain(reg);
      if (fake === reg) {
        return v;
      }
      // keep whatever preceded the registrable part; substituting the
      // whole match would be keyed on text the address pass has already
      // rewritten, and the lookup would silently miss
      return v.slice(0, v.length - reg.length) + fake;
    };
    const nw = reSub(PATTERNS["domain"]![2], dom, line);
    changed ||= nw !== line;
    line = nw;
  }

  // A hardware address is also written without separators in the serial
  // number and with dashes in directory names, so replacing only the
  // colon-separated spelling leaves the same identifier in plain sight.
  if (!keep.includes("mac_address") && extras.mac_alt) {
    for (const [real, fake] of Object.entries(extras.mac_alt)) {
      if (line.includes(real)) {
        line = line.replaceAll(real, fake);
        changed = true;
      }
    }
  }

  if (!keep.includes("hostname") && extras.hostname_re) {
    const nw = reSub(extras.hostname_re, (m) => mapper.hostname(m[0]!), line);
    changed ||= nw !== line;
    line = nw;
  }

  return [line, changed];
}

/** Precompute the alternate hardware-address spellings and the device-name
 * pattern once per file, rather than per line. */
function buildExtras(tables: Tables, hostnames: readonly string[]): Extras {
  const macAlt: Record<string, string> = {};
  for (const [real, fake] of Object.entries(tables["mac_address"] ?? {})) {
    const rv = macVariants(real);
    const fv = macVariants(fake);
    macAlt[rv.dash] = fv.dash;
    macAlt[rv.bare] = fv.bare;
    macAlt[rv.dash.toUpperCase()] = fv.dash;
    macAlt[rv.bare.toUpperCase()] = fv.bare;
  }
  let hostRe: RegExp | null = null;
  if (hostnames.length) {
    // longest first, so "Living-room-2" is not half-replaced by "Living-room"
    // (length in code points, the way Python's len() measured it)
    const alts = [...hostnames].sort((a, b) => [...b].length - [...a].length);
    hostRe = new RegExp(
      "(?<![A-Za-z0-9_-])(" + alts.map(escapeRe).join("|") + ")(?![A-Za-z0-9_-])",
      "g");
  }
  return { mac_alt: macAlt, hostname_re: hostRe };
}

/** Second pass: rewrite one file using the shared table. Runs in a worker.
 * The optional trailing element caps a .zst member's decompressed size;
 * absent, the production default applies. */
export function sanitiseFile(
  task:
    | [string, string, string, string[], Tables, string[]]
    | [string, string, string, string[], Tables, string[], number],
): Record<string, any> {
  const [srcStr, dstStr, rel, keep, tables, hostnames, maxZstdBytes] = task;

  // Binary members are copied untouched. The scanner never looked inside
  // them, so this must not claim to have cleaned them — and the report names
  // every one of them, so "safe to send" states its limits.
  if (!isTextFile(srcStr, rel)) {
    mkdirSync(dirname(dstStr), { recursive: true });
    copy2(srcStr, dstStr);
    return { rel, copied: true, changed: false };
  }

  let text: string;
  try {
    text = readAny(srcStr, maxZstdBytes);
  } catch (e) {
    if (failsWholeExport(e)) throw e;
    // A file that cannot be read cannot be cleaned, and a cleaned copy must
    // never quietly contain a raw one: the member is left out of the export
    // entirely and named in the report. An earlier version copied it through
    // verbatim here, which meant a corrupt .gz rotation — one of exactly the
    // files that carry addresses and hostnames — sailed into the "safe" copy
    // untouched, visible only as an aggregate count.
    return { rel, copied: false, changed: false, unreadable: true };
  }
  mkdirSync(dirname(dstStr), { recursive: true });

  const mapper = new Mapper(tables);
  const extras = buildExtras(tables, hostnames);
  let changed = false;
  if (!keep.includes("private_key") && text.search(PRIVATE_KEY_BLOCK) !== -1) {
    text = reSub(
      PRIVATE_KEY_BLOCK,
      () => "-----BEGIN PRIVATE KEY-----\n" + REDACTED + "\n-----END PRIVATE KEY-----",
      text);
    changed = true;
  }

  const out: string[] = [];
  for (const line of splitLines(text, true)) {
    const [newLine, hit] = redactLine(line, mapper, keep, extras);
    changed ||= hit;
    out.push(newLine);
  }
  writeAny(dstStr, out.join(""));
  return { rel, copied: false, changed };
}

// read_text equivalent for the name sources below: UTF-8 with replacement,
// and text-mode newline folding, so the ^-anchored patterns see \n only.
function readTextUniversal(path: string): string {
  return DECODER.decode(readFileSync(path)).replace(/\r\n|\r/g, "\n");
}

/** Device names the gateway has recorded, from the two files that hold them. */
export function collectHostnames(root: string): Set<string> {
  const names = new Set<string>();
  for (const rel of HOSTNAME_SOURCES) {
    const p = join(root, rel);
    let text: string;
    try {
      if (!statSync(p).isFile()) {
        continue;
      }
      text = readTextUniversal(p);
    } catch {
      continue;
    }
    for (const rx of [LEASE_NAME_RE, DNSCACHE_NAME_RE]) {
      for (const m of text.matchAll(rx)) {
        const name = m[1]!.trim();
        // [...name].length counts code points the way Python's len() did;
        // .length counts UTF-16 units and would pass a two-emoji name.
        if ([...name].length >= HOSTNAME_MIN
            && !HOSTNAME_SKIP.has(name.toLowerCase())
            && !/^[0-9a-f:.\-]+$/i.test(name)) {
          names.add(name);
        }
      }
    }
  }
  return names;
}

/** The same hardware address as it is written elsewhere in a bundle:
 * colon-separated, dash-separated in directory names, and bare hex in the
 * serial number. */
export function macVariants(mac: string): { colon: string; dash: string; bare: string } {
  const bare = mac.replaceAll(":", "");
  return { colon: mac, dash: mac.replaceAll(":", "-"), bare };
}

// A path can name a device as surely as a log line does: UniFi writes
// autobackup and per-device directories named after the hardware address,
// usually in the dash spelling. Cleaning the file contents while the
// directory above them still spells out the real address would undo the work,
// so path components go through the same table the contents do. A component
// has to match on its own — whole-component address shapes, or a device name
// already learned from the lease table — because a filename offers none of
// the context the line-level guards rely on.
const COMPONENT_MAC_COLON = /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const COMPONENT_MAC_DASH = /^(?:[0-9a-f]{2}-){5}[0-9a-f]{2}$/i;
const COMPONENT_MAC_BARE = /^[0-9a-f]{12}$/i;
const COMPONENT_IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

/** Every spelling of every known hardware address that a path component can
 * carry — colon, dash and bare, in both cases — each mapped to the same
 * spelling of its stand-in. Keyed on known values only: inside a longer name
 * a shape alone proves nothing, but a value the table already holds is the
 * very identifier the content pass replaced, and leaving it in the name
 * would hand it straight back. */
function macSpellings(tables: Tables): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [real, fake] of Object.entries(tables["mac_address"] ?? {})) {
    const rv = macVariants(real);
    const fv = macVariants(fake);
    for (const sp of ["colon", "dash", "bare"] as const) {
      out[rv[sp]] = fv[sp];
      out[rv[sp].toUpperCase()] = fv[sp];
    }
  }
  return out;
}

/** Values that a path component names on its own, added to the collection so
 * they get stand-ins even when no file content mentions them. */
function collectPathComponent(
  comp: string,
  collected: Record<string, Set<string>>,
  keep: readonly string[],
): void {
  if (!keep.includes("mac_address")) {
    if (COMPONENT_MAC_COLON.test(comp)) {
      collected["mac_address"]!.add(comp.toLowerCase());
    } else if (COMPONENT_MAC_DASH.test(comp)) {
      collected["mac_address"]!.add(comp.toLowerCase().replaceAll("-", ":"));
    }
  }
  if (!keep.includes("public_ip") && COMPONENT_IPV4.test(comp) && isPublicIp(comp)) {
    collected["public_ip"]!.add(comp);
  }
  if (!keep.includes("public_ipv6") && IPV6_SHAPE_RE.test(comp) && isPublicIpv6(comp)) {
    collected["public_ipv6"]!.add(comp.toLowerCase());
  }
}

/** One output path component: the stand-in spelling where the component is a
 * mapped address or device name, the component untouched otherwise. Using the
 * same table as the contents means a renamed directory still correlates with
 * every log line that mentions the device. */
function renameComponent(
  comp: string,
  mapper: Mapper,
  keep: readonly string[],
  macSub: Record<string, string>,
): string {
  if (!keep.includes("mac_address")) {
    if (COMPONENT_MAC_COLON.test(comp)) {
      return mapper.mac(comp);
    }
    if (COMPONENT_MAC_DASH.test(comp)) {
      const colon = comp.toLowerCase().replaceAll("-", ":");
      const fake = mapper.mac(colon);
      // the directory keeps its dash spelling, as the real one had
      return fake === colon ? comp : macVariants(fake).dash;
    }
    if (COMPONENT_MAC_BARE.test(comp)) {
      // Twelve bare hex characters could as easily be a hash or a short
      // commit id, so the bare spelling never earns a mapping by shape
      // (collectPathComponent skips it too). But when the address is already
      // known — from file content, or from a colon or dash spelling
      // elsewhere — a bare-named directory left real would undo exactly the
      // replacement the content pass made.
      const colon = comp.toLowerCase().match(/../g)!.join(":");
      const fake = mapper.mac(colon);
      if (fake !== colon) {
        return macVariants(fake).bare;
      }
    }
    // Known addresses buried inside a longer name ("cfg-78-45-58-aa-bb-cc.
    // json") are replaced by value, the way the content pass replaces the
    // dash and bare spellings inside log lines.
    let sub = comp;
    for (const [real, fake] of Object.entries(macSub)) {
      if (sub.includes(real)) {
        sub = sub.replaceAll(real, fake);
      }
    }
    if (sub !== comp) {
      return sub;
    }
  }
  if (!keep.includes("public_ip") && COMPONENT_IPV4.test(comp)) {
    return mapper.publicIp(comp); // private addresses have no mapping and stay
  }
  if (!keep.includes("public_ipv6") && IPV6_SHAPE_RE.test(comp)) {
    return mapper.publicIpv6(comp);
  }
  if (!keep.includes("hostname")) {
    return mapper.hostname(comp); // unknown names miss the table and stay
  }
  return comp;
}

/** Every file under root, in Python's sorted(Path) order: component by
 * component, so "a/b" sorts before "a.txt" — a shorter matching prefix wins.
 * The stand-in numbering and the report both descend from this order, so the
 * walk must sort the way the original did, not by whole strings. Recursion
 * does not follow directory symlinks and unreadable directories are skipped.
 */
function rglobFiles(root: string): { path: string; parts: string[] }[] {
  const out: { path: string; parts: string[] }[] = [];
  const walk = (dir: string, parts: string[]) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const path = dir + "/" + e.name;
      const eparts = [...parts, e.name];
      let isFile: boolean;
      try {
        isFile = statSync(path).isFile();
      } catch {
        isFile = false; // a broken symlink is not a file
      }
      if (isFile) {
        out.push({ path, parts: eparts });
      }
      if (e.isDirectory()) {
        walk(path, eparts);
      }
    }
  };
  walk(root, []);
  out.sort((a, b) => {
    const n = Math.min(a.parts.length, b.parts.length);
    for (let i = 0; i < n; i++) {
      if (a.parts[i]! < b.parts[i]!) return -1;
      if (a.parts[i]! > b.parts[i]!) return 1;
    }
    return a.parts.length - b.parts.length;
  });
  return out;
}

/** Write a cleaned copy of the bundle and return a report.
 *
 * keep: category keys to leave untouched, for the case where a support
 * engineer genuinely needs one of them.
 *
 * maxZstdBytes: cap on any one .zst member's decompressed size. Production
 * callers use the default; the parameter exists so tests can exercise the
 * cap without a real 1 GiB payload. An over-cap member takes the unreadable
 * path: omitted from the export and reported by name.
 */
export async function sanitiseBundle(
  root: string,
  outDir: string,
  keep: readonly string[] = [],
  workers?: number | null,
  maxZstdBytes: number = MAX_SNAPSHOT_DECOMPRESSED_BYTES,
): Promise<Record<string, any>> {
  if (existsSync(outDir)) {
    // shutil.rmtree refused anything that was not a real directory, failing
    // the export rather than silently replacing a stray file or symlink at
    // the staging path; rmSync would remove either without a word.
    if (!lstatSync(outDir).isDirectory()) {
      throw new Error(`Not a directory: '${outDir}'`);
    }
    rmSync(outDir, { recursive: true });
  }
  mkdirSync(outDir, { recursive: true });
  const keepList = [...keep];

  const files = rglobFiles(root);
  // forward slashes on every platform, so the skip lists and the report
  // agree regardless of where this runs
  const rels = files.map((f) => f.parts.join("/"));

  // Pass one: learn every distinct value, so stand-ins can be allocated once.
  const collected: Record<string, Set<string>> = {
    public_ip: new Set(), public_ipv6: new Set(), mac_address: new Set(),
    email: new Set(), domain: new Set(),
  };
  const passOne = files.map((f, i) => [f.path, rels[i]!, keepList, maxZstdBytes]);
  for (const part of await mapFiles("sanitise.collect_one", passOne, workers)) {
    for (const [kind, values] of Object.entries(part as Record<string, string[]>)) {
      for (const v of values) {
        collected[kind]!.add(v);
      }
    }
  }

  // Device names come from the two files that record them, not from a
  // pattern, so they are gathered here rather than in the scanning pass.
  if (!keepList.includes("hostname")) {
    collected["hostname"] = collectHostnames(root);
  } else {
    collected["hostname"] = new Set();
  }

  // Addresses the tree itself spells out — a directory named after a
  // hardware address, say — join the collection, so they get stand-ins even
  // when no file content mentions them.
  for (const rel of rels) {
    for (const comp of rel.split("/")) {
      collectPathComponent(comp, collected, keepList);
    }
  }

  const mapper = Mapper.fromValues(collected);
  const hostnames = [...collected["hostname"]!].sort();

  // Output paths are cleaned with the same table as the contents, so a
  // renamed directory still correlates with every log line about the device.
  const macSub = macSpellings(mapper.maps);
  const outRels = rels.map((rel) =>
    rel.split("/").map((c) => renameComponent(c, mapper, keepList, macSub)).join("/"));

  // Pass two: rewrite, every worker using the same table.
  const tasks = files.map((f, i) =>
    [f.path, join(outDir, outRels[i]!), rels[i]!, keepList, mapper.maps, hostnames,
     maxZstdBytes]);
  const results = await mapFiles("sanitise.sanitise_file", tasks, workers);

  // The three lists below are complete, with no cap: a report on the limits
  // of a "safe to send" copy is worthless if it has quiet limits of its own.
  const copiedVerbatim = results
    .filter((r: any) => r.copied).map((r: any) => r.rel as string);
  const unreadable = results
    .filter((r: any) => r.unreadable).map((r: any) => r.rel as string);
  // Renames record where a member actually landed, keyed old -> new, so a
  // member left out as unreadable is not listed as renamed.
  const unreadableSet = new Set(unreadable);
  const renamedPaths = rels
    .map((rel, i) => [rel, outRels[i]!] as [string, string])
    .filter(([oldRel, newRel]) => oldRel !== newRel && !unreadableSet.has(oldRel));

  return {
    out_dir: outDir,
    files: files.length,
    rewritten: results.filter((r: any) => r.changed).length,
    copied_unchanged: copiedVerbatim.length,
    copied_verbatim: copiedVerbatim,
    unreadable,
    unreadable_count: unreadable.length,
    renamed_paths: renamedPaths,
    replacements: mapper.counts(),
    kept: [...keepList],
  };
}

/** Path.stem: the final component without its last suffix. A dot at the very
 * start or very end of the name does not count as a suffix separator. */
function stemOf(path: string): string {
  const name = basename(path);
  const i = name.lastIndexOf(".");
  return i > 0 && i < name.length - 1 ? name.slice(0, i) : name;
}

/** Produce a cleaned .tgz alongside the report. */
export async function sanitiseToArchive(
  root: string,
  archivePath: string,
  keep: readonly string[] = [],
  workers?: number | null,
): Promise<Record<string, any>> {
  const stem = stemOf(archivePath);
  const parent = dirname(archivePath);
  const staging = join(parent, stem + "_staging");
  const report = await sanitiseBundle(root, staging, keep, workers);
  // The archive's one top-level entry is named after the archive itself
  // (foo.tgz and foo.tar.gz both unpack to foo/), the way tarfile's
  // add(dir, arcname=...) named it. tar.create cannot rename an entry while
  // packing, so the staging dir briefly takes that name inside a wrapper
  // directory instead, which is then discarded with the staging tree.
  const arcname = stem.replaceAll(".tar", "");
  const packDir = join(parent, stem + "_pack");
  rmSync(packDir, { recursive: true, force: true });
  mkdirSync(packDir, { recursive: true });
  renameSync(staging, join(packDir, arcname));
  await tar.c({ file: archivePath, gzip: true, cwd: packDir }, [arcname]);
  rmSync(packDir, { recursive: true, force: true });
  report["archive"] = archivePath;
  report["archive_bytes"] = statSync(archivePath).size;
  delete report["out_dir"];
  return report;
}

registerTask("sanitise.collect_one", collectOne);
registerTask("sanitise.sanitise_file", sanitiseFile);
registerTask("sanitise.export", ({ bid, keep }: { bid: string; keep?: string[] }) =>
  sanitiseToArchive(bundleRoot(bid), join(EXPORTS_DIR, bid + "-sanitised.tgz"), keep));
