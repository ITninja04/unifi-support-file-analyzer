/** Scan a bundle for personal data and secrets before it leaves the machine.
 *
 * A UniFi support file is routinely uploaded to a vendor or attached to a
 * forum post, and it carries far more than diagnostics: RADIUS and CA private
 * keys, OpenVPN configuration, the WAN address, every DHCP hostname on the
 * network, the domains those devices resolved, and whatever
 * `password`/`secret`/`token` fields the running configuration happens to
 * hold. This finds those so the decision to share is an informed one.
 *
 * Two rules shape the implementation:
 *
 *   * **Never print the secret.** Every sample is masked before it leaves
 *     this module. A scanner whose report has to be handled as carefully as
 *     the file it scanned has not helped anybody.
 *
 *   * **Report location, not content.** The useful output is "this file holds
 *     4 private keys", which is enough to decide what to strip or redact. The
 *     raw values stay in the bundle where they already were.
 *
 * This runs on demand rather than as part of the standard analysis: it reads
 * every byte of every text file in the bundle, which is far more work than
 * the targeted log passes elsewhere.
 */
import { closeSync, openSync, readSync, readdirSync, statSync } from "node:fs";

import { bundleRoot } from "./bundle.ts";
import { openLog } from "./logutil.ts";
import { mapFiles } from "./parallel.ts";
import { registerTask } from "./tasks.ts";

// Per-file read cap; a handful of logs are enormous and the same patterns
// recur, so scanning the head is enough to say what a file contains.
export const MAX_BYTES_PER_FILE = 6 * 1024 * 1024;
export const MAX_SAMPLES = 6;
// Occurrence counts mislead badly here: one certificate subject repeated in a
// VPN log produced 2,610 "email addresses" from a single address. What matters
// for a sharing decision is how many DISTINCT values would leave with the file.
export const MAX_DISTINCT_TRACKED = 60000;
export const BINARY_SNIFF = 4096;

export const SKIP_SUFFIXES: readonly string[] = [
  ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".pdf",
  ".zip", ".tar", ".bin", ".db", ".sqlite", ".wt", ".turtle",
];
// smemcap archives are process memory maps: no user data, and very large
export const SKIP_PARTS: readonly string[] = [
  "/mem_snapshot/", "/mongodb/", "/diagnostic.data/",
];

export const PRIVATE_IP_RE =
  /^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.)/;

// Hostnames that are local by construction, plus vendor infrastructure that is
// not meaningfully "a site the user visited".
export const LOCAL_DOMAIN_RE =
  /\.(?:local|lan|home|internal|arpa|localdomain|invalid|test|example)$/i;

// Registries that hand out names under a two-level suffix, so the registrable
// part of "news.bbc.co.uk" is "bbc.co.uk", not "co.uk". Taking the last two
// labels there kept the organisation name out of the domain tally and, worse,
// left it standing in the sanitised export. A full public-suffix list is
// thousands of entries; these are the common two-level suffixes a home
// network's logs actually resolve. The sanitiser uses the same list, so the
// scan and the export agree on what the registrable part is.
export const TWO_LEVEL_SUFFIXES: ReadonlySet<string> = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
  "co.jp", "ne.jp", "or.jp", "ac.jp",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.nz", "net.nz", "org.nz",
  "com.br", "net.br", "org.br",
  "com.mx", "com.ar", "co.za", "org.za",
  "com.cn", "net.cn", "org.cn", "com.tw", "com.hk", "com.sg",
  "co.in", "net.in", "org.in", "co.kr", "or.kr",
  "co.il", "org.il", "com.tr", "com.pl", "com.ru",
]);

/** The registrable tail of a name: the part a person or organisation actually
 * registered, which is what replacement and aggregation should key on. Two
 * labels normally, three when the last two are a public suffix like co.uk. */
export function registrableDomain(value: string): string {
  const parts = value.toLowerCase().replace(/\.+$/, "").split(".");
  if (parts.length >= 3 && TWO_LEVEL_SUFFIXES.has(parts.slice(-2).join("."))) {
    return parts.slice(-3).join(".");
  }
  return parts.length >= 2 ? parts.slice(-2).join(".") : value.toLowerCase();
}

// The textual shapes of an IPv6 address this scanner accepts: the full eight
// colon-separated groups, or a "::" compression with at least two hex groups
// in total. Kept deliberately strict, because almost everything in a log is
// colon-separated: anything looser swallows hardware addresses (six two-hex
// groups, no "::"), timestamps (11:57:25), and ordinary key:value fields.
// None of those can match here — they have neither a "::" nor eight groups.
const IPV6_SRC = [
  "(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}",                                  // full form
  "(?:[0-9a-f]{1,4}:){2,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?",   // a:b::(c…)
  "[0-9a-f]{1,4}::[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5}",                 // a::b(:c…)
  "::[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){1,6}",                              // ::a:b(:c…)
].join("|");

// Anchored form, for asking whether one whole token (a path component, say)
// is an address on its own.
export const IPV6_SHAPE_RE = new RegExp(`^(?:${IPV6_SRC})$`, "i");

// Each entry is (severity, label, pattern). The patterns carry the /g flag
// because they are only ever driven through String.matchAll (the finditer
// equivalent), which works on a private copy and leaves lastIndex alone —
// exec/test on these shared objects would not be safe to mix in.
export const PATTERNS: Record<string, readonly [string, string, RegExp]> = {
  private_key: [
    "critical", "Private key",
    /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g],
  password_hash: [
    "critical", "Password hash",
    /\$(?:1|2[aby]?|5|6|y|argon2[a-z]*)\$[A-Za-z0-9.\/+$=,]{10,}/g],
  credential_field: [
    "critical", "Password / secret / token field",
    /["']?(?<k>[A-Za-z_.\-]*(?:password|passwd|passphrase|secret|psk|token|apikey|api_key|privkey|private_key|credential)[A-Za-z_.\-]*)["']?\s*[:=]\s*["']?(?<v>[^\s"',;}{]{4,})/gi],
  totp_seed: [
    "critical", "TOTP / MFA seed",
    /(?:otpauth:\/\/|\b(?:totp|mfa|otp)[_-]?(?:secret|seed|key)\b\s*[:=]\s*\S{8,})/gi],
  jwt: [
    "major", "JSON Web Token",
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g],
  email: [
    "major", "Email address",
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g],
  public_ip: [
    "major", "Public IP address",
    // \b fails where an address is embedded in an identifier, as in the
    // monitoring command line "-B203.0.113.42-": a letter and a digit are
    // both word characters, so there is no boundary between them and the
    // address is missed entirely. Excluding only digits and dots either
    // side catches those without matching parts of longer numbers.
    // Trailing letters mean this is part of an identifier, not an address:
    // a firmware string such as "v5.1.31.5acc35d" contains four
    // dot-separated numbers and would otherwise be rewritten, leaving a
    // support engineer with a corrupted version number. A letter *before*
    // the address is fine and must still match, as in the monitoring
    // command line "-B203.0.113.42-".
    /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]|[A-Za-z])/g],
  public_ipv6: [
    "major", "Public IPv6 address",
    // The same boundary trick as above: \b fails between a letter and a
    // digit, so hex chars, ":" and "." are excluded on both sides instead.
    // A trailing letter past the hex range means an identifier, and is
    // rejected the way the IPv4 pattern rejects "5acc35d". The accepted
    // shapes live in IPV6_SRC above, strict on purpose so that MACs,
    // timestamps and ordinary colon-separated fields can never match.
    new RegExp(`(?<![0-9a-f:.])(?:${IPV6_SRC})(?![0-9a-z:.])`, "gi")],
  domain: [
    "minor", "External domain / site",
    // Starts at a token boundary. Note a known limit: hyphens are legal in
    // a label, so a monitoring command line such as
    // "eth9-mon8-198.51.100.7-google.com" still matches as a single name.
    // The sanitiser therefore replaces only the registrable tail of a
    // match, and a name buried inside an identifier like that can survive.
    // Those are the gateway's own monitoring targets (ui.com, google.com),
    // not anything about the person using it.
    /(?<![A-Za-z0-9._-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|uk|de|fr|nl|tv|me|app|dev|cloud|ai|info|biz|edu|gov|xyz|online|shop|site)\b/gi],
  mac_address: [
    "minor", "MAC address",
    // same boundary problem as addresses above
    /(?<![0-9a-f:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f:])/gi],
};

// Values that match a credential-ish key but carry nothing sensitive.
export const EMPTY_VALUES =
  /^(?:null|nil|none|false|true|0|1|-|\[\]|\{\}|\*+|x+|redacted|hidden|changeme|<[^>]*>|\$\{[^}]*\})$/i;

// systemd talks about its own units constantly, and those unit names contain
// the word "password" while the "value" is just a status word. Left in, one
// unit produces thousands of bogus critical hits across the daemon logs.
export const SYSTEMD_UNIT_SUFFIX: readonly string[] = [
  ".service", ".socket", ".path", ".timer", ".mount",
  ".device", ".slice", ".scope", ".target", ".automount",
  ".swap",
];
// Log lines are commonly prefixed with the source file that emitted them
// ("vpn_private_key.go: starting refresh"), which reads as key = value to any
// pattern like this one. So does a jq path in a config-migration script.
export const SOURCE_FILE_SUFFIX: readonly string[] = [
  ".go", ".js", ".ts", ".py", ".java", ".rb", ".rs", ".c",
  ".cpp", ".h", ".sh", ".php", ".cs",
];
// Keys that merely contain a secret-ish word but hold nothing sensitive.
export const BENIGN_KEYS = new Set([
  "ctokens", "tokens", "password_revision", "token_type",
  "tokenizer", "secretkeyref", "password_last_changed",
]);
export const EXPRESSION_VALUE = /^[.(\[$]/;

// Addresses that are part of the software, not of the network's owner: kernel
// and library copyright banners, package maintainer fields, certificate
// subjects. They are real strings but reporting them as "personal data" badly
// overstates what sharing the bundle would expose.
export const BOILERPLATE_CONTEXT =
  /copyright|\bauthor(?:s|ed)?\b|maintainer|<.*@.*>.*all rights|\bLicen[sc]e\b|written by|bug[- ]report|VERIFY OK|subject=|issuer=|\bCN\s*=|\bemailAddress\s*=/i;

export const SYSTEMD_STATUS =
  /^(?:succeeded|failed|started|stopped|starting|stopping|active|inactive|deactivating|activating|dead|exited|running|listening|waiting|mounted|reached|watching|created|removed|skipped|reloading)\.?$/i;

/** str.strip(chars): remove any leading/trailing run of the given characters. */
function stripChars(s: string, chars: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && chars.includes(s[start]!)) start += 1;
  while (end > start && chars.includes(s[end - 1]!)) end -= 1;
  return s.slice(start, end);
}

/** str.lstrip(chars): remove a leading run of the given characters. */
function lstripChars(s: string, chars: string): string {
  let start = 0;
  while (start < s.length && chars.includes(s[start]!)) start += 1;
  return s.slice(start);
}

export function maskValue(v: string): string {
  v = stripChars(v.trim(), "\"'");
  if (v.length <= 4) {
    return "*".repeat(v.length);
  }
  return `${v.slice(0, 2)}${"*".repeat(Math.min(v.length - 4, 12))}${v.slice(-2)} (${v.length} chars)`;
}

export function maskEmail(v: string): string {
  // partition("@") / rpartition("."): when a separator is absent the same
  // empty parts fall out, so a single-label domain still masks the same way.
  const at = v.indexOf("@");
  const name = at === -1 ? v : v.slice(0, at);
  const dom = at === -1 ? "" : v.slice(at + 1);
  const dot = dom.lastIndexOf(".");
  const host = dot === -1 ? "" : dom.slice(0, dot);
  const tld = dot === -1 ? dom : dom.slice(dot + 1);
  const keep = name.length > 2 ? name.slice(0, 2) : name.slice(0, 1);
  return `${keep}${"*".repeat(5)}@${host.slice(0, 1)}${"*".repeat(4)}.${tld}`;
}

export function maskIp(v: string): string {
  const [a, b] = v.split(".");
  return `${a}.${b}.x.x`;
}

export function maskIpv6(v: string): string {
  // The IPv4 mask keeps the first two octets; the first hextet is the
  // equivalent amount of routing prefix here.
  return `${v.toLowerCase().split(":")[0]}::x`;
}

export function maskMac(v: string): string {
  const p = v.toLowerCase().split(":");
  return `${p[0]}:${p[1]}:${p[2]}:xx:xx:xx`;
}

export function maskDomain(v: string): string {
  // The registrable part is shown as-is (top_domains lists it anyway); only
  // the subdomain in front of it is masked.
  const vl = v.toLowerCase();
  const reg = registrableDomain(vl);
  if (vl === reg) {
    return vl;
  }
  return `${vl.slice(0, 1)}***.` + reg;
}

export function isPublicIp(v: string): boolean {
  const parts = v.split(".");
  if (parts.length !== 4) {
    return false;
  }
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p)) {
      return false;
    }
    nums.push(Number(p));
  }
  if (nums.some((n) => n > 255)) {
    return false; // version strings like 4.19.152.1
  }
  if (nums[0] === 0 || nums[0]! > 223) {
    return false;
  }
  return !PRIVATE_IP_RE.test(v);
}

/** The eight hextet values of an address in any form IPV6_SRC accepts, or
 * null when the text is not a single well-formed address (for instance a
 * "::" alongside eight explicit groups). */
function ipv6Hextets(v: string): number[] | null {
  const s = v.toLowerCase();
  const dc = s.indexOf("::");
  let head: string[];
  let tail: string[];
  if (dc !== -1) {
    if (s.indexOf("::", dc + 1) !== -1) {
      return null; // at most one compression
    }
    head = dc === 0 ? [] : s.slice(0, dc).split(":");
    tail = dc + 2 >= s.length ? [] : s.slice(dc + 2).split(":");
  } else {
    head = s.split(":");
    tail = [];
  }
  const groups = head.length + tail.length;
  if (dc === -1 ? groups !== 8 : groups > 7) {
    return null;
  }
  const out: number[] = [];
  for (const part of head) out.push(parseInt(part, 16));
  for (let i = groups; i < 8; i++) out.push(0);
  for (const part of tail) out.push(parseInt(part, 16));
  return out.some((n) => Number.isNaN(n) || n > 0xffff) ? null : out;
}

export function isPublicIpv6(v: string): boolean {
  const g = ipv6Hextets(v);
  if (g === null) {
    return false;
  }
  if (g.every((n) => n === 0)) {
    return false; // unspecified ::, the 0.0.0.0 of IPv6
  }
  if (g.slice(0, 7).every((n) => n === 0) && g[7] === 1) {
    return false; // loopback ::1
  }
  if ((g[0]! & 0xffc0) === 0xfe80) {
    return false; // link-local fe80::/10, minted per segment, says nothing
  }
  if ((g[0]! & 0xfe00) === 0xfc00) {
    return false; // unique local fc00::/7, this network's own 10.x equivalent
  }
  if ((g[0]! & 0xff00) === 0xff00) {
    // Multicast ff00::/8. The well-known groups every IPv6 segment talks to
    // (all-nodes ff02::1, mDNS ff02::fb, DHCPv6 ff02::1:2) are protocol
    // constants that identify nobody — the IPv4 side excludes 224.0.0.251
    // for the same reason — and rewriting them would corrupt the meaning of
    // every MLD and neighbour-discovery line. The one exception is a
    // solicited-node address ff02::1:ffxx:xxxx, whose low 24 bits are copied
    // from the interface identifier it was derived for: that residue does
    // identify a device, so it stays reportable and replaceable.
    return g[0] === 0xff02 && g[1] === 0 && g[2] === 0 && g[3] === 0 &&
      g[4] === 0 && g[5] === 1 && (g[6]! & 0xff00) === 0xff00;
  }
  if (g[0] === 0x2001 && g[1] === 0x0db8) {
    return false; // documentation 2001:db8::/32 — the sanitiser's own stand-ins
  }
  return true;
}

export function looksBinary(path: string): boolean {
  try {
    const fd = openSync(path, "r");
    try {
      const buf = Buffer.alloc(BINARY_SNIFF);
      const n = readSync(fd, buf, 0, BINARY_SNIFF, 0);
      return buf.subarray(0, n).includes(0);
    } finally {
      closeSync(fd);
    }
  } catch {
    return true;
  }
}

/** Return [sample, context] or null to drop the hit.
 *
 * With reveal=false (the default) the sample is masked, so the report is safe
 * to screenshot or paste. With reveal=true the raw value is returned instead -
 * used only for the local "reveal" view, where the point is to identify
 * exactly which address or credential is exposed.
 */
export function classify(
  key: string,
  m: RegExpMatchArray,
  line: string,
  reveal = false,
): [string, string | null] | null {
  if (key === "credential_field") {
    const val = m.groups!["v"]!.trim();
    const k = m.groups!["k"]!;
    if (EMPTY_VALUES.test(val) || SYSTEMD_STATUS.test(val)) {
      return null;
    }
    const kl = k.toLowerCase();
    if (SYSTEMD_UNIT_SUFFIX.some((s) => kl.endsWith(s)) ||
        SOURCE_FILE_SUFFIX.some((s) => kl.endsWith(s))) {
      return null;
    }
    if (BENIGN_KEYS.has(lstripChars(kl, "._-")) || kl.endsWith("error")) {
      return null;
    }
    if (EXPRESSION_VALUE.test(val)) {
      return null;
    }
    return [`${k} = ${reveal ? val : maskValue(val)}`, null];
  }
  if (key === "email") {
    const v = m[0];
    // log lines are full of things shaped like addresses that are not:
    // systemd unit templates (getty@tty1.service) above all
    if ([".png", ".js", ".css", ".ts"].some((s) => v.endsWith(s)) ||
        SYSTEMD_UNIT_SUFFIX.some((s) => v.toLowerCase().endsWith(s))) {
      return null;
    }
    // a path such as /var/log/rabbitmq/rabbitmq@localhost.log
    if (m.index! > 0 && "/\\".includes(line[m.index! - 1]!)) {
      return null;
    }
    if (BOILERPLATE_CONTEXT.test(line)) {
      return null;
    }
    return [reveal ? v : maskEmail(v), null];
  }
  if (key === "public_ip") {
    const v = m[0];
    if (!isPublicIp(v)) {
      return null;
    }
    return [reveal ? v : maskIp(v), null];
  }
  if (key === "public_ipv6") {
    const v = m[0];
    if (!isPublicIpv6(v)) {
      return null;
    }
    return [reveal ? v : maskIpv6(v), null];
  }
  if (key === "domain") {
    const v = m[0].toLowerCase();
    if (LOCAL_DOMAIN_RE.test(v) || v.length > 100) {
      return null;
    }
    return [reveal ? v : maskDomain(v), registrableDomain(v)];
  }
  if (key === "mac_address") {
    const v = m[0];
    return [reveal ? v : maskMac(v), null];
  }
  if (key === "private_key") {
    return [m[0], null];
  }
  if (key === "password_hash") {
    const raw = m[0];
    if (reveal) {
      return [raw, null];
    }
    // The pattern guarantees a non-empty algorithm id between the first two
    // "$", so this always renders as "$<alg>$************".
    const alg = raw.split("$")[1] ?? "";
    return [`${alg ? "$" + alg + "$" : alg}${"*".repeat(12)}`, null];
  }
  const raw = m[0];
  return [reveal ? raw : maskValue(raw), null];
}

/** Scan a single file. Runs in a worker, so it takes and returns only plain
 * data. */
export async function scanOne(task: [string, string, boolean]): Promise<Record<string, any>> {
  const [pathStr, rel, reveal] = task;
  const hits: Record<string, { count: number; samples: string[] }> = {};
  const distinct: Record<string, Set<string>> = {};
  const domains: Record<string, number> = {};
  let read = 0;
  let wasTruncated = false;
  try {
    for await (const line of openLog(pathStr)) {
      read += line.length;
      if (read > MAX_BYTES_PER_FILE) {
        wasTruncated = true;
        break;
      }
      for (const [key, [, , rx]] of Object.entries(PATTERNS)) {
        for (const m of line.matchAll(rx)) {
          const got = classify(key, m, line, reveal);
          if (got === null) {
            continue;
          }
          const [sample, extra] = got;
          const h = (hits[key] ??= { count: 0, samples: [] });
          h.count += 1;
          const d = (distinct[key] ??= new Set());
          if (d.size < MAX_DISTINCT_TRACKED) {
            d.add(sample);
          }
          if (h.samples.length < MAX_SAMPLES && !h.samples.includes(sample)) {
            h.samples.push(sample);
          }
          if (key === "domain" && extra) {
            domains[extra] = (domains[extra] ?? 0) + 1;
          }
        }
      }
    }
  } catch {
    // read or decompression failure (Python's OSError / RuntimeError /
    // UnicodeDecodeError): report the file as skipped rather than fail the run
    return { rel, skipped: true };
  }

  const rank: Record<string, number> = { critical: 0, major: 1, minor: 2 };
  let record: Record<string, any> | null = null;
  if (Object.keys(hits).length) {
    const worst = Math.min(...Object.keys(hits).map((k) => rank[PATTERNS[k]![0]]!));
    let size: number;
    try {
      size = statSync(pathStr).size;
    } catch {
      size = 0;
    }
    record = {
      path: rel,
      bytes: size,
      truncated: wasTruncated,
      severity: ["critical", "major", "minor"][worst],
      categories: Object.entries(hits)
        .sort((a, b) => rank[PATTERNS[a[0]]![0]]! - rank[PATTERNS[b[0]]![0]]!)
        .map(([k, h]) => ({
          key: k, label: PATTERNS[k]![1], severity: PATTERNS[k]![0],
          count: h.count, distinct: distinct[k]?.size ?? 0,
          samples: h.samples,
        })),
    };
  }
  return {
    rel, skipped: false, truncated: wasTruncated,
    record, domains,
    counts: Object.fromEntries(
      Object.entries(hits).map(([k, h]) => [k, h.count])),
    distinct: Object.fromEntries(
      Object.entries(distinct).map(([k, v]) => [k, [...v]])),
  };
}

/** Every path under root (files and directories), in Python's sorted(Path)
 * order: component by component, so "a/b" sorts before "a.txt" — a shorter
 * matching prefix wins. File order feeds the deterministic tie-breaks in the
 * report, so the walk must sort the way the original did, not by whole
 * strings. Like rglob("**"), recursion does not follow directory symlinks and
 * unreadable directories are silently skipped.
 */
function rglobSorted(root: string): { path: string; parts: string[] }[] {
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
      out.push({ path, parts: eparts });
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

export async function scanBundle(
  root: string,
  reveal = false,
  workers?: number | null,
): Promise<Record<string, any>> {
  const files: Record<string, any>[] = [];
  const totals: Record<string, number> = {};
  const allDistinct: Record<string, Set<string>> = {};
  const domains: Record<string, number> = {};
  let scanned = 0;
  let truncated = 0;
  let skipped = 0;

  const tasks: [string, string, boolean][] = [];
  for (const { path, parts } of rglobSorted(root)) {
    let isFile: boolean;
    try {
      isFile = statSync(path).isFile();
    } catch {
      isFile = false; // a broken symlink is not a file
    }
    if (!isFile) {
      continue;
    }
    // rel is joined with "/" from the walked name parts, never the platform
    // separator: backslashes would both display wrongly and defeat the
    // "/mem_snapshot/" skip checks below
    const rel = parts.join("/");
    const name = parts[parts.length - 1]!;
    if (SKIP_SUFFIXES.some((s) => name.endsWith(s)) ||
        SKIP_PARTS.some((s) => ("/" + rel).includes(s))) {
      skipped += 1;
      continue;
    }
    const compressed = name.endsWith(".gz") || name.endsWith(".zst");
    if (!compressed && looksBinary(path)) {
      skipped += 1;
      continue;
    }
    tasks.push([path, rel, reveal]);
  }

  for (const res of await mapFiles("pii.scan_one", tasks, workers)) {
    if (res.skipped) {
      skipped += 1;
      continue;
    }
    scanned += 1;
    if (res.truncated) {
      truncated += 1;
    }
    for (const [d, n] of Object.entries(res.domains as Record<string, number>)) {
      domains[d] = (domains[d] ?? 0) + n;
    }
    for (const [key, n] of Object.entries(res.counts as Record<string, number>)) {
      totals[key] = (totals[key] ?? 0) + n;
      const g = (allDistinct[key] ??= new Set());
      if (g.size < MAX_DISTINCT_TRACKED) {
        for (const v of (res.distinct[key] ?? []) as string[]) {
          g.add(v);
        }
      }
    }
    if (res.record) {
      files.push(res.record);
    }
  }

  const rank: Record<string, number> = { critical: 0, major: 1, minor: 2 };
  const sumDistinct = (f: Record<string, any>): number =>
    f.categories.reduce((acc: number, c: any) => acc + c.distinct, 0);
  files.sort((a, b) =>
    rank[a.severity]! - rank[b.severity]! || sumDistinct(b) - sumDistinct(a));

  const categories = Object.keys(PATTERNS)
    .filter((k) => totals[k])
    .map((k) => ({
      key: k, label: PATTERNS[k]![1], severity: PATTERNS[k]![0],
      count: totals[k] ?? 0, distinct: allDistinct[k]?.size ?? 0,
      files: files.filter((f) =>
        f.categories.some((c: any) => c.key === k)).length,
    }));
  categories.sort((a, b) =>
    rank[a.severity]! - rank[b.severity]! || b.distinct - a.distinct);

  return {
    // Every record, uncapped: the UI promises that all files render and that
    // a search can reach any of them. An earlier cap here quietly broke that
    // promise, and a cap the report does not state reads as "this is
    // everything". A full report on a large bundle is a few MB, which is fine.
    files,
    file_count: files.length,
    categories,
    top_domains: Object.entries(domains)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 40),
    scanned_files: scanned,
    skipped_files: skipped,
    truncated_files: truncated,
    max_bytes_per_file: MAX_BYTES_PER_FILE,
    masked: !reveal,
  };
}

registerTask("pii.scan_one", scanOne);
registerTask("pii.scan", ({ bid, reveal }: { bid: string; reveal?: boolean }) =>
  scanBundle(bundleRoot(bid), reveal));
