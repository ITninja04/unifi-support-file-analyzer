/** Process audit: surface anything running that is not part of the UniFi stack.
 *
 * A UDM Pro is an appliance, not a general-purpose host. Its root filesystem is a
 * read-only squashfs with a writable overlay, and every legitimate userspace
 * process executes from a system path (/usr/bin, /usr/sbin, /bin, /sbin, /lib,
 * /usr/lib, /usr/share). That makes the platform unusually easy to audit: on a
 * healthy device, *nothing* runs from writable storage, so the interesting
 * question is not "does this binary match a signature" but "is this running from
 * somewhere it could have been written to, and does it belong to the stack".
 *
 * Everything here is heuristic and evidence-first. Nothing is called malicious -
 * findings say what was observed and why it is unusual, because on an appliance
 * the most likely cause of an unrecognized process is a firmware change or a
 * user-installed package (UniFi's own on-boot scripts, Docker, custom add-ons),
 * not an intrusion. The tool's job is to put those in front of you, not to
 * declare a verdict.
 *
 * Because the audit runs over every retained snapshot rather than only the
 * capture instant, a process that ran for one hour three days ago is still
 * caught - which is exactly the case a live `ps` would miss.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
// The original depended on the optional `zstandard` package and degraded
// gracefully when it was absent; here zstd support ships inside node:zlib, but
// the namespace import keeps the same degrade path on a runtime without it.
import * as zlib from "node:zlib";
import { Parser } from "tar";
import { isoUtc } from "./logutil.ts";
import type { OffsetMap } from "./logutil.ts";

const zstdDecompressSync: ((buf: Buffer) => Buffer) | undefined =
  (zlib as any).zstdDecompressSync;

const SNAP_RE = /smemcap_(\d{8})_(\d{6})_/;
const NAME_RE = /\((.*?)\)/s;
// first executable file-backed mapping in smaps is the program itself
const EXEC_MAP_RE = /^[0-9a-f]+-[0-9a-f]+ r-xp \S+ \S+ \d+\s+(\S.*)$/m;
// Only ever used through matchAll, which never touches this literal's
// lastIndex, so the /g flag cannot leak state between calls.
const ANY_MAP_RE = /^[0-9a-f]+-[0-9a-f]+ \S+ \S+ \S+ \d+\s+(\/\S.*)$/gm;

export const USER_HZ = 100;
const KTHREADD_PID = "2";

// Names the kernel gives its own threads. Used only to detect impersonation -
// a real kernel thread carries neither a command line nor an executable.
// (Applied with re.match in the original, i.e. anchored at the start; every
// branch below carries its own ^, so a plain .test() keeps that anchoring.
// The "\n?$" spells out what Python's non-multiline "$" did silently: it also
// matched just before a single trailing newline, and a comm is attacker-chosen
// bytes, so "[x]\n" has to keep matching here.)
export const KERNEL_NAME_RE =
  /^\[.*\]\n?$|^(?:k(?:worker|softirqd|swapd|threadd|devtmpfs|compactd|hugepaged|blockd|auditd|integrityd|throttld)|rcu_|migration\/|irq\/|ksmd|khugepaged|watchdog\/|scsi_|ata_|md\d|jbd2\/|ext4-|xfs-|kdmflush|cpuhp\/|idle_inject\/|netns|kstrp|kdevtmpfs|oom_reaper|writeback|crypto|kblockd|devfreq)/;

// Paths that survive a firmware update only because they are writable - i.e.
// the places an attacker or an add-on can actually put a binary.
export const WRITABLE_EXEC_PREFIXES = [
  "/tmp/", "/var/tmp/", "/dev/shm/", "/run/", "/home/", "/root/",
  "/data/", "/persistent/", "/mnt/.rwfs/", "/srv/", "/var/lib/docker/",
] as const;
// Library injection is only alarming from genuinely temporary storage; Java and
// other runtimes legitimately unpack native libraries under /data and /run.
export const WRITABLE_LIB_PREFIXES = [
  "/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/",
] as const;

export const SYSTEM_EXEC_PREFIXES = [
  "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/share/", "/usr/libexec/",
  "/bin/", "/sbin/", "/lib/", "/opt/",
] as const;

// Expected UniFi OS / Debian base stack. Membership only downgrades a process
// from "unrecognized" to "known"; it never suppresses a path or behaviour flag.
export const KNOWN_PROCESSES = new Set<string>([
  // UniFi OS platform
  "unifi", "unifi-core", "unifi-cloud-agent", "unifi-mq-broker",
  "unifi-identity-update-app", "unifi-mongo-ser", "ubios-udapi-server",
  "udapi-bridge", "uos-agent", "uos-discovery-client", "uos-discovery-",
  "ulcmd", "ulp-go-app", "ulogd", "ustate", "usd", "usdbd", "uhwd", "ubnd",
  "utermd", "rpsd", "lagd", "mcad", "ubnt_monitor", "ubnt-idsips-daemon",
  "ubntmdnsd", "teleportd", "wifiman-proxy", "wifiman-speedtest",
  "dpi-flow-stats", "improxy", "dns-cache-db", "linkcheck", "dpinger",
  "Suricata-Main", "suricata", "smemcap", "uid-agent", "ui-hdd-pwrctl",
  // databases / runtimes the stack ships
  "mongod", "postgres", "beam.smp", "epmd", "erl_child_setup",
  "inet_gethost", "node24", "node", "java",
  // Debian base
  "systemd", "systemd-journal", "systemd-journald", "systemd-udevd",
  "systemd-network", "systemd-networkd", "systemd-logind", "systemd-timesyn",
  "systemd-timesyncd", "systemd-timedat", "systemd-timedated", "udevadm",
  "dbus-daemon", "cron", "agetty", "nginx", "openvpn", "dnsmasq",
  "dnscrypt-proxy", "dnscrypt-prox", "avahi-daemon", "lldpd", "freeradius",
  "syslog-ng", "watchdog", "earlyoom", "networkd-dispat", "hciattach",
  "udhcpc", "busybox-legacy", "arping", "ndisc6", "run-parts", "zstd",
  "sleep", "sh", "dash", "bash", "python3.9", "python3", "master", "qmgr",
  "pickup", "mem_snapshot", "kthreadd", "exe", "logrotate", "systemd-notify",
  "systemd-tmpfile", "systemd-tmpfiles", "systemd-sysctl", "systemd-cgroups",
  // Stock userland utilities. Allowlisting these only silences the name-based
  // check; a hostile use of any of them still trips the path, library and
  // command-line rules, which do not consult this list.
  "curl", "wget", "tar", "gzip", "gunzip", "find", "grep", "sed", "awk",
  "cat", "cp", "mv", "rm", "ls", "date", "mkdir", "chmod", "chown", "df",
  "du", "ip", "iptables", "ip6tables", "ipset", "conntrack", "ping", "ping6",
  "dig", "nslookup", "ss", "netstat", "systemctl", "journalctl", "dpkg",
  "dpkg-query", "apt", "apt-get", "ldconfig", "getty", "login", "su", "sudo",
  "ubnt-tools", "uname", "sync", "touch", "sort", "head", "tail", "wc", "xargs",
]);

// Command lines worth a human look wherever they appear.
export const SUSPICIOUS_CMDLINE: readonly [RegExp, string][] = [
  [/\b(?:curl|wget)\b[^|]*\|\s*(?:ba)?sh/i, "downloads and pipes straight to a shell"],
  [/base64\s+(?:-d|--decode)/i, "decodes base64 inline, a common payload wrapper"],
  [/\bnc\b[^\n]*\s-[a-z]*e\b|\bncat\b[^\n]*--exec/i, "netcat with command execution"],
  [/\/dev\/tcp\/\d|\/dev\/udp\/\d/i, "raw shell network redirection (reverse shell idiom)"],
  [/\b(?:xmrig|minerd|cpuminer|cgminer|ethminer|kdevtmpfsi|kinsing)\b/i,
   "name matches a widely-seen cryptominer or malware family"],
  [/stratum\+tcp:\/\/|--donate-level|pool\.min/i, "mining pool configuration"],
  [/chmod\s+[0-7]*[7531][0-7]*\s+\/(?:tmp|dev\/shm|var\/tmp)\//i,
   "makes a file in temporary storage executable"],
  [/\bsocat\b.*exec:/i, "socat with command execution"],
  [/python[0-9.]*\s+-c\s+['"].*(?:socket|subprocess)/i, "inline Python network/exec one-liner"],
  [/\bnohup\b.*&\s*$/i, "detaches a background process from its session"],
  // Only an actual edit counts. Matching /etc/cron.hourly/ would flag every
  // stock job cron runs, including UniFi's own snapshot script.
  [/\bcrontab\b\s+-[er]\b|>\s*\/etc\/cron|(?:cp|mv|tee)\s+\S+\s+\/etc\/cron/i,
   "modifies scheduled tasks"],
];

// Ports a UniFi gateway has no business serving. Anything here gets looked at
// regardless of which program claims it.
export const NOTABLE_PORTS: Record<string, string> = {
  "23": "telnet", "2323": "telnet (alt)", "4444": "common reverse-shell port",
  "5555": "adb / common backdoor", "6666": "common IRC-bot port",
  "6667": "IRC", "1337": "common backdoor port", "31337": "classic backdoor port",
  "3333": "common mining pool port", "14444": "common mining pool port",
  "9050": "tor socks", "9001": "tor relay",
};

// One decoder everywhere: UTF-8 with invalid bytes replaced, matching the
// original's decode(errors="replace"). ignoreBOM keeps a leading U+FEFF in
// the text - TextDecoder eats it by default where Python's utf-8 codec
// (unlike utf-8-sig) never does.
const DECODER = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });

/** End offset of the zstd frame starting at `off`, or null when the frame (or
 * even its magic) runs past the end of the buffer. The caller hands such a
 * tail to the decompressor, which is silent on a truncated-but-plausible frame
 * and throws on definitive garbage - the same split the original's streaming
 * reader made. A non-frame magic also returns null for the same reason: the
 * decompressor's own "Unknown frame descriptor" is the ZstdError equivalent. */
function zstdFrameEnd(buf: Buffer, off: number): number | null {
  if (off + 4 > buf.length) return null;
  const magic = buf.readUInt32LE(off);
  if ((magic & 0xfffffff0) === 0x184d2a50) {
    // skippable frame: 4-byte magic, 4-byte little-endian size, payload
    if (off + 8 > buf.length) return null;
    const end = off + 8 + buf.readUInt32LE(off + 4);
    return end <= buf.length ? end : null;
  }
  if (magic !== 0xfd2fb528) return null;
  let p = off + 4;
  if (p >= buf.length) return null;
  const fhd = buf[p]!; // frame header descriptor
  p += 1;
  const fcsFlag = fhd >> 6;
  const singleSegment = (fhd & 0x20) !== 0;
  if (!singleSegment) p += 1; // window descriptor
  p += [0, 1, 2, 4][fhd & 0x03]!; // dictionary id
  p += fcsFlag === 0 ? (singleSegment ? 1 : 0) : [0, 2, 4, 8][fcsFlag]!; // content size
  while (true) { // blocks: 3-byte little-endian header, then payload
    if (p + 3 > buf.length) return null;
    const bh = buf[p]! | (buf[p + 1]! << 8) | (buf[p + 2]! << 16);
    p += 3;
    p += ((bh >> 1) & 3) === 1 ? 1 : bh >> 3; // an RLE block stores one byte
    if (bh & 1) break; // last block
  }
  if (fhd & 0x04) p += 4; // content checksum
  return p <= buf.length ? p : null;
}

/** Decompress every zstd frame in the buffer, the way the original's
 * streaming reader did: frames concatenate, a truncated final frame yields
 * what it can, and trailing garbage throws so the snapshot is skipped rather
 * than half-read. zstdDecompressSync alone stops silently after the first
 * frame, which would both hide appended frames and count a garbage-suffixed
 * snapshot the original refused. */
function zstdDecompressAll(raw: Buffer): Buffer {
  const parts: Buffer[] = [];
  let off = 0;
  while (off < raw.length) {
    const end = zstdFrameEnd(raw, off);
    if (end === null) {
      parts.push(zstdDecompressSync!(raw.subarray(off)));
      break;
    }
    parts.push(zstdDecompressSync!(raw.subarray(off, end)));
    off = end;
  }
  return parts.length === 1 ? parts[0]! : Buffer.concat(parts);
}

// Python's whitespace differs from JS \s at the margins: \x1c-\x1f and \x85
// are Python whitespace but not JS, U+FEFF the reverse. Field indexing in
// stat/netstat/ps lines rides on the split, so use Python's class exactly.
const PY_WS =
  "\\t\\n\\x0b\\f\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const PY_WS_RUN = new RegExp(`[${PY_WS}]+`);
const PY_WS_ONE = new RegExp(`[${PY_WS}]`);
const PY_WS_EDGE = new RegExp(`^[${PY_WS}]+|[${PY_WS}]+$`, "g");

/** Python str.split() with no separator: split on whitespace runs, no empties. */
function pySplit(s: string): string[] {
  return s.split(PY_WS_RUN).filter((x) => x.length > 0);
}

/** Python's int(): an optionally signed run of digits, allowing single
 * underscores between digit groups as int() does; anything else throws,
 * because parseInt/Number silently coerce the garbage that a corrupt stat
 * line contains and the caller relies on the throw to skip it. (Non-ASCII
 * Unicode digits, which int() would also take, stay rejected - Number cannot
 * convert them and they cannot appear in a /proc stat field.) */
function pyInt(s: string): number {
  if (!/^[+-]?\d+(?:_\d+)*$/.test(s)) {
    throw new Error(`invalid literal for int(): ${s}`);
  }
  return Number(s.replaceAll("_", ""));
}

/** Python's round(): half-to-even, where Math.round is half-up. The two only
 * disagree on exact halves (e.g. 150 ticks / 100 Hz), but cpu_seconds is a
 * cached JSON value so even that one-second difference would break parity. */
function pyRound(x: number): number {
  const floor = Math.floor(x);
  if (x - floor !== 0.5) return Math.round(x);
  return floor % 2 === 0 ? floor : floor + 1;
}

/** Python str.strip(): trims Python's whitespace set, where JS trim() would
 * also eat a BOM and leave \x1c-\x1f and \x85 behind. */
function pyStrip(s: string): string {
  return s.replace(PY_WS_EDGE, "");
}

/** str.splitlines() over file text: Python also breaks lines on \v \f
 * \x1c-\x1e \x85 \u2028 \u2029, and leaves no trailing empty line for a
 * final terminator. (read_text's universal newlines fold \r and \r\n into
 * \n first, so the combined boundary set is this one.) */
function splitLines(text: string): string[] {
  const lines = text.split(/\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/);
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/** Naive snapshot wall-clock time as ms-as-if-UTC, or null when the name does
 * not carry one. Impossible dates throw rather than roll over, as strptime's
 * ValueError did (that error was never caught, so it propagates here too). */
function snapTime(name: string): number | null {
  const m = SNAP_RE.exec(name);
  if (!m) return null;
  const s = m[1]! + m[2]!;
  const y = +s.slice(0, 4), mo = +s.slice(4, 6), d = +s.slice(6, 8);
  const h = +s.slice(8, 10), mi = +s.slice(10, 12), sec = +s.slice(12, 14);
  // Date.UTC reads years 0-99 as 1900+y, so build the instant at a fixed leap
  // year and pin the real year afterwards; strptime accepted 0001-0099
  // (datetime rejects only year 0, hence the explicit y >= 1 check).
  const dt = new Date(Date.UTC(2000, mo - 1, d, h, mi, sec));
  dt.setUTCFullYear(y);
  if (y < 1 || dt.getUTCFullYear() !== y || dt.getUTCMonth() !== mo - 1 ||
      dt.getUTCDate() !== d || dt.getUTCHours() !== h ||
      dt.getUTCMinutes() !== mi || dt.getUTCSeconds() !== sec) {
    throw new Error(`time data '${s}' does not match format '%Y%m%d%H%M%S'`);
  }
  return dt.getTime();
}

function exeAndLibs(smapsText: string): { exe: string; libs: Set<string> } {
  const m = EXEC_MAP_RE.exec(smapsText);
  const exe = m ? pyStrip(m[1]!) : "";
  const libs = new Set<string>();
  for (const mm of smapsText.matchAll(ANY_MAP_RE)) {
    const p = pyStrip(mm[1]!);
    if (p.endsWith(".so") || p.includes(".so.")) libs.add(p);
  }
  return { exe, libs };
}

interface Proc {
  pid: string;
  ppid: string;
  comm: string;
  cmdline: string;
  exe: string;
  libs: Set<string>;
  threads: number;
  starttime: number;
  cpu_ticks: number;
  has_maps: boolean;
}

/** Regular-file members of an in-memory tar, in archive order.
 *
 * Nothing is ever extracted to disk; member names are used only as keys, the
 * same way tarfile's getmembers()/extractfile() pairing was. `strict` makes a
 * corrupt archive throw the way tarfile.TarError did, so the caller can skip
 * that snapshot instead of silently reading half of it.
 */
function tarFiles(raw: Buffer): Promise<Map<string, Buffer>> {
  // Two payload edge cases where tarfile and node-tar disagree, decided
  // tarfile's way so snapshot_count stays identical: a zero-length payload
  // was a ReadError ("empty file"), skipping the snapshot, while a leading
  // all-zero block was an end-of-archive marker — a *valid* empty archive
  // that still counts. node-tar's strict parser rejects both as
  // "Unrecognized archive format".
  if (raw.length === 0) throw new Error("empty file");
  if (raw.length >= 512 && raw.subarray(0, 512).every((b) => b === 0)) {
    return Promise.resolve(new Map());
  }
  return new Promise((resolve, reject) => {
    const files = new Map<string, Buffer>();
    const parser = new Parser({
      strict: true,
      onReadEntry(entry) {
        // the three regular-file types tarfile's isfile() accepted
        if (entry.type !== "File" && entry.type !== "OldFile" &&
            entry.type !== "ContiguousFile") {
          entry.resume();
          return;
        }
        const chunks: Buffer[] = [];
        entry.on("data", (c: Buffer) => chunks.push(c));
        entry.on("end", () => files.set(String(entry.path), Buffer.concat(chunks)));
      },
    });
    parser.on("error", reject);
    parser.on("end", () => resolve(files));
    parser.end(raw);
  });
}

/** All processes captured by one smemcap snapshot, keyed by pid.
 *
 * A Map rather than an object: pids are numeric strings, and object iteration
 * would reorder them numerically where the original preserved the archive's
 * member order — which the stable sorts downstream depend on.
 */
async function readSnapshot(path: string): Promise<Map<string, Proc>> {
  const procs = new Map<string, Proc>();
  const raw = zstdDecompressAll(readFileSync(path));
  const members = await tarFiles(raw);
  for (const [name, data] of members) {
    if (!name.endsWith("/stat")) continue;
    const pid = name.split("/")[0]!;
    if (!/^\d+$/.test(pid)) continue;
    const stat = DECODER.decode(data);
    const g = NAME_RE.exec(stat);
    const comm = g ? g[1]! : "?";
    const after = pySplit(stat.slice(stat.lastIndexOf(")") + 1));
    if (after.length < 20) continue;
    let ppid: string, cpuTicks: number, threads: number, starttime: number;
    try {
      ppid = after[1]!;
      cpuTicks = pyInt(after[11]!) + pyInt(after[12]!);
      threads = pyInt(after[17]!);
      starttime = pyInt(after[19]!);
    } catch {
      continue;
    }
    let cmd = "";
    const cm = members.get(`${pid}/cmdline`);
    if (cm !== undefined) {
      // NUL separators become spaces; a NUL byte is never part of a multi-byte
      // UTF-8 sequence, so replacing after decoding equals the original's
      // byte-level replace-then-decode.
      cmd = pyStrip(DECODER.decode(cm).replaceAll("\u0000", " "));
    }
    let exe = "";
    let libs = new Set<string>();
    const sm = members.get(`${pid}/smaps`);
    if (sm !== undefined) {
      ({ exe, libs } = exeAndLibs(DECODER.decode(sm)));
    }
    procs.set(pid, {
      pid, ppid, comm, cmdline: cmd,
      exe, libs, threads,
      starttime, cpu_ticks: cpuTicks,
      has_maps: Boolean(exe || libs.size),
    });
  }
  return procs;
}

export interface NetstatSocket {
  proto: string;
  addr: string;
  port: string;
  pid: string;
  program: string;
  listening: boolean;
}

/** Listening sockets with the program that owns them. */
export function parseNetstat(root: string): NetstatSocket[] {
  const p = join(root, "system/network/netstat");
  if (!existsSync(p)) return [];
  const out: NetstatSocket[] = [];
  for (const line of splitLines(readFileSync(p, { encoding: "utf-8" }))) {
    const parts = pySplit(line);
    if (parts.length < 5 ||
        !["tcp", "tcp6", "udp", "udp6"].includes(parts[0]!)) {
      continue;
    }
    const local = parts[3]!;
    const last = parts[parts.length - 1]!;
    const prog = last.includes("/") ? last : "";
    // str.partition("/"): pid before the first slash, name after it
    const slash = prog.indexOf("/");
    const pid = slash >= 0 ? prog.slice(0, slash) : prog;
    const name = slash >= 0 ? prog.slice(slash + 1) : "";
    // str.rpartition(":"): addr before the last colon, port after it
    const colon = local.lastIndexOf(":");
    const addr = colon >= 0 ? local.slice(0, colon) : "";
    const port = colon >= 0 ? local.slice(colon + 1) : local;
    out.push({
      proto: parts[0]!, addr, port,
      pid, program: pyStrip(name),
      listening: line.includes("LISTEN") || parts[0]!.startsWith("udp"),
    });
  }
  return out;
}

/** Python str.split(None, maxsplit): whitespace runs, at most maxsplit splits,
 * the remainder (leading whitespace consumed, the rest verbatim) as the final
 * element. String.prototype.split(sep, limit) truncates instead of keeping
 * the remainder, so this is hand-rolled. */
function pySplitMax(s: string, maxsplit: number): string[] {
  const parts: string[] = [];
  let i = 0;
  const n = s.length;
  const ws = PY_WS_ONE;
  while (true) {
    while (i < n && ws.test(s[i]!)) i++;
    if (i >= n) break;
    if (parts.length === maxsplit) {
      parts.push(s.slice(i));
      break;
    }
    let j = i;
    while (j < n && !ws.test(s[j]!)) j++;
    parts.push(s.slice(i, j));
    i = j;
  }
  return parts;
}

/** Capture-time process table, for the user each process runs as.
 *
 * Keyed by pid — numeric strings again, so a Map keeps them out of object
 * integer-key reordering.
 */
export function parsePs(root: string): Map<string, { user: string; command: string }> {
  const p = join(root, "system/process/ps");
  if (!existsSync(p)) return new Map();
  const rows = new Map<string, { user: string; command: string }>();
  for (const line of splitLines(readFileSync(p, { encoding: "utf-8" })).slice(1)) {
    const parts = pySplitMax(line, 10);
    if (parts.length < 11 || !/^\d+$/.test(parts[1]!)) continue;
    rows.set(parts[1]!, { user: parts[0]!, command: pyStrip(parts[10]!) });
  }
  return rows;
}

function basename(path: string): string {
  return path ? path.slice(path.lastIndexOf("/") + 1) : "";
}

export const NETSTAT_NAME_WIDTH = 13;

/** netstat truncates the program name and can leave a trailing colon, so
 * exact matching against /proc comm never lines up. */
function normProg(name: string): string {
  let s = pyStrip(name);
  while (s.endsWith(":")) s = s.slice(0, -1);
  return s.toLowerCase();
}

/** Whether a netstat program name refers to this process.
 *
 * netstat only ever *shortens* the name, so it must be a prefix of the real
 * one - and treating it as a prefix is only safe when it actually looks
 * truncated. Matching short names by prefix in either direction makes
 * 'systemd' swallow every systemd-* service's sockets.
 */
function progMatches(netstatName: string, procName: string): boolean {
  if (netstatName === procName) return true;
  return netstatName.length >= NETSTAT_NAME_WIDTH &&
    procName.startsWith(netstatName);
}

/** Sockets whose (truncated) program name matches any of these names. */
function matchSockets(
  sockByProg: Map<string, NetstatSocket[]>,
  ...names: string[]
): NetstatSocket[] {
  const out: NetstatSocket[] = [];
  const seen = new Set<string>();
  const cands = names.filter((n) => n).map((n) => normProg(n));
  for (const [prog, socks] of sockByProg) {
    const p = normProg(prog);
    if (!p || !cands.some((c) => progMatches(p, c))) continue;
    for (const s of socks) {
      // serialized (proto, addr, port) tuple: injective even when a field
      // itself contains the joiner byte a plain concatenation would use
      const key = JSON.stringify([s.proto, s.addr, s.port]);
      if (!seen.has(key)) {
        seen.add(key);
        out.push(s);
      }
    }
  }
  return out;
}

interface Rec {
  comm: string;
  exe: string;
  cmdline: string;
  pids: Set<string>;
  first_seen: number;
  last_seen: number;
  peak_threads: number;
  libs: Set<string>;
  kernel_thread: boolean;
  ppids: Set<string>;
  max_cpu_ticks: number;
  snapshots: number;
}

export async function auditProcesses(
  root: string,
  offsets: OffsetMap | null = null,
  bootTimes: number[] | null = null,
): Promise<Record<string, any>> {
  void bootTimes; // accepted for signature parity with the pipeline; unused
  if (typeof zstdDecompressSync !== "function") {
    return { error: "zstandard module not installed" };
  }
  const snapdir = join(root, "system/var/log/mem_snapshot");
  let isDir = false;
  try {
    isDir = statSync(snapdir).isDirectory();
  } catch {
    isDir = false;
  }
  if (!isDir) return { error: "no memory snapshots in this bundle" };

  let snapNames: string[];
  try {
    snapNames = readdirSync(snapdir);
  } catch {
    snapNames = [];
  }
  // glob("smemcap_*.zst") sorted by filename; the smemcap_YYYYMMDD_HHMMSS
  // stamp makes lexicographic order chronological order, which the last_seen
  // assignment below relies on. ([\s\S] because fnmatch's "*" spans newlines
  // in a filename where JS "." would not.)
  const snaps = snapNames.filter((n) => /^smemcap_[\s\S]*\.zst$/.test(n)).sort();
  const psRows = parsePs(root);
  const sockets = parseNetstat(root);
  const sockByProg = new Map<string, NetstatSocket[]>();
  for (const s of sockets) {
    if (s.program) {
      let list = sockByProg.get(s.program);
      if (!list) sockByProg.set(s.program, (list = []));
      list.push(s);
    }
  }

  // Union every process seen across all retained snapshots, keyed by identity
  // rather than pid so a short-lived process is not missed or double-counted.
  // (The key is the (comm, exe, cmdline[:120]) tuple, serialized because Maps
  // compare keys by identity, not structure.)
  const inventory = new Map<string, Rec>();
  let snapshotCount = 0;
  const aware = offsets !== null;
  // datetime.isoformat() parity: naive snapshot times render with no offset
  // suffix, offset-corrected ones as aware UTC with "+00:00". Snapshot stamps
  // are whole seconds, so the naive form never needs a fraction.
  const iso = (ms: number): string =>
    aware ? isoUtc(ms) : new Date(ms).toISOString().slice(0, 19);
  for (const name of snaps) {
    let t = snapTime(name);
    if (t === null) continue;
    if (offsets !== null) t = offsets.toUtc(t);
    let procs: Map<string, Proc>;
    try {
      procs = await readSnapshot(join(snapdir, name));
    } catch {
      continue;
    }
    snapshotCount += 1;
    const kthreaddChildren = new Set<string>();
    for (const q of procs.values()) {
      if (q.ppid === KTHREADD_PID) kthreaddChildren.add(q.pid);
    }
    for (const [pid, q] of procs) {
      const key = JSON.stringify([q.comm, q.exe, q.cmdline.slice(0, 120)]);
      let rec = inventory.get(key);
      if (rec === undefined) {
        rec = {
          comm: q.comm, exe: q.exe,
          cmdline: q.cmdline.slice(0, 400),
          pids: new Set(), first_seen: t, last_seen: t,
          peak_threads: q.threads, libs: new Set(),
          kernel_thread: !q.has_maps && (
            q.ppid === KTHREADD_PID || pid === KTHREADD_PID ||
            kthreaddChildren.has(q.ppid) || q.ppid === "0"),
          ppids: new Set(), max_cpu_ticks: q.cpu_ticks,
          snapshots: 0,
        };
        inventory.set(key, rec);
      }
      rec.pids.add(pid);
      rec.ppids.add(q.ppid);
      rec.last_seen = t;
      rec.first_seen = Math.min(rec.first_seen, t);
      rec.peak_threads = Math.max(rec.peak_threads, q.threads);
      rec.max_cpu_ticks = Math.max(rec.max_cpu_ticks, q.cpu_ticks);
      for (const l of q.libs) rec.libs.add(l);
      rec.snapshots += 1;
    }
  }

  const findings: Record<string, any>[] = [];
  const processes: Record<string, any>[] = [];
  let firstSnapshot: number | null = null;
  for (const r of inventory.values()) {
    if (firstSnapshot === null || r.first_seen < firstSnapshot) {
      firstSnapshot = r.first_seen;
    }
  }

  for (const rec of inventory.values()) {
    const exe = rec.exe, comm = rec.comm, cmd = rec.cmdline;
    const base = basename(exe.replaceAll(" (deleted)", "")) || comm;
    const flags: [string, string, string][] = [];

    const deleted = exe.includes("(deleted)");
    const inWritable = WRITABLE_EXEC_PREFIXES.some((pfx) => exe.startsWith(pfx));
    const inSystem = SYSTEM_EXEC_PREFIXES.some((pfx) => exe.startsWith(pfx));
    const known = KNOWN_PROCESSES.has(base) || KNOWN_PROCESSES.has(comm);

    // A fresh pid in every sighting means a short-lived command re-run on a
    // schedule, not something resident. Snapshots catch such processes
    // mid-exec, before their mappings exist, so the "hiding" heuristics must
    // not fire on them - that noise buries the cases that matter.
    const transient = rec.snapshots < 3 ||
      rec.pids.size > Math.max(2, rec.snapshots * 0.5);
    const persistent = !transient;

    if (deleted) {
      flags.push(["critical", "running from a deleted executable",
        "The binary was unlinked from disk while still running, a " +
        "standard way to leave no file behind for inspection. It can " +
        "also happen benignly right after a package upgrade."]);
    }
    if (inWritable) {
      flags.push(["critical", `executes from writable storage (${exe})`,
        "On this appliance the root filesystem is read-only and every " +
        "stock process runs from a system path. A binary running from " +
        "writable storage was put there after the firmware was built."]);
    } else if (exe && !inSystem) {
      flags.push(["major", `executes from an unusual path (${exe})`,
        "Not one of the system directories the stock firmware uses."]);
    }

    if (!rec.kernel_thread && !exe && cmd === "" && persistent) {
      flags.push(["major", "no executable mapping and no command line",
        "Userspace processes normally have both. Presenting like a " +
        "kernel thread without being a child of kthreadd is a known " +
        "way to hide in a process listing."]);
    }

    // Naming itself after a kernel worker is a standard way to look
    // unremarkable in a process list. Genuine kernel threads have neither a
    // command line nor file-backed mappings, so a kernel-styled name with
    // either one is impersonating rather than hiding badly.
    if (KERNEL_NAME_RE.test(comm) && (cmd || exe)) {
      const evidence = exe ? `executable ${exe}` : `command line ${cmd.slice(0, 120)}`;
      flags.push(["critical",
        "kernel-thread name on a userspace process",
        `Named like a kernel worker but has an ${evidence}. Real ` +
        "kernel threads have neither."]);
    }

    for (const [pattern, why] of SUSPICIOUS_CMDLINE) {
      if (pattern.test(cmd)) {
        flags.push(["critical", `command line ${why}`, cmd.slice(0, 200)]);
        break;
      }
    }

    const badLibs = [...rec.libs]
      .filter((l) => WRITABLE_LIB_PREFIXES.some((p) => l.startsWith(p)))
      .sort();
    if (badLibs.length) {
      flags.push(["critical",
        `loads ${badLibs.length} shared librar` +
        `${badLibs.length === 1 ? "y" : "ies"} from temporary storage`,
        "Libraries under /tmp or /dev/shm are a classic injection " +
        "route: " + badLibs.slice(0, 3).join(", ")]);
    }

    const socks = matchSockets(sockByProg, comm, base);
    const listeningPorts = [...new Set(socks.map((s) => s.port))].sort();
    // own-keys only, like Python's `in dict` — a port string that happens to
    // name an Object.prototype property must not look notable
    const notable: [string, string][] = listeningPorts
      .filter((p) => Object.hasOwn(NOTABLE_PORTS, p))
      .map((p) => [p, NOTABLE_PORTS[p]!]);
    if (notable.length) {
      flags.push(["major", "listens on a notable port: " +
        notable.map(([p, w]) => `${p} (${w})`).join(", "),
        "Ports associated with remote access or mining rather than " +
        "anything a gateway normally serves."]);
    }

    if (!known && !rec.kernel_thread) {
      const sev = socks.length || inWritable ? "major" : "minor";
      flags.push([sev, "not part of the recognized UniFi or Debian stack",
        "This is a name-based check, so a firmware update or an " +
        "add-on you installed can legitimately land here, worth " +
        "identifying rather than assuming either way."]);
    }

    // appeared partway through the retained history
    const appearedLate = firstSnapshot !== null &&
      rec.first_seen > firstSnapshot + 2 * 3_600_000;
    if (appearedLate && persistent && !known && !rec.kernel_thread) {
      flags.push(["major", "first appeared partway through the retained history",
        `Not present before ${iso(rec.first_seen).slice(0, 16)}.`]);
    }

    let pidUser: string | null = null;
    for (const p of rec.pids) {
      const row = psRows.get(p);
      if (row) {
        pidUser = row.user;
        break;
      }
    }
    const entry: Record<string, any> = {
      comm, exe, cmdline: cmd,
      base, known, kernel_thread: rec.kernel_thread,
      transient, user: pidUser,
      pids: [...rec.pids].sort((a, b) => Number(a) - Number(b)).slice(0, 8),
      pid_count: rec.pids.size,
      first_seen: iso(rec.first_seen),
      last_seen: iso(rec.last_seen),
      snapshots: rec.snapshots,
      peak_threads: rec.peak_threads,
      cpu_seconds: pyRound(rec.max_cpu_ticks / USER_HZ),
      listening: socks.map((s) => `${s.proto} ${s.addr}:${s.port}`).slice(0, 10),
      flags: flags.map(([s, t, d]) => ({ severity: s, title: t, detail: d })),
    };
    processes.push(entry);
    if (flags.length) findings.push(entry);
  }

  const rank: Record<string, number> = { critical: 0, major: 1, minor: 2 };

  const worst = (e: Record<string, any>): number => {
    let m = 9;
    for (const f of e.flags) m = Math.min(m, rank[f.severity]!);
    return m;
  };

  findings.sort((a, b) => worst(a) - worst(b) || b.cpu_seconds - a.cpu_seconds);
  // string comparison by code point, as sorted() did — never localeCompare
  processes.sort((a, b) =>
    Number(a.known) - Number(b.known) ||
    (a.comm < b.comm ? -1 : a.comm > b.comm ? 1 : 0));

  // Sockets whose owning program never appeared in any snapshot. A listener
  // with no matching process is worth surfacing, but the comparison has to
  // allow for netstat's truncated names or every long-named service looks
  // like an orphan.
  const procNames: string[] = [];
  for (const e of processes) {
    for (const n of [e.comm, e.base]) {
      if (n) procNames.push(normProg(n));
    }
  }
  const orphanSockets: NetstatSocket[] = [];
  for (const s of sockets) {
    const p = normProg(s.program);
    if (p && !procNames.some((c) => progMatches(p, c))) orphanSockets.push(s);
  }

  const counts: Record<string, number> = {};
  for (const e of findings) {
    const k = ["critical", "major", "minor"][worst(e)]!;
    counts[k] = (counts[k] ?? 0) + 1;
  }

  return {
    processes,
    flagged: findings,
    counts,
    total_processes: processes.length,
    kernel_threads: processes.filter((e) => e.kernel_thread).length,
    unrecognized: processes.filter((e) => !e.known && !e.kernel_thread).length,
    snapshot_count: snapshotCount,
    listening_sockets: sockets.length,
    orphan_sockets: orphanSockets.slice(0, 20).map((s) => ({
      proto: s.proto, addr: s.addr, port: s.port,
      program: s.program, pid: s.pid,
    })),
    history_from: firstSnapshot !== null ? iso(firstSnapshot) : null,
  };
}
