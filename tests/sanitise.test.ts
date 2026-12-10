/** Tests for the sanitised export.
 *
 * Three properties have to hold, and the third is the one that is easy to get
 * wrong:
 *
 *   * Secrets are gone. A cleaned file must not contain the password, key or
 *     token that was in the original.
 *
 *   * Diagnostics survive. Timestamps, error text, process names and private
 *     network addresses must be untouched, or the file is safe and useless.
 *
 *   * Replacement is consistent. One real value must map to exactly one
 *     stand-in everywhere it appears, and two different real values must never
 *     collide on the same stand-in. Without that, following a device across
 *     log files stops working, or two machines silently merge into one.
 *
 * Run: bun test tests/sanitise.test.ts
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync, zstdCompressSync, zstdDecompressSync } from "node:zlib";

import { Mapper, sanitiseBundle } from "../analyzer/sanitise.ts";

const SECRET = "sup3rSecretValue123";
const EMAIL = "someone@example.com";
const WAN = "203.0.113.42";
const WAN2 = "198.51.100.9";
const WAN6 = "2a00:1450:4009:80b::200e";
const MAC = "02:1a:2b:3c:4d:5e";
const LAN = "10.10.20.165";

function build(tmp: string): string {
  const root = join(tmp, "bundle");
  mkdirSync(join(root, "unifi", "logs"), { recursive: true });
  mkdirSync(join(root, "cfg"), { recursive: true });
  mkdirSync(join(root, "system", "udapi-config"), { recursive: true });
  writeFileSync(join(root, "system", "udapi-config", "dnsmasq.lease"),
    `1787912620 ${MAC} ${LAN} DeskPC 01:${MAC}\n` +
    `1787912621 aa:bb:cc:dd:ee:ff 10.10.20.9 Robot-Vac 01:aa\n`);
  writeFileSync(join(root, "cfg", "system.cfg"),
    `password=${SECRET}\n` +
    `x_passphrase=${SECRET}\n` +
    `admin=${EMAIL}\n` +
    `wan.ip=${WAN}\n` +
    `lan.ip=${LAN}\n` +
    `mac=${MAC}\n`);
  writeFileSync(join(root, "cfg", "server.key"),
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEabcdef\n-----END RSA PRIVATE KEY-----\n");
  // the same identifiers again, in a different file
  writeFileSync(join(root, "unifi", "logs", "server.log"),
    `2026-08-27T11:57:25,960+01:00 <webapi-1> ERROR system - peer ${WAN} up\n` +
    `2026-08-27T11:58:00,000+01:00 <webapi-2> WARN dev - client ${MAC} at ${LAN}\n` +
    `2026-08-27T11:59:00,000+01:00 <webapi-3> INFO api - second peer ${WAN2}\n` +
    `2026-08-27T12:00:00,000+01:00 <webapi-4> INFO api - resolved news.bbc.co.uk\n` +
    `2026-08-27T12:01:00,000+01:00 <webapi-5> INFO net - wan6 ${WAN6} reachable\n`);
  writeFileSync(join(root, "unifi", "logs", "other.log"),
    `peer ${WAN} seen again\nclient ${MAC} seen again\n` +
    "DHCPACK(br20) 10.10.20.5 aa:bb:cc:dd:ee:ff DeskPC\n" +
    "device Robot-Vac joined, serial 021a2b3c4d5e dir 02-1a-2b-3c-4d-5e\n" +
    `wan6 ${WAN6} seen again\n` +
    "MLD listener report for ff02::fb on br0\n");
  // Rotated logs arrive compressed, and they hold exactly the same kind of
  // content as the live ones.
  writeFileSync(join(root, "unifi", "logs", "server.log.1.gz"),
    gzipSync(Buffer.from(`archived peer ${WAN} and client ${MAC}\n`)));
  writeFileSync(join(root, "unifi", "logs", "server.log.2.zst"),
    zstdCompressSync(Buffer.from(`older peer ${WAN} and secret=${SECRET}\n`)));
  return root;
}

function read(root: string, rel: string): string {
  return readFileSync(join(root, rel), { encoding: "utf-8" });
}

function isFile(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

const td = mkdtempSync(join(tmpdir(), "sanitise-test-"));
const root = build(td);
const out = join(td, "clean");

let report: Record<string, any>;
let cfg: string;
let srv: string;
let oth: string;
let key: string;
let everything: string;

beforeAll(async () => {
  report = await sanitiseBundle(root, out);
  cfg = read(out, "cfg/system.cfg");
  srv = read(out, "unifi/logs/server.log");
  oth = read(out, "unifi/logs/other.log");
  key = read(out, "cfg/server.key");
  everything = cfg + srv + oth + key;
});

afterAll(() => {
  rmSync(td, { recursive: true, force: true });
});

describe("Secrets are gone", () => {
  test("password removed", () => {
    expect(everything.includes(SECRET)).toBe(false);
  });
  test("private key body removed", () => {
    expect(key.includes("MIIEabcdef")).toBe(false);
  });
  test("key file still looks like a key file", () => {
    expect(key.includes("PRIVATE KEY")).toBe(true);
  });
  test("real email absent", () => {
    expect(everything.includes(EMAIL)).toBe(false);
  });
  test("public address absent", () => {
    expect(everything.includes(WAN)).toBe(false);
  });
  test("second public address absent", () => {
    expect(everything.includes(WAN2)).toBe(false);
  });
  test("hardware address absent", () => {
    expect(everything.includes(MAC)).toBe(false);
  });
  test("public IPv6 address absent", () => {
    expect(everything.includes(WAN6)).toBe(false);
  });
});

describe("IPv6 addresses are replaced like IPv4", () => {
  /** The stand-in that replaced the IPv6 WAN address in the given text. */
  function ip6In(text: string): string {
    return text.split("\n").find((l) => l.includes("wan6"))!
      .split("wan6 ")[1]!.split(" ")[0]!;
  }
  test("stand-in is from the RFC 3849 documentation prefix", () => {
    expect(ip6In(srv)).toBe("2001:db8::1");
  });
  test("one address maps to one stand-in across files", () => {
    expect(ip6In(oth)).toBe(ip6In(srv));
  });
  test("timestamps and hardware addresses survive the IPv6 pass", () => {
    // both are colon-separated and must never read as an address
    expect(srv.includes("2026-08-27T12:01:00,000+01:00")).toBe(true);
    expect(macWords(oth).length).toBeGreaterThan(0);
  });
  test("well-known multicast groups survive", () => {
    // ff02::fb is the mDNS group, a protocol constant like 224.0.0.251:
    // it identifies nobody, and an MLD line stops meaning anything without it
    expect(oth.includes("ff02::fb")).toBe(true);
  });
});

describe("Compressed rotations are cleaned too", () => {
  test("gzip rotation was rewritten, not copied", () => {
    const gz = gunzipSync(readFileSync(join(out, "unifi/logs/server.log.1.gz"))).toString();
    expect(gz.includes(WAN)).toBe(false);
  });
  test("gzip rotation is still valid gzip and readable", () => {
    const gz = gunzipSync(readFileSync(join(out, "unifi/logs/server.log.1.gz"))).toString();
    expect(gz.includes("archived peer")).toBe(true);
  });
  test("gzip rotation uses the same stand-in as the plain log", () => {
    const gz = gunzipSync(readFileSync(join(out, "unifi/logs/server.log.1.gz"))).toString();
    expect(gz.split("peer ")[1]!.split(" ")[0])
      .toBe(srv.split("peer ")[1]!.split(" ")[0]!);
  });
  test("zstd rotation was rewritten", () => {
    const zt = zstdDecompressSync(readFileSync(join(out, "unifi/logs/server.log.2.zst"))).toString();
    expect(zt.includes(WAN)).toBe(false);
  });
  test("zstd rotation had its secret removed", () => {
    const zt = zstdDecompressSync(readFileSync(join(out, "unifi/logs/server.log.2.zst"))).toString();
    expect(zt.includes(SECRET)).toBe(false);
  });
  test("zstd rotation is still valid zstd", () => {
    const zt = zstdDecompressSync(readFileSync(join(out, "unifi/logs/server.log.2.zst"))).toString();
    expect(zt.includes("older peer")).toBe(true);
  });
});

describe("Device names and address spellings", () => {
  test("device name from the lease table is replaced", () => {
    expect(oth.includes("DeskPC")).toBe(false);
  });
  test("second device name is replaced", () => {
    expect(oth.includes("Robot-Vac")).toBe(false);
  });
  test("device names become recognisable stand-ins", () => {
    expect(oth.includes("device")).toBe(true);
  });
  test("hardware address without separators is replaced", () => {
    expect(oth.includes("021a2b3c4d5e")).toBe(false);
  });
  test("hardware address with dashes is replaced", () => {
    expect(oth.includes("02-1a-2b-3c-4d-5e")).toBe(false);
  });
});

describe("Diagnostics survive", () => {
  test("timestamps intact", () => {
    expect(srv.includes("2026-08-27T11:57:25,960+01:00")).toBe(true);
  });
  test("log level and component intact", () => {
    expect(srv.includes("<webapi-1> ERROR system")).toBe(true);
  });
  test("error wording intact", () => {
    expect(srv.includes("peer") && srv.includes("up")).toBe(true);
  });
  test("private network address kept", () => {
    expect(cfg.includes(LAN) && srv.includes(LAN)).toBe(true);
  });
  test("configuration keys kept", () => {
    expect(cfg.includes("x_passphrase=")).toBe(true);
  });
  test("file layout preserved", () => {
    expect(isFile(join(out, "unifi/logs/server.log"))
        && isFile(join(out, "cfg/system.cfg"))).toBe(true);
  });
});

/** The stand-in that replaced the WAN address in the live log. */
function ipMapOf(): string | null {
  let ipMap: string | null = null;
  for (const line of srv.split("\n")) {
    if (line.includes("peer") && line.includes("up")) {
      ipMap = line.split("peer ")[1]!.split(" ")[0]!;
    }
  }
  return ipMap;
}

/** Whitespace-separated words that look like colon-separated MACs. */
function macWords(text: string): string[] {
  return text.replaceAll("\n", " ").split(/\s+/)
    .filter((w) => (w.match(/:/g) ?? []).length === 5);
}

describe("Replacement is consistent", () => {
  test("one address maps to one stand-in across files", () => {
    const othIp = oth.split("\n")[0]!.split("peer ")[1]!.split(" ")[0]!;
    expect(ipMapOf()).toBe(othIp);
  });
  test("one hardware address maps to one stand-in across files", () => {
    const macSrv = macWords(srv);
    const macOth = macWords(oth);
    expect(macSrv.length > 0 && macOth.length > 0 && macSrv[0] === macOth[0]).toBe(true);
  });
  test("two different addresses get different stand-ins", () => {
    const second = srv.split("\n").filter((l) => l.includes("second peer"))[0]!;
    const secondIp = second.split("second peer ")[1]!.trim();
    expect(secondIp).not.toBe(ipMapOf()!);
  });
});

describe("Stand-ins are unmistakably fake", () => {
  test("address is from a reserved documentation range", () => {
    const ipMap = ipMapOf()!;
    expect(["192.0.2.", "198.51.100.", "203.0.113.", "198.18."]
      .some((p) => ipMap.startsWith(p))).toBe(true);
  });
  test("hardware address is from the RFC 7042 documentation block", () => {
    expect(macWords(srv)[0]!.startsWith("00:00:5e:00:53:")).toBe(true);
  });
});

describe("Hardware-address stand-ins never leave reserved space", () => {
  // 300 distinct values: enough to overflow the 256-address documentation
  // block and prove where the overflow lands.
  const macs: string[] = [];
  for (let i = 0; i < 300; i++) {
    macs.push("02:00:00:00:" +
      `${(i >> 8).toString(16).padStart(2, "0")}:${(i & 0xff).toString(16).padStart(2, "0")}`);
  }
  const standins = (() => {
    const mapper = Mapper.fromValues({ mac_address: macs });
    return macs.map((v) => mapper.mac(v));
  })();
  test("the first value starts the RFC 7042 block", () => {
    expect(standins[0]).toBe("00:00:5e:00:53:00");
  });
  test("the first 256 values fill the RFC 7042 block exactly", () => {
    expect(standins[255]).toBe("00:00:5e:00:53:ff");
    expect(standins.slice(0, 256).every((s) => s.startsWith("00:00:5e:00:53:")))
      .toBe(true);
  });
  test("overflow goes to locally-administered space, never a real OUI", () => {
    expect(standins[256]).toBe("06:00:53:00:00:00");
    expect(standins.slice(256).every((s) => s.startsWith("06:00:53:"))).toBe(true);
  });
  test("no two values collide on one stand-in", () => {
    expect(new Set(standins).size).toBe(macs.length);
  });
});

describe("Registrable domains under two-level suffixes", () => {
  test("the organisation label does not survive", () => {
    // "co.uk" is a public suffix, not a domain: replacing only it would
    // ship "bbc" in the cleaned copy.
    expect(srv.includes("bbc")).toBe(false);
  });
  test("the registrable tail becomes one stand-in", () => {
    expect(srv.includes("news.domain1.invalid")).toBe(true);
  });
});

describe("Report is accurate", () => {
  test("counts every file", () => {
    expect(report.files).toBeGreaterThanOrEqual(4);
  });
  test("counts what was replaced", () => {
    expect(report.replacements.public_ip === 2
        && report.replacements.mac_address === 2
        && report.replacements.hostname === 2).toBe(true);
  });
  test("counts IPv6 replacements", () => {
    expect(report.replacements.public_ipv6).toBe(1);
  });
  test("states that nothing here was copied verbatim, omitted or renamed", () => {
    expect(report.copied_verbatim).toEqual([]);
    expect(report.copied_unchanged).toBe(0);
    expect(report.unreadable).toEqual([]);
    expect(report.unreadable_count).toBe(0);
    expect(report.renamed_paths).toEqual([]);
  });
});

describe("Running it twice gives the same output", () => {
  test("output is reproducible", async () => {
    const out2 = join(td, "clean2");
    await sanitiseBundle(root, out2);
    expect(read(out2, "unifi/logs/server.log")).toBe(srv);
  });
});

describe("Categories can be kept when a support engineer needs them", () => {
  let kept: string;
  beforeAll(async () => {
    const out3 = join(td, "clean3");
    await sanitiseBundle(root, out3, ["public_ip"]);
    kept = read(out3, "unifi/logs/server.log");
  });
  test("kept category is left alone", () => {
    expect(kept.includes(WAN)).toBe(true);
  });
  test("other categories still cleaned", () => {
    expect(kept.includes(MAC)).toBe(false);
  });
});

describe("Files that cannot be cleaned, and names that give devices away", () => {
  const td2 = mkdtempSync(join(tmpdir(), "sanitise-test2-"));
  const root2 = join(td2, "bundle");
  const out2 = join(td2, "clean");
  let rep2: Record<string, any>;

  beforeAll(async () => {
    // UniFi names per-device directories after the hardware address, in the
    // dash spelling. One of these addresses also appears in file content;
    // the other exists only as a name.
    mkdirSync(join(root2, "78-45-58-aa-bb-cc"), { recursive: true });
    mkdirSync(join(root2, "12-34-56-78-9a-bc"), { recursive: true });
    writeFileSync(join(root2, "78-45-58-aa-bb-cc", "info.txt"),
      "client 78:45:58:aa:bb:cc associated\n");
    writeFileSync(join(root2, "12-34-56-78-9a-bc", "note.txt"),
      "no addresses in here\n");
    // named like a rotation, but not gzip data at all
    writeFileSync(join(root2, "bad.log.gz"), "this is not gzip data");
    // binary members: one skipped by suffix, one found by the NUL sniff
    writeFileSync(join(root2, "logo.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    writeFileSync(join(root2, "blob.dat"), Buffer.from([0x00, 0x01, 0x02, 0x03]));
    rep2 = await sanitiseBundle(root2, out2);
  });
  afterAll(() => {
    rmSync(td2, { recursive: true, force: true });
  });

  test("an unreadable file is omitted, never copied through raw", () => {
    expect(isFile(join(out2, "bad.log.gz"))).toBe(false);
  });
  test("the omission is reported by name and by count", () => {
    expect(rep2.unreadable).toEqual(["bad.log.gz"]);
    expect(rep2.unreadable_count).toBe(1);
  });
  test("binary members are copied verbatim and the report says which", () => {
    expect(rep2.copied_verbatim).toEqual(["blob.dat", "logo.png"]);
    expect(rep2.copied_unchanged).toBe(2);
    expect(isFile(join(out2, "logo.png")) && isFile(join(out2, "blob.dat"))).toBe(true);
  });
  test("a directory named after a hardware address is renamed", () => {
    // stand-ins number from the sorted value list: 12:34:… sorts first
    expect(isFile(join(out2, "00-00-5e-00-53-01/info.txt"))).toBe(true);
    expect(isFile(join(out2, "78-45-58-aa-bb-cc/info.txt"))).toBe(false);
  });
  test("the renamed directory still correlates with the file contents", () => {
    expect(read(out2, "00-00-5e-00-53-01/info.txt"))
      .toBe("client 00:00:5e:00:53:01 associated\n");
  });
  test("a name alone is enough to earn a mapping", () => {
    // 12:34:56:78:9a:bc appears in no file, only as a directory name
    expect(isFile(join(out2, "00-00-5e-00-53-00/note.txt"))).toBe(true);
    expect(rep2.replacements.mac_address).toBe(2);
  });
  test("renames are reported old to new", () => {
    expect(rep2.renamed_paths).toEqual([
      ["12-34-56-78-9a-bc/note.txt", "00-00-5e-00-53-00/note.txt"],
      ["78-45-58-aa-bb-cc/info.txt", "00-00-5e-00-53-01/info.txt"],
    ]);
  });
});

describe("A zstd member that expands past the cap is omitted, never buffered", () => {
  // The cap is injected small through sanitiseBundle's maxZstdBytes
  // parameter, the way procaudit's tests inject zstdDecompressAll's -
  // a real 1 GiB payload has no place in a test. Production callers use
  // the default cap.
  const td4 = mkdtempSync(join(tmpdir(), "sanitise-test4-"));
  const root4 = join(td4, "bundle");
  const out4 = join(td4, "clean");
  let rep4: Record<string, any>;

  beforeAll(async () => {
    mkdirSync(join(root4, "logs"), { recursive: true });
    writeFileSync(join(root4, "logs", "ok.log.zst"),
      zstdCompressSync(Buffer.from(`peer ${WAN} fine\n`)));
    // ~200 KB pledged from a few hundred compressed bytes: past the 64 KiB
    // cap this run gets, so decompression must stop mid-stream
    writeFileSync(join(root4, "logs", "boom.log.zst"),
      zstdCompressSync(Buffer.alloc(200_000)));
    rep4 = await sanitiseBundle(root4, out4, [], null, 64 * 1024);
  });
  afterAll(() => {
    rmSync(td4, { recursive: true, force: true });
  });

  test("the over-cap member takes the unreadable path and is omitted", () => {
    expect(isFile(join(out4, "logs/boom.log.zst"))).toBe(false);
  });
  test("the omission is reported by name and by count", () => {
    expect(rep4.unreadable).toEqual(["logs/boom.log.zst"]);
    expect(rep4.unreadable_count).toBe(1);
  });
  test("the export itself survives, and members under the cap are cleaned", () => {
    const zt = zstdDecompressSync(readFileSync(join(out4, "logs/ok.log.zst"))).toString();
    expect(zt.includes(WAN)).toBe(false);
    expect(zt.includes("fine")).toBe(true);
  });
});

describe("Hardware-address spellings inside path names", () => {
  const td3 = mkdtempSync(join(tmpdir(), "sanitise-test3-"));
  const root3 = join(td3, "bundle");
  const out3 = join(td3, "clean");
  let rep3: Record<string, any>;

  beforeAll(async () => {
    // One device, spelled three ways in names: bare hex, uppercase dashes,
    // and buried inside a longer filename. The colon spelling in the file
    // contents is what mints the mapping; the names must follow it.
    mkdirSync(join(root3, "784558aabbcc"), { recursive: true });
    mkdirSync(join(root3, "78-45-58-AA-BB-CC"), { recursive: true });
    mkdirSync(join(root3, "deadbeef1234"), { recursive: true });
    writeFileSync(join(root3, "784558aabbcc", "info.txt"),
      "client 78:45:58:aa:bb:cc associated\n");
    writeFileSync(join(root3, "78-45-58-AA-BB-CC", "cfg-78-45-58-aa-bb-cc.txt"),
      "config for 78:45:58:aa:bb:cc\n");
    writeFileSync(join(root3, "deadbeef1234", "note.txt"), "unrelated\n");
    rep3 = await sanitiseBundle(root3, out3);
  });
  afterAll(() => {
    rmSync(td3, { recursive: true, force: true });
  });

  test("a bare-hex directory named after a known address is renamed", () => {
    expect(isFile(join(out3, "00005e005300/info.txt"))).toBe(true);
    expect(read(out3, "00005e005300/info.txt"))
      .toBe("client 00:00:5e:00:53:00 associated\n");
  });
  test("an uppercase dash directory is renamed", () => {
    expect(isFile(join(out3, "00-00-5e-00-53-00", "cfg-00-00-5e-00-53-00.txt")))
      .toBe(true);
  });
  test("no spelling of the real address survives in any output path", () => {
    const spellings = ["784558aabbcc", "78-45-58-aa-bb-cc",
                       "78-45-58-AA-BB-CC", "78:45:58:aa:bb:cc"];
    const outPaths = rep3.renamed_paths.map((p: [string, string]) => p[1]).join(" ");
    expect(spellings.some((s) => outPaths.includes(s))).toBe(false);
  });
  test("twelve hex characters alone do not mint a mapping", () => {
    // "deadbeef1234" could as easily be a hash or a short commit id; with no
    // other evidence the name stays and no stand-in is spent on it
    expect(isFile(join(out3, "deadbeef1234/note.txt"))).toBe(true);
    expect(rep3.replacements.mac_address).toBe(1);
  });
});
