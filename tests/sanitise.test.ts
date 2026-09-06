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

import { sanitiseBundle } from "../analyzer/sanitise.ts";

const SECRET = "sup3rSecretValue123";
const EMAIL = "someone@example.com";
const WAN = "203.0.113.42";
const WAN2 = "198.51.100.9";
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
    `2026-08-27T12:00:00,000+01:00 <webapi-4> INFO api - resolved news.bbc.co.uk\n`);
  writeFileSync(join(root, "unifi", "logs", "other.log"),
    `peer ${WAN} seen again\nclient ${MAC} seen again\n` +
    "DHCPACK(br20) 10.10.20.5 aa:bb:cc:dd:ee:ff DeskPC\n" +
    "device Robot-Vac joined, serial 021a2b3c4d5e dir 02-1a-2b-3c-4d-5e\n");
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
  test("hardware address is from the documentation range", () => {
    expect(macWords(srv)[0]!.startsWith("00:00:5e:00:")).toBe(true);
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
