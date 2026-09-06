/** Tests for the network-side analysis.
 *
 * As with the process audit, a detector that stays silent on a healthy network
 * is indistinguishable from one that is broken, so hostile-looking traffic is
 * synthesised here and each rule is asserted to fire.
 *
 * The parsing cases are the ones that actually bit: TCP entries in a
 * connection table carry a state word that UDP entries do not, and a pattern
 * written against only one shape silently drops the other. That cost 735 of
 * 1,373 rows on a real file, all of them TCP, which is where anything
 * interesting would be.
 *
 * Run: bun test tests/lan.test.ts
 */
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { analyzeLan } from "../analyzer/lan.ts";

const UDP = (src: string, dst: string, dport: string) =>
  `udp      17 23 src=${src} dst=${dst} sport=5000 dport=${dport} ` +
  `packets=2 bytes=200 src=${dst} dst=203.0.113.1 sport=${dport} dport=5000 ` +
  "packets=2 bytes=300 mark=0 use=1";
const TCP = (state: string, src: string, dst: string, dport: string) =>
  `tcp      6 7421 ${state} src=${src} dst=${dst} sport=5000 dport=${dport} ` +
  `packets=8 bytes=3558 src=${dst} dst=203.0.113.1 sport=${dport} dport=5000 ` +
  "packets=7 bytes=3471 [ASSURED] mark=0 use=1";

const tempDirs: string[] = [];

afterAll(() => {
  for (const d of tempDirs) rmSync(d, { recursive: true, force: true });
});

function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "lan-test-"));
  tempDirs.push(d);
  return d;
}

function build(
  td: string, flows: string[], leases: string[] = [], neigh: string[] = [],
): string {
  const root = td;
  mkdirSync(join(root, "system/network"), { recursive: true });
  mkdirSync(join(root, "system/udapi-config"), { recursive: true });
  mkdirSync(join(root, "system/var/log"), { recursive: true });
  writeFileSync(join(root, "system/network/conntrack-dump"), flows.join("\n") + "\n");
  writeFileSync(join(root, "system/udapi-config/dnsmasq.lease"), leases.join("\n"));
  writeFileSync(join(root, "system/network/ip-neigh"), neigh.join("\n"));
  writeFileSync(join(root, "system/var/log/dns-cache-db.log"), "");
  return root;
}

function device(result: Record<string, any>, ip: string): Record<string, any> | null {
  return result.devices.find((d: any) => d.ip === ip) ?? null;
}

function titles(result: Record<string, any>, ip: string): string {
  const d = device(result, ip);
  return d ? d.findings.map((f: any) => f.title).join(" ") : "";
}

describe("Both connection-table shapes parse", () => {
  test("udp and tcp entries parse despite the state word", async () => {
    const flows = [
      UDP("10.10.20.5", "8.8.8.8", "53"),
      TCP("ESTABLISHED", "10.10.20.5", "1.2.3.4", "443"),
      TCP("SYN_SENT", "10.10.20.5", "1.2.3.5", "443"),
      TCP("TIME_WAIT", "10.10.20.5", "1.2.3.6", "443"),
    ];
    const r = await analyzeLan(build(tmp(), flows));
    // udp entries parse
    expect(r.flows_total).toBeGreaterThanOrEqual(1);
    // tcp entries parse despite the state word
    expect(r.external_flows).toBe(4);
  });
});

describe("Suspicious destinations are reported", () => {
  test("notable ports are flagged with the right severity", async () => {
    const flows = [
      TCP("ESTABLISHED", "10.10.30.9", "203.0.113.7", "23"),
      TCP("ESTABLISHED", "10.10.30.10", "203.0.113.8", "4444"),
      TCP("ESTABLISHED", "10.10.30.11", "203.0.113.9", "6667"),
      TCP("ESTABLISHED", "10.10.30.12", "203.0.113.10", "3333"),
      TCP("ESTABLISHED", "10.10.30.13", "203.0.113.11", "445"),
    ];
    const r = await analyzeLan(build(tmp(), flows));
    // telnet flagged
    expect(titles(r, "10.10.30.9")).toContain("23");
    // remote-shell port flagged
    expect(titles(r, "10.10.30.10")).toContain("4444");
    // IRC flagged
    expect(titles(r, "10.10.30.11")).toContain("6667");
    // mining port flagged
    expect(titles(r, "10.10.30.12")).toContain("3333");
    // file sharing over the internet flagged
    expect(titles(r, "10.10.30.13")).toContain("445");
    // telnet is treated as the most serious
    expect(device(r, "10.10.30.9")!.severity).toBe("critical");
  });
});

describe("Behaviour, not just ports", () => {
  test("talking to very many outside addresses is flagged", async () => {
    const flows = [];
    for (let i = 0; i < 60; i++) {
      flows.push(TCP("ESTABLISHED", "10.10.40.2",
                     `203.0.${Math.floor(i / 250)}.${(i % 250) + 1}`, "443"));
    }
    const r = await analyzeLan(build(tmp(), flows));
    expect(titles(r, "10.10.40.2")).toContain("different outside addresses");
  });

  test("bypassing the gateway's DNS is flagged", async () => {
    const flows = Array.from({ length: 5 },
                             () => UDP("10.10.50.3", "9.9.9.9", "53"));
    const r = await analyzeLan(build(tmp(), flows));
    expect(titles(r, "10.10.50.3")).toContain("outside DNS");
  });
});

describe("Ordinary traffic is left alone", () => {
  test("normal web and time traffic is not flagged", async () => {
    const flows = Array.from({ length: 10 },
                             () => TCP("ESTABLISHED", "10.10.20.7", "203.0.113.20", "443"));
    flows.push(UDP("10.10.20.7", "203.0.113.21", "123"));
    const r = await analyzeLan(build(tmp(), flows));
    expect(device(r, "10.10.20.7")!.findings).toHaveLength(0);
  });

  test("telnet between two local machines is not an outside connection", async () => {
    const flows = [TCP("ESTABLISHED", "10.10.20.8", "10.10.1.5", "23")];
    const r = await analyzeLan(build(tmp(), flows));
    expect(device(r, "10.10.20.8")).toBeNull();
  });

  test("the gateway talking to itself is ignored", async () => {
    const flows = [UDP("127.0.0.1", "8.8.8.8", "53")];
    const r = await analyzeLan(build(tmp(), flows));
    expect(r.device_count).toBe(0);
  });
});

describe("Devices are named where the file allows", () => {
  test("name, hardware address and interface resolve", async () => {
    const flows = [TCP("ESTABLISHED", "10.10.20.9", "203.0.113.30", "23")];
    const leases = ["1787912620 00:00:5e:00:53:87 10.10.20.9 ExampleCam " +
                    "01:00:00:5e:00:53:87"];
    const neigh = ["10.10.20.9 dev br20 lladdr 00:00:5e:00:53:87 ref 1 " +
                   "used 96/96/96 probes 2 REACHABLE"];
    const r = await analyzeLan(build(tmp(), flows, leases, neigh));
    const d = device(r, "10.10.20.9");
    // device name resolved from the lease table
    expect(d!.name).toBe("ExampleCam");
    // hardware address resolved
    expect(d!.mac).toBe("00:00:5e:00:53:87");
    // network interface resolved
    expect(d!.interface).toBe("br20");
  });

  test("a file with no connection table says so", async () => {
    const root = join(tmp(), "empty");
    mkdirSync(join(root, "system/network"), { recursive: true });
    writeFileSync(join(root, "system/network/conntrack-dump"), "");
    const r = await analyzeLan(root);
    expect(r.available).toBe(false);
  });
});
