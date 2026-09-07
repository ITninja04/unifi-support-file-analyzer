/** Tests for the privacy scanner.
 *
 * Two properties matter and both are asserted here:
 *
 *   * It finds the things that would actually hurt if the bundle were
 *     uploaded, private keys, credential fields, hashes, the WAN address,
 *     emails.
 *
 *   * It never emits the value it found. A report that has to be handled as
 *     carefully as the file it describes is not useful, so every sample is
 *     checked to confirm the original secret does not appear in it.
 *
 * The negative cases are drawn from real false positives seen on a live
 * bundle: systemd unit names contain "password", unit templates like
 * getty@tty1.service look like email addresses, Go source filenames prefix
 * log lines as "vpn_private_key.go: ...", and QoS counters are called
 * ctokens.
 *
 * Run: bun test tests/pii.test.ts
 */
import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { PATTERNS, classify, registrableDomain, scanBundle } from "../analyzer/pii.ts";

const SECRET = "sup3rSecretValue123";
const EMAIL = "someone@example.com";
const WAN_IP = "203.0.113.42";
const WAN_IP6 = "2a00:1450:4009:80b::200e";

function hits(key: string, line: string): string[] {
  const [, , rx] = PATTERNS[key]!;
  const out: string[] = [];
  for (const m of line.matchAll(rx)) {
    const got = classify(key, m, line);
    if (got) {
      out.push(got[0]);
    }
  }
  return out;
}

describe("Finds what matters", () => {
  test("credential field", () => {
    expect(hits("credential_field", `"password": "${SECRET}"`).length).toBeGreaterThan(0);
  });
  test("wifi psk", () => {
    expect(hits("credential_field", `"x_passphrase": "${SECRET}"`).length).toBeGreaterThan(0);
  });
  test("openvpn password", () => {
    expect(hits("credential_field", `"x_openvpn_password": "${SECRET}"`).length).toBeGreaterThan(0);
  });
  test("private key", () => {
    expect(hits("private_key", "-----BEGIN RSA PRIVATE KEY-----").length).toBeGreaterThan(0);
  });
  test("password hash", () => {
    expect(hits("password_hash", "root:$6$saltsalt$hashhashhashhash:19000").length).toBeGreaterThan(0);
  });
  test("email address", () => {
    expect(hits("email", `contact ${EMAIL} for details`).length).toBeGreaterThan(0);
  });
  test("public IP", () => {
    expect(hits("public_ip", `wan ip ${WAN_IP} up`).length).toBeGreaterThan(0);
  });
  test("JWT", () => {
    expect(hits("jwt", "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefgh").length).toBeGreaterThan(0);
  });
  test("TOTP seed", () => {
    expect(hits("totp_seed", "otpauth://totp/UniFi?secret=ABCD1234").length).toBeGreaterThan(0);
  });
  test("external domain", () => {
    expect(hits("domain", "resolved news.bbc.co.uk ok").length).toBeGreaterThan(0);
  });
  test("MAC address", () => {
    expect(hits("mac_address", "client 02:1a:2b:3c:4d:5e joined").length).toBeGreaterThan(0);
  });
  test("public IPv6, compressed form", () => {
    expect(hits("public_ipv6", `wan6 ${WAN_IP6} up`).length).toBeGreaterThan(0);
  });
  test("public IPv6, full eight-group form", () => {
    expect(hits("public_ipv6", "peer 2606:4700:4700:0:0:0:0:1111 ok").length).toBeGreaterThan(0);
  });
});

describe("IPv6 that is not public, or not an address at all", () => {
  // The first three are local by definition; the fourth is the documentation
  // range this tool's own stand-ins come from; the multicast groups are
  // protocol constants every IPv6 segment talks to, the 224.0.0.251 of IPv6.
  for (const [ip, why] of [
    ["fe80::1", "link-local"],
    ["fd12:3456:789a::1", "unique local"],
    ["fc00::5", "unique local"],
    ["2001:db8::7", "documentation"],
    ["ff02::1", "all-nodes multicast"],
    ["ff02::fb", "mDNS multicast"],
    ["ff02::1:2", "DHCPv6 multicast"],
    ["ff05::1:3", "site multicast"],
    ["0:0:0:0:0:0:0:0", "unspecified"],
  ]) {
    test(`${ip} (${why}) not reported`, () => {
      expect(hits("public_ipv6", `addr ${ip} x`)).toEqual([]);
    });
  }
  test("solicited-node multicast still reported: it embeds device bits", () => {
    // ff02::1:ffxx:xxxx copies the low 24 bits of the interface identifier
    // it was derived for, which is the same residue the sanitiser replaces
    // in the device's real addresses.
    expect(hits("public_ipv6", "ndp solicit ff02::1:ff45:58aa sent").length)
      .toBeGreaterThan(0);
  });
  // Logs are made of colon-separated text, so the shape is strict: a "::" or
  // all eight groups. None of these carry either.
  test("MAC address not swallowed", () => {
    expect(hits("public_ipv6", "client 02:1a:2b:3c:4d:5e joined")).toEqual([]);
  });
  test("timestamp not swallowed", () => {
    expect(hits("public_ipv6", "finished at 11:57:25 ok")).toEqual([]);
  });
  test("DHCP client-id (seven groups) not swallowed", () => {
    expect(hits("public_ipv6", "id 01:02:1a:2b:3c:4d:5e lease")).toEqual([]);
  });
  test("ordinary colon-separated field not swallowed", () => {
    expect(hits("public_ipv6", "dead:beef ratio")).toEqual([]);
  });
  test("masked sample keeps only the first hextet", () => {
    expect(hits("public_ipv6", `wan6 ${WAN_IP6} up`)).toEqual(["2a00::x"]);
  });
});

describe("Never leaks the value", () => {
  const cases: [string, string, string][] = [
    ["credential_field", `"password": "${SECRET}"`, SECRET],
    ["email", `contact ${EMAIL} now`, EMAIL],
    ["public_ip", `wan ip ${WAN_IP} up`, WAN_IP],
    ["public_ipv6", `wan6 ${WAN_IP6} up`, WAN_IP6],
    ["mac_address", "client 02:1a:2b:3c:4d:5e", "02:1a:2b:3c:4d:5e"],
    ["password_hash", "root:$6$saltsalt$hashhashhash:1", "saltsalt"],
  ];
  for (const [key, line, secret] of cases) {
    test(`${key} sample is masked`, () => {
      const out = hits(key, line);
      expect(out.length).toBeGreaterThan(0);
      expect(out.every((s) => !s.includes(secret))).toBe(true);
    });
  }
});

describe("Private addresses are not reported as public", () => {
  for (const ip of ["192.168.1.1", "10.10.20.5", "172.16.4.9", "127.0.0.1",
                    "169.254.3.2", "100.64.1.1", "224.0.0.251"]) {
    test(`${ip} treated as private`, () => {
      expect(hits("public_ip", `addr ${ip} x`)).toEqual([]);
    });
  }
  test("version string not read as an IP", () => {
    expect(hits("public_ip", "kernel 4.19.152.300 build")).toEqual([]);
  });
  test("real public IP still reported", () => {
    expect(hits("public_ip", "peer 8.8.8.8").length).toBeGreaterThan(0);
  });
});

describe("Software boilerplate is not personal data", () => {
  // These mirror the shape of real kernel and library banners without
  // carrying anyone's actual address. What suppresses them is the word
  // "copyright" in the line, not the address, so a fictional one exercises
  // the same path. Please keep them fictional.
  test("kernel copyright banner", () => {
    expect(hits(
      "email", "pps_core: Copyright 2005-2007 Example Author <author@example.org>")).toEqual([]);
  });
  test("library author banner", () => {
    expect(hits(
      "email", "examplevpn: Copyright (C) 2015 A. N. Other <author@example.com>.")).toEqual([]);
  });
  test("package maintainer field", () => {
    expect(hits("email", "Maintainer: support@ui.com")).toEqual([]);
  });
  test("certificate subject", () => {
    expect(hits(
      "email", "VERIFY OK: depth=1, O=ExampleVPN, emailAddress=support@examplevpn.com")).toEqual([]);
  });
  test("log file path", () => {
    expect(hits(
      "email", "  * /var/log/rabbitmq/rabbitmq@localhost.log")).toEqual([]);
  });
  test("a real address in a real log line still reported", () => {
    expect(hits(
      "email",
      "sshd[1]: error: PAM: Permission denied for illegal user " + EMAIL + " from 10.0.0.1",
    ).length).toBeGreaterThan(0);
  });
});

describe("Known false positives stay suppressed", () => {
  test("systemd unit name", () => {
    expect(hits("credential_field", "systemd-ask-password-console.path: Succeeded.")).toEqual([]);
  });
  test("systemd unit template as email", () => {
    expect(hits("email", "getty@tty1.service started")).toEqual([]);
  });
  test("go source filename prefix", () => {
    expect(hits("credential_field", "vpn_private_key.go: refreshing")).toEqual([]);
  });
  test("qos counter named ctokens", () => {
    expect(hits("credential_field", "ctokens = 2147483647")).toEqual([]);
  });
  test("password_revision is a revision number", () => {
    expect(hits("credential_field", "password_revision: 1756789")).toEqual([]);
  });
  test("jq path in a migration script", () => {
    expect(hits("credential_field", ".services.dpi.apiToken = .services.dpi.token")).toEqual([]);
  });
  test("already-redacted value", () => {
    expect(hits("credential_field", '"password": "********"')).toEqual([]);
  });
  test("empty/null value", () => {
    expect(hits("credential_field", '"secret": null')).toEqual([]);
  });
  test("local domain not an external site", () => {
    expect(hits("domain", "host printer.local resolved")).toEqual([]);
  });
});

describe("Registrable domains under two-level public suffixes", () => {
  test("plain gTLD keeps two labels", () => {
    expect(registrableDomain("mail.google.com")).toBe("google.com");
  });
  test("co.uk keeps the organisation label", () => {
    expect(registrableDomain("news.bbc.co.uk")).toBe("bbc.co.uk");
  });
  test("the registrable domain itself is unchanged", () => {
    expect(registrableDomain("bbc.co.uk")).toBe("bbc.co.uk");
  });
  test("top_domains aggregates the true registrable domain", () => {
    // Aggregating "co.uk" would lump every British site into one row and
    // lose which services the network talks to, which is that tab's job.
    const line = "resolved news.bbc.co.uk ok";
    const m = [...line.matchAll(PATTERNS["domain"]![2])][0]!;
    const got = classify("domain", m, line)!;
    expect(got[1]).toBe("bbc.co.uk");
  });
});

describe("End-to-end over a small tree", () => {
  const root = mkdtempSync(join(tmpdir(), "pii-test-"));
  afterAll(() => {
    rmSync(root, { recursive: true, force: true });
  });

  test("flags the right files without leaking any value", async () => {
    mkdirSync(join(root, "cfg"));
    writeFileSync(join(root, "cfg", "system.cfg"),
      `password=${SECRET}\npsk=${SECRET}\nwan=${WAN_IP}\nwan6=${WAN_IP6}\nadmin=${EMAIL}\n`);
    writeFileSync(join(root, "cfg", "server.key"),
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEab\n-----END RSA PRIVATE KEY-----\n");
    writeFileSync(join(root, "clean.log"),
      "2026-08-27T10:00:00 kernel: booted ok\nlink up on eth0\n");
    const res = await scanBundle(root);
    const paths = new Set(res.files.map((f: any) => f.path));
    // config file flagged
    expect(paths.has("cfg/system.cfg")).toBe(true);
    // key file flagged
    expect(paths.has("cfg/server.key")).toBe(true);
    // clean file not flagged
    expect(paths.has("clean.log")).toBe(false);
    // severity is critical
    expect(res.files.some((f: any) => f.severity === "critical")).toBe(true);
    const blob = JSON.stringify(res);
    // full report contains no raw secret
    expect(blob.includes(SECRET)).toBe(false);
    // full report contains no raw email
    expect(blob.includes(EMAIL)).toBe(false);
    // full report contains no raw WAN address
    expect(blob.includes(WAN_IP)).toBe(false);
    // full report contains no raw IPv6 WAN address
    expect(blob.includes(WAN_IP6)).toBe(false);
  });

  test("one repeated value must not read as many separate exposures", async () => {
    writeFileSync(join(root, "repeat.log"), `peer ${WAN_IP} up\n`.repeat(50));
    const res2 = await scanBundle(root);
    const ipcat = res2.categories.find((c: any) => c.key === "public_ip")!;
    // occurrences counted
    expect(ipcat.count).toBeGreaterThanOrEqual(50);
    // distinct values counted separately and small
    expect(ipcat.distinct).toBeLessThan(ipcat.count);
    expect(ipcat.distinct).toBeLessThanOrEqual(2);
  });
});

describe("Every flagged file is in the report", () => {
  const root = mkdtempSync(join(tmpdir(), "pii-cap-test-"));
  afterAll(() => {
    rmSync(root, { recursive: true, force: true });
  });

  test("no silent cap on the files list", async () => {
    // An earlier version returned the first 400 records while the README
    // promised that every file renders; whichever address ranked 401st was
    // unfindable. The list and the count must agree.
    for (let i = 0; i < 410; i++) {
      writeFileSync(join(root, `wan-${String(i).padStart(3, "0")}.cfg`),
        `wan=${WAN_IP}\n`);
    }
    const res = await scanBundle(root);
    expect(res.file_count).toBe(410);
    expect(res.files.length).toBe(res.file_count);
  });
});
