/** What the devices on the network were doing at the moment of capture.
 *
 * Everything else in this tool looks at the gateway itself. This looks
 * outward, at the machines behind it, because a device that has been taken
 * over is far more likely to be a camera or a set-top box than the gateway.
 *
 * One limitation shapes the whole module and is repeated in the interface:
 * the connection table is a photograph, not a recording. It holds the
 * connections that happened to be open when the support file was made,
 * typically a few minutes' worth. A device that beacons once an hour will
 * almost certainly not appear. Nothing here can be read as "this device was
 * quiet", only as "this is what was open at that moment".
 *
 * Names and addresses come from the lease table, the neighbour table and the
 * DNS cache, so a flagged address can be reported as a device someone
 * recognises rather than as a bare number.
 */
import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";

export const PRIVATE_RE =
  /^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.)/;

// TCP entries carry a connection state word (ESTABLISHED, SYN_SENT, TIME_WAIT)
// between the timeout and the addresses; UDP entries do not. Requiring one shape
// silently drops the other, which here meant losing every TCP flow: 735 of 1,373
// lines, and TCP is where the interesting traffic is.
export const CONNTRACK_RE =
  /^(?<proto>\w+)\s+\d+\s+(?<ttl>\d+)\s+(?:(?<state>[A-Z_]{3,})\s+)?(?:\[\w+\]\s+)?src=(?<src>\S+)\s+dst=(?<dst>\S+)\s+sport=(?<sport>\d+)\s+dport=(?<dport>\d+)\s+packets=(?<packets>\d+)\s+bytes=(?<bytes>\d+)/;

export const LEASE_RE =
  /^\d+\s+(?<mac>[0-9a-f:]{17})\s+(?<ip>\S+)\s+(?<name>\S+)/;
export const NEIGH_RE =
  /^(?<ip>\S+)\s+dev\s+(?<dev>\S+)(?:\s+lladdr\s+(?<mac>[0-9a-f:]{17}))?.*?\s(?<state>REACHABLE|STALE|DELAY|PROBE|FAILED|PERMANENT|NOARP)\s*$/;
export const DNSCACHE_RE = /^\[Entry\]\s*:\s*(?<name>[^,]+),\s*(?<ip>[0-9.]+)/;

// Destination ports that deserve a look on a home or small-office network.
// (A Map, not an object: several keys are numeric strings and a plain object
// would re-order them, changing every insertion-order tie-break downstream.)
export const NOTABLE_PORTS = new Map<string, [string, string, string]>([
  ["23", ["telnet", "critical", "Telnet is unencrypted and is the usual way " +
                                "compromised cameras and routers are controlled."]],
  ["2323", ["telnet (alternate)", "critical", "Widely used by Mirai-family malware."]],
  ["4444", ["common remote-shell port", "critical", "Frequently a remote shell."]],
  ["5555", ["Android debug bridge", "major", "Remotely controllable if exposed."]],
  ["6667", ["IRC", "major", "Long-standing channel for botnet control."]],
  ["6666", ["IRC (alternate)", "major", "Long-standing channel for botnet control."]],
  ["1337", ["common backdoor port", "major", "Rarely used by anything legitimate."]],
  ["31337", ["classic backdoor port", "major", "Rarely used by anything legitimate."]],
  ["3333", ["common mining pool port", "major", "Often cryptocurrency mining."]],
  ["4444/mining", ["mining pool", "major", "Often cryptocurrency mining."]],
  ["14444", ["common mining pool port", "major", "Often cryptocurrency mining."]],
  ["5900", ["VNC", "major", "Remote desktop, often unauthenticated."]],
  ["3389", ["Remote Desktop", "major", "Should rarely leave a home network."]],
  ["9001", ["Tor relay", "minor", "May simply be someone running Tor."]],
  ["9050", ["Tor proxy", "minor", "May simply be someone running Tor."]],
  ["445", ["Windows file sharing", "major",
           "Should never cross the internet; a common worm route."]],
  ["137", ["NetBIOS", "minor", "Should not leave the network."]],
  ["1900", ["UPnP discovery", "minor", "Should not leave the network."]],
]);

// A device reaching this many distinct outside addresses in one snapshot is
// either very busy or scanning.
export const FANOUT_NOTABLE = 40;
// Outside DNS use matters because the gateway is meant to serve DNS locally.
export const EXTERNAL_DNS_NOTABLE = 3;

/** Python's str.splitlines(): unlike split(/\n/), a trailing newline does not
 * produce a final empty element.
 */
function splitlines(text: string): string[] {
  const lines = text.split(/\r\n|\r|\n/);
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

function isPrivate(ip: string | null | undefined): boolean {
  return ip ? PRIVATE_RE.test(ip) : false;
}

/** Read one bundle-relative text file, UTF-8 with invalid bytes replaced;
 * a missing file, a non-file, or any filesystem error degrades to "".
 */
async function read(root: string, rel: string): Promise<string> {
  const p = join(root, rel);
  try {
    if (!(await stat(p)).isFile()) return "";
    return await readFile(p, { encoding: "utf-8" });
  } catch {
    return "";
  }
}

/** Map addresses and hardware addresses to something recognisable. */
async function deviceNames(
  root: string,
): Promise<[Map<string, string>, Map<string, string>, Map<string, string>]> {
  const byIp = new Map<string, string>();
  const byMac = new Map<string, string>();
  for (const line of splitlines(await read(root, "system/udapi-config/dnsmasq.lease"))) {
    const m = LEASE_RE.exec(line.trim());
    if (m) {
      const name = m.groups!.name;
      if (name && name !== "*") {
        if (!byIp.has(m.groups!.ip)) byIp.set(m.groups!.ip, name);
        const mac = m.groups!.mac.toLowerCase();
        if (!byMac.has(mac)) byMac.set(mac, name);
      }
    }
  }
  for (const line of splitlines(await read(root, "system/var/log/dns-cache-db.log"))) {
    const m = DNSCACHE_RE.exec(line.trim());
    if (m) {
      const ip = m.groups!.ip;
      if (!byIp.has(ip)) byIp.set(ip, m.groups!.name.split(".")[0]);
    }
  }
  const macs = new Map<string, string>();
  const ifaces = new Map<string, string>();
  for (const line of splitlines(await read(root, "system/network/ip-neigh"))) {
    const m = NEIGH_RE.exec(line.trim());
    if (m) {
      const ip = m.groups!.ip;
      if (m.groups!.mac) {
        macs.set(ip, m.groups!.mac.toLowerCase());
        if (!byIp.has(ip) && byMac.has(macs.get(ip)!)) {
          byIp.set(ip, byMac.get(macs.get(ip)!)!);
        }
      }
      ifaces.set(ip, m.groups!.dev);
    }
  }
  return [byIp, macs, ifaces];
}

// Per-device aggregate while scanning the connection table. `ports` and
// `notable` are keyed by port strings ("53", "443"): Maps, so first-seen
// order survives (a plain object would sort integer-like keys numerically
// and change tie-breaks in top_ports and the findings order).
interface DeviceAgg {
  ip: string;
  name: string | null;
  mac: string | null;
  interface: string | null;
  flows: number;
  bytes: number;
  destinations: Set<string>;
  ports: Map<string, number>;
  notable: Map<string, Record<string, any>>;
  external_dns: number;
  samples: Record<string, any>[];
}

export async function analyzeLan(root: string): Promise<Record<string, any>> {
  const raw = await read(root, "system/network/conntrack-dump");
  if (!raw.trim()) {
    return { available: false,
             reason: "This support file contains no connection table." };
  }

  const [names, macs, ifaces] = await deviceNames(root);
  const devices = new Map<string, DeviceAgg>();
  let flowsTotal = 0;
  let externalFlows = 0;
  const portHits = new Map<string, number>();

  for (const line of splitlines(raw)) {
    const m = CONNTRACK_RE.exec(line.trim());
    if (!m) {
      continue;
    }
    flowsTotal += 1;
    const src = m.groups!.src;
    const dst = m.groups!.dst;
    // Only connections that start inside and go out are of interest here.
    if (!isPrivate(src) || isPrivate(dst)) {
      continue;
    }
    if (src.startsWith("127.")) {
      continue;
    }
    externalFlows += 1;
    const dport = m.groups!.dport;
    const packets = Number(m.groups!.packets);
    const byts = Number(m.groups!.bytes);

    let d = devices.get(src);
    if (!d) {
      d = {
        ip: src, name: names.get(src) ?? null, mac: macs.get(src) ?? null,
        interface: ifaces.get(src) ?? null, flows: 0, bytes: 0,
        destinations: new Set(), ports: new Map(), notable: new Map(),
        external_dns: 0, samples: [],
      };
      devices.set(src, d);
    }
    d.flows += 1;
    d.bytes += byts;
    d.destinations.add(dst);
    d.ports.set(dport, (d.ports.get(dport) ?? 0) + 1);
    if (dport === "53") {
      d.external_dns += 1;
    }
    if (NOTABLE_PORTS.has(dport)) {
      const [label, sev, why] = NOTABLE_PORTS.get(dport)!;
      if (!d.notable.has(dport)) {
        d.notable.set(dport, { port: dport, label, severity: sev, why,
                               count: 0, destinations: [] });
      }
      const n = d.notable.get(dport)!;
      n.count += 1;
      if (!n.destinations.includes(dst)) {
        n.destinations.push(dst);
      }
      portHits.set(dport, (portHits.get(dport) ?? 0) + 1);
    }
    if (d.samples.length < 5) {
      d.samples.push({
        proto: m.groups!.proto, dst, dport,
        packets, bytes: byts,
      });
    }
  }

  const out: Record<string, any>[] = [];
  for (const d of devices.values()) {
    const findings: Record<string, any>[] = [];
    for (const n of d.notable.values()) {
      findings.push({
        severity: n.severity,
        title: `Connected out on port ${n.port} (${n.label})`,
        detail: n.why + " Seen " + String(n.count) +
                " time(s), to " + n.destinations.slice(0, 3).join(", ") + ".",
      });
    }
    if (d.destinations.size >= FANOUT_NOTABLE) {
      findings.push({
        severity: "minor",
        title: `Reached ${d.destinations.size} different outside ` +
               "addresses at once",
        detail: "Normal for a browser or a streaming device, worth a " +
                "look on something that should be quiet, such as a " +
                "camera or a plug.",
      });
    }
    if (d.external_dns >= EXTERNAL_DNS_NOTABLE) {
      findings.push({
        severity: "minor",
        title: `Used an outside DNS server (${d.external_dns} queries)`,
        detail: "This device is not using the gateway for name lookups, " +
                "so its traffic is not filtered or logged here. Often a " +
                "phone or a device with a hard-coded DNS server.",
      });
    }
    const rank: Record<string, number> = { critical: 0, major: 1, minor: 2 };
    let worst = 9;
    for (const f of findings) worst = Math.min(worst, rank[f.severity]);
    out.push({
      ip: d.ip, name: d.name, mac: d.mac,
      interface: d.interface,
      flows: d.flows, bytes: d.bytes,
      destination_count: d.destinations.size,
      top_ports: [...d.ports.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6),
      external_dns: d.external_dns,
      findings,
      severity: findings.length ? ["critical", "major", "minor"][worst] : null,
      samples: d.samples,
    });
  }

  const rank: Record<string, number> = { critical: 0, major: 1, minor: 2 };
  out.sort((a, b) =>
    (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9) || b.flows - a.flows);
  const flagged = out.filter((d) => d.findings.length);

  return {
    available: true,
    devices: out,
    flagged,
    device_count: out.length,
    flagged_count: flagged.length,
    flows_total: flowsTotal,
    external_flows: externalFlows,
    named_devices: out.filter((d) => d.name).length,
    notable_ports: [...portHits.entries()].sort((a, b) => b[1] - a[1]),
    snapshot_only: true,
  };
}
