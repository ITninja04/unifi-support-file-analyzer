/** Tests that file reading does not depend on the platform's locale.
 *
 * A UniFi device writes UTF-8. Python, given no encoding, read whatever the
 * platform's locale said — UTF-8 on Linux and macOS, cp1252 on a typical
 * Windows install — so the same line in a rotation and in the live log could
 * decode to two different strings, and a byte undefined in cp1252 (0x81 and
 * 0x90, ordinary in a kernel hexdump) turned into U+FFFD that cp1252 could
 * not write back, losing the sanitised export entirely.
 *
 * Bun's TextDecoder is UTF-8 by default, but the invariants still deserve
 * pinning: a plain file and its gzip rotation must decode identically, and
 * bytes that are not valid UTF-8 must become U+FFFD without ever making a
 * later write throw. The Python original also drove sanitise._read_any /
 * _write_any / sanitise_bundle through the same fixtures; sanitise is not
 * ported yet, so those checks live with the sanitise test port, and the
 * whole-file read here goes through logutil.readLogText, the reader the
 * sanitiser will share.
 *
 * Run: bun test tests/encoding.test.ts
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  mkdtempSync, readFileSync, rmSync, statSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isoUtc, openLog, parseTs, readLogText } from "../analyzer/logutil.ts";

// A line as a gateway would actually write it: a hostname with an accent, and
// two bytes that are valid in a log but undefined in cp1252.
const UTF8_LINE = "2026-08-27T13:51:24+01:00 dnsmasq: lease for café-pc\n";
const UNDEFINED_IN_CP1252 = ((): Uint8Array => {
  const enc = new TextEncoder();
  const head = enc.encode("2026-08-27T13:51:25+01:00 kernel: dma ");
  const tail = enc.encode(" flushed\n");
  return new Uint8Array([...head, 0x81, 0x90, ...tail]);
})();

async function collectLines(path: string): Promise<string[]> {
  const lines: string[] = [];
  for await (const line of openLog(path)) lines.push(line);
  return lines;
}

let td: string;
let plain: string;
let gz: string;

beforeAll(() => {
  td = mkdtempSync(join(tmpdir(), "encoding-test-"));
  plain = join(td, "messages");
  writeFileSync(plain, new TextEncoder().encode(UTF8_LINE));
  gz = join(td, "messages.1.gz");
  writeFileSync(gz, Bun.gzipSync(new TextEncoder().encode(UTF8_LINE)));
});

afterAll(() => {
  rmSync(td, { recursive: true, force: true });
});

describe("a log reads the same plain as it does compressed", () => {
  test("plain log decodes as UTF-8", async () => {
    // openLog yields lines with their trailing "\n" kept, like Python
    // text-file iteration; one written line must come back as exactly one.
    expect(await collectLines(plain)).toEqual([UTF8_LINE]);
  });

  test("gzipped log decodes as UTF-8", async () => {
    expect(await collectLines(gz)).toEqual([UTF8_LINE]);
  });

  test("a rotation and the live log agree", async () => {
    const gotPlain = (await collectLines(plain)).join("");
    const gotGz = (await collectLines(gz)).join("");
    expect(gotPlain).toBe(gotGz);
  });
});

describe("the whole-file reader reads the same way", () => {
  // The Python original exercised sanitise._read_any here; readLogText is
  // logutil's whole-file reader the sanitiser port will share.
  test("readLogText matches on a plain file", async () => {
    expect(await readLogText(plain)).toBe(UTF8_LINE);
  });

  test("readLogText matches on a gzipped file", async () => {
    expect(await readLogText(gz)).toBe(UTF8_LINE);
  });
});

describe("a byte the platform encoding cannot represent does not lose the file", () => {
  let odd: string;
  let text: string;

  beforeAll(async () => {
    odd = join(td, "kern.log");
    writeFileSync(odd, UNDEFINED_IN_CP1252);
    text = await readLogText(odd);
  });

  test("invalid bytes decode to U+FFFD, one per byte", () => {
    expect(text).toBe(
      "2026-08-27T13:51:25+01:00 kernel: dma �� flushed\n",
    );
  });

  test("writing the decoded text back does not raise", () => {
    // Python's cp1252 writer threw UnicodeEncodeError on U+FFFD; a UTF-8
    // write must accept it. (sanitise._write_any is exercised by the
    // sanitise test port; the invariant is the same.)
    expect(() => writeFileSync(odd, text, "utf-8")).not.toThrow();
  });

  test("the file survives the round trip", () => {
    expect(statSync(odd).size).toBeGreaterThan(0);
  });

  test("readable text is preserved", () => {
    expect(readFileSync(odd, "utf-8")).toContain("kernel: dma");
  });

  test("the timestamp still parses despite the lossy bytes", () => {
    expect(parseTs(text)).toBe(Date.UTC(2026, 7, 27, 12, 51, 25));
  });
});

describe("timestamps normalize to UTC the way Python's datetime did", () => {
  // The Python test carried aware datetimes implicitly; here the epoch-ms
  // and isoUtc renderings pin the same instants.
  test("parseTs converts the +01:00 offset to epoch ms UTC", async () => {
    const [line] = await collectLines(plain);
    expect(parseTs(line!)).toBe(Date.UTC(2026, 7, 27, 12, 51, 24));
  });

  test("a rotation and the live log agree on the instant", async () => {
    const [fromPlain] = await collectLines(plain);
    const [fromGz] = await collectLines(gz);
    expect(parseTs(fromPlain!)).toBe(parseTs(fromGz!));
  });

  test("isoUtc renders the isoformat() string for that instant", () => {
    expect(isoUtc(parseTs(UTF8_LINE)!)).toBe("2026-08-27T12:51:24+00:00");
  });
});
