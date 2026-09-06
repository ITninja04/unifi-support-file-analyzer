/** Synthetic tests for log-integrity detection.
 *
 * Two layers are covered: the line-by-line feeder in logscan (does it notice
 * reordering and silence at all) and the judgement in tamper (does it separate
 * a real discontinuity from the ordinary weirdness of these logs).
 *
 * The negative controls matter as much as the positives here. Calibrating
 * against a real bundle showed `messages` reorders at every service teardown
 * and `error` is silent for hours at a stretch by nature; a detector that
 * reports those is worse than no detector, because 36 false alarms hide the
 * one real finding.
 *
 * Run: bun test tests/tamper.test.ts
 */
import { describe, expect, test } from "bun:test";

import { Integrity } from "../analyzer/logscan.ts";
import { fromIso } from "../analyzer/logutil.ts";
import { analyzeIntegrity } from "../analyzer/tamper.ts";

function rec(
  name: string,
  first: string,
  last: string,
  opts: {
    lines?: number;
    size?: number;
    backwards?: Record<string, any>[];
    gaps?: Record<string, any>[];
    backwardsTotal?: number;
    gapsTotal?: number;
    family?: string;
  } = {},
): Record<string, any> {
  const lines = opts.lines ?? 50000;
  const size = opts.size ?? 1_000_000;
  const backwards = opts.backwards ?? [];
  const gaps = opts.gaps ?? [];
  const dot = name.lastIndexOf(".");
  return {
    file: name,
    family: opts.family ?? (dot === -1 ? name : name.slice(0, dot)),
    bytes: size,
    lines,
    stamped_lines: lines,
    first,
    last,
    backwards: [...backwards],
    backwards_total: opts.backwardsTotal ?? backwards.length,
    gaps: [...gaps],
    gaps_total: opts.gapsTotal ?? gaps.length,
  };
}

function jump(frm: string, to: string, line = "daemon[1]: something") {
  return { from: frm, to, line };
}

function gap(frm: string, to: string) {
  return { from: frm, to, seconds: (fromIso(to) - fromIso(frm)) / 1000 };
}

function run(records: Record<string, any>[], boots: number[] = []) {
  return analyzeIntegrity({ integrity: records }, [...boots]);
}

function kinds(result: Record<string, any>): Set<string> {
  return new Set<string>(result.issues.map((i: any) => i.kind));
}

describe("Feeder notices sequence problems", () => {
  const feedAll = (ig: Integrity, lines: string[]) => {
    for (const ln of lines) ig.feed(ln + "\n");
  };
  const reordered = [
    "2026-08-01T10:00:00+00:00 a",
    "2026-08-01T10:00:05+00:00 b",
    "2026-08-01T09:50:00+00:00 c",
    "2026-08-01T10:00:09+00:00 d",
  ];

  test("backwards step counted", () => {
    const ig = new Integrity("t");
    feedAll(ig, reordered);
    expect(ig.backwardsTotal).toBe(1);
  });

  test("first/last tracked", () => {
    const ig = new Integrity("t");
    feedAll(ig, reordered);
    expect(ig.first!.startsWith("2026-08-01T10:00:00")).toBe(true);
    expect(ig.last!.startsWith("2026-08-01T10:00:09")).toBe(true);
  });

  test("long silence counted", () => {
    const ig2 = new Integrity("t2");
    feedAll(ig2, ["2026-08-01T01:00:00+00:00 a", "2026-08-01T20:00:00+00:00 b"]);
    expect(ig2.gapsTotal).toBe(1);
  });

  test("same-second lines are not reordering", () => {
    const ig3 = new Integrity("t3");
    feedAll(ig3, ["2026-08-01T10:00:00+00:00 a", "2026-08-01T10:00:00+00:00 b"]);
    expect(ig3.backwardsTotal).toBe(0);
  });
});

describe("Real discontinuities are reported", () => {
  test("gap across a rotation boundary flagged", () => {
    const r = run([
      rec("m.log.1", "2026-07-01T00:00:00+00:00", "2026-07-10T00:00:00+00:00",
          { family: "m.log" }),
      rec("m.log", "2026-07-10T09:00:00+00:00", "2026-07-20T00:00:00+00:00",
          { family: "m.log" }),
    ]);
    expect(kinds(r).has("rotation discontinuity")).toBe(true);
  });

  test("overlapping rotations flagged", () => {
    const r = run([
      rec("o.log.1", "2026-07-01T00:00:00+00:00", "2026-07-10T00:00:00+00:00",
          { family: "o.log" }),
      rec("o.log", "2026-07-09T00:00:00+00:00", "2026-07-20T00:00:00+00:00",
          { family: "o.log" }),
    ]);
    expect(kinds(r).has("rotation overlap")).toBe(true);
  });

  test("missing rotation number flagged", () => {
    const r = run([1, 3].map((i) =>
      rec(`n.log.${i}`, "2026-07-01T00:00:00+00:00", "2026-07-02T00:00:00+00:00",
          { family: "n.log" })));
    expect(kinds(r).has("missing rotation")).toBe(true);
  });

  test("truncated rotation flagged", () => {
    const sizes = [1, 2, 3].map((i) =>
      rec(`s.log.${i}`, "2026-07-01T00:00:00+00:00", "2026-07-02T00:00:00+00:00",
          { size: 10_000_000, family: "s.log" }));
    sizes.push(rec("s.log.4", "2026-06-01T00:00:00+00:00",
                   "2026-06-02T00:00:00+00:00",
                   { size: 100_000, family: "s.log" }));
    expect(kinds(run(sizes)).has("size outlier")).toBe(true);
  });

  test("isolated backwards jump flagged", () => {
    const r = run([
      rec("iso.log", "2026-07-01T00:00:00+00:00", "2026-07-20T00:00:00+00:00",
          { backwards: [jump("2026-07-05T12:00:00", "2026-07-05T11:00:00")] }),
    ]);
    expect(kinds(r).has("out-of-order timestamps")).toBe(true);
  });

  test("unexplained silence in a dense log flagged", () => {
    const r = run([
      rec("busy.log", "2026-07-01T00:00:00+00:00", "2026-07-11T00:00:00+00:00",
          { lines: 50000,
            gaps: [gap("2026-07-05T00:00:00+00:00", "2026-07-05T20:00:00+00:00")] }),
    ]);
    expect(kinds(r).has("unexplained silence")).toBe(true);
  });
});

describe("Ordinary log behaviour is not reported", () => {
  test("a log that reorders routinely is left alone", () => {
    const many = ([[3, 1], [5, 2], [7, 3], [9, 4], [11, 5]] as const).map(
      ([d, i]) => jump(
        `2026-07-${String(d).padStart(2, "0")}T12:0${i}:00`,
        `2026-07-${String(d).padStart(2, "0")}T11:5${i}:00`));
    const r = run([
      rec("messages", "2026-07-01T00:00:00+00:00", "2026-07-20T00:00:00+00:00",
          { backwards: many }),
    ]);
    expect(kinds(r).has("out-of-order timestamps")).toBe(false);
  });

  test("a habitually bursty log is left alone", () => {
    const r = run([
      rec("burst.log", "2026-07-01T00:00:00+00:00", "2026-07-11T00:00:00+00:00",
          { gaps: [2, 4, 6, 8].map((d) =>
              gap(`2026-07-0${d}T00:00:00+00:00`, `2026-07-0${d}T09:00:00+00:00`)) }),
    ]);
    expect(kinds(r).has("unexplained silence")).toBe(false);
  });

  test("silence in a sparse log is left alone", () => {
    const r = run([
      rec("sparse.log", "2026-01-01T00:00:00+00:00", "2026-08-01T00:00:00+00:00",
          { lines: 2000,
            gaps: [gap("2026-03-05T00:00:00+00:00", "2026-03-06T00:00:00+00:00")] }),
    ]);
    expect(kinds(r).has("unexplained silence")).toBe(false);
  });

  test("silence explained by a reboot is left alone", () => {
    const r = run(
      [rec("reboot.log", "2026-07-01T00:00:00+00:00", "2026-07-11T00:00:00+00:00",
           { gaps: [gap("2026-07-05T00:00:00+00:00", "2026-07-05T20:00:00+00:00")] })],
      [Date.UTC(2026, 6, 5, 10, 0)]);
    expect(kinds(r).has("unexplained silence")).toBe(false);
  });

  test("sub-minute reordering is left alone", () => {
    const r = run([
      rec("thread.log", "2026-07-01T00:00:00+00:00", "2026-07-20T00:00:00+00:00",
          { backwards: [jump("2026-07-05T12:00:05", "2026-07-05T12:00:04")] }),
    ]);
    expect(kinds(r).has("out-of-order timestamps")).toBe(false);
  });

  test("reordering beside a reboot is left alone", () => {
    const r = run(
      [rec("boot.log", "2026-07-01T00:00:00+00:00", "2026-07-20T00:00:00+00:00",
           { backwards: [jump("2026-07-05T12:00:00", "2026-07-05T11:00:00")] })],
      [Date.UTC(2026, 6, 5, 12, 5)]);
    expect(kinds(r).has("out-of-order timestamps")).toBe(false);
  });

  test("cleanly abutting rotations are left alone", () => {
    const r = run([
      rec("c.log.1", "2026-07-01T00:00:00+00:00", "2026-07-10T00:00:00+00:00",
          { family: "c.log" }),
      rec("c.log", "2026-07-10T00:00:30+00:00", "2026-07-20T00:00:00+00:00",
          { family: "c.log" }),
    ]);
    expect(r.issues).toEqual([]);
  });
});
