/**
 * A signature counts once on every surface of the console, as in the report's
 * own table: the report stores it once per set of processes and per side of the
 * sample's process tree its hits state, and the tab, the tile, the findings and
 * the list read those rows as one, each detonation's process ids kept apart.
 */

import { describe, expect, it } from "vitest";

import type { MalwareReport, ObservedIn, SandboxSignature } from "@/types/malware-report";
import { listedSignatures, processGroups, seenIn, seenInText } from "../behaviourView";
import { findingRows, kpis, tabCounts } from "../overview";

const D2: ObservedIn = { detonation: "d2", launched_with: "--example on" };
const D3: ObservedIn = { detonation: "d3", launched_with: "--example off" };

const hit = (more: Partial<SandboxSignature> = {}): SandboxSignature => ({
  name: "Example change",
  description: "",
  severity: 8,
  technique_ids: ["T1490"],
  marks: [],
  ...more,
});

describe("listedSignatures", () => {
  it("reads rows that differ in their side and their detonations alone as one, naming every detonation", () => {
    const rows = [
      hit({ sample_process_tree: true, observed_in: [D3] }),
      hit({ sample_process_tree: false }),
      hit({ observed_in: [D2] }),
    ];
    expect(listedSignatures(rows)).toEqual([
      hit({ sample_process_tree: true, observed_in: [{ detonation: "d1" }, D2, D3] }),
    ]);
  });

  it("states the side the hits state together", () => {
    const side = (...sides: (boolean | undefined)[]) =>
      listedSignatures(sides.map((s, i) => hit({ observed_in: i ? [D2] : undefined, sample_process_tree: s }))).map(
        (row) => row.sample_process_tree,
      );
    expect(side(false, true)).toEqual([true]);
    expect(side(undefined, true)).toEqual([true]);
    expect(side(false, false)).toEqual([false]);
    expect(side(false, undefined)).toEqual([undefined]);
  });

  it("names no detonation where only the job's own observed the hits", () => {
    expect(listedSignatures([hit(), hit({ sample_process_tree: true })])).toEqual([hit({ sample_process_tree: true })]);
  });

  it("keeps rows that differ in anything else, and a row with no other as it is", () => {
    const rows = [hit(), hit({ severity: 3 }), hit({ technique_ids: [] }), hit({ marks: ["a"] })];
    expect(listedSignatures(rows)).toEqual(rows);
    expect(listedSignatures(rows)[0]).toBe(rows[0]);
    expect(listedSignatures(null)).toEqual([]);
  });
});

describe("the processes of a signature listed once", () => {
  const rows = [
    hit({ pids: ["4"] }),
    hit({ pids: ["4", "9"], sample_process_tree: true }),
    hit({ pids: ["4", "12"], observed_in: [D2] }),
  ];

  it("are joined within one detonation and never across two", () => {
    const [row, ...others] = listedSignatures(rows);
    expect(others).toEqual([]);
    expect(seenIn(row).map(({ detonation, pids }) => [detonation, pids])).toEqual([
      ["d1", ["4", "9"]],
      ["d2", ["4", "12"]],
    ]);
    expect(row).not.toHaveProperty("pids");
    expect(seenInText(row)).toBe(
      "Seen in pids 4, 9 in the job's own detonation; in pids 4, 12 in detonation 2",
    );
    expect(seenInText(listedSignatures(rows.slice(0, 2))[0])).toBe("Seen in pids 4, 9");
  });

  it("are those of each detonation a row names", () => {
    expect(seenIn(hit({ pids: ["4"], observed_in: [{ detonation: "d1" }, D2] })).map((s) => s.detonation)).toEqual(["d1", "d2"]);
  });

  it("say a cut list as cut, and two of them as the least they can be", () => {
    const cut = [hit({ pids: ["4"], pids_total: 5 }), hit({ pids: ["9"], sample_process_tree: false })];
    expect(seenInText(listedSignatures(cut)[0])).toBe("Seen in pids 4, 9 (2 of at least 5 listed)");
  });

  it("are listed under their own detonation, named from its own tree", () => {
    const node = (pid: number, name: string) => ({ pid, ppid: 0, name, command_line: "", children: [], injected_into: [] });
    const said = (further?: Record<string, ReturnType<typeof node>[]>) =>
      processGroups(listedSignatures([hit({ pids: ["4"] }), hit({ pids: ["4"], observed_in: [D2] })]), null, [node(4, "one.exe")], further)!.map(
        (g) => (g.kind === "process" ? [g.detonation, g.pid, g.name, g.count] : [g.kind]),
      );
    expect(said({ d2: [node(4, "two.exe")] })).toEqual([
      ["d1", "4", "one.exe", 1],
      ["d2", "4", "two.exe", 1],
    ]);
    expect(said()).toEqual([
      ["d1", "4", "one.exe", 1],
      ["d2", "4", null, 1],
    ]);
  });
});

describe("the counts of the overview", () => {
  it("count a signature with two sides once", () => {
    const report = {
      dynamic: {
        sandbox_signatures: [
          hit({ sample_process_tree: false }),
          hit({ sample_process_tree: true, observed_in: [D2] }),
          hit({ name: "Other" }),
        ],
      },
      consolidated_iocs: [],
    } as unknown as MalwareReport;
    expect(tabCounts(report).behaviour).toBe(2);
    expect(kpis(report).find((k) => k.key === "signatures")?.value).toBe(2);
    expect(findingRows(report).map((r) => r.title)).toEqual(["Example change", "Other"]);
  });
});
