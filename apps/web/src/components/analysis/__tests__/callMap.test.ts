import { describe, expect, it } from "vitest";

import type { CallMapFunction, CallMapResponse } from "@/types/evidence";
import { CALLEES_FIRST, READ_WORDS, byAddress, filterFunctions, readCounts, readState, treeRows, unreadCodeText } from "../callMap";

const fn = (address: string, calls: string[] = [], over: Partial<CallMapFunction> = {}): CallMapFunction => ({
  address,
  offset: null,
  names: [],
  read: true,
  listed_in: ["ev_0001"],
  read_by: [],
  calls,
  called_by: [],
  ...over,
});

const map = (functions: CallMapFunction[], roots: string[]): CallMapResponse => ({
  job_id: "j",
  image_base: null,
  functions,
  roots,
});

describe("the call tree", () => {
  const cycle = map([fn("0x10", ["0x20"]), fn("0x20", ["0x30", "0x10"]), fn("0x30", [], { read: false, listed_in: [] })], ["0x10"]);

  it("draws only the roots until a function is opened", () => {
    const rows = treeRows(cycle.roots, byAddress(cycle), { open: new Set(), whole: new Set() });
    expect(rows.map((r) => [r.kind, r.key, r.level])).toEqual([["function", "0x10", 1]]);
  });

  it("opens a path, and a call back up the path is a marker that never opens", () => {
    const open = new Set(["0x10", "0x10>0x20", "0x10>0x20>0x10"]);
    const rows = treeRows(cycle.roots, byAddress(cycle), { open, whole: new Set() });
    expect(rows.map((r) => [r.kind, r.key, r.level, r.posinset, r.setsize])).toEqual([
      ["function", "0x10", 1, 1, 1],
      ["function", "0x10>0x20", 2, 1, 1],
      ["function", "0x10>0x20>0x30", 3, 1, 2],
      ["back", "0x10>0x20>0x10", 3, 2, 2],
    ]);
  });

  it("draws the first callees of a wide function and a row for the rest until asked", () => {
    const callees = Array.from({ length: CALLEES_FIRST + 7 }, (_, i) => `0x${(0x1000 + i).toString(16)}`);
    const wide = map([fn("0x10", callees), ...callees.map((a) => fn(a))], ["0x10"]);
    const open = new Set(["0x10"]);
    const cut = treeRows(wide.roots, byAddress(wide), { open, whole: new Set() });
    expect(cut).toHaveLength(1 + CALLEES_FIRST + 1);
    expect(cut[cut.length - 1]).toMatchObject({ kind: "more", hidden: 7, parent: "0x10" });
    const all = treeRows(wide.roots, byAddress(wide), { open, whole: new Set(["0x10"]) });
    expect(all).toHaveLength(1 + CALLEES_FIRST + 7);
  });
});

describe("the flat list", () => {
  const functions = [
    fn("0x1360bc03c7c", [], { names: ["entry"], offset: "0x3c7c" }),
    fn("0x1360bc01000", [], { read: false, listed_in: [] }),
  ];

  it("searches address, offset and name with or without 0x", () => {
    expect(filterFunctions(functions, "all", "ENTRY").map((f) => f.address)).toEqual(["0x1360bc03c7c"]);
    expect(filterFunctions(functions, "all", "3c7c")).toHaveLength(1);
    expect(filterFunctions(functions, "all", "0x1360bc0")).toHaveLength(2);
  });

  it("narrows to read or named-only functions and counts both", () => {
    expect(filterFunctions(functions, "named", "").map((f) => f.address)).toEqual(["0x1360bc01000"]);
    expect(filterFunctions(functions, "read", "")).toHaveLength(1);
    expect(readCounts(functions)).toEqual({ read: 1, listed: 0, named: 1 });
  });

  it("says a listing asked for and not read apart from a function a call only names", () => {
    const asked = fn("0x1360bc02000", [], { read: false, listed_in: ["ev_0002"] });
    expect([...functions, asked].map((f) => READ_WORDS[readState(f)])).toEqual([
      "read",
      "named in a call, not read",
      "listed, not read",
    ]);
    expect(readCounts([...functions, asked])).toEqual({ read: 1, listed: 1, named: 1 });
    expect(filterFunctions([...functions, asked], "named", "")).toHaveLength(2);
  });
});

describe("the code the run did not read", () => {
  it("is counted, the first on the start path by offset where one image base is known", () => {
    expect(unreadCodeText({ unread: 12, unread_first: [0x401200, 0x401300], image_bases: [0x400000] })).toBe(
      "In the answers read as code, 12 routines the listed code calls have no listed code, first on the start path: offsets 0x1200, 0x1300.",
    );
    expect(unreadCodeText({ unread: 1, unread_first: [0x1200], image_bases: [0x400000] })).toBe(
      "In the answers read as code, 1 routine the listed code calls has no listed code, first on the start path: 0x1200.",
    );
    expect(unreadCodeText({ unread: 2 })).toBe("In the answers read as code, 2 routines the listed code calls have no listed code.");
  });

  it("names the program's own functions instead where the file states them", () => {
    const own = { unread: 9, own_stated: 46, own_unread: 15, own_unread_first: [0x401200], image_bases: [0x400000] };
    expect(unreadCodeText(own)).toBe(
      "In the answers read as code, 15 of the 46 functions of the program's own code have no listed code, first by what they hold: 0x401200.",
    );
  });

  it("says a function not listed whole as that, and counts it once", () => {
    const own = { own_stated: 46, own_unread: 1, own_unread_first: [0x401200], own_in_part: 2, own_in_part_first: [0x402000], image_bases: [0x400000] };
    expect(unreadCodeText(own)).toBe(
      "In the answers read as code, 1 of the 46 functions of the program's own code has no listed code, first by what they hold: 0x401200; 2 more are not listed whole.",
    );
    expect(unreadCodeText({ ...own, own_unread: 0, own_unread_first: [], own_in_part: 1 })).toBe(
      "In the answers read as code, 1 of the 46 functions of the program's own code is not listed whole, first by what they hold: 0x402000.",
    );
  });

  it("says nothing where none is left, and on a report stored without the count", () => {
    expect(unreadCodeText({ unread: 0 })).toBeNull();
    expect(unreadCodeText(null)).toBeNull();
  });
});
