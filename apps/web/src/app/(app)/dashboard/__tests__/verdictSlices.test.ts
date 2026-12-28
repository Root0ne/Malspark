import { describe, expect, it } from "vitest";

import { verdictSlices } from "../verdictSlices";

describe("verdictSlices", () => {
  it("draws the runs no judge gave a verdict as a slice of their own", () => {
    const slices = verdictSlices({ Malware: 2, Suspicious: 1 }, 3);
    expect(slices.map((slice) => [slice.name, slice.value])).toEqual([
      ["Malicious", 2],
      ["Suspicious", 1],
      ["No verdict given", 3],
    ]);
  });

  it("draws no such slice where every run has a verdict", () => {
    expect(verdictSlices({ Benign: 1 }).map((slice) => slice.name)).toEqual(["Benign"]);
  });
});
