import { describe, expect, it } from "vitest";
import { claimTexts } from "@/components/analysis/AgentsPanel";
import { carriedLabel, normalizeClaims } from "@/lib/conversation";

const LATER = "claim 2 of the answer the round-1 revision left in force";
const NOTE = `carried forward: the analyst's later wording is ${LATER}`;

describe("a claim that stands beside a later wording of it", () => {
  it("keeps its note from the transcript's payload", () => {
    const [earlier, later] = normalizeClaims([{ claim: "x", carried_note: NOTE }, { claim: "y" }]);
    expect(earlier.carried_note).toBe(NOTE);
    expect(later.carried_note).toBeUndefined();
  });

  it("says so where the stored claim is listed", () => {
    expect(carriedLabel({ carried_beside: LATER })).toBe(NOTE);
    expect(carriedLabel({ carried_note: NOTE, carried_beside: LATER })).toBe(NOTE);
    expect(carriedLabel({})).toBe("");
    expect(carriedLabel({ carried_note: 3, carried_beside: null })).toBe("");
    expect(claimTexts([{ claim: "x", carried_beside: LATER }, { claim: "y" }])).toEqual([
      `x (${NOTE})`,
      "y",
    ]);
  });
});
