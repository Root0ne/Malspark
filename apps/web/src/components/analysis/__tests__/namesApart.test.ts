import { describe, expect, it } from "vitest";

import { matchedBeyondImports, matchedNames, namesApartProfiles } from "../staticView";
import type { StaticAnalysis } from "@/types/malware-report";

/** A name asked of the API catalogue that is no import is never drawn as one. */
describe("the names that are no import", () => {
  const hit = { matched_apis: ["OpenA", "ReadB", "WriteC"], resolved_apis: ["ReadB"], unlisted_apis: ["WriteC"] };

  it("say what they are beside the rule that matched them", () => {
    expect(matchedNames(hit)).toEqual(["OpenA", "ReadB (resolved at runtime)", "WriteC (not in the import table)"]);
    expect(matchedNames({ matched_apis: ["OpenA"] })).toEqual(["OpenA"]);
    expect(matchedNames({})).toEqual([]);
  });

  it("change the table's words only where a rule matched one", () => {
    expect(matchedBeyondImports([{ matched_apis: ["OpenA"] }, { unlisted_apis: [] }])).toBe(false);
    expect(matchedBeyondImports([{ matched_apis: ["OpenA"] }, hit])).toBe(true);
  });

  it("have profiles of their own, the largest count first, and none on a report stored without them", () => {
    const data = {
      api_capabilities_unlisted: { network: 1, crypto: 3 },
      api_capabilities_unlisted_evidence_ids: ["ev_0004"],
    } as unknown as StaticAnalysis;
    expect(namesApartProfiles(data)).toEqual([
      {
        title: "Names the import table does not list",
        counts: [
          ["crypto", 3],
          ["network", 1],
        ],
        evidenceIds: ["ev_0004"],
      },
    ]);
    expect(namesApartProfiles({ api_capabilities: { network: 1 } } as unknown as StaticAnalysis)).toEqual([]);
    expect(namesApartProfiles(null)).toEqual([]);
  });
});
