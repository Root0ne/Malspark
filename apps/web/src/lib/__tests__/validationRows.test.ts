import { describe, expect, it } from "vitest";

import {
  isAdvisory,
  isAnswered,
  isExportDecision,
  listedRows,
  notListedLine,
  validationRowClass,
  validationRowText,
} from "@/lib/validationRows";

/**
 * Who a run's unresolved rows say acted.
 *
 * The Run record drew every row as "{agent} left {code} unfixed". For a
 * producer that was corrected and answered the same way twice, that is the
 * truth. For a row about the export it is the opposite of it: the judge wrote a
 * malware object beside an assessment calling the sample benign, and the export
 * declined to carry it — the judge did not leave anything unfixed there.
 */
describe("what an unresolved row says", () => {
  it("names the export for a decision the export made", () => {
    const text = validationRowText({
      agent: "judge",
      code: "stix.malware_object_under_benign",
      message: "the malware object 'PuTTY' is not in the exported bundle.",
    });

    expect(text).toContain("the export did not publish");
    expect(text).not.toContain("left");
    expect(text).toContain("the malware object 'PuTTY' is not in the exported bundle.");
  });

  it("says the same for an endpoint no host question could pass", () => {
    expect(
      validationRowText({
        agent: "judge",
        code: "stix.unpublishable_endpoint",
        message: "its host is not a name or address that could exist.",
      }),
    ).toMatch(/^the export did not publish stix\.unpublishable_endpoint:/);
  });

  it("reads the two codes a stored run carries as the same decision", () => {
    // One question under two names, with the second of them covering addresses
    // too. Nothing is migrated, so a run recorded before the rename keeps the
    // row it wrote and is drawn with the same sentence.
    for (const code of ["stix.unpublishable_url", "stix.unpublishable_domain"]) {
      expect(isExportDecision(code)).toBe(true);
      expect(
        validationRowText({
          agent: "judge",
          code,
          message: "it is not a name or address that could exist.",
        }),
      ).toBe(
        `the export did not publish ${code}: it is not a name or address that could exist.`,
      );
    }
  });

  it("says the same for an artefact and for a digest the export refused", () => {
    expect(isExportDecision("stix.unpublishable_artefact")).toBe(true);
    expect(isExportDecision("stix.malformed_hash")).toBe(true);
    expect(isExportDecision("stix.evidence_ref_not_in_ledger")).toBe(true);
  });

  it("says the same for a family the export names no object for", () => {
    expect(isExportDecision("stix.family_without_evidence")).toBe(true);
  });

  it("says the same for a pattern over a type STIX does not have", () => {
    expect(isExportDecision("stix.unpublishable_pattern")).toBe(true);
    // The question the judge was asked is the judge's row, not the export's.
    expect(isExportDecision("stix.unknown_observable_type")).toBe(false);
  });

  it("says the same for a producer the export named in place of one it could not hold", () => {
    expect(isExportDecision("stix.unpublishable_producer")).toBe(true);
  });

  it("says the same for an object the judge kept without what the standard requires", () => {
    expect(isExportDecision("stix.unpublishable_object")).toBe(true);
    expect(isExportDecision("stix.unpublishable_credit")).toBe(true);
    expect(isExportDecision("stix.property_not_carried")).toBe(true);
    // The questions the judge was asked are its own rows.
    expect(isExportDecision("stix.is_family_missing")).toBe(false);
    expect(isExportDecision("stix.file_unidentified")).toBe(false);
  });

  it("says the same for an annotation that went with a rejected technique", () => {
    expect(isExportDecision("stix.unlinked_technique")).toBe(true);
  });

  it("leaves a producer's own surviving violation as it was", () => {
    const text = validationRowText({
      agent: "judge",
      code: "verdict.assessment_conflict",
      message: "those are two different answers about the same sample.",
    });

    expect(text).toBe(
      "judge left verdict.assessment_conflict unfixed: those are two different answers " +
        "about the same sample.",
    );
  });

  it("leaves an indicator the judge was asked about and kept", () => {
    /* Also a `stix.` code, and genuinely the judge's to have fixed. */
    expect(isExportDecision("stix.ungrounded_indicator")).toBe(false);
    expect(
      validationRowText({ agent: "judge", code: "stix.ungrounded_indicator", message: "x" }),
    ).toBe("judge left stix.ungrounded_indicator unfixed: x");
  });

  it("leaves an analyst's own row alone", () => {
    expect(
      validationRowText({ agent: "static", code: "attck.unknown_id", message: "no entry" }),
    ).toBe("static left attck.unknown_id unfixed: no entry");
  });
});

describe("an advisory row", () => {
  it("is read from the string the wire carries", () => {
    expect(isAdvisory({ advisory: "true" })).toBe(true);
    expect(isAdvisory({ advisory: true })).toBe(true);
    expect(isAdvisory({})).toBe(false);
    expect(isAdvisory({ advisory: "" })).toBe(false);
  });

  it("is not drawn as a producer's unfixed finding", () => {
    const text = validationRowText({
      agent: "judge",
      code: "stix.ungrounded_indicator",
      message: "gate.example.org appears nowhere in the evidence this run collected.",
      advisory: "true",
    });

    expect(text).toContain("nothing dropped");
    expect(text).not.toContain("left stix.ungrounded_indicator unfixed");
  });

  it("leaves an ordinary row reading as it did", () => {
    const text = validationRowText({
      agent: "static",
      code: "isr.confidence_range",
      message: "a confidence outside 0..1",
    });

    expect(text).toBe("static left isr.confidence_range unfixed: a confidence outside 0..1");
  });
});

describe("an answered row", () => {
  const row = {
    agent: "reverser",
    code: "isr.claims_under_disputes",
    message:
      "Asked, the analyst kept 1 CLAIM heading(s) under its DISPUTES section; they are not read as its own claims.",
    answered: "true",
  };

  it("is read from the string the wire carries", () => {
    expect(isAnswered({ answered: "true" })).toBe(true);
    expect(isAnswered({ answered: true })).toBe(true);
    expect(isAnswered({})).toBe(false);
  });

  it("is drawn muted as the producer's answer, not as an unfixed finding", () => {
    expect(validationRowClass(row)).toBe("text-text-muted");
    const text = validationRowText(row);
    expect(text).toMatch(/^answered by reverser — isr\.claims_under_disputes: Asked, /);
    expect(text).not.toContain("unfixed");
  });

  it("leaves an unfixed finding orange", () => {
    expect(
      validationRowClass({ agent: "static", code: "isr.confidence_range", message: "x" }),
    ).toBe("text-status-orange");
  });
});

describe("a finding nobody is ever asked about", () => {
  const row = {
    agent: "composer:technical_analysis",
    code: "report.value_inside_a_longer_token",
    message: "identifier 1 stands in ev_0001 only inside a longer run of text.",
    asked: "false",
  };

  it("is drawn muted, as recorded and not asked", () => {
    expect(validationRowClass(row)).toBe("text-text-muted");
    expect(validationRowText(row)).toBe(
      `recorded, not asked (${row.agent}) — ${row.code}: ${row.message}`,
    );
  });

  it("is an unfixed finding where a run did ask about it", () => {
    const asked = { ...row, asked: undefined };
    expect(validationRowClass(asked)).toBe("text-status-orange");
    expect(validationRowText(asked)).toContain("unfixed");
  });

  it("leaves another code's finding that was not asked as it was", () => {
    const other = { agent: "static", code: "attck.unknown_id", message: "b", asked: "false" };
    expect(validationRowClass(other)).toBe("text-status-orange");
    expect(validationRowText(other)).toBe("static left attck.unknown_id unfixed: b");
  });
});

describe("a finding that is recorded and not listed", () => {
  const describes = { agent: "static", code: "attck.claim_does_not_describe", message: "a" };
  const other = { agent: "static", code: "attck.unknown_id", message: "b" };

  it("is left out of the rows a reader is given", () => {
    expect(listedRows([describes, other, { ...describes, asked: "false" }])).toEqual([other]);
    expect(listedRows([])).toEqual([]);
  });

  it("is counted in one line, a row that stands for several by its count", () => {
    expect(notListedLine([describes, other, { ...describes, count: "3" }])).toBe(
      "Recorded, not listed: 4 findings of attck.claim_does_not_describe (full text in validation.unresolved of the run summary JSON).",
    );
    expect(notListedLine([describes])).toContain("1 finding of ");
  });

  it("leaves no line where every finding is listed", () => {
    expect(notListedLine([other])).toBe("");
    expect(notListedLine([])).toBe("");
  });
});
