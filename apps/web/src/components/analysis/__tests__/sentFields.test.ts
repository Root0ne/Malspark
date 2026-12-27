/**
 * What the report carries beside its tables and a reader needs with them: the
 * APIs a binary loads late, the permissions a package declares, the longer
 * string a value was cut out of and what qualifies a family's name.
 */

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useParams: () => ({ id: "J1" }) }));

import type { ReportDetailDTO } from "@/lib/api";
import type { EvidenceSection, MalwareReport, StaticAnalysis } from "@/types/malware-report";
import { MALWARE_REPORT, REPORT } from "../../../../e2e/report-fixture";
import { AnalysisContext, type AnalysisCtx } from "../AnalysisContext";
import AttributionTab from "../tabs/AttributionContent";
import StaticContent from "../tabs/StaticContent";
import { tabCounts } from "../overview";
import { stringNotes } from "../staticView";

const withStatic = (over: Partial<StaticAnalysis>, sections: EvidenceSection[] = []): MalwareReport =>
  ({ ...MALWARE_REPORT, sections, static: { ...MALWARE_REPORT.static, ...over } }) as MalwareReport;
const reportOf = (mr: MalwareReport) => ({ ...REPORT, malware_report: mr }) as ReportDetailDTO;
const draw = (mr: MalwareReport) =>
  renderToStaticMarkup(createElement(StaticContent, { report: reportOf(mr) })).replace(/&#x27;/g, "'");
const section = (key: string, more: Partial<EvidenceSection>) =>
  ({ key, title: key, kind: "table", evidence_ids: [], ...more }) as unknown as EvidenceSection;

describe("the static tab", () => {
  const DELAY = { delay_imports: [{ dll: "example.dll", function: "LateBoundCall" }] };

  it("counts the late-bound imports with the others", () => {
    const plain = tabCounts(withStatic({})).static ?? 0;
    expect(tabCounts(withStatic(DELAY)).static).toBe(plain + 1);
    // The Imports sub-tab's own count, where a tool's section covers the import table.
    const covering = [section("pe_imports", { columns: ["DLL", "Function"], rows: [["a.dll", "One"], ["a.dll", "Two"]] })];
    expect(draw(withStatic(DELAY, covering)).replace(/<[^>]*>/g, " ")).toMatch(/Imports\s+3\s/);
  });

  it("lists the permissions a package declares, once", () => {
    const permissions = { permissions: ["android.permission.EXAMPLE"] };
    expect(draw(withStatic(permissions))).toContain("Declared permissions");
    const listed = section("apk_permissions", { kind: "list", title: "Declared permissions", items: permissions.permissions });
    expect(draw(withStatic(permissions, [listed])).match(/android\.permission\.EXAMPLE/g)).toHaveLength(1);
    expect(draw(withStatic({}))).not.toContain("Declared permissions");
  });

  it("says which longer string a value was cut out of", () => {
    expect(stringNotes({ notes: "in .rdata", cut_from: "xexample.test/y" })).toBe(
      "in .rdata; cut out of a longer string: xexample.test/y",
    );
    expect(stringNotes({ notes: null })).toBe("");
    const cut = { interesting_strings: [{ kind: "domain", value: "example.test", notes: null, cut_from: "xexample.test/y" }] };
    expect(draw(withStatic(cut as Partial<StaticAnalysis>))).toContain("cut out of a longer string: xexample.test/y");
  });
});

describe("the family's note", () => {
  const drawn = (family_note?: string) => {
    const attribution = { ...MALWARE_REPORT.attribution, family: "Example", family_note };
    const report = reportOf({ ...MALWARE_REPORT, attribution } as MalwareReport);
    const ctx = { jobId: "J1", job: { status: "completed" }, report, loading: false, reportError: null } as unknown as AnalysisCtx;
    return renderToStaticMarkup(createElement(AnalysisContext.Provider, { value: ctx }, createElement(AttributionTab)));
  };

  it("stands with the family it qualifies, where the report has one", () => {
    expect(drawn("named from the archive it was run from")).toContain("named from the archive it was run from");
    expect(drawn()).not.toContain("named from the archive");
  });
});
