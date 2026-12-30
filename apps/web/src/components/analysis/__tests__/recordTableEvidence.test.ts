// @vitest-environment jsdom
/**
 * The Behaviour tab's tables of undeclared records (file operations, API
 * calls) draw a row's ledger entries as links that open the evidence, as
 * every other table does, and never as a list of bare ids. A run whose rows
 * name no entry has no such column.
 */

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useParams: () => ({ id: "J1" }) }));

import type { ReportDetailDTO } from "@/lib/api";
import { evidenceRecordHref } from "../overview";
import { BehavioursBlock } from "../tabs/DynamicContent";

function drawn(extra: Record<string, unknown>): string {
  const report = {
    malware_report: {
      dynamic: {
        process_tree: [],
        registry_mods: [],
        notable_apis: [{ api: "ExampleCall", ...extra }],
        file_operations: [{ operation: "write", path: "C:\\u\\README.txt", ...extra }],
        sandbox_signatures: [],
      },
    },
    agent_findings: [],
    run_summary: null,
  } as unknown as ReportDetailDTO;
  return renderToStaticMarkup(
    createElement(BehavioursBlock, { report, view: "all", tactics: new Map<string, ReadonlySet<string>>() }),
  );
}

describe("a record's ledger entries", () => {
  it("are links to the evidence under one plain header", () => {
    const html = drawn({ evidence_ids: ["ev_0004", "ev_0007"] });

    for (const id of ["ev_0004", "ev_0007"]) {
      const link = `href="${evidenceRecordHref("J1", id).replace(/&/g, "&amp;")}"`;
      expect(html.split(link).length - 1).toBe(2);
    }
    expect(html).not.toContain("evidence ids");
    expect(html).toContain(">evidence</th>");
  });

  it("have no column where no row names one", () => {
    expect(drawn({})).not.toContain(">evidence</th>");
  });
});
