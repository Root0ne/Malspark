// @vitest-environment jsdom
/**
 * The Behaviour tab says "Not found" of persistence only where the report says
 * that none was observed. Where the sandbox's answers list something that may
 * have arranged it and no row says did (`persistence_open`), it says that the
 * record leaves it open, as the report withholds the absence there.
 */

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useParams: () => ({ id: "J1" }) }));

import type { ReportDetailDTO } from "@/lib/api";
import { BehavioursBlock } from "../tabs/DynamicContent";

const OPEN = "the record leaves open whether one was arranged";
const ROW = { kind: "service", target: "HarborSvc", payload: "", technique_id: "T1543.003", evidence_ref: "ev_0004" };

function drawn(dynamic: Record<string, unknown>, persistence: unknown[] = []): string {
  const report = {
    malware_report: {
      dynamic: {
        process_tree: [],
        registry_mods: [],
        notable_apis: [],
        file_operations: [],
        sandbox_signatures: [],
        ...dynamic,
      },
      persistence,
    },
    agent_findings: [],
    run_summary: null,
  } as unknown as ReportDetailDTO;
  return renderToStaticMarkup(
    createElement(BehavioursBlock, { report, view: "persistence", tactics: new Map<string, ReadonlySet<string>>() }),
  );
}

describe("persistence with no row", () => {
  it("is left open where the record leaves it open", () => {
    const html = drawn({ persistence_open: true });

    expect(html).toContain(OPEN);
    expect(html).not.toContain("Not found");
  });

  it("is not found where the record lists nothing, and on a report stored before", () => {
    for (const dynamic of [{ persistence_open: false }, {}]) {
      const html = drawn(dynamic);

      expect(html).toContain("Not found");
      expect(html).not.toContain(OPEN);
    }
  });

  it("is the row where there is one", () => {
    const html = drawn({ persistence_open: true }, [ROW]);

    expect(html).toContain("HarborSvc");
    expect(html).not.toContain(OPEN);
    expect(html).not.toContain("Not found");
  });
});
