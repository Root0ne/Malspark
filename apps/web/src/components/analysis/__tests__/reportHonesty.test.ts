/**
 * What the report tabs say of a value they hold in part, or hold twice.
 *
 * A table the run did not read whole says so and why; an endpoint of the
 * sample's strings is never said unseen; a count nobody took is no zero; a
 * compile time is the header's own; and a name the sample chose reads as it
 * is written.
 */

import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useParams: () => ({ id: "J1" }) }));

import type { ReportDetailDTO } from "@/lib/api";
import type { MalwareReport, ProcessNode } from "@/types/malware-report";
import { REPORT, MALWARE_REPORT } from "../../../../e2e/report-fixture";
import { AnalysisContext, type AnalysisCtx } from "../AnalysisContext";
import NetworkPage from "../../../app/(app)/analysis/[id]/network/page";
import IdentityContent from "../tabs/IdentityContent";
import NetworkContent from "../tabs/NetworkContent";
import ProcessTree from "../tabs/ProcessTree";
import StaticContent from "../tabs/StaticContent";
import StixPanel from "../StixPanel";

const reportWith = (over: Partial<MalwareReport>, top: Partial<ReportDetailDTO> = {}) =>
  ({ ...REPORT, ...top, malware_report: { ...MALWARE_REPORT, ...over } }) as ReportDetailDTO;

const text = (html: string) =>
  html.replace(/<[^>]*>/g, " ").replace(/&#x27;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ");

const inFrame = (report: ReportDetailDTO, page: ReactElement) => {
  const ctx = { jobId: "J1", job: { status: "completed" }, report, loading: false, reportError: null } as unknown as AnalysisCtx;
  return renderToStaticMarkup(createElement(AnalysisContext.Provider, { value: ctx }, page));
};

describe("a table that was not read whole", () => {
  const fixture = MALWARE_REPORT.static;

  it("says so over the sections, with the reason the run recorded", () => {
    const partial = { ...fixture, sections_partial: ["stopped at section 4"] } as MalwareReport["static"];
    const html = text(renderToStaticMarkup(createElement(StaticContent, { report: reportWith({ static: partial }) })));
    expect(html).toContain("section table may be incomplete");
    expect(html).toContain("stopped at section 4");
    const whole = renderToStaticMarkup(createElement(StaticContent, { report: reportWith({}) }));
    expect(whole).not.toContain("may be incomplete");
  });

  it("is no empty file structure when it holds no row", () => {
    const none = {
      ...fixture, sections: [], imports: [], exports: [], export_rows: [], embedded_resources: [],
      api_technique_hits: [], imports_partial: ["the answer was cut"],
    } as unknown as MalwareReport["static"];
    const html = renderToStaticMarkup(
      createElement(StaticContent, { report: reportWith({ static: none, sections: [] } as Partial<MalwareReport>) }),
    );
    expect(html).toContain("structure-panel");
    // Its tab's count is no finding of none, whichever tab is open.
    expect(text(html)).toMatch(/Imports 0 ?, partial/);
    expect(text(html)).not.toMatch(/Sections 0 ?, partial/);
  });

  it("carries the note a report's STIX bundle was served with", () => {
    const html = inFrame(reportWith({}, { stix_note: "The bundle is of an earlier rule." }), createElement(StixPanel));
    expect(html).toContain("The bundle is of an earlier rule.");
  });
});

describe("the endpoints of the sample's strings", () => {
  const row = { queried_pids: [], resolved_ips: [], is_suspicious: false, reputation: null };
  const network = {
    domains: [
      { ...row, fqdn: "C2.example.", source: "sandbox" },
      { ...row, fqdn: "quiet.example", source: "strings" },
    ],
    ips: [{ address: "192.0.2.7", port: null, transport: null, is_suspicious: false, reputation: null }],
    urls: [], user_agents: [], ja3_fingerprints: [], ja3s_fingerprints: [],
  } as unknown as MalwareReport["network"];
  const strings = ["c2.example", "quiet.example"].map((value) => ({ kind: "domain", value, notes: null }));
  const listed = {
    ...MALWARE_REPORT.static,
    interesting_strings: [
      ...strings,
      { kind: "url", value: "http://c2.example/gate", notes: null },
      { kind: "ip", value: "192.0.2.7", notes: null },
    ],
  } as unknown as MalwareReport["static"];
  const draw = (net: MalwareReport["network"]) => {
    const html = renderToStaticMarkup(
      createElement(NetworkContent, {
        report: reportWith({ network: net, static: listed, sections: [], consolidated_iocs: [] } as Partial<MalwareReport>),
      }),
    );
    return text(html.slice(html.indexOf("Extracted from the binary")));
  };

  it("says of each what the run's traffic recorded", () => {
    const html = draw(network);
    expect(html).not.toContain("not observed on the wire");
    expect(html).toContain("domain c2.example Seen in the sandbox");
    expect(html).toContain("domain quiet.example None recorded");
    expect(html).toContain("url http://c2.example/gate Its host was seen in the sandbox");
    // Stored before addresses carried their source: it may be an observation.
    expect(html).toContain("ip 192.0.2.7 Listed above, source not recorded");
  });

  it("writes out what a note hides", () => {
    const noted = {
      ...MALWARE_REPORT.static,
      interesting_strings: [{ kind: "domain", value: "c2.example", notes: "from a\u202egpj.exe" }],
    } as unknown as MalwareReport["static"];
    const html = renderToStaticMarkup(
      createElement(NetworkContent, {
        report: reportWith({ network, static: noted, sections: [], consolidated_iocs: [] } as Partial<MalwareReport>),
      }),
    );
    expect(html).toContain("gpj.exe");
    expect(html).not.toContain("\u202e");
  });

  it("claims nothing unseen on a run without a capture", () => {
    const html = draw(null as unknown as MalwareReport["network"]);
    expect(html).not.toContain("not observed");
    expect(html).toContain("domain c2.example None recorded");
  });
});

describe("the network counts of a run without a capture", () => {
  it("are not measured, which is not none found", () => {
    const html = inFrame(
      reportWith({ network: null, sections: [] } as unknown as Partial<MalwareReport>),
      createElement(NetworkPage),
    );
    const tiles = text(html.slice(0, html.indexOf("</section>")));
    expect(tiles).toContain("Not measured TLS fingerprints");
    expect(tiles).toContain("Not measured Suspicious");
  });
});

describe("the compile time", () => {
  const zone = process.env.TZ;
  afterAll(() => {
    if (zone === undefined) delete process.env.TZ;
    else process.env.TZ = zone;
  });

  it("is the header's UTC, and says so, wherever it is read", () => {
    process.env.TZ = "Europe/Istanbul";
    const identity = { ...MALWARE_REPORT.identity, compile_timestamp: "2024-03-09T22:30:00Z" };
    const html = inFrame(reportWith({ identity, sections: [] } as Partial<MalwareReport>), createElement(IdentityContent));
    expect(html).toMatch(/Mar 9, 2024, 10:30:00\sPM UTC/);
  });
});

describe("a process the sample named", () => {
  it("shows its bidi and zero-width characters instead of obeying them", () => {
    const node = {
      pid: 4, ppid: 0, name: "invoice\u202efdp.exe", command_line: "run\u200b.exe /q", children: [], injected_into: [],
    } as ProcessNode;
    const html = renderToStaticMarkup(createElement(ProcessTree, { roots: [node], mr: null }));
    expect(html).not.toMatch(/[\u202e\u200b]/);
    expect(html).toContain("invoice\\x202efdp.exe");
    expect(html).toContain("run\\x200b.exe /q");
  });
});
