/**
 * The one Export menu: its groups, its items, and that each item reaches the
 * download the console already had.
 */

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const calls: string[] = [];
const saved: { name: string; body: unknown; type?: string }[] = [];
/* What the STIX endpoint answers in this test, or that it fails. */
const stix = vi.hoisted(() => ({ answer: { type: "bundle" } as unknown, fails: false }));

vi.mock("@/lib/api", () => {
  const record = (name: string, value: unknown) => async (...args: unknown[]) => {
    calls.push(`${name}(${args.join(",")})`);
    return value;
  };
  return {
    api: {
      getReportPdf: record("getReportPdf", new Blob(["%PDF"])),
      getReportHtml: record("getReportHtml", "<html></html>"),
      getReportEvidenceBundleHtml: record("getReportEvidenceBundleHtml", "<html>bundle</html>"),
      getReportEvidenceBundleJson: record("getReportEvidenceBundleJson", '{"notes":[]}'),
      getReportMarkdown: record("getReportMarkdown", "# report"),
      getReportIOCs: record("getReportIOCs", { items: [], total: 0 }),
      getReportStix: async (...args: unknown[]) => {
        calls.push(`getReportStix(${args.join(",")})`);
        if (stix.fails) throw new Error("stix endpoint down");
        return stix.answer;
      },
      getReportAttackLayer: record("getReportAttackLayer", { name: "layer" }),
      getReportMispEvent: record("getReportMispEvent", { Event: { uuid: "e1" } }),
      getReportSignature: record("getReportSignature", "rule x {}"),
      getReportMitre: record("getReportMitre", { techniques: [] }),
      getReportTimeline: record("getReportTimeline", { rounds: [] }),
    },
  };
});

vi.mock("@/lib/report-utils", () => ({
  downloadBlob: (body: string, name: string, type: string) => saved.push({ name, body, type }),
  downloadObject: (body: Blob, name: string) => saved.push({ name, body }),
}));

import ExportMenu, { usableItems, walkableItems } from "@/components/ui/ExportMenu";
import { exportFileNames, reportExportGroups, ruleKinds } from "@/components/ui/exportActions";
import type { MalwareReport } from "@/types/malware-report";

const report = (over: Partial<MalwareReport> = {}) =>
  ({
    // Of each kind, one draft the report prints and one it leaves out.
    detection_signatures: [
      { kind: "sigma", name: "s", body: "", auto_generated: true, source_evidence: [], compile_error: null, printed: true },
      { kind: "sigma", name: "s2", body: "", auto_generated: true, source_evidence: [], compile_error: null },
      { kind: "yara", name: "y", body: "", auto_generated: true, source_evidence: [], compile_error: null, printed: true },
      { kind: "yara", name: "y2", body: "", auto_generated: true, source_evidence: [], compile_error: null, printed: false },
    ],
    misp_attributes: [],
    ...over,
  }) as unknown as MalwareReport;

beforeEach(() => {
  calls.length = 0;
  saved.length = 0;
  stix.answer = { type: "bundle" };
  stix.fails = false;
});

const item = (key: string, over: Partial<MalwareReport> = {}, stored?: Record<string, unknown> | null) =>
  reportExportGroups("r1", report(over), "malspark-9f86d081884c", stored)
    .flatMap((g) => g.items)
    .find((i) => i.key === key)!;

describe("the export groups", () => {
  it("are Quick, Deep and Data, in that order", () => {
    const groups = reportExportGroups("r1", report(), "malspark-9f86d081");
    expect(groups.map((g) => g.label)).toEqual(["Quick", "Deep", "Data"]);
    expect(groups[0].items.map((i) => i.label)).toEqual([
      "Report (PDF)",
      "Report (HTML)",
      "Report (Markdown)",
      "Indicator list",
    ]);
  });

  it("offer one rule download per kind the report generated, in a fixed order", () => {
    expect(ruleKinds(report())).toEqual(["yara", "sigma"]);
    const deep = reportExportGroups("r1", report(), "b")[1].items.map((i) => i.key);
    expect(deep).toEqual([
      "stix",
      "evidence-bundle-html",
      "evidence-bundle-json",
      "misp",
      "misp-event",
      "attack-layer",
      "rules-yara",
      "rules-yara-all",
      "rules-sigma",
      "rules-sigma-all",
    ]);
    expect(ruleKinds(null)).toEqual([]);
  });

  it("offer every draft of a kind beside the printed rules only when a draft is not printed", async () => {
    const printed = report({
      detection_signatures: [
        { kind: "yara", name: "y", body: "", auto_generated: true, source_evidence: [], compile_error: null, printed: true },
        { kind: "sigma", name: "s", body: "", auto_generated: true, source_evidence: [], compile_error: null, printed: false },
      ],
    });
    const deep = reportExportGroups("r1", printed, "b")[1].items;
    expect(deep.filter((i) => i.key.startsWith("rules-")).map(({ key, label, hint }) => ({ key, label, hint }))).toEqual([
      { key: "rules-yara", label: "YARA rules", hint: "The rules that passed the report's check" },
      {
        key: "rules-sigma-all",
        label: "Sigma rules, all drafts",
        hint: "Every draft, each with what the report's check says of it",
      },
    ]);
    await deep.find((i) => i.key === "rules-sigma-all")!.run();
    expect(calls).toEqual(["getReportSignature(r1,sigma,all)"]);
    expect(saved).toEqual([{ name: "malspark-sigma-all.yml", body: "rule x {}", type: "application/yaml" }]);
  });

  it("offer the rules that passed the check where the report leaves the bodies to the evidence bundle", () => {
    const left = report({
      detection_signatures: [
        {
          kind: "yara",
          name: "y",
          body: "",
          auto_generated: true,
          source_evidence: [],
          compile_error: null,
          printed: false,
          passed_check: true,
        },
      ],
    });
    const deep = reportExportGroups("r1", left, "b")[1].items;
    expect(deep.filter((i) => i.key.startsWith("rules-")).map(({ key }) => key)).toEqual(["rules-yara"]);
  });

  it("offer only every draft of a kind with no rule that passed the report's check", async () => {
    const unprinted = report({
      detection_signatures: [
        { kind: "yara", name: "y", body: "", auto_generated: true, source_evidence: [], compile_error: null, printed: false },
        { kind: "yara", name: "y2", body: "", auto_generated: true, source_evidence: [], compile_error: null },
      ],
    });
    const deep = reportExportGroups("r1", unprinted, "b")[1].items;
    expect(deep.filter((i) => i.key.startsWith("rules-")).map(({ key, label, hint }) => ({ key, label, hint }))).toEqual([
      {
        key: "rules-yara-all",
        label: "YARA rules, all drafts",
        hint: "Every draft, each with what the report's check says of it",
      },
    ]);
    await deep.find((i) => i.key === "rules-yara-all")!.run();
    expect(calls).toEqual(["getReportSignature(r1,yara,all)"]);
    expect(saved).toEqual([{ name: "malspark-yara-all.yar", body: "rule x {}", type: "text/x-yara" }]);
  });

  it("offer the MISP event beside the attributes and save the event as served", async () => {
    const event = item("misp-event");
    expect({ label: event.label, hint: event.hint, unavailable: event.unavailable }).toEqual({
      label: "MISP event",
      hint: "The attributes in one event a MISP instance imports",
      unavailable: undefined,
    });
    await event.run();
    expect(calls).toEqual(["getReportMispEvent(r1)"]);
    expect(saved).toEqual([
      {
        name: "malspark-9f86d081884c-misp-event.json",
        body: JSON.stringify({ Event: { uuid: "e1" } }, null, 2),
        type: "application/json",
      },
    ]);
  });

  it("keep MISP with the reason it is unavailable: walked to, but not run", () => {
    const groups = reportExportGroups("r1", report(), "b");
    const misp = groups[1].items.find((i) => i.key === "misp");
    expect(misp?.unavailable).toBe("This run generated no MISP attributes");
    expect(walkableItems(groups).some((i) => i.key === "misp")).toBe(true);
    expect(usableItems(groups).some((i) => i.key === "misp")).toBe(false);
    const withMisp = reportExportGroups("r1", report({ misp_attributes: [{ type: "md5" }] }), "b");
    expect(withMisp[1].items.find((i) => i.key === "misp")?.unavailable).toBeUndefined();
  });

  it("call the existing downloads and name every file after the sample", async () => {
    const groups = reportExportGroups("r1", report(), "malspark-9f86d081884c");
    for (const item of usableItems(groups)) await item.run();
    expect(calls).toEqual([
      "getReportPdf(r1)",
      "getReportHtml(r1)",
      "getReportMarkdown(r1)",
      "getReportIOCs(r1)",
      "getReportStix(r1)",
      "getReportEvidenceBundleHtml(r1)",
      "getReportEvidenceBundleJson(r1)",
      "getReportMispEvent(r1)",
      "getReportAttackLayer(r1)",
      "getReportSignature(r1,yara)",
      "getReportSignature(r1,yara,all)",
      "getReportSignature(r1,sigma)",
      "getReportSignature(r1,sigma,all)",
      "getReportMitre(r1)",
      "getReportTimeline(r1)",
    ]);
    // Every name the console's downloads had before they moved into the
    // menu, unchanged: scripts pick these up.
    expect(saved.map((s) => s.name)).toEqual([
      "malspark-9f86d081884c.pdf",
      "malspark-9f86d081884c.html",
      "malspark-9f86d081884c.md",
      "malspark-9f86d081884c-iocs.json",
      "malspark-stix-bundle.json",
      "evidence-bundle.html",
      "evidence-bundle.json",
      "malspark-9f86d081884c-misp-event.json",
      "malspark-attack-layer.json",
      "malspark-yara.yar",
      "malspark-yara-all.yar",
      "malspark-sigma.yml",
      "malspark-sigma-all.yml",
      "malspark-9f86d081884c-report.json",
      "malspark-9f86d081884c-mitre.json",
      "malspark-9f86d081884c-timeline.json",
    ]);
    expect(saved.find((s) => s.name === "malspark-yara.yar")?.type).toBe("text/x-yara");
    expect(saved.find((s) => s.name === "malspark-sigma.yml")?.type).toBe("application/yaml");
  });

  it("pin every file name, the MISP and per-kind ones included", () => {
    const names = exportFileNames("malspark-9f86d081884c");
    expect(names.misp).toBe("malspark-9f86d081884c-misp.json");
    expect(names.mispEvent).toBe("malspark-9f86d081884c-misp-event.json");
    expect(names.stixDraft).toBe("malspark-stix-bundle-draft.json");
    expect(names.rules("suricata")).toBe("malspark-suricata.rules");
    expect(names.rules("snort")).toBe("malspark-snort.rules");
  });
});

describe("the evidence bundle", () => {
  it("is saved under exactly the names the analyst report links to, never prefixed", async () => {
    const names = exportFileNames("malspark-9f86d081884c");
    expect(names.evidenceBundleHtml).toBe("evidence-bundle.html");
    expect(names.evidenceBundleJson).toBe("evidence-bundle.json");
    await item("evidence-bundle-html").run();
    await item("evidence-bundle-json").run();
    expect(calls).toEqual(["getReportEvidenceBundleHtml(r1)", "getReportEvidenceBundleJson(r1)"]);
    expect(saved).toEqual([
      { name: "evidence-bundle.html", body: "<html>bundle</html>", type: "text/html" },
      { name: "evidence-bundle.json", body: '{"notes":[]}', type: "application/json" },
    ]);
  });

  it("keeps the report's HTML name and says the bundle downloads beside it", () => {
    const html = item("html");
    expect(exportFileNames("malspark-9f86d081884c").html).toBe("malspark-9f86d081884c.html");
    expect(html.hint).toMatch(/evidence bundle \(HTML\) beside it/);
    expect(item("evidence-bundle-html").label).toBe("Evidence bundle (HTML)");
    expect(item("evidence-bundle-json").label).toBe("Evidence bundle (JSON)");
  });
});

describe("the STIX download", () => {
  it("saves a published bundle as itself under the export name", async () => {
    stix.answer = { type: "bundle", id: "bundle--1", objects: [] };
    await item("stix").run();
    expect(saved).toHaveLength(1);
    expect(saved[0].name).toBe("malspark-stix-bundle.json");
    expect(JSON.parse(saved[0].body as string)).toEqual({ type: "bundle", id: "bundle--1", objects: [] });
  });

  it("unwraps a draft the API would not publish and names the file a draft", async () => {
    stix.answer = { published: false, notice: "not published", bundle: { type: "bundle", id: "bundle--2" } };
    await item("stix").run();
    expect(saved[0].name).toBe("malspark-stix-bundle-draft.json");
    expect(JSON.parse(saved[0].body as string)).toEqual({ type: "bundle", id: "bundle--2" });
  });

  it("falls back to the bundle stored with the report when the endpoint fails", async () => {
    stix.fails = true;
    await item("stix", { stix_bundle_extended: { type: "bundle", id: "bundle--ext" } }).run();
    expect(JSON.parse(saved[0].body as string).id).toBe("bundle--ext");
    // An empty extended bundle holds nothing; the report record's is next.
    saved.length = 0;
    await item("stix", { stix_bundle_extended: {} as Record<string, unknown> }, { type: "bundle", id: "bundle--dto" }).run();
    expect(JSON.parse(saved[0].body as string).id).toBe("bundle--dto");
  });

  it("says the endpoint failed when nothing is stored to fall back to", async () => {
    stix.fails = true;
    await expect(item("stix", {}, null).run()).rejects.toThrow("stix endpoint down");
    expect(saved).toHaveLength(0);
  });
});

describe("the MISP item", () => {
  it("downloads the attributes the report holds", async () => {
    const misp = item("misp", { misp_attributes: [{ type: "md5", value: "abc" }] as MalwareReport["misp_attributes"] });
    expect(misp.unavailable).toBeUndefined();
    await misp.run();
    expect(saved[0].name).toBe("malspark-9f86d081884c-misp.json");
    expect(JSON.parse(saved[0].body as string)).toEqual([{ type: "md5", value: "abc" }]);
  });

  it("says why there are none, in the words the console has always used", () => {
    expect(item("misp", { misp_attributes: [] }).unavailable).toBe("This run generated no MISP attributes");
    const stored = item("misp", {
      misp_attributes: undefined,
      consolidated_iocs: [{ value: "a" }, { value: "b" }] as unknown as MalwareReport["consolidated_iocs"],
    }).unavailable;
    expect(stored).toMatch(/^No MISP attributes are stored with this report: it was stored before the platform built them/);
    expect(stored).toContain("its 2 indicators are under Indicators & detection and in the indicator list");
  });
});

describe("the menu button", () => {
  it("is one labelled button that says it opens a menu, closed at first", () => {
    const out = renderToStaticMarkup(createElement(ExportMenu, { groups: reportExportGroups("r1", report(), "b") }));
    expect(out).toContain('aria-haspopup="menu"');
    expect(out).toContain('aria-expanded="false"');
    expect(out).toContain("Export");
    expect(out).not.toContain('role="menu"');
    expect(out.match(/<button/g)).toHaveLength(1);
  });
});
