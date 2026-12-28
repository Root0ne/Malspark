/**
 * Every HTTP request the console lists says whose it is, in the report's
 * words: held to one shared fixture of cases written from the report's own
 * function (`tests/fixtures/reporting/request_made_by_cases.json`), which a
 * Python test pins as well.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import type { ReportDetailDTO } from "@/lib/api";
import type { MalwareReport, NetworkIOCs, NetworkIP, NetworkURL } from "@/types/malware-report";
import { MALWARE_REPORT, REPORT } from "../../../../e2e/report-fixture";
import { NO_REQUEST_RECORDED, orderedRequests, requestMadeBy, requestMaker } from "../requestMakers";
import NetworkContent from "../tabs/NetworkContent";

const HELD = JSON.parse(
  readFileSync(join(__dirname, "../../../../../../tests/fixtures/reporting/request_made_by_cases.json"), "utf-8"),
) as Pick<NetworkIOCs, "named_beside"> & { ips: NetworkIP[]; cases: { request: NetworkURL; own: boolean | null; by: string }[] };

describe("whose a request is", () => {
  it.each(HELD.cases.map((c) => [c.request.url, c] as const))("%s, as the report says it", (_url, c) => {
    expect(requestMadeBy({ ips: HELD.ips, named_beside: HELD.named_beside }, c.request)).toEqual({ own: c.own, by: c.by });
  });

  const url = (name: string, over: Partial<NetworkURL> = {}) =>
    ({ url: name, method: null, status: null, user_agent: null, source: "sandbox", ...over }) as NetworkURL;
  const net = {
    domains: [],
    ips: [{ address: "192.0.2.1", source: "sandbox", sample_process_tree: true }],
    urls: [
      url("http://listed.example/", { source: "strings" }),
      url("http://other.example/", { sample_process_tree: false, made_by: { outside: ["other.exe (procid 4)"] } }),
      url("http://unsaid.example/", { source: null }),
      url("http://192.0.2.1/"),
      url("http://own.example/", { sample_process_tree: true }),
    ],
    user_agents: [],
    ja3_fingerprints: [],
    ja3s_fingerprints: [],
  } as unknown as NetworkIOCs;

  it("lists the sample's own first and a URL nobody saw requested last", () => {
    expect(orderedRequests(net).map((u) => u.url)).toEqual([
      "http://own.example/",
      "http://192.0.2.1/",
      "http://unsaid.example/",
      "http://other.example/",
      "http://listed.example/",
    ]);
    expect(requestMaker(net, net.urls[0])).toBe(NO_REQUEST_RECORDED);
    expect(orderedRequests(null)).toEqual([]);
  });

  it("is said in every row of the table", () => {
    const report = {
      ...REPORT,
      malware_report: { ...MALWARE_REPORT, network: net, sections: [] } as unknown as MalwareReport,
    } as ReportDetailDTO;
    const html = renderToStaticMarkup(createElement(NetworkContent, { report })).replace(/&#x27;/g, "'");
    expect(html).toContain("Made by");
    expect(html).toContain("a process outside the sample's process tree (other.exe (procid 4))");
    expect(html.indexOf("http://own.example/")).toBeLessThan(html.indexOf("http://other.example/"));
  });
});
