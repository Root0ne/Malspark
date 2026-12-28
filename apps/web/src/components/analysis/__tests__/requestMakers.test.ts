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
import { NO_REQUEST_RECORDED, namesMakers, orderedRequests, requestMadeBy, requestMaker } from "../requestMakers";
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

  const page = (network: NetworkIOCs) => {
    const report = {
      ...REPORT,
      malware_report: { ...MALWARE_REPORT, network, sections: [] } as unknown as MalwareReport,
    } as ReportDetailDTO;
    return renderToStaticMarkup(createElement(NetworkContent, { report })).replace(/&#x27;/g, "'");
  };

  it("reads each address once, however many requests there are", () => {
    let read = 0;
    const ips = Array.from({ length: 50 }, (_, i) => ({
      source: "sandbox",
      sample_process_tree: true,
      get address() {
        read += 1;
        return `192.0.2.${i}`;
      },
    }));
    const urls = Array.from({ length: 200 }, (_, i) => url(`http://192.0.2.${i}/`));
    const many = { ...net, ips, urls } as unknown as NetworkIOCs;
    expect(orderedRequests(many)).toHaveLength(200);
    urls.forEach((request) => requestMaker(many, request));
    expect(read).toBe(ips.length);
  });

  it("is left out, and the rows keep their order, where no row names a maker", () => {
    const unsaid = {
      ...net,
      ips: [{ address: "192.0.2.1", source: "sandbox" }],
      urls: [url("http://listed.example/", { source: "strings" }), url("http://192.0.2.1/"), url("http://b.example/")],
    } as unknown as NetworkIOCs;
    expect(namesMakers(unsaid)).toBe(false);
    expect(orderedRequests(unsaid)).toEqual(unsaid.urls);
    const html = page(unsaid);
    expect(html).toContain("http://b.example/");
    expect(html).not.toContain("Made by");
    expect(html).not.toContain("not established");
  });

  it("stays not established for the rows beside one that names its maker", () => {
    const urls = [url("http://a.example/"), url("http://b.example/", { sample_process_tree: true })];
    const one = { ...net, ips: [], urls };
    expect(orderedRequests(one).map((u) => requestMaker(one, u))).toEqual([
      "the sample's process tree",
      "not established",
    ]);
    expect(page(one)).toContain("not established");
  });

  it("is said in every row of the table", () => {
    const html = page(net);
    expect(html).toContain("Made by");
    expect(html).toContain("a process outside the sample's process tree (other.exe (procid 4))");
    expect(html.indexOf("http://own.example/")).toBeLessThan(html.indexOf("http://other.example/"));
  });
});
