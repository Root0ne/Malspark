/**
 * The Network tab's hosts and the requests each one received.
 *
 * Every name and address the run saw is one host: a domain the sample
 * resolved and an address it reached are listed together, so a reader picks a
 * host first and then reads what was asked of it. A request belongs to the
 * host its URL names, compared without case; a URL whose host is an address
 * belongs to that address. A request whose URL names no host the list holds
 * still has its own row in the requests table, so nothing is reachable only
 * through a host.
 */

import type { NetworkDomain, NetworkIOCs, NetworkIP, NetworkURL, StringIOC } from "@/types/malware-report";
import { valueKey } from "./networkFacts";

/** How many rows each network table draws before offering more. */
export const NETWORK_ROWS_STEP = 10;

export type HostRow =
  | {
      kind: "domain";
      key: string;
      host: string;
      domain: NetworkDomain;
      requests: NetworkURL[];
      /** The form the IOC table serves the value as (`networkFacts.formValues`), or "". */
      form: string;
    }
  | { kind: "ip"; key: string; host: string; ip: NetworkIP; requests: NetworkURL[] };

/** The host a URL names, lower-cased, or "" when it names none. */
export function urlHost(url: string | null | undefined): string {
  const text = String(url ?? "").trim();
  if (!text) return "";
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `http://${text}`;
    return new URL(withScheme).hostname.replace(/^\[|\]$/g, "").toLowerCase();
  } catch {
    const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?([^/:?#\s]+)/i.exec(text);
    return m ? m[1].toLowerCase() : "";
  }
}

/**
 * Every host the network block names, domains first, each with its requests.
 * A name the IOC table serves as its form (`forms`, keyed by `valueKey`) keeps
 * its row and carries that form.
 */
export function hostRows(
  net: NetworkIOCs | null | undefined,
  forms: ReadonlyMap<string, string> = new Map(),
): HostRow[] {
  if (!net) return [];
  const urls = net.urls ?? [];
  const requestsOf = (host: string) => {
    const wanted = host.trim().toLowerCase();
    return wanted ? urls.filter((u) => urlHost(u.url) === wanted) : [];
  };
  const rows: HostRow[] = [];
  (net.domains ?? []).forEach((domain, i) =>
    rows.push({
      kind: "domain",
      key: `d${i}`,
      host: domain.fqdn,
      domain,
      requests: requestsOf(domain.fqdn),
      form: forms.get(valueKey(domain.fqdn)) ?? "",
    }),
  );
  (net.ips ?? []).forEach((ip, i) =>
    rows.push({ kind: "ip", key: `i${i}`, host: ip.address, ip, requests: requestsOf(ip.address) }),
  );
  return rows;
}

/** Whether a host is flagged suspicious by the run; a name served as its form is no host to flag. */
export function hostSuspicious(row: HostRow): boolean {
  return Boolean(row.kind === "domain" ? !row.form && row.domain.is_suspicious : row.ip.is_suspicious);
}

/** What a host row is: a domain, an address, or the form the IOC table serves the name as. */
export function hostLabel(row: HostRow): string {
  if (row.kind === "ip") return "IP address";
  return row.form || "Domain";
}

/**
 * Why the network block flags a domain and its generated-name score, as the
 * host detail says them: nothing on a name the IOC table serves as its form,
 * since both read it as a host. A score of 0 is not said.
 */
export function hostReading(row: HostRow): { reason: string; score: number | null } {
  if (row.kind !== "domain" || row.form) return { reason: "", score: null };
  const score = row.domain.dga_score;
  return {
    reason: row.domain.reason ?? "",
    score: typeof score === "number" && score > 0 ? score : null,
  };
}

/** The enrichment record of a host, when the run holds one. */
export function hostReputation(row: HostRow): Record<string, unknown> | null {
  const rep = row.kind === "domain" ? row.domain.reputation : row.ip.reputation;
  return rep && typeof rep === "object" ? (rep as Record<string, unknown>) : null;
}

/** The reputation sources asked about a host that did not answer, by their keys. */
export function hostNotAnswered(row: HostRow): string[] {
  return sourceKeys((row.kind === "domain" ? row.domain : row.ip).reputation_not_answered);
}

function sourceKeys(held: unknown): string[] {
  return Array.isArray(held) ? held.filter((name) => typeof name === "string" && name !== "") : [];
}

/**
 * What stands for a host's reputation where no source gave a record: which
 * hold none and which did not answer. A row that names neither was not looked up.
 */
export function hostWithoutReputation(row: HostRow): string {
  const none = sourceKeys((row.kind === "domain" ? row.domain : row.ip).reputation_no_record);
  const silent = hostNotAnswered(row);
  const said = [
    ...(none.length > 0 ? [`No record: ${none.join(", ")}`] : []),
    ...(silent.length > 0 ? [`${silent.join(", ")} did not answer`] : []),
  ];
  return said.length > 0 ? said.join("; ") : "Not looked up";
}

/** Where a host came from: the sandbox, an analyst, or the sample's strings. */
export function hostSource(row: HostRow): string | null {
  return (row.kind === "domain" ? row.domain.source : row.ip.source) ?? null;
}

/** What a reader needs to know about a source word. */
export function sourceExplanation(source: string): string {
  if (source === "strings") return "Found in the sample's bytes, not observed on the wire";
  if (source === "sandbox") return "Resolved or requested by the sample under the sandbox";
  return "Recorded by an analyst";
}

/**
 * What the run's traffic says of an endpoint read out of the sample's strings.
 *
 * The network block names both what the sandbox saw and what only the strings
 * or an analyst name, so its rows are read by their source: only the sandbox's
 * is an observation. An endpoint no such row names has no traffic recorded,
 * which a run that captured none says of every endpoint; it is never said not
 * to have been contacted.
 */
export function trafficWords(
  net: NetworkIOCs | null | undefined,
  endpoint: Pick<StringIOC, "kind" | "value">,
): string {
  const wanted = endpoint.value.trim();
  const host = valueKey(endpoint.kind === "url" ? urlHost(wanted) : wanted);
  const urls = net?.urls ?? [];
  const hosts = [
    ...(net?.domains ?? []).map((d) => ({ host: valueKey(d.fqdn), source: d.source })),
    ...(net?.ips ?? []).map((i) => ({ host: valueKey(i.address), source: i.source })),
    ...urls.map((u) => ({ host: valueKey(urlHost(u.url)), source: u.source })),
  ].filter((row) => host && row.host === host);
  if (endpoint.kind === "url" && urls.some((u) => u.source === "sandbox" && u.url.trim() === wanted)) {
    return "Requested in the sandbox";
  }
  if (hosts.some((row) => row.source === "sandbox")) {
    return endpoint.kind === "url" ? "Its host was seen in the sandbox" : "Seen in the sandbox";
  }
  // A row stored without its source may be an observation.
  return hosts.some((row) => !row.source) ? "Listed above, source not recorded" : "None recorded";
}
