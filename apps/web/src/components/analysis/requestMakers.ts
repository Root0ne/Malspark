/**
 * Whose each HTTP request of the network block is, in the words the report's
 * table of observed requests gives (`stix_renderer.request_made_by`).
 *
 * The sandbox's guest makes requests of its own beside the sample's, so every
 * row says who made it: the sample's process tree, the processes its records
 * name instead, or that it is not established. The request's own records
 * decide. That the sample's tree reached the address a request went to is said
 * beside it and answers nothing, since another process may have reached it too.
 *
 * One fixture of cases, written from the report's function, holds both to the
 * same text (`tests/fixtures/reporting/request_made_by_cases.json`).
 */

import type { NetworkIOCs, NetworkURL, TrafficMakers, UnplacedTraffic } from "@/types/malware-report";
import { valueKey } from "./networkFacts";
import { urlHost } from "./networkView";

/** `stix_renderer.MADE_BY_WHOM` and `MADE_BY_SEVERAL`, in their order: one process, several. */
const MADE_BY_WHOM: readonly [keyof Omit<TrafficMakers, "more">, string, string][] = [
  ["outside", "a process outside the sample's process tree", "processes outside the sample's process tree"],
  ["launcher", "the launcher's process", "the launcher's processes"],
  ["unlisted", "a process the report does not list", "processes the report does not list"],
  [
    "disputed",
    "a process whose lineage the report's two facts dispute",
    "processes whose lineage the report's two facts dispute",
  ],
];
const BY_THE_SAMPLE = "the sample's process tree";
const NOT_ESTABLISHED = "not established";
const ADDRESS_REACHED = "; the sample's process tree reached its address";
const MORE = " (and further processes)";
/** `stix_renderer.REQUEST_NAMED_BESIDE`: what the records of an open state name. */
const namedBeside = (processes: string) => `; its records name ${processes}, which does not settle whose it is`;
/** A URL the sample's strings or an analyst name: nobody saw it requested. */
export const NO_REQUEST_RECORDED = "no request recorded";

/** What of the network block says whose a request is, beside the request's own row. */
type RequestFacts = Pick<NetworkIOCs, "ips" | "named_beside">;
type RequestBlock = RequestFacts & Pick<NetworkIOCs, "urls">;

export interface RequestMaker {
  /** Whether the request is the sample's; `null` where its records do not say. */
  own: boolean | null;
  by: string;
}

const listed = (values: string[] | null | undefined) => (values ?? []).filter((v) => typeof v === "string" && v !== "");

function makersWords(makers: TrafficMakers | null | undefined): string {
  const parts = MADE_BY_WHOM.flatMap(([kind, one, several]) => {
    const named = listed(makers?.[kind]);
    return named.length > 0 ? [`${named.length > 1 ? several : one} (${named.join(", ")})`] : [];
  });
  return parts.length > 0 ? parts.join(" and ") + (makers?.more ? MORE : "") : "";
}

/** The network views a request was read in part from (`stix_renderer._views_named`). */
function viewsNamed(views: string[] | null | undefined): string {
  const named = [...new Set(views?.length ? views : [""])];
  if (named.includes("")) return named.length === 1 ? "the network view" : "the network views";
  if (named.length === 1) return `detonation ${named[0]}'s network view`;
  return `the network views of detonations ${named.join(" and ")}`;
}

function unplacedWords(unplaced: UnplacedTraffic | null | undefined): string {
  const processes = listed(unplaced?.processes);
  if (processes.length === 0) return "";
  const said =
    `${processes.length > 1 ? "processes" : "a process"} that could not be placed, as only part of ${viewsNamed(unplaced?.views)} was read` +
    ` (${processes.join(", ")})`;
  return [makersWords(unplaced?.placed), said].filter(Boolean).join(" and ") + (unplaced?.more ? MORE : "");
}

const reachedBy = new WeakMap<NetworkIOCs["ips"], ReadonlySet<string>>();

/** The addresses the sample's process tree reached, read once for a report's list of them. */
function reachedAddresses(ips: NetworkIOCs["ips"]): ReadonlySet<string> {
  let reached = reachedBy.get(ips);
  if (!reached) {
    reached = new Set(
      ips
        .filter((ip) => ip.source === "sandbox" && ip.sample_process_tree === true)
        .map((ip) => valueKey(ip.address))
        .filter(Boolean),
    );
    reachedBy.set(ips, reached);
  }
  return reached;
}

/** Whether an observed request is the sample's, and by whom it was made. */
export function requestMadeBy(net: RequestFacts | null | undefined, request: NetworkURL): RequestMaker {
  if (request.sample_process_tree === true) return { own: true, by: BY_THE_SAMPLE };
  const by = makersWords(request.made_by) || unplacedWords(request.unplaced);
  if (by || request.sample_process_tree === false) return { own: false, by: by || NOT_ESTABLISHED };
  const reached = net?.ips ? reachedAddresses(net.ips).has(valueKey(urlHost(request.url))) : false;
  const left = net?.named_beside?.[request.url];
  const beside = listed(left?.processes);
  const named = beside.length > 0 ? namedBeside(beside.join(", ") + (left?.more ? MORE : "")) : "";
  return { own: null, by: NOT_ESTABLISHED + (reached ? ADDRESS_REACHED : "") + named };
}

/** Whether anybody saw the URL requested; a row stored without its source may have been. */
const observed = (request: NetworkURL) => !request.source || request.source === "sandbox";

/** Who made the request, as its row says it. */
export function requestMaker(net: RequestFacts | null | undefined, request: NetworkURL): string {
  return observed(request) ? requestMadeBy(net, request).by : NO_REQUEST_RECORDED;
}

/**
 * Whether any observed request's row says more than that its maker is not
 * established; where none does, the report's table has no column for it.
 */
export function namesMakers(net: RequestBlock | null | undefined): boolean {
  return (net?.urls ?? []).some((request) => {
    if (!observed(request)) return false;
    const { own, by } = requestMadeBy(net, request);
    return own !== null || by !== NOT_ESTABLISHED;
  });
}

/**
 * The requests (`urls`, all of the block's unless given) in the order the
 * report lists them: the sample's own first, then those whose maker is not
 * established, the ones to an address the sample's tree reached before the
 * rest, then the others'. The URLs nobody saw requested come last. Rows of one
 * kind keep the report's order, and so do all of them where no row of the block
 * names a maker.
 */
export function orderedRequests(
  net: RequestBlock | null | undefined,
  urls: NetworkURL[] = net?.urls ?? [],
): NetworkURL[] {
  if (!namesMakers(net)) return urls;
  const rank = (request: NetworkURL) => {
    if (!observed(request)) return 4;
    const { own, by } = requestMadeBy(net, request);
    if (own === true) return 0;
    if (own === false) return 3;
    return by.includes(ADDRESS_REACHED) ? 1 : 2;
  };
  return urls
    .map((request) => ({ request, at: rank(request) }))
    .sort((a, b) => a.at - b.at)
    .map((row) => row.request);
}
