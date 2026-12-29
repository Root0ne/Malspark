import type { CorroborationRow } from "@/types/malware-report";
/**
 * The ATT&CK matrix, derived from whatever technique list the report carries.
 *
 * Two rules here are not presentation, they are the report's own arithmetic,
 * and the console has to run them the same way the backend does or the same
 * run reads differently in two places.
 *
 * **The judge is a source but not a corroboration.** It is listed, because a
 * technique the judge named and no analyst claimed should say where it came
 * from. It is left out of the count, because the judge read the analysts:
 * agreeing with what it was shown is not a second observation.
 *
 * The comparison is exact, and that is the whole of the rule:
 * `capability_matrix.py` writes `lyr != _JUDGE_SOURCE`, and a layer name is a
 * validated agent key — lowercase, trimmed, matched against
 * `AGENT_KEY_PATTERN` — so there is no `"Judge"` or `" judge"` for a looser
 * comparison to catch. Normalising here and not there would make the persisted
 * `is_corroborated` and the badge on this page disagree about the same run,
 * which is the one thing this module exists to prevent.
 *
 * **An id the catalog does not have keeps its row and gains a marker.** The
 * pipeline stopped deleting a producer's answer; a row nobody can resolve is
 * printed and marked, never dropped.
 */

/* Canonical MITRE Enterprise tactic catalogue in kill-chain (matrix) column
   order, with the names the vendored catalogue gives them: the name of a column
   whose rows carry only the tactic id. A row's own name comes first (`tacticNames`).

   The capabilities view renders the Enterprise matrix; the Mobile and ICS
   matrices are catalogued server-side and are not drawn here yet. */
export const ENTERPRISE_TACTICS: { id: string; name: string }[] = [
  { id: "TA0043", name: "Reconnaissance" },
  { id: "TA0042", name: "Resource Development" },
  { id: "TA0001", name: "Initial Access" },
  { id: "TA0002", name: "Execution" },
  { id: "TA0003", name: "Persistence" },
  { id: "TA0004", name: "Privilege Escalation" },
  { id: "TA0005", name: "Stealth" },
  { id: "TA0112", name: "Defense Impairment" },
  { id: "TA0006", name: "Credential Access" },
  { id: "TA0007", name: "Discovery" },
  { id: "TA0008", name: "Lateral Movement" },
  { id: "TA0009", name: "Collection" },
  { id: "TA0011", name: "Command and Control" },
  { id: "TA0010", name: "Exfiltration" },
  { id: "TA0040", name: "Impact" },
];

const ENTERPRISE_NAME_BY_ID: Record<string, string> = Object.fromEntries(
  ENTERPRISE_TACTICS.map((t) => [t.id, t.name])
);
const ENTERPRISE_ORDER_BY_ID: Record<string, number> = Object.fromEntries(
  ENTERPRISE_TACTICS.map((t, i) => [t.id, i])
);

/** What the judge is called in `contributing_layers`. */
export const JUDGE_SOURCE = "judge";

/** A source that is the judge. Exact, because the backend's is. */
function isJudge(source: string): boolean {
  return source === JUDGE_SOURCE;
}

// Sort key: canonical Enterprise order first, then any unrecognized tactic id
// after Enterprise by numeric TA-id so columns stay deterministic.
export function tacticOrder(id: string): number {
  if (id in ENTERPRISE_ORDER_BY_ID) return ENTERPRISE_ORDER_BY_ID[id];
  const n = parseInt(id.replace(/\D/g, ""), 10);
  return 1000 + (Number.isFinite(n) ? n : 9999);
}

export interface Technique {
  id: string;
  name: string;
  matches: number;
  /** Every layer that named the technique, the judge included. */
  sources: string[];
  /** The layers that count towards corroboration: the ones the backend credits
   *  with a statement of their own (`independent_layers`), or, on a row stored
   *  before statements were counted, the sources minus the judge. */
  corroborating: string[];
  /** `false` when the ATT&CK catalog has no entry for the id and the producer
   *  kept it after being told. */
  valid: boolean;
  /** Why this run did not publish the technique, in words, and empty when it
   *  did. A producer named it and the report keeps the claim; the card says
   *  the claim was not published rather than drawing it as a capability. */
  notPublished: string;
  /** A note on a published row, in words, and empty when there is none: the
   *  analyst claims naming it read as absence and the analyst kept the
   *  technique when asked. It changes nothing about the row's publication. */
  note: string;
  /** The backend's own corroboration decision (`is_corroborated`), or `null`
   *  on a row stored before it was recorded, which is then counted here. */
  corroborated: boolean | null;
  /** "capability" or "unobserved" when no source of the technique is a
   *  sandbox observation, a code listing or a rule match; "" otherwise. */
  support: string;
  /** Whether what a source of it shows is not known here (`supportUnsettled`). */
  unsettled?: boolean;
  /** Whether a source of it was tied to no row of the record. */
  unplaced?: boolean;
  /** The entries with a command line that holds a value its claim names. */
  shownIn?: string[];
  /** How many ledger entries and sandbox items it cites, each once. */
  sourceCount: number;
  /** How many of them are independent (`independent_sources`), or `null` on a
   *  row stored before it was recorded. */
  independentCount: number | null;
}

export interface Tactic {
  id: string;
  name: string;
  technique_count: number;
  techniques: Technique[];
}

/** A technique stands on more than one independent observation: the backend's
 *  decision where it recorded one, else two layers with a statement each. */
export function isCorroborated(technique: Technique): boolean {
  if (technique.support) return false;
  if (technique.corroborated !== null) return technique.corroborated;
  return technique.corroborating.length >= 2;
}

/** "N cited, M independent" for a row that recorded both, "N cited" otherwise. */
export function sourceWords(technique: Technique): string {
  const cited = `${technique.sourceCount} cited`;
  return technique.independentCount === null
    ? cited
    : `${cited}, ${technique.independentCount} independent`;
}

/** What a technique's row or matrix cell records of its sources. */
export interface SupportFields {
  support?: string;
  source_kinds?: Record<string, number>;
  sources?: string[];
  absence_sources?: string[];
  unplaced_sources?: string[];
  shown_in?: string[];
}

/** The words `supportWords` answers with. */
export type SupportWords = "" | "capability" | "capability, not observed" | "support not settled" | "not observed";

/**
 * Whether what a source of the row shows is not known: one tied to no row of
 * the record that is not itself cited for an absence. A row stored before
 * those sources were named is settled where every source is cited for an
 * absence. The report reads it so too (`corroboration.support_unsettled`), on
 * the cases of `support_label_cases.json`.
 */
export function supportUnsettled(row: SupportFields | null | undefined): boolean {
  if (!((row?.source_kinds?.unplaced ?? 0) > 0)) return false;
  const denied = new Set((row?.absence_sources ?? []).map((source) => source.toLowerCase()));
  const held = row?.unplaced_sources?.length ? row.unplaced_sources : (row?.sources ?? []);
  return held.length === 0 || held.some((source) => !denied.has(source.toLowerCase()));
}

/** The report's words for such a support (`corroboration.support_label`), or "". */
export function supportWords(support: string | undefined, unsettled: boolean): SupportWords {
  if (support === "capability") return unsettled ? "capability" : "capability, not observed";
  if (support === "unobserved") return unsettled ? "support not settled" : "not observed";
  return "";
}

/** What was matched in those entries, in the report's words (`corroboration.shown_words`), or "". */
export function shownWords(shown: readonly string[] | undefined): string {
  if (!shown?.length) return "";
  const each = shown.length > 1 ? "each record" : "records";
  return `${shown.join(", ")} ${each} a command line with a value its claim names`;
}

/** The badge words for a technique no source of which is behaviour, or "". */
export function supportLabel(technique: Technique): SupportWords {
  return supportWords(technique.support, technique.unsettled ?? false);
}

/** What stands behind such a technique, for its badge's description. */
export function supportNote(technique: Technique): string {
  const shown = shownWords(technique.shownIn);
  if (shown) return `${shown}, not counted as a separate source`;
  return technique.unplaced
    ? "what a source tied to no row of the record shows is not counted"
    : "none of them a sandbox observation, a code listing or a rule match";
}

/**
 * What a tactic column's header counts, in the same shape the run summary uses.
 *
 * A column that reads "3 techniques" over three the run declined to publish
 * says the same thing "TTPs: 3 named" said before it became "3 claimed, 0
 * published". The published ones are the count; the rest are named beside it.
 */
export function tacticHeaderCount(techniques: Technique[]): string {
  const published = techniques.filter((t) => !t.notPublished).length;
  const head = `${published} technique${published === 1 ? "" : "s"}`;
  const claimed = techniques.length - published;
  return claimed > 0 ? `${head} · ${claimed} claimed, not published` : head;
}

/** The tactic a row is under: "" when it states none. */
function tacticIdOf(row: Record<string, unknown>): string {
  // ``||`` not ``??`` so an empty-string tactic (the TTPMapping default) is none.
  return String(row.tactic_id || row.tactic || "");
}

/**
 * The one name each tactic of a report has, by tactic id: the first name its
 * rows carry, so a stored report keeps the name it was written with, else the
 * catalogue's. An id neither names is not in the map.
 */
export function tacticNames(raw: readonly unknown[]): Map<string, string> {
  const names = new Map<string, string>();
  const ids = new Set<string>();
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    const id = tacticIdOf(row);
    if (!id) continue;
    ids.add(id);
    const name = String(row.tactic_name ?? "").trim();
    if (name && name !== id && name !== "Unknown Tactic" && !names.has(id)) names.set(id, name);
  }
  for (const id of ids) {
    if (!names.has(id) && ENTERPRISE_NAME_BY_ID[id]) names.set(id, ENTERPRISE_NAME_BY_ID[id]);
  }
  return names;
}

/**
 * Group a flat technique list into tactic buckets keyed by tactic id.
 *
 * The list arrives from one of two places: the cached report's
 * `ttp_mappings`/`capability_matrix`, which carry `contributing_layers` and
 * `technique_id_valid`, or the `/mitre` fallback, which carries `sources` and
 * `match_count`. Both shapes are read so the badges render on either path.
 */
export function parseTechniques(raw: unknown[]): Tactic[] {
  const tacticMap = new Map<string, Tactic>();
  const names = tacticNames(raw);

  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const t = item as Record<string, unknown>;

    const techId = String(t.technique_id ?? t.id ?? "");
    const techName = String(t.technique_name ?? t.name ?? techId);
    // A row with no tactic falls through to "TA0000" instead of collapsing every
    // un-tacticked technique into one mislabeled "Unknown Tactic".
    const stated = tacticIdOf(t);
    const tacticId = stated || "TA0000";
    const ownName = String(t.tactic_name ?? "");
    const tacticName =
      names.get(tacticId) ?? (!stated && ownName && ownName !== "Unknown Tactic" ? ownName : tacticId);
    // The layers: a matrix row's `contributing_layers`; a /mitre row's
    // `sources`. A matrix row's own `sources` are ledger entries, not layers.
    const sources = Array.isArray(t.contributing_layers)
      ? (t.contributing_layers as unknown[]).map(String)
      : Array.isArray(t.sources)
      ? (t.sources as unknown[]).map(String)
      : [];
    const corroborated = typeof t.is_corroborated === "boolean" ? t.is_corroborated : null;
    const support = String(t.support ?? "");
    const fields = item as SupportFields;
    const unplaced = (fields.source_kinds?.unplaced ?? 0) > 0;
    const unsettled = supportUnsettled(fields);
    const shownIn = fields.shown_in ?? [];
    const sourceCount =
      Array.isArray(t.contributing_layers) && Array.isArray(t.sources) ? t.sources.length : 0;
    const independentCount =
      typeof t.independent_sources === "number" && sourceCount ? t.independent_sources : null;
    const matches =
      Number(
        t.matches ??
          t.match_count ??
          (Array.isArray(t.contributing_layers) ? t.contributing_layers.length : 1)
      ) || 1;
    // Absent on rows persisted before the flag existed, and those rows meant
    // "valid" — only an explicit ``false`` marks a row.
    const valid = t.technique_id_valid !== false;
    // Only a capability cell carries this; a published mapping and a /mitre
    // row never do, which reads as published, which they are.
    const notPublished = String(t.not_published ?? "");
    const note = typeof t.note === "string" ? t.note : "";
    // The layers the backend credits with a statement of their own. Layers that
    // wrote the same words count once there, and they count once here.
    const independent = Array.isArray(t.independent_layers)
      ? (t.independent_layers as unknown[]).map(String)
      : null;

    if (!tacticMap.has(tacticId)) {
      tacticMap.set(tacticId, {
        id: tacticId,
        name: tacticName,
        technique_count: 0,
        techniques: [],
      });
    }

    const tactic = tacticMap.get(tacticId)!;
    const existing = tactic.techniques.find((x) => x.id === techId);
    if (existing) {
      // Deduplicate techniques within a tactic, summing match counts and
      // taking the union of the layers. A row marked invalid anywhere stays
      // marked: the id either resolves or it does not.
      existing.matches += matches;
      existing.sources = [...new Set([...existing.sources, ...sources])];
      existing.corroborating = independent
        ? [...new Set([...existing.corroborating, ...independent])]
        : existing.sources.filter((source) => !isJudge(source));
      existing.valid = existing.valid && valid;
      existing.notPublished = existing.notPublished || notPublished;
      existing.note = existing.note || note;
      existing.corroborated =
        existing.corroborated === null ? corroborated : existing.corroborated && corroborated !== false;
      existing.support = existing.support || support;
      existing.unsettled = existing.unsettled || unsettled;
      existing.unplaced = existing.unplaced || unplaced;
      if (shownIn.length) existing.shownIn = [...new Set([...(existing.shownIn ?? []), ...shownIn])];
      existing.sourceCount = Math.max(existing.sourceCount, sourceCount);
      existing.independentCount =
        existing.independentCount === null
          ? independentCount
          : Math.max(existing.independentCount, independentCount ?? 0);
    } else {
      tactic.techniques.push({
        id: techId,
        name: techName,
        matches,
        sources,
        corroborating: independent ?? sources.filter((source) => !isJudge(source)),
        valid,
        notPublished,
        note,
        corroborated,
        support,
        ...(unsettled ? { unsettled } : {}),
        ...(unplaced ? { unplaced } : {}),
        ...(shownIn.length ? { shownIn } : {}),
        sourceCount,
        independentCount,
      });
      tactic.technique_count++;
    }
  }

  return Array.from(tacticMap.values());
}

/**
 * Whether these rows produce a matrix at all.
 *
 * The tab rule asks this before offering ATT&CK, and the tab draws what the
 * same parser keeps, so the two cannot disagree about whether there is a
 * mapping: a row that is not an object, or a list of rows that parses to no
 * technique, is not a mapping however long the array is.
 */
export function hasMappedTechniques(raw: unknown[] | null | undefined): boolean {
  if (!Array.isArray(raw) || raw.length === 0) return false;
  return parseTechniques(raw).some((tactic) => tactic.techniques.length > 0);
}

/** The columns, in canonical Enterprise matrix order. */
export function orderedTactics(tactics: Tactic[]): Tactic[] {
  return [...tactics].sort((a, b) => tacticOrder(a.id) - tacticOrder(b.id));
}

/**
 * The sources the run summary recorded for one technique.
 *
 * `run_summary.corroboration` is the pipeline's own record of which producers
 * named which technique, kept apart from the matrix so the two can be compared
 * rather than conflated. Shown on the card that names the technique.
 */
export function corroborationSources(
  corroboration: Record<string, CorroborationRow | string[]> | null | undefined,
  techniqueId: string
): string[] {
  const lists = corroborationLists(corroboration, techniqueId);
  return [...lists.asserted_by, ...lists.claimed_by];
}

/**
 * The two lists behind one technique: who asserted it (a deterministic
 * source carrying its own ATT&CK id) and who claimed it (an agent). A summary
 * stored as a flat list is read as claimed by all of them.
 */
export function corroborationLists(
  corroboration: Record<string, CorroborationRow | string[]> | null | undefined,
  techniqueId: string
): CorroborationRow {
  const row = corroboration?.[techniqueId];
  if (!row) return { asserted_by: [], claimed_by: [] };
  if (Array.isArray(row)) return { asserted_by: [], claimed_by: row };
  return { asserted_by: row.asserted_by ?? [], claimed_by: row.claimed_by ?? [] };
}

/** What happened to a retired id, as the run's corroboration row says it.
 *  The row's own reason (the release, the bundle's revoked or deprecated mark
 *  and what replaced it) where it carries one, so a revoked-only id with no
 *  release says so; a stored row with only the release names the release. */
export function retiredNote(
  corroboration: Record<string, CorroborationRow | string[]> | null | undefined,
  techniqueId: string
): string | null {
  const row = corroboration?.[techniqueId];
  if (!row || Array.isArray(row)) return null;
  if (row.retired_reason) return row.retired_reason;
  return row.retired_in ? `retired in ATT&CK ${row.retired_in}` : null;
}

/** The API catalogue's association for the id, shown apart from the sources. */
export function associatedBy(
  corroboration: Record<string, CorroborationRow | string[]> | null | undefined,
  techniqueId: string
): string[] {
  const row = corroboration?.[techniqueId];
  if (!row || Array.isArray(row)) return [];
  return row.associated_by ?? [];
}
