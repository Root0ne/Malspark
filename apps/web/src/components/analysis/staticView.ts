/**
 * How the Static & code tab sorts what reading the file showed.
 *
 * The sections a tool wrote are placed by their shape, never by the tool:
 * the four tables a format tool contributes go to the file-structure
 * sub-tab their key's suffix names (`_sections`, `_imports`, `_exports`),
 * the printable strings to the strings block, the functions examined — and
 * any section whose cells are listings of several lines, which is what a
 * decompiler's excerpt is — to the functions block, and the rest to "other
 * findings". The strings the static pass classified are filtered by kind and
 * by a search over their value and notes.
 */

import type { ApiTechniqueHit, EvidenceSection, StaticAnalysis, StringIOC, StringIOCKind } from "@/types/malware-report";

/** How many rows each static table draws before offering more. */
export const STATIC_ROWS_STEP = 10;

export type StructureTab = "sections" | "imports" | "exports" | "resources";

export const STRUCTURE_TABS: { key: StructureTab; label: string }[] = [
  { key: "sections", label: "Sections" },
  { key: "imports", label: "Imports" },
  { key: "exports", label: "Exports" },
  { key: "resources", label: "Resources" },
];

/* Ordered by what an analyst reaches for first, not alphabetically. `secret`
 * and `crypto_wallet` sit high because a leaked credential is the one finding
 * that changes what someone does in the next five minutes. */
export const STRING_KIND_ORDER: StringIOCKind[] = [
  "secret",
  "crypto_wallet",
  "url",
  "domain",
  "ip",
  "registry",
  "path",
  "mutex",
  "email",
  "command",
  "other",
];

/** A cell of several lines: a listing, a decompiled function. */
function isListing(section: EvidenceSection): boolean {
  return (section.rows ?? []).some((row) => row.some((cell) => typeof cell === "string" && cell.includes("\n")));
}

export interface StaticSlots {
  structure: Record<Exclude<StructureTab, "resources">, EvidenceSection[]>;
  strings: EvidenceSection[];
  functions: EvidenceSection[];
  other: EvidenceSection[];
}

/** The static tab's sections, each in the one place it is drawn. */
export function staticSlots(sections: readonly EvidenceSection[]): StaticSlots {
  const slots: StaticSlots = { structure: { sections: [], imports: [], exports: [] }, strings: [], functions: [], other: [] };
  for (const section of sections) {
    const key = section.key.trim();
    if (key.endsWith("_sections")) slots.structure.sections.push(section);
    else if (key.endsWith("_imports")) slots.structure.imports.push(section);
    else if (key.endsWith("_exports")) slots.structure.exports.push(section);
    else if (key === "strings") slots.strings.push(section);
    else if (key === "functions_examined" || isListing(section)) slots.functions.push(section);
    else slots.other.push(section);
  }
  return slots;
}

/** A string row's notes, the longer string of the file it was cut out of among them. */
export function stringNotes(row: Pick<StringIOC, "notes" | "cut_from">): string {
  return [row.notes, row.cut_from ? `cut out of a longer string: ${row.cut_from}` : ""].filter(Boolean).join("; ");
}

/** The kinds present among the strings, in reading order, with their counts. */
export function stringFacets(strings: readonly StringIOC[]): { kind: StringIOCKind; count: number }[] {
  const counts = new Map<StringIOCKind, number>();
  for (const s of strings) counts.set(s.kind, (counts.get(s.kind) ?? 0) + 1);
  const known = STRING_KIND_ORDER.filter((k) => counts.has(k));
  const rest = [...counts.keys()].filter((k) => !STRING_KIND_ORDER.includes(k));
  return [...known, ...rest].map((kind) => ({ kind, count: counts.get(kind) ?? 0 }));
}

/** The strings one kind and one search keep. */
export function filterStrings(
  strings: readonly StringIOC[],
  kind: StringIOCKind | "all",
  query: string,
): StringIOC[] {
  const q = query.trim().toLowerCase();
  return strings.filter(
    (s) =>
      (kind === "all" || s.kind === kind) &&
      (!q || s.value.toLowerCase().includes(q) || (s.notes ?? "").toLowerCase().includes(q)),
  );
}

/** One capability profile of function names: whose names it counts, and by category. */
export interface NameProfile {
  title: string;
  counts: [string, number][];
  evidenceIds: string[];
}

/** The capability profiles of the names that are no import: resolved at runtime,
 *  and asked of the catalogue where the import table does not list them. */
export function namesApartProfiles(data: StaticAnalysis | null | undefined): NameProfile[] {
  const profile = (title: string, counts?: Record<string, number>, ids?: string[]): NameProfile => ({
    title,
    counts: Object.entries(counts ?? {}).sort((a, b) => b[1] - a[1]),
    evidenceIds: ids ?? [],
  });
  return [
    profile(
      "Names resolved at runtime from hashes",
      data?.api_capabilities_resolved,
      data?.api_capabilities_resolved_evidence_ids,
    ),
    profile(
      "Names the import table does not list",
      data?.api_capabilities_unlisted,
      data?.api_capabilities_unlisted_evidence_ids,
    ),
  ].filter((p) => p.counts.length > 0);
}

/** A rule row's matched names, each that is no import saying what it is. */
export function matchedNames(hit: ApiTechniqueHit): string[] {
  const resolved = new Set(hit.resolved_apis ?? []);
  const unlisted = new Set(hit.unlisted_apis ?? []);
  return (hit.matched_apis ?? []).map((name) =>
    resolved.has(name) ? `${name} (resolved at runtime)` : unlisted.has(name) ? `${name} (not in the import table)` : name,
  );
}

/** Whether some rule row matched a name that is no import. */
export function matchedBeyondImports(hits: ApiTechniqueHit[]): boolean {
  return hits.some((h) => Boolean(h.resolved_apis?.length || h.unlisted_apis?.length));
}
