/**
 * What a run's unresolved validation rows say, in words that name who acted.
 *
 * Every row used to be drawn as "{agent} left {code} unfixed", which is true of
 * a producer that was corrected and answered the same way twice, and the
 * opposite of the truth for a row about the export: the judge wrote a malware
 * object beside an assessment calling the sample benign, and the *export*
 * declined to carry it. A reader was told "judge left
 * stix.malware_object_under_benign unfixed", which blames the judge for a
 * decision the pipeline made about the judge's work.
 *
 * The rows carry the judge as their agent because they are about the judge's
 * own objects, and that stays: the code is what says who decided.
 */

/**
 * The codes a row carries when the decision was the export's, not a producer's.
 *
 * Kept as an explicit list rather than a prefix rule on `stix.`: an ungrounded
 * indicator is also a `stix.` code and is genuinely something the judge was
 * asked about and did not fix.
 *
 * `stix.unpublishable_url` and `stix.unpublishable_domain` were one decision
 * under two names — and the second of them covered addresses too, which is not
 * what it is called. The pipeline writes `stix.unpublishable_endpoint` now and
 * puts the kind in the sentence. A run stored before that keeps the row it
 * recorded, so all three are read here as the same decision.
 */
const EXPORT_DECIDED: ReadonlySet<string> = new Set([
  "stix.malware_object_under_benign",
  "stix.unpublishable_endpoint",
  "stix.unpublishable_url",
  "stix.unpublishable_domain",
  "stix.unpublishable_artefact",
  "stix.malformed_hash",
  "stix.unpublishable_pattern",
  "stix.indicator_not_published",
  "stix.family_without_evidence",
  "stix.unpublishable_producer",
  "stix.unpublishable_credit",
  "stix.unpublishable_object",
  "stix.property_not_carried",
  "stix.evidence_ref_not_in_ledger",
  "stix.unlinked_technique",
]);

/**
 * The codes whose findings are recorded and counted and not listed.
 *
 * A check is here when its findings are more often wrong than right: a row of it
 * is no doubt a reader should be given. The same set as the pipeline's
 * `RECORDED_NOT_LISTED`, which the report is written by, so the console and the
 * report leave out the same rows, of a run stored before the set existed too.
 */
const RECORDED_NOT_LISTED: ReadonlySet<string> = new Set([
  "attck.claim_does_not_describe",
]);

/**
 * The codes whose findings no producer is ever asked about.
 *
 * Nobody was shown such a finding, so nobody left it unfixed. The same set as the
 * pipeline's `RECORDED_ONLY_CODES`, which the report counts these rows apart by.
 */
const RECORDED_ONLY: ReadonlySet<string> = new Set([
  "report.value_inside_a_longer_token",
  "report.unpublished_value",
]);

export interface ValidationRow {
  agent: string;
  code: string;
  message: string;
  /** How many times the finding was left, on a row that stands for several. A
   *  string on the wire. */
  count?: number | string;
  /** The platform declined to act on this row: it measured an absence against
   *  evidence it knows is partial, so the producer's object was kept. Absent
   *  on an ordinary row and on a run stored before the flag existed.
   *
   *  A string on the wire: the channel that carries a finding row is a map of
   *  strings on the Python side, so the flag travels as `"true"` and the
   *  absence of the key is the other answer. */
  advisory?: boolean | string;
  /** The producer was asked and answered as the question allows, so the row
   *  records its answer and is not a finding left unfixed. A string on the
   *  wire (`"true"`), like `advisory`. */
  answered?: boolean | string;
  /** `"false"` when the producer was never shown the finding. */
  asked?: string;
}

/** Whether this row is a finding nobody is ever asked about, and nobody was. */
export function isRecordedOnly(row: Pick<ValidationRow, "code" | "asked">): boolean {
  return RECORDED_ONLY.has(row.code) && row.asked === "false";
}

/** Whether the platform declined to act on this row. */
export function isAdvisory(row: { advisory?: boolean | string }): boolean {
  return row.advisory === true || row.advisory === "true";
}

/** Whether the producer answered this row's question as the question allows. */
export function isAnswered(row: { answered?: boolean | string }): boolean {
  return row.answered === true || row.answered === "true";
}

/** The Run record's colour for a row: muted for an answered question and for a finding
 *  nobody is asked about, orange otherwise. */
export function validationRowClass(row: ValidationRow): string {
  return isAnswered(row) || isRecordedOnly(row) ? "text-text-muted" : "text-status-orange";
}

/** The rows a reader is given: all but those of a check whose findings are not listed. */
export function listedRows<Row extends { code: string }>(rows: readonly Row[]): Row[] {
  return rows.filter((row) => !RECORDED_NOT_LISTED.has(row.code));
}

/**
 * One line for the findings `listedRows` leaves out: how many of each code, and where their
 * full text is, or "" when it leaves out none.
 */
export function notListedLine(rows: readonly Pick<ValidationRow, "code" | "count">[]): string {
  const counts = new Map<string, number>();
  for (const row of rows) {
    if (!RECORDED_NOT_LISTED.has(row.code)) continue;
    counts.set(row.code, (counts.get(row.code) ?? 0) + Math.max(1, Number(row.count) || 1));
  }
  const said = [...counts].map(
    ([code, count]) => `${count} ${count === 1 ? "finding" : "findings"} of ${code}`,
  );
  return said.length > 0
    ? `Recorded, not listed: ${said.join(", ")} (full text in validation.unresolved of the run summary JSON).`
    : "";
}

/** Whether this row records what the export left out rather than what a producer kept. */
export function isExportDecision(code: string): boolean {
  return EXPORT_DECIDED.has(code);
}

/** The one line the Run record draws for an unresolved validation row. */
export function validationRowText(row: ValidationRow): string {
  // A note, not an unfixed finding: the platform could not search this run's
  // whole record, so it wrote the row down and dropped nothing for it. Read as
  // "left unfixed" it accused a producer of ignoring a correction it was right
  // to ignore.
  // The producer's answer to a question it was asked, which is what the
  // question allowed: not something it left unfixed.
  if (isAnswered(row)) {
    return `answered by ${row.agent} — ${row.code}: ${row.message}`;
  }
  // Nobody was shown it, so nobody left it unfixed.
  if (isRecordedOnly(row)) {
    return `recorded, not asked (${row.agent}) — ${row.code}: ${row.message}`;
  }
  if (isAdvisory(row)) {
    return `noted for ${row.agent}, nothing dropped — ${row.code}: ${row.message}`;
  }
  if (isExportDecision(row.code)) {
    return `the export did not publish ${row.code}: ${row.message}`;
  }
  return `${row.agent} left ${row.code} unfixed: ${row.message}`;
}
