"""The statements of a finished report that name no entry, for the evidence bundle.

What names no evidence is not passed off as proved. Where ``reporting.statement_check`` asks a
model, its records say which statements stay without an entry (``statement_round``). Where it is
off, :func:`record_unnamed` reads the same off the finished report, by the reader that check
uses (``statement_entries.Grounds``) and without a model: which statements name no entry, neither
themselves nor by the record or ATT&CK row they stand in, and what each is as far as its words tell.

That a statement names none says nothing of whether the run holds one. Nothing is looked for here
and no sentence of the report changes.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from malspark.analysis.technique_ids import technique_ids_in
from malspark.reporting.extracted_record import read_note
from malspark.reporting.models import MalwareReport, RansomNote, UnnamedStatement
from malspark.reporting.statement_entries import Grounds
from malspark.reporting.statement_questions import plain
from malspark.reporting.statement_round import FINDING, _topics, judged_in, nature_of
from malspark.reporting.statements import RECORD, Statement, statements_of
from malspark.reporting.technique_evidence import technique_evidence_ids

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts

LISTED_TITLE = "Statements that name no evidence entry"

# Where a text stands in a row of the ATT&CK table, beside the entries the row names: the claim
# it prints and the judge's words on it (the procedure written for it has its own place).
_IN_A_ROW = ("attack_claim.", "attack_note.")


def _technique_of(one: Statement) -> str:
    """The technique whose row of the ATT&CK table ``one`` stands in, "" for another text."""
    if one.place.startswith("procedures."):
        return one.subject.strip().upper()
    named = technique_ids_in(one.place) if one.place.startswith(_IN_A_ROW) else []
    return named[0] if named else ""


def _prints_the_text(report: MalwareReport, note: RansomNote | None) -> bool:
    """Whether the report prints the text of the ransom note, the writer's or the record's."""
    read = read_note(report, note)
    copied = note is not None and note.verbatim_content
    return bool(copied or read.item or read.candidates or read.unrecorded)


def unnamed_statements(
    report: MalwareReport, entries: EntryTexts, *, narrative_written: bool = True
) -> list[UnnamedStatement]:
    """Every statement of ``report`` a model wrote that names no entry the run issued, in the
    order of the report. Words that only name what their paragraph is about state nothing, a
    text of an ATT&CK row that names entries stands beside those, and the parts of a ransom
    note whose text is there are printed nowhere."""
    grounds, judged = Grounds.of(entries), judged_in(report)
    statements = statements_of(report, narrative_written=narrative_written)
    topics = _topics(statements)
    evidenced = {
        str(row.technique_id).strip().upper()
        for rows in (report.capability_matrix, report.ttp_mappings)
        for row in rows
        if grounds.issued(technique_evidence_ids(row) or ())
    }
    technical = report.technical_analysis
    whole_note = technical is not None and _prints_the_text(report, technical.ransom_note)
    out: list[UnnamedStatement] = []
    for one in statements:
        if not one.states or (one.place, one.number) in topics:
            continue
        if whole_note and one.place.startswith("ransom_note.sections"):
            continue
        if grounds.issued(one.cites) or (one.kind == RECORD and grounds.issued(one.of_record)):
            continue
        if _technique_of(one) in evidenced:
            continue
        out.append(
            UnnamedStatement(
                where=one.label,
                subject=one.subject,
                statement=one.text,
                nature=nature_of(one, plain(one.asked), judged),
                paragraph_cites=list(grounds.issued(one.of_paragraph)),
            )
        )
    return out


def record_unnamed(
    report: MalwareReport, entries: EntryTexts | None, *, narrative_written: bool
) -> None:
    """Keep on ``report`` which of its statements name no entry, unless the statement check ran:
    its own records list them."""
    if entries is None or "statement_check" in (report.run_summary or {}):
        return
    report.statements_without_entry = unnamed_statements(
        report, entries, narrative_written=narrative_written
    )


def findings_unnamed_sentence(report: MalwareReport) -> str:
    """How many findings name no entry, how many of these stand beside cited ones, and where they
    are listed, "" for none. The numbers cover this report and its bundle together: each prints
    texts the other does not, and an analyst report of a benign file prints the fewest."""
    found = [one for one in report.statements_without_entry if one.nature == FINDING]
    if not found:
        return ""
    many, beside = len(found) != 1, sum(bool(one.paragraph_cites) for one in found)
    among = f", {beside} of them in a paragraph that cites entries" if beside else ""
    if beside and not many:
        among = ", in a paragraph that cites entries"
    return (
        f"{len(found)} finding{'s' if many else ''} of this report and its evidence bundle "
        f"name{'' if many else 's'} no evidence entry {'themselves' if many else 'itself'}{among}; "
        f'the bundle lists {"them" if many else "it"} under "{LISTED_TITLE}".'
    )
