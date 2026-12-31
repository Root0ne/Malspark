"""Intermediate Structural Representation (ISR) models for inter-agent communication.

Instead of passing raw text between agents in the negotiation loop,
agents exchange structured ISR objects. This prevents context bloat and
forces agents to cite concrete evidence for every claim they make.

Literature basis:
  - MalEval (arXiv:2509.14335): LLMs fail when passing raw code slices between agents.
  - CONSENSAGENT (arXiv): Structured formats reduce sycophancy.
  - Multi-agent malware analysis research (internal report).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any, Literal, get_args

from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator

# What a claim carrying an id the catalogue does not have is labelled with,
# wherever it is printed. One string so the ISR summary the judge reads, the
# Markdown report and the HTML report cannot word it three different ways.
UNVERIFIED_TECHNIQUE_MARKER = "technique id not in the ATT&CK catalog"
# The note on a technique whose claim reads as absence and whose analyst kept
# the id when asked. The technique is published as the analyst stated it; the
# note travels with it to the judge's summary and the report's ATT&CK table.
ABSENCE_TECHNIQUE_MARKER = (
    "the claim naming it reads as absence; the analyst kept the technique when asked"
)
# The note on a claim whose every cited entry is a tool call that failed, and
# on a technique every claim naming it is such a claim. A failed call read
# nothing from the sample; the claim and the technique are published as the
# analyst stated them, and the note travels with them to the judge's summary
# and the report's ATT&CK table.
FAILED_CALLS_MARKER = "the claim cites only tool calls that failed"
# The same note where the cited entries record calls nobody made (a lookup
# withheld, a step without a server), and where they are of both kinds. Such a
# claim rests on nothing the sample showed either, and no call of it broke.
CALLS_NOT_MADE_MARKER = "the claim cites only tool calls that were not made"
FAILED_OR_NOT_MADE_MARKER = "the claim cites only tool calls that failed or were not made"


def failed_calls_marker(not_made: Iterable[str]) -> str:
    """The note on claims flagged ``cites_only_failed_calls``, by what their calls were.

    ``not_made`` is each claim's ``cited_calls_not_made``. One claim or several
    (a technique's row) read by the one rule: every cited call was not made,
    none was, or both kinds are among them.
    """
    kinds = set(not_made)
    if kinds == {"all"}:
        return CALLS_NOT_MADE_MARKER
    return FAILED_OR_NOT_MADE_MARKER if kinds & {"all", "some"} else FAILED_CALLS_MARKER


def retry_added_marker(revision_round: int) -> str:
    """The note on a claim a validation retry added beside the answer in force.

    The retry is a turn with no tools, written after a revision that wrote no
    claim (``ClaimEvidence.added_by_retry_in_round``). The claim is published
    as the analyst wrote it; the note travels with it to the judge's summary,
    the transcript and the report.
    """
    return f"added by a tool-less retry, round {int(revision_round)}"


def revision_name(revision_round: int) -> str:
    """The turn a merge read, as every sentence and mark about it names it.

    Round 0 is the first answer's, so a merge under it is the one of the turn
    in which a further detonation is read (``pipeline.detonations``).
    """
    return f"round-{int(revision_round)} revision" if int(revision_round) > 0 else "further turn"


def objections_name(lines: Sequence[str], named: str = "it") -> str:
    """The debate's ``lines`` name ``named``, in words: "objection L2 (round 2) names it".

    The one wording for a claim a line names and no ruling is read for. It says neither which
    side of the line the claim is on nor whether the line was answered since: no field of the
    record tells either.
    """
    *others, last = dict.fromkeys(lines)
    if not others:
        return f"objection {last} names {named}"
    return f"objections {', '.join(others)} and {last} name {named}"


def carried_marker(
    revision_round: int, contested_by: Sequence[str] = (), beside: str = "", named: str = "it"
) -> str:
    """The note on a claim in force a revision neither wrote again nor withdrew.

    The revision is merged into the answer in force by claim
    (``pipeline.revision_merge``): a claim it leaves unwritten stays as it
    was, and carries this note from the first round that left it unwritten
    (``ClaimEvidence.carried_since_round``) to the judge's summary, the
    transcript and the report. A claim carried beside a later wording of it
    that lacks a value it names (``ClaimEvidence.carried_beside``,
    :func:`carried_beside_marker`) says so instead. ``named`` is what the
    lines name where the note is not the claim's own.
    """
    said = (
        f"carried forward: the analyst's later wording is {beside}"
        if beside
        else (
            f"carried forward: the {revision_name(revision_round)} neither wrote it "
            "again nor withdrew it"
        )
    )
    if contested_by:
        # A line of the round's mediation that named it, not blocking: the
        # claim stands, and the reader is told which line names it.
        said += f"; {objections_name(contested_by, named)}"
    return said


def carried_beside_marker(revision_round: int, number: int, values: Sequence[str]) -> str:
    """``ClaimEvidence.carried_beside``: the later wording of a carried claim, and what it lacks.

    ``number`` is the later claim's number in the answer the revision left in
    force, ``values`` each address, host, path, name, hash or number the
    carried claim names and the later one does not; with none, the two differ
    in their words. Read back by :func:`carried_beside_number`.
    """
    names = f"names {', '.join(values)} instead and " if values else ""
    return (
        f"claim {int(number)} of the answer the {revision_name(revision_round)} left in force; "
        f"this earlier one {names}was not withdrawn"
    )


_CARRIED_BESIDE_NUMBER = re.compile(r"claim ([0-9]{1,6}) of the answer ")


def carried_beside_number(mark: str) -> int | None:
    """The number of the later claim ``mark`` (:func:`carried_beside_marker`) names, or ``None``."""
    found = _CARRIED_BESIDE_NUMBER.match(str(mark or ""))
    return int(found.group(1)) if found else None


def carried_note(claim: Any) -> str:
    """The debate's note on ``claim``, or ``""``.

    The carried-forward note (:func:`carried_marker`), then each ruling the
    mediator gave at the round limit on a blocking line that named it
    (``ClaimEvidence.limit_rulings``). A claim with neither has none.
    """
    since = getattr(claim, "carried_since_round", None)
    said = (
        carried_marker(
            since,
            list(getattr(claim, "carried_contested_by", None) or []),
            str(getattr(claim, "carried_beside", "") or ""),
        )
        if isinstance(since, int) and not isinstance(since, bool)
        else ""
    )
    ruled = [str(r) for r in getattr(claim, "limit_rulings", None) or [] if str(r)]
    return "; ".join([said, *ruled] if said else ruled)


def beside_note(claim: Any) -> str:
    """The note on a claim that stands beside a later wording of it, or ``""``.

    Written with the claim's words wherever they are printed, so that the
    earlier of the two is read as a version of the later and never as a
    finding of its own.
    """
    beside = str(getattr(claim, "carried_beside", "") or "")
    return carried_marker(0, beside=beside) if beside else ""


def with_beside_note(text: str, claim: Any) -> str:
    """``text``, the words of ``claim`` as a surface prints them, with :func:`beside_note`."""
    note = beside_note(claim)
    return f"{text} ({note})".lstrip() if note else text


# The round note on a claim's line in a later mediation's claim list: what it
# says, a space, the round, in round brackets (``(written in round 2)``,
# ``(unchanged since round 1)``). One declaration: the claim list
# writes the note by it, and a WITHDRAW line that copies the note after the
# claim number is read through it by the same shape (``retry_merge``), the
# round's value never asked. The shape is the writer's exactly: its case and
# ASCII digits, whatever flag the pattern it stands in carries.
WRITTEN_IN_ROUND = "written in round"
UNCHANGED_SINCE_ROUND = "unchanged since round"
ROUND_NOTE_BRACKETS = ("(", ")")
ROUND_NOTE_PATTERN = (
    "(?-i:"
    + re.escape(ROUND_NOTE_BRACKETS[0])
    + "(?:"
    + "|".join(re.escape(said) for said in (WRITTEN_IN_ROUND, UNCHANGED_SINCE_ROUND))
    + r") [0-9]++"
    + re.escape(ROUND_NOTE_BRACKETS[1])
    + ")"
)


def round_note_on_line(note: str) -> str:
    """``note`` (:func:`written_round_note`) as the claim's line carries it."""
    return f"{ROUND_NOTE_BRACKETS[0]}{note}{ROUND_NOTE_BRACKETS[1]}"


def written_round_note(
    claim: Any, answer_round: int, last_round: int, retried: bool = False
) -> str:
    """The round ``claim``'s text was last written, as a later mediation reads it, or ``""``.

    Read from what the merge records. A claim a revision neither wrote again
    nor withdrew stood in the answer the first such revision read, so it is
    unchanged since the round before (``ClaimEvidence.carried_since_round``).
    In an answer that holds claims a validation retry of its own round added
    (``retried``, :func:`retry_added_marker`), every other claim stood in force
    before that round. Any other claim was written in its answer's round
    (``answer_round``). Said only of a text older than ``last_round``, the
    revision round held right before the mediation: an earlier mediation
    read it. A claim written in that round carries none.
    """
    since = getattr(claim, "carried_since_round", None)
    if isinstance(since, int) and not isinstance(since, bool):
        written, said = max(since - 1, 0), UNCHANGED_SINCE_ROUND
    elif retried and getattr(claim, "added_by_retry_in_round", None) != answer_round:
        written, said = max(int(answer_round) - 1, 0), UNCHANGED_SINCE_ROUND
    else:
        written, said = int(answer_round), WRITTEN_IN_ROUND
    return f"{said} {written}" if written < int(last_round) else ""


# The note on a technique the judge named in its bundle and no analyst claimed.
# The rule it is published by: a technique the judge states is the judge's own
# claim, asked the catalogue and platform questions every claim is asked, and
# published with the judge as its source and the judge's own number.
JUDGE_ONLY_TECHNIQUE_MARKER = (
    "stated by the judge and claimed by no analyst; a technique the judge states is "
    "published as its own claim"
)


def judge_and_findings_note(agents: list[str]) -> str:
    """The note on a technique the judge named and analysts named on findings only.

    The judge's rule publishes it; no analyst claim carries it, and the
    analysts that named it on a finding are named, since they are the
    sources the run's corroboration record lists for it. Said instead of
    ``JUDGE_ONLY_TECHNIQUE_MARKER``, which would deny that any analyst named it.
    """
    named = ", ".join(dict.fromkeys(str(a) for a in agents if str(a).strip()))
    return (
        f"stated by the judge; named on a finding, not on a claim, by {named}; a technique "
        "the judge states is published as its own claim"
    )


# The note on a technique the judge was asked about after its verdict and gave
# no answer for: it is published, or not, as it would have been without the
# question, and the row says the judge did not confirm it.
JUDGE_UNCONFIRMED_TECHNIQUE_MARKER = "not confirmed by the judge"

# How the capability matrix joins a row's notes into its one ``note``; a reader
# of a note splits it by the same words.
CAPABILITY_NOTE_JOINER = "; "


def is_judge_unconfirmed(note: str) -> bool:
    """Whether a capability-matrix row's ``note`` says the judge did not confirm its technique.

    The matrix appends :data:`JUDGE_UNCONFIRMED_TECHNIQUE_MARKER` after every
    other note of the row, and never on a row that carries
    :func:`judge_kept_note`, so the status is read as the row's last note,
    whole: the note is the marker, or ends with the joiner followed by it. The
    marker's words inside an earlier note, a reason the judge gave among them,
    are never the status.
    """
    said = str(note or "")
    return said == JUDGE_UNCONFIRMED_TECHNIQUE_MARKER or said.endswith(
        CAPABILITY_NOTE_JOINER + JUDGE_UNCONFIRMED_TECHNIQUE_MARKER
    )


# How the capability matrix's row of a technique the judge dropped when asked opens.
JUDGE_DROPPED_MARKER = "the judge dropped it"


def judge_dropped_reason(reason: str, *, contradicted: bool = False) -> str:
    """Why a technique the judge dropped when asked is not published, in its own words.

    ``contradicted`` says that a later part of the same answer, not read for certain,
    decides otherwise.
    """
    said = str(reason or "").strip()
    said = f"{JUDGE_DROPPED_MARKER} ({said})" if said else JUDGE_DROPPED_MARKER
    return f"{said}; {JUDGE_CONTRADICTED_NOTE}" if contradicted else said


# How the row of a technique opens that is published only on the judge's keep, where the
# judge was asked about it and gave no answer.
JUDGE_NOT_ANSWERED_MARKER = "not answered: the judge was asked about it and gave no answer"
# The same where the judge answered and what it said of the technique could not be read.
JUDGE_ANSWER_NOT_READ_MARKER = (
    "not answered: the judge was asked about it and its answer could not be read for it"
)


def judge_not_answered_reason(fact: str, *, unread: bool = False) -> str:
    """Why a technique that needs the judge's keep and got no answer is not published.

    ``fact`` is what the judge was asked after, where the question said one;
    ``unread`` says that an answer came and could not be read for it.
    """
    marker = JUDGE_ANSWER_NOT_READ_MARKER if unread else JUDGE_NOT_ANSWERED_MARKER
    return f"{marker}, asked after {fact}" if fact else marker


# How the row of a technique opens that the judge kept or mapped on no row of an entry that
# can show the act (``extractors.act_rows``), the check's finding following in brackets.
JUDGE_KEPT_WITHOUT_A_ROW_MARKER = "the judge kept it and named no row that shows the act"
JUDGE_MAPPED_WITHOUT_A_ROW_MARKER = "the judge mapped it and named no row that shows the act"

# Why a technique is not published when the question to the judge had no answer at all and
# nothing cited for it could have shown the judge the act.
NO_ANSWER_AND_NO_ROW_REASON = (
    "not confirmed: the question to the judge had no answer, and no entry cited for it "
    "holds a row that can show the act"
)
# The same of a technique for which the judge's answer could not be read: it was cut at the
# output limit, or its JSON was broken there.
UNREAD_ANSWER_AND_NO_ROW_REASON = (
    "not confirmed: the judge's answer could not be read for it, and no entry cited for it "
    "holds a row that can show the act"
)
# What the row of such a technique says that is published, before the unconfirmed marker.
JUDGE_ANSWER_UNREAD_NOTE = "the judge's answer could not be read for it"
# What the row of a technique says that the judge kept, mapped or dropped and a later part
# of the same answer, broken or quoted, decides otherwise.
JUDGE_CONTRADICTED_NOTE = "a later part of the judge's answer, not read for certain, says otherwise"


def judge_without_a_row_reason(decision: str, finding: str) -> str:
    """Why a technique the judge kept or mapped without a row that stands is not published."""
    marker = (
        JUDGE_MAPPED_WITHOUT_A_ROW_MARKER if decision == "map" else JUDGE_KEPT_WITHOUT_A_ROW_MARKER
    )
    said = str(finding or "").strip()
    return f"{marker} ({said})" if said else marker


# How the row of a technique opens that the judge mapped to entries and a check of the
# mapping refused (``capability_matrix.settle_mapped_techniques``), why following in brackets.
JUDGE_MAP_REFUSED_MARKER = "the judge mapped it and the mapping did not pass its check"
# The same where the checks could not run.
JUDGE_MAP_UNCHECKED_MARKER = "the judge mapped it and the mapping could not be checked"


def judge_map_refused_reason(why: str, *, checked: bool = True) -> str:
    """Why a technique the judge mapped and a check refused, or none could read, is not
    published."""
    marker = JUDGE_MAP_REFUSED_MARKER if checked else JUDGE_MAP_UNCHECKED_MARKER
    said = str(why or "").strip()
    return f"{marker} ({said})" if said else marker


def is_judge_without_a_row(not_published: str) -> bool:
    """Whether a matrix row's ``not_published`` says no row that shows the act was named:
    :func:`judge_without_a_row_reason`'s, or one of the two of an answer that is missing or
    could not be read."""
    return (
        str(not_published or "")
        .strip()
        .startswith(
            (
                JUDGE_KEPT_WITHOUT_A_ROW_MARKER,
                JUDGE_MAPPED_WITHOUT_A_ROW_MARKER,
                NO_ANSWER_AND_NO_ROW_REASON,
                UNREAD_ANSWER_AND_NO_ROW_REASON,
            )
        )
    )


# How the note on a kept or mapped technique names the entry whose row the judge copied, and
# what follows where the check could not settle all of that row.
JUDGE_ROW_NOTE = "the judge names a row of "
ROW_NOT_FOUND = "which was not found there as quoted"
ROW_SHORTENED = "which was not found there: the entry is stored shortened"
ROW_KIND_UNREAD = "whose kind could not be settled"
ROW_OF_THE_FILE = "which is neither a line of code nor a record of the run"
# The same where the row stands in another entry than the judge gave, that one's id following.
ROW_GIVEN_AS = "which it gave as a row of "


def judge_row_note(entry_id: str, finding: str = "") -> str:
    """The note naming the entry a kept or mapped technique's row is of, never the row's text."""
    return f"{JUDGE_ROW_NOTE}{entry_id}{f', {finding}' if finding else ''}"


def is_judge_dropped(not_published: str) -> bool:
    """Whether a matrix row's ``not_published`` is :func:`judge_dropped_reason`'s: the
    record of a technique the judge dropped, with the check's finding it was asked after where
    one was (``reporting.judge_decision``, T-717)."""
    said = str(not_published or "").strip()
    return said == JUDGE_DROPPED_MARKER or said.startswith(
        (f"{JUDGE_DROPPED_MARKER} (", f"{JUDGE_DROPPED_MARKER}, ", f"{JUDGE_DROPPED_MARKER}; ")
    )


def is_judge_not_answered(not_published: str) -> bool:
    """Whether a matrix row's ``not_published`` is :func:`judge_not_answered_reason`'s."""
    return (
        str(not_published or "")
        .strip()
        .startswith((JUDGE_NOT_ANSWERED_MARKER, JUDGE_ANSWER_NOT_READ_MARKER))
    )


def judge_kept_note(reason: str) -> str:
    """The note on a technique the judge kept when asked, with the reason it gave."""
    said = str(reason or "").strip()
    return f"kept by the judge when asked ({said})" if said else "kept by the judge when asked"


class ClaimEvidence(BaseModel):
    """A single verifiable claim with supporting evidence.

    Agents must cite a concrete artifact reference for each claim.
    This prevents hallucinated capabilities and forces grounded reasoning.
    """

    claim: str = Field(..., description="The specific finding or assertion.")
    evidence_ref: str = Field(
        ...,
        description=(
            "Concrete artifact reference naming the ledger entry it was read from, e.g. "
            "'API call: VirtualAllocEx @ 0x401234 (import table) [ev_0002]', "
            "'PCAP frame 42: dst=185.220.101.5:443 [ev_0007]', "
            "'string at .data+0x10: /api/c2 [ev_0003]'."
        ),
    )
    confidence: float = Field(
        ..., ge=0.0, le=1.0, description="Agent self-reported confidence (0-1)."
    )
    technique_id: str | None = Field(
        None,
        description="MITRE ATT&CK technique ID if applicable, e.g. 'T1055.001'.",
        pattern=r"^T\d{4}(\.\d{3})?$",
    )
    # The claim's TECHNIQUE line as written, when it is more than ids or
    # NONE: a qualifier, a negation, a list joined by "or". No id is read from
    # it — "T1027.002 not supported" is not a claim of T1027.002 — and the
    # validation turn asks the analyst for the ids alone
    # (``pipeline.validation.TECHNIQUE_LINE_UNREAD_CODE``). A list of ids
    # separated by commas or "and" is read as one claim per id.
    technique_line: str | None = Field(
        default=None,
        description="The claim's TECHNIQUE line as written, when no technique id could be read.",
    )
    # The claim's TECHNIQUE line as written, when it claims none and says why
    # ("NONE (T1497 is not asserted: the code shows no timing check)"). The
    # bundle prints it beside the claim; no check reads an id from it. Left out
    # of the serialised claim when there is none.
    technique_reason: str | None = Field(
        default=None,
        description="The claim's TECHNIQUE line as written, when it claims none and says why.",
        exclude_if=lambda value: value is None,
    )
    # The note the claim's heading wrote between its number and its delimiter
    # (``CLAIM 2 [REVISED — retracts claim 5]: …``), as written, brackets and
    # all: the model's own words on what the claim is to the debate. Kept
    # beside the sentence, never in it, so no check that reads the sentence
    # and no published text carries it; left out of the serialised claim when
    # there is none (``claim_headings.heading_note``).
    heading_note: str | None = Field(
        default=None,
        description="The note the claim's heading wrote before its delimiter, as written.",
        exclude_if=lambda value: value is None,
    )
    # Whether that id survived validation. ``pipeline.validation`` sets this
    # ``False`` when the analyst kept an id the ATT&CK catalogue does not have,
    # after being told so and given another turn. The id itself stays exactly
    # as the analyst wrote it — a wrong id that says it is wrong is worth more
    # than a right-looking id somebody else substituted — and the flag is what
    # the report, the FP linter and the STIX minting step read instead.
    technique_id_valid: bool = Field(
        default=True,
        description="False when the technique id is not in the ATT&CK catalogue.",
    )
    # Whether the claim reads as absence and its analyst kept the technique id
    # after being asked (``pipeline.validation.ABSENCE_CLAIM_CODE``). Set only
    # when the question was sent. The claim, its id and its publication are
    # unchanged: the flag is a note the report and the judge print beside the
    # id, and long-term memory stores no past-case technique from it.
    kept_after_absence_question: bool = Field(
        default=False,
        description=(
            "True when the claim reads as absence and the analyst kept its id when asked."
        ),
    )
    # Whether every entry the claim cites is a tool call that failed
    # (``pipeline.validation.mark_claims_citing_only_failed_calls``), set once
    # the run's ledger is known. A note, never a drop: the claim, its id and
    # its publication are unchanged. Left out of the serialised claim when
    # false, so a claim stored before it was read reads the same.
    cites_only_failed_calls: bool = Field(
        default=False,
        description="True when every entry the claim cites is a tool call that failed.",
        exclude_if=lambda value: not value,
    )
    # Which of the entries a claim flagged above cites record a call that was
    # never made (``pipeline.triage_pack.was_not_made``): all, some, or none
    # (empty). The note beside the claim words it (:func:`failed_calls_marker`).
    # Left out of the serialised claim when empty, so a claim stored without it
    # reads the same.
    cited_calls_not_made: Literal["", "some", "all"] = Field(
        default="",
        description="Whether all or some of the failed entries the claim cites were never made.",
        exclude_if=lambda value: not value,
    )
    # The revision round whose validation retry added this claim beside the
    # answer in force, after the revision itself wrote no claim
    # (``nodes.answer_with_retry_additions``). The retry is a turn with no tools: what
    # it writes is added and replaces no claim the answer in force holds.
    # Left out of the serialised claim when unset.
    added_by_retry_in_round: int | None = Field(
        default=None,
        description=(
            "The revision round whose validation retry, written without tools, added this "
            "claim beside the answer in force."
        ),
        exclude_if=lambda value: value is None,
    )
    # The first revision round that neither wrote this claim again nor
    # withdrew it (``pipeline.revision_merge``): the claim stands as the answer
    # in force wrote it. Left out of the serialised claim when unset.
    carried_since_round: int | None = Field(
        default=None,
        description=(
            "The first revision round that neither wrote this claim again nor withdrew it, "
            "so it stands as the answer in force wrote it."
        ),
        exclude_if=lambda value: value is None,
    )
    # The lines of the mediation before that round that named the claim, not
    # blocking, while the revision left it unanswered ("L3"). Left out of the
    # serialised claim when empty.
    carried_contested_by: list[str] = Field(
        default_factory=list,
        description=(
            "The non-blocking lines of the round's mediation that named this carried claim."
        ),
        exclude_if=lambda value: not value,
    )
    # The claim of the merged answer that states this carried claim again
    # without a value of it (``isr_models.carried_beside_marker``), with its
    # number in the answer that stands, for as long as both claims stand. Left
    # out of the serialised claim when empty.
    carried_beside: str = Field(
        default="",
        description=(
            "The claim of the merged answer that states this carried claim again without "
            "a value of it, and those values."
        ),
        exclude_if=lambda value: not value,
    )
    # The entries a debate showed this claim's analyst from another agent's
    # calls, when they are every entry the claim cites
    # (``nodes._mark_claims_on_shown_entries``): the claim restates what it
    # was shown, and is no support of its own for corroboration
    # (``validation.shown_claim_unbacked``). Left out of the serialised claim
    # when empty.
    rests_on_shown_entries: list[str] = Field(
        default_factory=list,
        description=(
            "The entries of other agents a debate round showed this claim's analyst, when they "
            "are every entry the claim cites."
        ),
        exclude_if=lambda value: not value,
    )
    # The mediator's ruling on each blocking line that named this claim when
    # the round limit ended the debate on it (``pipeline.limit_rulings``):
    # the claim stands as its analyst wrote it, and the ruling travels with it.
    # Left out of the serialised claim when empty.
    limit_rulings: list[str] = Field(
        default_factory=list,
        description=(
            "The mediator's rulings, at the round limit, on the blocking lines that named this "
            "claim."
        ),
        exclude_if=lambda value: not value,
    )
    # The further detonations that reported after this claim was written, and
    # those of them its analyst has since had a turn to read, the claim left as
    # it was (``pipeline.detonation_scope``). Left out of the serialised claim
    # when empty.
    written_before: list[str] = Field(
        default_factory=list,
        description="The further detonations that reported after this claim was written.",
        exclude_if=lambda value: not value,
    )
    read_since: list[str] = Field(
        default_factory=list,
        description="Those of them its analyst had a turn to read, leaving the claim as it was.",
        exclude_if=lambda value: not value,
    )
    # What the ATT&CK index made of the claim text against the id the analyst
    # chose: the id's own gate score and the index's top candidates with
    # theirs. Recorded by ``pipeline.validation`` when the index was warm, so
    # the judge and the report can see the ranking beside the choice. The id
    # itself is never replaced by any of the candidates.
    alignment: dict[str, Any] | None = Field(
        default=None,
        description="The index's gate score for the claimed id and its top candidates.",
    )
    # The ordinal of the claim block the reader read this claim from
    # (``base_agent.read_claim_blocks``): a block whose TECHNIQUE line listed
    # several ids is one claim per id, all with the block's ordinal. Recorded
    # where the claim is read, never serialised; ``None`` for a claim built any
    # other way, whose block is then read from its words
    # (``validation.claim_block_indexes``).
    _block: int | None = PrivateAttr(default=None)

    @property
    def block(self) -> int | None:
        """The ordinal of the block this claim was read from, or ``None``."""
        return self._block

    def note_block(self, ordinal: int) -> None:
        """Record the ordinal of the block this claim was read from."""
        self._block = int(ordinal)

    # The number the claim's heading wrote (``CLAIM 7:`` is ``"7"``, ``CLAIM
    # R7:`` is ``"R7"``), as written, or ``None`` for a heading that wrote
    # none and a claim built any other way (``claim_headings.heading_number``).
    # Recorded where the claim is read, never serialised: a validation retry
    # names the claims it changes by it (``pipeline.retry_merge``).
    _number: str | None = PrivateAttr(default=None)

    @property
    def number(self) -> str | None:
        """The number this claim's heading wrote, or ``None``."""
        return self._number

    def note_number(self, number: str | None) -> None:
        """Record the number this claim's heading wrote."""
        self._number = None if number is None else str(number)

    # How many entry ids the job had issued when the answer that wrote this
    # claim arrived: an id another agent's call takes afterwards is none the
    # claim could cite. Recorded where the answer is read, never serialised;
    # ``None`` for a claim read outside a job or built any other way.
    _issued: int | None = PrivateAttr(default=None)

    @property
    def issued(self) -> int | None:
        """How many entry ids were issued when this claim's answer arrived, or ``None``."""
        return self._issued

    def note_issued(self, issued: int | None) -> None:
        """Record how many entry ids were issued when this claim's answer arrived."""
        self._issued = issued


class Artifact(BaseModel):
    """One concrete thing an analyst established, in the shape it has.

    A hash is a value; an import list is a table; a set of C2 endpoints is a
    table with two columns. The model carries both shapes rather than forcing
    one, because forcing one is how a table becomes a comma-joined string
    nobody can sort.

    ``kind`` groups artifacts across agents into a report section — ``hashes``,
    ``imports``, ``permissions``, ``iocs``, ``processes``, ``persistence``,
    ``endpoints``. It is a free string on purpose: an analyst that found
    something the vocabulary has no word for should say the word, not the
    nearest wrong one.
    """

    kind: str = Field(..., description="What this artifact is, e.g. 'imports' or 'iocs'.")
    label: str = Field("", description="Human name for this artifact.")
    value: str | None = Field(None, description="The value, when the artifact is a single fact.")
    columns: list[str] | None = Field(None, description="Column headings, when it is a table.")
    rows: list[list[str]] | None = Field(None, description="Rows, when it is a table.")
    evidence_ids: list[str] = Field(
        default_factory=list,
        description="Ledger entry ids this artifact was read from, e.g. ['ev_0007'].",
    )
    source: str = Field("", description="Which agent or tool established it.")


class Finding(BaseModel):
    """A conclusion an analyst reached, with what it was drawn from.

    Deliberately not a ``ClaimEvidence``: a claim is what the negotiation
    argues about and carries one prose evidence reference, while a finding is
    what the report prints and carries the ledger ids behind it plus the
    artifacts it established. The two channels coexist; neither replaces the
    other.
    """

    title: str = Field(..., description="One line naming the finding.")
    detail: str = Field("", description="What was observed, in the analyst's own words.")
    category: str = Field("", description="Free-form grouping, e.g. 'persistence'.")
    technique_ids: list[str] = Field(
        default_factory=list, description="MITRE ATT&CK technique ids, e.g. ['T1055']."
    )
    # ``None`` when the analyst put no number on the finding: a default of 0.0
    # would read downstream as a confidence of zero somebody stated.
    confidence: float | None = Field(
        None, ge=0.0, le=1.0, description="Analyst self-reported confidence, if stated."
    )
    evidence_ids: list[str] = Field(
        default_factory=list, description="Ledger entry ids supporting this finding."
    )
    # Which of ``evidence_ids`` are cited to say that something is not in them,
    # as a claim says with ``NOT IN:`` on its evidence line
    # (``analysis.stated_absence``). ``["NONE"]`` is an analyst saying that none
    # is; ``None`` is one who did not say.
    not_in_ids: list[str] | None = Field(
        default=None,
        description="Those of evidence_ids cited to say that something is not in them.",
        exclude_if=lambda value: value is None,
    )
    artifacts: list[Artifact] = Field(
        default_factory=list, description="Artifacts established alongside it."
    )

    @field_validator("not_in_ids", mode="before")
    @classmethod
    def _read_not_in_ids(cls, value: Any) -> list[str] | None:
        """The ids it names, or the word ``NONE`` alone; any other shape says nothing.

        An optional statement never costs the finding it stands on.
        """
        # Imported here: ``analysis.stated_absence`` reads the ids of the schemas.
        from malspark.analysis.stated_absence import ids_marked_absent

        return ids_marked_absent(value)

    @model_validator(mode="after")
    def _cite_what_it_marks(self) -> Finding:
        """An id marked and not listed is cited all the same: it joins ``evidence_ids``."""
        listed = {i.strip().lower() for i in self.evidence_ids}
        self.evidence_ids.extend(
            i for i in self.not_in_ids or [] if i != "NONE" and i.lower() not in listed
        )
        return self


# Why a question stays open, in the words an analyst picks from. A fixed set,
# so the report can group the run's unknowns by cause and a later run can be
# compared against this one; ``other`` keeps a cause the set has no word for,
# said in the question's ``detail``.
OpenQuestionReason = Literal[
    "no_capable_tool",
    "tool_failed",
    "obfuscated",
    "out_of_turns",
    "needs_sandbox_run",
    "other",
]
OPEN_QUESTION_REASONS: tuple[str, ...] = get_args(OpenQuestionReason)
# How a printed report line names each reason: plain words, one for every reason
# above, so none prints as its code. The facts a model is shown keep the codes.
OPEN_QUESTION_REASON_LABELS: dict[str, str] = {
    "no_capable_tool": "no capable tool",
    "tool_failed": "a tool failed",
    "obfuscated": "obfuscated code",
    "out_of_turns": "out of turns",
    "needs_sandbox_run": "needs a sandbox run",
    "other": "other",
}


class OpenQuestion(BaseModel):
    """One thing an analyst knows it did not establish, and what would answer it.

    Not a claim and not a finding: an open question names an unknown, and it
    is never read as an absence. "Whether the beacon interval is fixed" left
    open says nothing about whether the sample beacons. No reader of claims,
    findings or artifacts takes it for one; the report prints it in its own
    section, an analyst's summary carries it to the peers, the mediator and the
    judge that read the summary, and the stage hand-off
    (``pipeline.nodes.upstream_findings``) shows a later stage's agents the
    questions their upstream agents left, after every claim and as far as the
    room the claims leave holds them.
    """

    question: str = Field(..., min_length=1, description="The question left open, in one line.")
    why_open: OpenQuestionReason = Field(..., description="Why the analyst could not answer it.")
    detail: str = Field("", description="What the analyst tried or saw, in its own words.")
    would_answer: str = Field(
        "", description="What would answer it: a kind of tool, another agent, a run."
    )
    # The declared tool kind that would answer it (``core.tool_declarations``),
    # when the analyst names one: what the report's routing column reads.
    tool_kind: str = Field("", description="The kind of tool that would answer it, if named.")
    agent: str = Field("", description="The team agent that could answer it, if named.")
    evidence_ids: list[str] = Field(
        default_factory=list, description="Ledger entry ids the question rests on, if any."
    )
    # Which agent left it open, when it is not the agent whose ISR carries it:
    # a specialist's question handed to the lead that asked it
    # (``agents.delegation``). Empty for an agent's own question.
    source: str = Field("", description="The agent that left the question open, if not this one.")

    @model_validator(mode="before")
    @classmethod
    def _a_reason_outside_the_set_is_other(cls, data: Any) -> Any:
        """A ``why_open`` outside the set, or none, is ``other``, its word kept in ``detail``.

        The question is what matters; a cause written in a word of the model's
        own is kept, not a reason to lose the question.
        """
        if not isinstance(data, dict):
            return data
        said = data.get("why_open")
        if isinstance(said, str) and said in OPEN_QUESTION_REASONS:
            return data
        word = "" if said is None else " ".join(str(said).split())
        detail = " ".join(str(data.get("detail") or "").split())
        noted = f"why open, as written: {word}" if word else ""
        return {
            **data,
            "why_open": "other",
            "detail": "; ".join(part for part in (detail, noted) if part),
        }


def _one_line(value: Any) -> str:
    """``value`` with every run of whitespace one space: a model's text keeps no line of its own."""
    return " ".join(str(value or "").split())


def would_answer_text(question: OpenQuestion) -> str:
    """What would answer ``question``, in its own words, with the kind and agent it names."""
    named = ", ".join(
        part
        for part in (
            f"tool kind {_one_line(question.tool_kind)}" if question.tool_kind.strip() else "",
            f"agent {_one_line(question.agent)}" if question.agent.strip() else "",
        )
        if part
    )
    said = _one_line(question.would_answer)
    if not named:
        return said
    return f"{said} ({named})" if said else named


def open_question_line(question: OpenQuestion) -> str:
    """One open question as an ISR summary shows it to a model, on one line.

    Every field is the model's text with its whitespace collapsed, so nothing
    in a question can open a line the summary reads as its own (a claim, a
    convergence signal).
    """
    parts = [f"{_one_line(question.question)} | Why open: {question.why_open}"]
    if question.detail.strip():
        parts.append(f"Detail: {_one_line(question.detail)}")
    answer = would_answer_text(question)
    if answer:
        parts.append(f"Would answer it: {answer}")
    if question.evidence_ids:
        parts.append(f"Evidence: {_one_line(', '.join(question.evidence_ids))}")
    return " | ".join(parts)


def _technique_written(claim: ClaimEvidence) -> str:
    """The claim's technique id with its marker, as a summary shows it, or ``""``."""
    if not claim.technique_id:
        return ""
    if not claim.technique_id_valid:
        return f"{claim.technique_id} — {UNVERIFIED_TECHNIQUE_MARKER}"
    if claim.kept_after_absence_question:
        return f"{claim.technique_id} — {ABSENCE_TECHNIQUE_MARKER}"
    return claim.technique_id


def claim_summary_line(
    number: int,
    claim: ClaimEvidence,
    block: Sequence[ClaimEvidence] = (),
    written: str = "",
    *,
    technique_line: bool = False,
) -> str:
    """One claim as an ISR summary shows it to a model (``AgentISR.to_text_summary``).

    The marker travels with the id rather than replacing it. The analyst was
    told and kept its answer; the judge is entitled to see both the answer and
    that it does not resolve. ``block`` is every claim read from the claim's
    block (``validation.claim_block_indexes``): a block whose TECHNIQUE line
    listed several ids is one claim, shown once with all of its ids.
    ``written`` is the round its text was last written, as a later mediation
    is told it (:func:`written_round_note`), shown last among the notes.
    ``technique_line`` adds a TECHNIQUE line no id was read from, as written:
    for the analyst shown its own answer as this summary, whose question
    about the line quotes it.
    """
    ids = list(dict.fromkeys(w for c in (block or (claim,)) if (w := _technique_written(c))))
    tech = f" ({', '.join(ids)})" if ids else ""
    if technique_line and not ids and claim.technique_line:
        tech = f" | TECHNIQUE: {claim.technique_line}"
    noted = f" {claim.heading_note}" if claim.heading_note else ""
    failed = (
        f" ({failed_calls_marker([claim.cited_calls_not_made])})"
        if claim.cites_only_failed_calls
        else ""
    )
    retried = (
        f" ({retry_added_marker(claim.added_by_retry_in_round)})"
        if claim.added_by_retry_in_round is not None
        else ""
    )
    note = carried_note(claim)
    carried = f" ({note})" if note else ""
    if written:
        carried += f" {round_note_on_line(written)}"
    return (
        f"Claim {number}{noted}: {claim.claim}{tech}"
        f" | Evidence: {claim.evidence_ref}{failed}{retried}{carried}"
        f" | Confidence: {claim.confidence:.2f}"
    )


class AgentISR(BaseModel):
    """Full Intermediate Structural Representation from one analyst agent.

    This replaces the raw `str` report in the negotiation loop. The agent
    must enumerate its claims and explicitly list any items from peer reports
    it still disputes after each revision round.
    """

    agent_id: str = Field(..., description="Registry name of the agent, e.g. 'static'.")
    domain: Literal["static", "dynamic", "network", "yara", "sigma"] | str = Field(
        ..., description="Analysis domain this agent covers."
    )
    claims: list[ClaimEvidence] = Field(
        default_factory=list,
        description="Ordered list of evidence-backed claims.",
    )
    dissent_items: list[str] = Field(
        default_factory=list,
        description=(
            "Claims from peer ISRs that this agent still disputes. "
            "An empty list signals active convergence (not passive silence). "
            "Round > 0 with empty dissent is treated as a convergence signal."
        ),
    )
    revision_round: int = Field(
        0, ge=0, description="Which negotiation round produced this ISR (0 = initial)."
    )
    # The optional structured channel (``agents.findings_block``). Empty for an
    # agent that wrote only prose, which is every agent that ignores the
    # channel — it adds to the ISR contract and replaces nothing in it.
    findings: list[Finding] = Field(
        default_factory=list,
        description="Structured conclusions this agent emitted, with their evidence ids.",
    )
    artifacts: list[Artifact] = Field(
        default_factory=list,
        description="Concrete artifacts this agent established, for the report's sections.",
    )
    # What the analyst knows it left unanswered (``OpenQuestion``), from the
    # same optional block. Left out of the serialised ISR when empty, so an
    # ISR stored before the channel existed reads and dumps the same.
    open_questions: list[OpenQuestion] = Field(
        default_factory=list,
        description="Questions this agent left open, why, and what would answer them.",
        exclude_if=lambda value: not value,
    )
    # Why this ISR looks the way it does, when the analyst knows something the
    # claim list cannot say. An analyst that ended its loop on an intention
    # sentence produced no claims *and* no report, and the two are different
    # findings: the first is an analyst with nothing to say, the second is a
    # model that never answered. Left unset on the ordinary path, where the
    # claim list speaks for itself.
    status: str | None = Field(
        default=None,
        description="Lifecycle status the analyst reports for itself, e.g. 'no_claims'.",
    )
    status_reason: str | None = Field(
        default=None, description="Why the analyst reports that status, in one sentence."
    )
    # What the parser could not read out of the answer this ISR was parsed
    # from, for the validation turn to ask about and the stage to keep. Not
    # fields: they describe one parse, not the analyst's answer, and they are
    # never serialised. ``unparsed_answer`` is the prose of an answer that
    # yielded no claim at all, kept as the analyst wrote it; the count is the
    # CLAIM blocks that stated no confidence, which are not claims — a number
    # nobody stated is not put on one.
    _unparsed_answer: str = PrivateAttr(default="")
    _blocks_without_confidence: int = PrivateAttr(default=0)
    # The CONFIDENCE values the parse found and could not read, one per block,
    # as written: those blocks stated a confidence, so they are asked about
    # with the value quoted rather than as blocks that stated none.
    _confidence_unreadable: list[str] = PrivateAttr(default_factory=list)
    # The answer this ISR was parsed from, as the model wrote it: its CLAIM
    # blocks and its findings block included. What the validation turn shows
    # the analyst as its own previous answer; a rendering of the parsed claims
    # in another shape is copied back in that shape, and the parser reads none
    # of it.
    _answer_text: str = PrivateAttr(default="")
    # The claims of that answer the consistency gate set aside, as written:
    # the answer is shown back whole, and the question says which of its
    # claims no longer stand.
    _gate_removed: list[str] = PrivateAttr(default_factory=list)
    # Why claims this answer began are not in its findings, as the reader
    # found it (``BaseAnalyst._claims_shortfall``), or ``""``. Kept with the
    # answer rather than the run, so the judge node states it only for an
    # answer in force: a retry or a later round that replaced this answer
    # carries its own.
    _claims_unread_reason: str = PrivateAttr(default="")
    # The claims that read began, read and left unread, beside the reason, or
    # ``None`` where the reason is not the reader's own count.
    _claims_unread_counts: tuple[int, int, int] | None = PrivateAttr(default=None)
    # The claim headings this answer wrote under its DISPUTES section beside
    # its own claims read: a peer's claims quoted, or its own written in the
    # wrong place. The validation turn asks once which.
    _claims_under_disputes: int = PrivateAttr(default=0)
    # Whether this answer is the one the validation turn kept after asking
    # about those headings. Asked and kept, they are the analyst's answer; a
    # question never put leaves their status unknown, and the judge node
    # states them as a degradation reason (``nodes.claims_under_disputes_unasked``).
    _claims_under_disputes_asked: bool = PrivateAttr(default=False)
    # Whether the revision this ISR answers for wrote no claim and no
    # structured report itself, before any validation retry wrote claims for
    # it. Such a revision decided nothing about the claims in force: the
    # revision node keeps them and adds what the retry wrote beside them.
    _revision_wrote_no_claim: bool = PrivateAttr(default=False)

    # The report a revision's answer in force is read as, when the validation
    # turn changed the answer the revision wrote (``base_agent
    # .answer_in_force_text``), and the kept retry's own words when the answer
    # in force is a retry; both ``""`` when the written answer stands. The
    # revision node puts the report in the prompts and keeps the written
    # answer, and the retry's words, on the record.
    _report_in_force: str = PrivateAttr(default="")
    _retry_words: str = PrivateAttr(default="")
    # The claims summary the platform put at the head of this answer's report
    # (a first answer's report, a revision's answer in force), exactly as it
    # was rendered: the part a prompt may render again with marks set since.
    # ``""`` when the report is text the analyst wrote.
    _rendered_summary: str = PrivateAttr(default="")

    @property
    def rendered_summary(self) -> str:
        """The claims summary the platform put at the head of this answer's report, or ``""``."""
        return self._rendered_summary

    def note_rendered_summary(self, summary: str) -> None:
        """Record the claims summary the platform put at the head of this answer's report."""
        self._rendered_summary = str(summary or "")

    @property
    def report_in_force(self) -> str:
        """The report this answer in force is read as, or ``""`` when the written one stands."""
        return self._report_in_force

    @property
    def retry_words(self) -> str:
        """The kept validation retry's own words, or ``""`` when no retry is in force."""
        return self._retry_words

    def note_report_in_force(self, report: str, retry_words: str = "") -> None:
        """Record the report this answer in force is read as, and the kept retry's words."""
        self._report_in_force = str(report or "")
        self._retry_words = str(retry_words or "")

    @property
    def revision_wrote_no_claim(self) -> bool:
        """Whether the revision itself wrote no claim, whatever a retry wrote after it."""
        return self._revision_wrote_no_claim

    def note_revision_wrote_no_claim(self) -> None:
        """Record that the revision itself wrote no claim and no structured report."""
        self._revision_wrote_no_claim = True

    @property
    def unparsed_answer(self) -> str:
        """The prose of an answer that parsed into no claim, or ``""``."""
        return self._unparsed_answer

    @property
    def answer_text(self) -> str:
        """The answer this ISR was parsed from, as written, or ``""`` when it has none."""
        return self._answer_text

    def note_answer_text(self, text: str) -> None:
        """Record the answer this ISR was parsed from, as the model wrote it."""
        self._answer_text = str(text or "")

    @property
    def gate_removed(self) -> list[str]:
        """The claims of the written answer the consistency gate set aside."""
        return list(self._gate_removed)

    def note_gate_removed(self, claims: list[str]) -> None:
        """Record the claims of the written answer the consistency gate set aside."""
        self._gate_removed = [str(c) for c in claims]

    @property
    def claims_unread_reason(self) -> str:
        """Why claims this answer began are not in its findings, or ``""``."""
        return self._claims_unread_reason

    @property
    def claims_unread_counts(self) -> tuple[int, int, int] | None:
        """The claims begun, read and unread of the read the reason states, or ``None``."""
        return self._claims_unread_counts

    def note_claims_unread(self, reason: str, counts: tuple[int, int, int] | None = None) -> None:
        """Record why claims this answer began are not in its findings, and, from the
        reader, how many it began, read and left unread (kept as they were when not given)."""
        self._claims_unread_reason = str(reason or "")
        if counts is not None:
            self._claims_unread_counts = (int(counts[0]), int(counts[1]), int(counts[2]))

    @property
    def claims_under_disputes(self) -> int:
        """How many claim headings stand under this answer's DISPUTES section, beside its own."""
        return self._claims_under_disputes

    def note_claims_under_disputes(self, count: int) -> None:
        """Record the claim headings under the DISPUTES section, beside the answer's own."""
        self._claims_under_disputes = max(0, int(count or 0))

    @property
    def claims_under_disputes_asked(self) -> bool:
        """Whether the analyst was asked about those headings and this answer kept them."""
        return self._claims_under_disputes_asked

    def note_claims_under_disputes_asked(self) -> None:
        """Record that the analyst was asked about those headings and kept them there."""
        self._claims_under_disputes_asked = True

    @property
    def blocks_without_confidence(self) -> int:
        """How many CLAIM blocks of the parsed answer stated no confidence."""
        return self._blocks_without_confidence

    @property
    def confidence_unreadable(self) -> list[str]:
        """The CONFIDENCE values of the parsed answer that could not be read, as written."""
        return list(self._confidence_unreadable)

    def note_parse(
        self,
        *,
        unparsed_answer: str = "",
        blocks_without_confidence: int = 0,
        confidence_unreadable: Any = (),
    ) -> None:
        """Record what the parse of this ISR's answer could not read."""
        self._unparsed_answer = str(unparsed_answer or "")
        self._blocks_without_confidence = max(0, int(blocks_without_confidence or 0))
        self._confidence_unreadable = [str(v) for v in (confidence_unreadable or ())]

    @property
    def mean_confidence(self) -> float:
        """Average confidence across the claim blocks. Returns 0.0 if no claims.

        A block whose TECHNIQUE line listed several ids is one claim, counted
        once with its own confidence (``validation.claim_block_indexes``). Its
        copies cannot differ: a claim whose confidence differs from the one
        before it starts a block of its own.
        """
        blocks = self.claim_blocks()
        if not blocks:
            return 0.0
        return sum(block[0].confidence for block in blocks) / len(blocks)

    def claim_blocks(self) -> list[list[ClaimEvidence]]:
        """The claims grouped by the block they were written in, in order."""
        from malspark.pipeline.validation import claim_block_indexes

        blocks: list[list[ClaimEvidence]] = []
        indexes = claim_block_indexes(self.claims)
        for index, claim in zip(indexes, self.claims, strict=True):
            if index == len(blocks):
                blocks.append([])
            blocks[index].append(claim)
        return blocks

    def to_text_summary(
        self, last_round: int | None = None, *, technique_lines: bool = False
    ) -> str:
        """Render this ISR as a concise human-readable text block.

        Used when the ISR must be passed to an LLM prompt as context.
        The format is compact to minimise token consumption. ``last_round``
        is the revision round held right before a debate's later mediation:
        each claim whose text an earlier mediation read then states the round
        it was last written (:func:`written_round_note`). ``None``, every
        other surface, renders no such note. ``technique_lines`` shows each
        TECHNIQUE line no id was read from as written (:func:`claim_summary_line`).
        """
        lines: list[str] = [
            f"[{self.agent_id.upper()} ANALYST — round {self.revision_round}]",
            f"Domain: {self.domain} | Mean confidence: {self.mean_confidence:.2f}",
        ]

        # Numbered by claim block, the number every other surface names a
        # claim by: a claim mapped to several techniques is one line.
        retried = any(c.added_by_retry_in_round == self.revision_round for c in self.claims)
        for i, block in enumerate(self.claim_blocks(), 1):
            written = (
                written_round_note(block[0], self.revision_round, last_round, retried)
                if last_round is not None
                else ""
            )
            line = claim_summary_line(i, block[0], block, written, technique_line=technique_lines)
            lines.append(f"  {line}")

        # An unknown the analyst names, for a peer, the mediator, the judge
        # or the lead that asked to route: never an absence, and absent from
        # the summary when the analyst named none.
        if self.open_questions:
            lines.append("  Open questions (unknowns, not absences):")
            for question in self.open_questions:
                lines.append(f"    - {open_question_line(question)}")

        if self.dissent_items:
            lines.append("  Disputes:")
            for item in self.dissent_items:
                lines.append(f"    - {item}")
        else:
            if self.revision_round > 0:
                lines.append("  [CONVERGENCE SIGNAL: no remaining disputes]")

        return "\n".join(lines)
