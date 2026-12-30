"""The statements of a finished report, each with its place and the entries named for it.

A report states things in sentences and in cells. This module lists every one a model
wrote, read off the report's objects and never off rendered text, so what the platform wrote
itself is known by where it stands and is not in the list:

- :func:`places_of` gives the texts, each under a stable id: the passages the agreement
  question knows (``section_agreement.passages_of``) and the cells and rows it is not asked
  about (:func:`_cells`);
- :func:`statements_of` gives their statements, a text cut by the one rule the platform cuts
  sentences with (``section_agreement._sentence_units``) and a cell taken whole;
- :func:`written_back` puts statements back at their places, every other character kept; a
  list's marker is left out with the last sentence of its item, a table's row whole.

A statement carries the ids it cites itself, those of the record it stands in and those its
paragraph cites, as written: whether the run issued one is asked of the run's entries where
the statement is judged, never here. Nothing here asks a model or changes a report.

A caller that changes a report cuts it once, collects every change of a place under the numbers
of its statements, and writes the place once (``place.write(written_back(place, said))``): the
numbers hold for the text as it was cut. It does so before the agreement question, whose
answers put the platform's clauses inside a model's sentences, where neither is told apart.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import pairwise
from typing import TYPE_CHECKING, Any, Literal

from malspark.analysis.sandbox_sections import cited_item_ids, is_item_id, item_ids_in
from malspark.extractors.capability_matrix import (
    _JUDGE_DESCRIBED_IT,
    _JUDGE_KEPT_IT,
    BENIGN_TECHNIQUE_REASON,
)
from malspark.reporting.category_words import category_shown
from malspark.reporting.judge_reasons import JUDGE_REASON_WIDTH, status_parts
from malspark.reporting.section_agreement import (
    CLAIM_LED,
    SECTION_5,
    Passage,
    _sentence_units,
    passages_of,
)
from malspark.schemas.evidence import ENTRY_ID_RE
from malspark.utils.sentence_cut import left_out_span

if TYPE_CHECKING:
    from malspark.reporting.models import MalwareReport

# What a place is, by what the entries listed on its record say of a statement in it.
# A section's prose: its record lists what the whole section rests on, no one sentence.
SECTION = "section"
# A record of one thing (a step, a finding, a row, a claim): its entries are the statement's.
RECORD = "record"
# Advice to a reader, whose record has no field for an entry.
ADVICE = "advice"


@dataclass(frozen=True)
class Statement:
    """One sentence or cell a model wrote, at ``text[start:end]`` of its place."""

    place: str
    # Its number among the statements of the place, from 1.
    number: int
    start: int
    end: int
    text: str
    # What kind of place it stands in, and what that place is called.
    kind: str
    label: str
    # What a cell or a row is about (a setting's key, a flag), "" for prose. Most are a model's
    # words too, so a reader is asked about both at once (:attr:`asked`).
    subject: str = ""
    # The statement before it in its place, "" for the first.
    before: str = ""
    # The ids it cites itself, those listed on the record it stands in, and those its
    # paragraph cites, itself included; each once, in the order written.
    cites: tuple[str, ...] = ()
    of_record: tuple[str, ...] = ()
    of_paragraph: tuple[str, ...] = ()
    # Whether it states anything: a heading, a line that only opens a list and a text with no
    # letter or digit do not.
    states: bool = True
    # The place itself, by which it is written (:attr:`change`).
    stands_in: Place | None = field(default=None, compare=False, repr=False)

    @property
    def address(self) -> str:
        """Its place and its number there ("discovery#3")."""
        return f"{self.place}#{self.number}"

    @property
    def asked(self) -> str:
        """What a reader is asked about: the text, after the label it stands beside. A value may
        be right and what its label calls it wrong, so the two are one statement."""
        return f"{self.subject}: {self.text}" if self.subject else self.text

    @property
    def change(self) -> Literal["anew", "left out", "neither"]:
        """What can be done with it at its place: ``anew``, written in other words or as ``""``
        (``stands_in.write`` with :func:`written_back`); ``left out``, printed in its writer's
        own words or not at all (``stands_in.leave_out`` with :attr:`text`); or ``neither``.
        A place is written once, with every change of it, and before the agreement question."""
        if self.stands_in is None:
            return "neither"
        if self.stands_in.write is not None:
            return "anew"
        return "left out" if self.stands_in.leave_out is not None else "neither"


@dataclass(frozen=True)
class Place:
    """One text of the report a model wrote, and how to write it anew."""

    id: str
    label: str
    text: str
    kind: str
    cites: tuple[str, ...] = ()
    subject: str = ""
    # A cell is one statement, however many marks it holds.
    whole: bool = False
    # Puts a text where this one stands. ``None`` for a text printed in its writer's own
    # words, which is never reworded.
    write: Callable[[str], None] | None = None
    # Records a sentence of such a text as left out of the analyst report
    # (``section_agreement.Passage.leave_out``).
    leave_out: Callable[[str], None] | None = None


# ---------------------------------------------------------------------------
# The ids a text cites
# ---------------------------------------------------------------------------

# A text set apart as code or as a quotation on one line.
_SET_APART = re.compile(r"`([^`\n]{1,400})`|\"([^\"\n]{1,400})\"|“([^”\n]{1,400})”")
# What may stand between two ids of one citation.
_BETWEEN_IDS = re.compile(r"[\s,;]+|\band\b", re.IGNORECASE)
# The characters before a cut that are read for a quoted mark.
_QUOTED_MARKS = 12
_BRACKET = re.compile(r"\s*[\[(]([^\[\]()\n]*)[\])]")


def _only_ids(text: str) -> bool:
    """Whether ``text`` is ids and what joins them, nothing else."""
    parts = [part for part in _BETWEEN_IDS.split(text) if part]
    return bool(parts) and all(ENTRY_ID_RE.fullmatch(p) or is_item_id(p) for p in parts)


def cited_in(text: str) -> tuple[str, ...]:
    """The ids ``text`` cites, lower-cased, each once in the order written: entries anywhere,
    sandbox items in brackets. One inside a quotation or a code span is the quoted text's and
    cites nothing, unless ids are all the span holds."""

    def _kept(match: re.Match[str]) -> str:
        inside = next(group for group in match.groups() if group is not None)
        return match.group(0) if _only_ids(inside.strip("[]() ")) else " "

    plain = _SET_APART.sub(_kept, text)
    entries = {m.group(0).lower(): m.start() for m in reversed(list(ENTRY_ID_RE.finditer(plain)))}
    low = plain.lower()
    items: dict[str, int] = {}
    at = 0
    for item in cited_item_ids(plain):
        # In the order they are first written, so one search runs on from the last.
        at = max(low.find(item, at), at)
        items[item] = at
    return tuple(sorted({**entries, **items}, key={**items, **entries}.__getitem__))


def _listed(*values: Any) -> tuple[str, ...]:
    """The ids of a record's citing fields, a text or a list each, in order."""
    found: dict[str, None] = {}
    for value in values:
        for one in [value] if isinstance(value, str) else (value or ()):
            text = str(one or "")
            found.update((m.group(0).lower(), None) for m in ENTRY_ID_RE.finditer(text))
            found.update((item, None) for item in item_ids_in(text))
    return tuple(found)


def _refs(record: Any) -> tuple[str, ...]:
    return _listed(
        *(getattr(record, name, None) for name in ("evidence_refs", "evidence_ids", "evidence_ref"))
    )


# ---------------------------------------------------------------------------
# The places
# ---------------------------------------------------------------------------


def places_of(report: MalwareReport, *, narrative_written: bool = True) -> list[Place]:
    """Every text of ``report`` a model wrote, in the order the agreement question lists the
    passages it knows, then the cells it does not.

    ``narrative_written`` as ``passages_of`` takes it: whether the narrative round wrote the
    summary and the key findings."""
    out: list[Place] = []
    for passage in passages_of(report, narrative_written=narrative_written):
        # The facts, the judge's decision and the debate are sources; a table row shown there
        # as one line is given here cell by cell.
        if passage.kind not in (CLAIM_LED, SECTION_5) or passage.source_only:
            continue
        if passage.write is None and not passage.verbatim:
            continue
        out.append(_place(report, passage))
    out.extend(_cells(report, narrative_written))
    return out


# The passages of ``passages_of`` that are one text of many sentences beside the sections.
_LONG = frozenset(
    {"executive_summary", "introduction", "judge.business_impact", "judge.conclusion"}
)


def _place(report: MalwareReport, passage: Passage) -> Place:
    from malspark.reporting.models import TechnicalSubsection

    record = _record_of(report, passage.id)
    section = isinstance(record, TechnicalSubsection) or passage.id in _LONG
    cites = _refs(record) if record is not None else ()
    if not cites and not section:
        # A text printed in its writer's own words: the ids printed with it.
        cites = tuple(sorted(passage.cites))
    subject = ""
    if passage.id.startswith("host_identifiers."):
        subject = str(getattr(record, "value", "") or "")
    elif passage.id.startswith("communications."):
        subject = str(getattr(record, "name", "") or "")
    elif passage.id.startswith("procedures."):
        subject = str(getattr(record, "technique_id", "") or "")
    return Place(
        id=passage.id,
        label=passage.label,
        text=passage.text,
        kind=SECTION if section else RECORD,
        cites=cites,
        subject=subject,
        whole=bool(passage.whole) and passage.closing and passage.place_label is not None,
        write=passage.write,
        leave_out=passage.leave_out,
    )


def _record_of(report: MalwareReport, pid: str) -> Any:
    """The record the passage ``pid`` stands on, ``None`` for a text of the report itself or
    one printed in its writer's own words."""
    ta = report.technical_analysis
    name, _, rest = pid.partition(".")
    number = rest.partition(".")[0]
    lists: dict[str, Sequence[Any]] = {
        "key_findings": report.key_findings,
        "communications": report.c2_channels,
    }
    if ta is not None:
        lists["capability_summary"] = ta.capability_summary
        lists["execution_flow"] = sorted(ta.execution_flow, key=lambda step: step.order)
        lists["host_identifiers"] = ta.host_identifiers
        lists["procedures"] = ta.technique_procedures
    if name in lists and number.isdigit():
        rows = lists[name]
        return rows[int(number) - 1] if 0 < int(number) <= len(rows) else None
    if ta is None or name in ("judge", "statements"):
        return None
    if name == "conclusion":
        return ta.analyst_conclusion
    if name == "limitations":
        return ta.analyst_limitations
    return getattr(ta, name, None) if name in type(ta).model_fields else None


def _cells(report: MalwareReport, narrative_written: bool) -> Iterator[Place]:
    """The texts a model wrote that the agreement question is not asked about."""

    def _cell(
        pid: str,
        label: str,
        record: Any,
        name: str,
        *,
        subject: Any = "",
        kind: str = RECORD,
        cites: tuple[str, ...] | None = None,
        whole: bool = True,
    ) -> Iterator[Place]:
        text = getattr(record, name, None)
        if isinstance(text, str) and text.strip():
            yield Place(
                id=pid,
                label=label,
                text=text,
                kind=kind,
                cites=_refs(record) if cites is None else cites,
                subject=str(subject or "").strip(),
                whole=whole,
                write=lambda said: setattr(record, name, said),
            )

    def _items(
        pid: str, label: str, held: list[str], cites: tuple[str, ...], subject: str = ""
    ) -> Iterator[Place]:
        for at, text in enumerate(held):
            if isinstance(text, str) and text.strip():

                def _write(said: str, at: int = at) -> None:
                    held[at] = said

                yield Place(
                    id=f"{pid}.{at + 1}",
                    label=f"{label} {at + 1}",
                    text=text,
                    kind=RECORD,
                    cites=cites,
                    subject=subject.strip(),
                    whole=True,
                    write=_write,
                )

    for n, text in enumerate(report.capabilities_narrative):
        if text.strip():

            def _paragraph(said: str, n: int = n) -> None:
                report.capabilities_narrative[n] = said

            yield Place(
                id=f"capabilities_narrative.{n + 1}",
                label=f"5. Overview, paragraph {n + 1}",
                text=text,
                kind=SECTION,
                write=_paragraph,
            )
    ta = report.technical_analysis
    if ta is not None:
        for n, item in enumerate(ta.configuration, 1):
            yield from _cell(
                f"configuration.{n}",
                f"6.2 Configuration, row {n}",
                item,
                "value",
                subject=item.key,
            )
        for n, command in enumerate(ta.commands, 1):
            named = " ".join(part for part in (command.id, command.name) if part)
            label = f"6.3 Commands, row {n}"
            if command.description.strip():
                yield from _cell(
                    f"commands.{n}", label, command, "description", subject=named, whole=False
                )
            else:
                # A row that says no more states that there is such a command.
                yield from _cell(f"commands.{n}", label, command, "name", subject=command.id)
        for n, flag in enumerate(ta.cli_flags, 1):
            name = "description" if flag.description.strip() else "flag"
            yield from _cell(
                f"cli_flags.{n}",
                f"6.3 Command-line flags, row {n}",
                flag,
                name,
                subject=flag.flag if name == "description" else "",
                whole=name == "flag",
            )
        for n, row in enumerate(ta.host_identifiers, 1):
            yield from _cell(
                f"host_identifiers.{n}.value",
                f"9. Host identifiers, row {n}, value",
                row,
                "value",
                subject=row.kind,
            )
        for name in ("file_marker", "extension"):
            said = name.replace("_", " ")
            yield from _cell(
                f"encryption_scheme.{name}",
                f"5. Technical analysis, encryption scheme, {said}",
                ta.encryption_scheme,
                name,
                subject=said,
            )
        kills = ta.service_process_kill
        if kills is not None:
            yield from _cell(
                "service_process_kill.mechanism",
                "5.9 Services and processes terminated, mechanism",
                kills,
                "mechanism",
                whole=False,
            )
            for name in ("kill_list", "white_list"):
                yield from _items(
                    f"service_process_kill.{name}",
                    f"5.9 Services and processes terminated, {name.replace('_', ' ')}",
                    getattr(kills, name),
                    (),
                )
        yield from _items(
            "shadow_copy_destruction",
            "5.9 Shadow copy destruction, command",
            ta.shadow_copy_destruction,
            (),
        )
        yield from _note_places(report, _cell, _items)
    for n, channel in enumerate(report.c2_channels, 1):
        label = f"6.1 Protocol and endpoints, channel {n}"
        yield from _cell(f"communications.{n}.name", f"{label}, name", channel, "name")
        yield from _cell(
            f"communications.{n}.beacon_format",
            f"{label}, message format",
            channel,
            "beacon_format",
            subject=channel.name,
        )
        yield from _items(
            f"communications.{n}.endpoints",
            f"{label}, endpoint",
            channel.endpoints,
            _refs(channel),
            subject=channel.name,
        )
    # A family the sandbox's classification named is no model's statement.
    family = report.attribution
    if family.family_source != "sandbox" and str(family.family or "").strip().lower() != "unknown":
        yield from _cell(
            "attribution.family",
            "the family the judge named",
            family,
            "family",
            cites=_listed(family.family_evidence_ids),
        )
    if category_shown(report.malware_category):
        yield from _cell(
            "malware_category", "the malware category the judge named", report, "malware_category"
        )
    yield from _kept_reasons(report)
    for n, answer in enumerate(report.question_answers, 1):
        yield from _cell(
            f"question_answers.{n}",
            f"1. Questions asked of this run, answer {n}",
            answer,
            "answer",
            subject=answer.question,
            whole=False,
        )
    if narrative_written:
        for n, advice in enumerate(report.defensive_recommendations, 1):
            for name in ("action", "rationale", "detection"):
                yield from _cell(
                    f"recommendations.{n}.{name}",
                    f"9. Recommendations, row {n}, {name}",
                    advice,
                    name,
                    kind=ADVICE,
                    whole=False,
                )


def _kept_reasons(report: MalwareReport) -> Iterator[Place]:
    """The judge's words on a technique only a Benign verdict withholds, as the ATT&CK table
    prints them after the platform's reason (``capability_matrix.benign_technique_reason``): why
    the judge kept it, and what it described. ``passages_of`` gives the other reasons. The
    report has no way yet to print one without a sentence of it, so neither can be written."""
    for cell in report.capability_matrix:
        if not cell.technique_id_valid or not cell.not_published.startswith(
            BENIGN_TECHNIQUE_REASON
        ):
            continue
        pieces = status_parts(cell.not_published, JUDGE_REASON_WIDTH, lambda text: [(text, False)])
        printed = "".join(piece for piece, platform in pieces if not platform)
        cut = any(platform for _piece, platform in pieces)
        rest, _, described = printed.partition(f"; {_JUDGE_DESCRIBED_IT}: ")
        _, _, kept = rest.partition(f"; {_JUDGE_KEPT_IT} (")
        if described or not cut:
            # The platform's closing bracket.
            kept = kept.removesuffix(")")
        tid = cell.technique_id.strip().upper()
        for name, text in (("kept", kept), ("described", described)):
            if text.strip():
                yield Place(
                    id=f"attack_note.{tid}.{name}",
                    label=f"ATT&CK table, why the judge kept {tid}"
                    if name == "kept"
                    else f"ATT&CK table, the judge's description of {tid}",
                    text=text.strip(),
                    kind=RECORD,
                    cites=cited_in(text),
                    subject=tid,
                )


def _note_places(
    report: MalwareReport,
    _cell: Callable[..., Iterator[Place]],
    _items: Callable[..., Iterator[Place]],
) -> Iterator[Place]:
    """What the report model wrote of the ransom note: never its text where the report prints
    the record's (``extracted_record.read_note``)."""
    from malspark.reporting.extracted_record import read_note

    note = report.technical_analysis.ransom_note if report.technical_analysis else None
    if note is None:
        return
    pid = "ransom_note"
    for name in ("filename", "company_id_hash"):
        said = "file name" if name == "filename" else "victim id"
        yield from _cell(f"{pid}.{name}", f"5.9 Ransom note, {said}", note, name)
    if str(note.verbatim_content or "").strip():
        read = read_note(report, note)
        if read.item is None and not read.candidates and read.unrecorded is None:
            yield from _cell(
                f"{pid}.verbatim_content", "5.9 Ransom note, text", note, "verbatim_content"
            )
    yield from _items(f"{pid}.sections", "5.9 Ransom note, part", note.sections, _refs(note))


# ---------------------------------------------------------------------------
# The statements of a place
# ---------------------------------------------------------------------------

_LIST_ITEM = re.compile(r"[ \t]*(?:[-*+•]|\d{1,3}[.)])[ \t]+")
_LINE_END = re.compile(r"[\r\n]")
_TABLE_ROW = re.compile(r"[ \t]*\|")
_HEADING = re.compile(r"[ \t]*(?:#{1,6}[ \t]|(\*\*|__)[^*_\n]{1,200}\1:?[ \t]*$)")
# The characters of the line under a table's heads.
_DIVIDER = frozenset("|:- \t\n")
_FENCE = re.compile(r"[ \t]*(?:```|~~~)")
_CLOSING_MARKS = " \t*_\"'”’)]"


def statements_of(report: MalwareReport, *, narrative_written: bool = True) -> list[Statement]:
    """Every statement of ``report`` a model wrote, by place and in the order written."""
    return [
        statement
        for place in places_of(report, narrative_written=narrative_written)
        for statement in statements_in(place)
    ]


def statements_in(place: Place) -> list[Statement]:
    """The statements of one place. One pass over its text."""
    text = place.text
    if place.whole:
        start = len(text) - len(text.lstrip())
        end = len(text.rstrip())
        spans = [(start, end)] if end > start else []
    else:
        spans = _spans(text)
    paragraphs = _paragraphs(text)
    cited = [cited_in(text[start:end]) for start, end in spans]
    block: list[int] = []
    at = 0
    for start, _end in spans:
        while at + 1 < len(paragraphs) and paragraphs[at + 1] <= start:
            at += 1
        block.append(at)
    beside: dict[int, dict[str, None]] = {}
    for number, ids in zip(block, cited, strict=True):
        beside.setdefault(number, {}).update(dict.fromkeys(ids))
    # One tuple a paragraph, shared by its statements.
    paragraph = {number: tuple(ids) for number, ids in beside.items()}
    out: list[Statement] = []
    before = ""
    for n, (start, end) in enumerate(spans):
        said = text[start:end]
        following = text[spans[n + 1][0] : spans[n + 1][1]] if n + 1 < len(spans) else ""
        apart = n + 1 < len(spans) and "\n" in text[end : spans[n + 1][0]]
        out.append(
            Statement(
                place=place.id,
                number=n + 1,
                start=start,
                end=end,
                text=said,
                kind=place.kind,
                label=place.label,
                subject=place.subject,
                before=before,
                cites=cited[n],
                of_record=place.cites,
                of_paragraph=paragraph[block[n]],
                states=_states(said, following if apart else ""),
                stands_in=place,
            )
        )
        if any(ch.isalnum() for ch in said) and _LIST_ITEM.fullmatch(f"{said} ") is None:
            before = said
    return out


def _spans(text: str) -> list[tuple[int, int]]:
    """Where each sentence of ``text`` stands. A citation written after a sentence's end mark
    ("It runs. [ev_0002] It stops.") is that sentence's, which the cut gives to the next; one
    the next goes on from in lower case ("[ev_0002] shows it") is the next one's own."""
    starts, _ends = _sentence_units(text)
    units = sorted((at, at + len(said)) for said, ats in starts.items() for at in ats)
    out: list[tuple[int, int]] = []
    for start, end in units:
        stop = start
        while (found := _BRACKET.match(text, stop, end)) and _only_ids(found.group(1)):
            stop = found.end()
        if stop == start or not out:
            out.append((start, end))
            continue
        rest = stop
        while rest < end and (text[rest].isspace() or text[rest] in ".,;"):
            rest += 1
        same_line = "\n" not in text[out[-1][1] : start]
        if rest == end:
            out[-1] = (out[-1][0], end)
        elif same_line and not text[rest].islower():
            out[-1] = (out[-1][0], stop)
            out.append((rest, end))
        else:
            out.append((start, end))
    return _rows_whole(text, _quotations_whole(text, out))


# A quotation that holds a mark alone, as a listing writes a character ("'.'").
_A_MARK_QUOTED = re.compile(r"""(?<!\w)(["'“‘])[.!?…]+["'”’]\Z""")


def _quotations_whole(text: str, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """``spans`` with those joined that a quoted mark cuts within a line ("it skips '.' and
    '..'"): the mark is what the sentence names, not its end."""
    out: list[tuple[int, int]] = []
    for start, end in spans:
        if out:
            begin, stop = out[-1]
            if "\n" not in text[stop:start] and _A_MARK_QUOTED.search(
                text, max(begin, stop - _QUOTED_MARKS), stop
            ):
                out[-1] = (begin, end)
                continue
        out.append((start, end))
    return out


def _rows_whole(text: str, spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """``spans`` with those of one table row joined: a row cut inside a cell is no row."""
    out: list[tuple[int, int]] = []
    row_ends = -1
    for start, end in spans:
        if start < row_ends:
            out[-1] = (out[-1][0], max(end, out[-1][1]))
            continue
        out.append((start, end))
        if text[start] == "|" and _opens_line(text, start):
            row_ends = _line_end(text, start)
    return out


def _opens_line(text: str, at: int) -> bool:
    while at and text[at - 1] in " \t":
        at -= 1
    return not at or text[at - 1] in "\r\n"


def _line_end(text: str, at: int) -> int:
    found = _LINE_END.search(text, at)
    return found.start() if found else len(text)


def _paragraphs(text: str) -> list[int]:
    """Where each paragraph of ``text`` begins: after an empty line, and at each list item and
    each table row, which is one of its own."""
    out = [0]
    at = 0
    opened = False
    for line in text.splitlines(keepends=True):
        if not line.strip():
            opened = True
        elif at and (opened or _LIST_ITEM.match(line) or _TABLE_ROW.match(line)):
            out.append(at)
            opened = False
        else:
            opened = False
        at += len(line)
    return out


def _states(said: str, following: str) -> bool:
    """Whether a sentence or a cell states anything, ``following`` the line after it."""
    if not any(ch.isalnum() for ch in said) or _LIST_ITEM.fullmatch(f"{said} "):
        return False
    if _HEADING.match(said) or _FENCE.match(said):
        return False
    if _TABLE_ROW.match(said) and "-" in following and set(following) <= _DIVIDER:
        return False
    opens = said.rstrip(_CLOSING_MARKS).endswith(":")
    return not (
        opens
        and following
        and (_LIST_ITEM.match(following) or _TABLE_ROW.match(following) or _FENCE.match(following))
    )


def written_back(place: Place, said: Mapping[int, str]) -> str:
    """The text of ``place`` with each statement ``said`` names by its number written anew,
    every character outside them kept. The numbers are those of the text as it was cut, so a
    place is written once, with all its changes. A statement that began with its list item's
    marker keeps it, whether or not the new text has one. One given as ``""`` is left out with
    the spaces ``left_out_span`` takes; a list item's marker stays for the sentences left of the
    item, in whichever of its paragraphs, and goes with the last of them, line and all, as a
    table's row does (:func:`_lines_left_out`)."""
    text = place.text
    statements = statements_in(place)
    lines, marks = _lines_left_out(text, [] if place.whole else statements, said)
    pieces: list[str] = []
    # What follows ``cut`` is written already, from the last statement to the first.
    cut = len(text)
    for at in range(len(statements) - 1, -1, -1):
        new = "" if at in lines else said.get(statements[at].number)
        if new is None:
            continue
        start, end = statements[at].start, statements[at].end
        if at in lines:
            start, end = lines[at]
        elif not new:
            start = max(start, marks.get(at, 0))
            if start >= end:
                # A marker alone, with a sentence of its item left.
                continue
            floor = statements[at - 1].end if at else 0
            low, high = left_out_span(text[floor:cut], start - floor, end - floor)
            start, end = low + floor, high + floor
        elif not place.whole and _opens_line(text, start):
            marker = _LIST_ITEM.match(text, start, end)
            if marker is not None:
                new = marker.group() + new[_marker_end(new) :]
        pieces += (text[end:cut], new)
        cut = start
    pieces.append(text[:cut])
    return "".join(reversed(pieces))


def _marker_end(said: str) -> int:
    marker = _LIST_ITEM.match(said)
    return marker.end() if marker else 0


@dataclass
class _Block:
    """One paragraph, list item or table row of a text, with the statements that begin in it."""

    begin: int
    # Where its text begins: after the indentation, and after a list item's marker.
    text: int
    words_at: int
    members: list[int]
    row: bool = False
    # Whether every statement of it that states something is left out.
    gone: bool = False
    # The later paragraphs of a list item: those written further in than its marker, up to the
    # next item beside it or a line that is not.
    own: list[int] = field(default_factory=list)

    @property
    def item(self) -> bool:
        return self.words_at > self.begin


_INDENT = re.compile(r"[ \t]*")


def _blocks(text: str, statements: Sequence[Statement], said: Mapping[int, str]) -> list[_Block]:
    out: list[_Block] = []
    # The items a line may still belong to, each with the width its marker stands in at.
    opened: list[tuple[int, _Block]] = []
    first = 0
    for begin, stop in pairwise([*_paragraphs(text), len(text)]):
        last = first
        while last < len(statements) and statements[last].start < stop:
            last += 1
        members, first = [*range(first, last)], last
        indent = _INDENT.match(text, begin, stop)
        at = indent.end() if indent else begin
        block = _Block(begin, at, begin, members)
        # A break only this cut knows, inside a sentence, begins no item.
        if not (members and members[0] and statements[members[0] - 1].end > begin):
            while (marker := _LIST_ITEM.match(text, block.words_at, stop)) is not None:
                block.words_at = marker.end()
            block.row = _TABLE_ROW.match(text, begin, stop) is not None
        if block.row:
            # Text on the next line is no part of the row.
            row_ends = _line_end(text, begin)
            block.members = [n for n in members if statements[n].start < row_ends]
        # A marker cut off by itself says nothing and goes with the rest.
        stating = [n for n in block.members if statements[n].end > block.words_at] or block.members
        block.gone = bool(stating) and all(_gone(statements[n], said) for n in stating)
        width = len(text[begin:at].expandtabs(4))
        while opened and opened[-1][0] >= width:
            opened.pop()
        if block.item:
            opened.append((width, block))
        elif opened and not block.row:
            opened[-1][1].own.append(len(out))
        out.append(block)
    return out


def _lines_left_out(
    text: str, statements: Sequence[Statement], said: Mapping[int, str]
) -> tuple[dict[int, tuple[int, int]], dict[int, int]]:
    """The list items and table rows ``said`` leaves out whole: the lines to take, under the
    number (from 0) of the first statement of each, and nothing under its others. An item of
    several paragraphs whose first is left out loses only what stands between its marker and the
    text that stays. And where the marker of every other item ends, under each statement it
    stands in."""
    lines: dict[int, tuple[int, int]] = {}
    marks: dict[int, int] = {}
    blocks = _blocks(text, statements, said)
    # The first block from each on that is not left out whole.
    standing = [len(blocks)] * (len(blocks) + 1)
    for at in range(len(blocks) - 1, -1, -1):
        standing[at] = standing[at + 1] if blocks[at].gone else at
    taken = 0
    for at, block in enumerate(blocks):
        if block.begin < taken or not (block.item or block.row):
            continue
        if not block.gone:
            marks.update(
                (n, block.words_at) for n in block.members if statements[n].start < block.words_at
            )
            continue
        members = list(block.members)
        start = block.begin
        if any(not blocks[n].gone for n in block.own):
            # The marker stays, before the next text that does.
            following = blocks[standing[at + 1]]
            start, taken = block.words_at, following.text
            if not (following.item or following.row):
                taken = next(
                    (
                        statements[n].start
                        for n in following.members
                        if not _gone(statements[n], said)
                    ),
                    taken,
                )
            last = members[-1] + 1
            while last < len(statements) and statements[last].start < taken:
                members.append(last)
                last += 1
        else:
            for n, later in enumerate(block.own, at + 1):
                if n != later:
                    break
                members += blocks[later].members
            taken = statements[members[-1]].end
            while taken < len(text) and text[taken] in " \t\r":
                taken += 1
            taken += text[taken : taken + 1] == "\n"
        # The first takes the lines, the others nothing at their end.
        lines.update((n, (taken, taken)) for n in members[1:])
        lines[members[0]] = (start, taken)
    return lines, marks


def _gone(statement: Statement, said: Mapping[int, str]) -> bool:
    return said.get(statement.number) == ""


def by_place(statements: Iterable[Statement]) -> dict[str, list[Statement]]:
    """``statements`` under the id of the place each stands in, in order."""
    out: dict[str, list[Statement]] = {}
    for statement in statements:
        out.setdefault(statement.place, []).append(statement)
    return out
