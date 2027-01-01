"""The statements of a finished report, each with its place and the entries named for it.

A report states things in sentences and in cells. This module lists every one a model
wrote, read off the report's objects and never off rendered text, so what the platform wrote
itself is known by where it stands and is not in the list:

- :func:`places_of` gives the texts, each under a stable id: the passages the agreement
  question knows (``section_agreement.passages_of``) and the cells and rows it is not asked
  about (:func:`_cells`);
- :func:`statements_of` gives their statements, a text cut by the one rule the platform cuts
  sentences with (``section_agreement._sentence_units``) and a cell taken whole;
- :func:`written_back` puts statements back at their places, every other character kept.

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
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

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
    # Whether it states anything of its own: a heading and a text with no letter or digit do
    # not, and a line that opens a list, a table or a block of code is shown by what stands in
    # it, where that cites.
    states: bool = True
    # The place itself, by which it is written. A place is written once, with every change of it,
    # and before the agreement question.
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
    passages = passages_of(report, narrative_written=narrative_written)
    # What the record holds beyond a text printed in part names the entries of that text too.
    rests = {one.id.removesuffix(_UNPRINTED): one.cites for one in passages if one.source_only}
    for passage in passages:
        # The facts, the judge's decision and the debate are sources; a table row shown there
        # as one line is given here cell by cell.
        if passage.kind not in (CLAIM_LED, SECTION_5) or passage.source_only:
            continue
        if passage.write is None and not passage.verbatim:
            continue
        # The analyst report may print a part of it; the bundle prints it whole (:func:`_cells`).
        if passage.id == JUDGES_REASON:
            continue
        out.append(_place(report, passage, rests.get(passage.id, frozenset())))
    out.extend(_cells(report, narrative_written))
    return out


# The judge's own words on the rating.
JUDGES_REASON = "judge.business_impact"
# The passages of ``passages_of`` that are one text of many sentences beside the sections.
_LONG = frozenset({"executive_summary", "introduction", "judge.conclusion"})


# What ends the id of the passage that holds the rest of a text printed in part.
_UNPRINTED = ".unprinted"


def _place(report: MalwareReport, passage: Passage, rest: frozenset[str]) -> Place:
    from malspark.reporting.models import TechnicalSubsection

    record = _record_of(report, passage.id)
    section = isinstance(record, TechnicalSubsection) or passage.id in _LONG
    cites = _refs(record) if record is not None else ()
    if not cites and not section:
        # A text printed in its writer's own words: the ids it names, printed or cut off.
        cites = tuple(sorted(passage.cites | rest))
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
    """The texts a model wrote that the agreement question is not asked about, and the judge's
    reason for the rating, whole."""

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

    if report.severity is not None and report.severity.business_impact.strip():
        yield Place(
            id=JUDGES_REASON,
            label="the judge's reason for the severity",
            text=report.severity.business_impact,
            kind=SECTION,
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
        # The entries are read off the judge's words as recorded: a cut may take them away.
        whole, _, of_described = cell.not_published.partition(f"; {_JUDGE_DESCRIBED_IT}: ")
        _, _, of_kept = whole.partition(f"; {_JUDGE_KEPT_IT} (")
        for name, text, recorded in (
            ("kept", kept, of_kept),
            ("described", described, of_described),
        ):
            if text.strip():
                yield Place(
                    id=f"attack_note.{tid}.{name}",
                    label=f"ATT&CK table, why the judge kept {tid}"
                    if name == "kept"
                    else f"ATT&CK table, the judge's description of {tid}",
                    text=text.strip(),
                    kind=RECORD,
                    cites=cited_in(recorded),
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
                f"{pid}.verbatim_content",
                "5.9 Ransom note, text",
                note,
                "verbatim_content",
                cites=_listed(note.evidence_ref, note.held_in),
            )
    # A part that stands in the note's text, its white space aside and cut in no word, is from
    # the entries code found that text in.
    whole = " ".join(str(note.verbatim_content or "").split())
    for place in _items(f"{pid}.sections", "5.9 Ransom note, part", note.sections, _refs(note)):
        part = re.escape(" ".join(place.text.split()))
        if re.search(rf"(?<!\w){part}(?!\w)", whole):
            place = replace(place, cites=_listed(place.cites, note.held_in))
        yield place


# ---------------------------------------------------------------------------
# The statements of a place
# ---------------------------------------------------------------------------

_LIST_ITEM = re.compile(r"[ \t]*(?:[-*+•]|\d{1,3}[.)])[ \t]+")
_LINE_END = re.compile(r"[\r\n]")
_TABLE_ROW = re.compile(r"[ \t]*\|")
_ITEM_OR_ROW = re.compile(rf"{_LIST_ITEM.pattern}|{_TABLE_ROW.pattern}")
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
    shown = _shown_below(text, spans, block, cited)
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
                states=_states(said, following if apart else "", shown[n]),
                stands_in=place,
            )
        )
        if any(ch.isalnum() for ch in said) and _LIST_ITEM.fullmatch(f"{said} ") is None:
            before = said
    return out


def _shown_below(
    text: str, spans: list[tuple[int, int]], block: list[int], cited: list[tuple[str, ...]]
) -> list[bool]:
    """For each of ``spans``, whether the list, the table or the block of code that stands right
    under it cites: what follows it in its paragraph, and each item and row after that."""
    shown = [False] * len(spans)
    in_list = [False] * len(spans)
    for n, (start, _end) in enumerate(spans):
        same = n > 0 and block[n] == block[n - 1]
        in_list[n] = in_list[n - 1] if same else bool(_ITEM_OR_ROW.match(text, start))
    for n in range(len(spans) - 2, -1, -1):
        below = block[n + 1] == block[n] or in_list[n + 1]
        shown[n] = below and (bool(cited[n + 1]) or shown[n + 1])
    return shown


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


def _states(said: str, following: str, shown: bool) -> bool:
    """Whether a sentence or a cell states anything of its own, ``following`` the line after it
    and ``shown`` whether what stands under it cites (:func:`_shown_below`)."""
    if not any(ch.isalnum() for ch in said) or _LIST_ITEM.fullmatch(f"{said} "):
        return False
    if _HEADING.match(said) or _FENCE.match(said):
        return False
    if _TABLE_ROW.match(said) and "-" in following and set(following) <= _DIVIDER:
        return False
    opens = said.rstrip(_CLOSING_MARKS).endswith(":")
    return not (
        opens
        and shown
        and (_LIST_ITEM.match(following) or _TABLE_ROW.match(following) or _FENCE.match(following))
    )


def written_back(place: Place, said: Mapping[int, str]) -> str:
    """The text of ``place`` with each statement ``said`` names by its number written anew,
    every character outside them kept. The numbers are those of the text as it was cut, so a
    place is written once, with all its changes. A statement that began with its list item's
    marker keeps it, whether or not the new text has one."""
    text = place.text
    pieces: list[str] = []
    # What follows ``cut`` is written already, from the last statement to the first.
    cut = len(text)
    for one in reversed(statements_in(place)):
        new = said.get(one.number)
        if new is None:
            continue
        if not place.whole and _opens_line(text, one.start):
            marker = _LIST_ITEM.match(text, one.start, one.end)
            if marker is not None:
                new = marker.group() + new[_marker_end(new) :]
        pieces += (text[one.end : cut], new)
        cut = one.start
    pieces.append(text[:cut])
    return "".join(reversed(pieces))


def _marker_end(said: str) -> int:
    marker = _LIST_ITEM.match(said)
    return marker.end() if marker else 0


def by_place(statements: Iterable[Statement]) -> dict[str, list[Statement]]:
    """``statements`` under the id of the place each stands in, in order."""
    out: dict[str, list[Statement]] = {}
    for statement in statements:
        out.setdefault(statement.place, []).append(statement)
    return out
