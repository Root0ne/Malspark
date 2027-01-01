"""The evidence bundle: the record behind the analyst report, in one file and in JSON.

The analyst report (``renderers/analyst.py``) prints the findings and moves
the rest here, so nothing the single-file report prints is lost: the bundle
prints every section of the single-file report as that report prints it — the
observed behaviour, the static properties, the full ATT&CK, indicator and
detection sections with their published states, the limitations, every claim
whose code the body does not name, the evidence index of every tool call with
the sections built from their answers, and the run summary — and adds the notes
the analyst report cites, each listing its evidence ids, each id linked to its
row in the evidence index, and what the report of this verdict leaves out
(``report_shape``) that none of these sections prints in the same words.

In HTML every evidence id the index lists has an anchor (``#ev_0064``), every
note has one (``#cite-3``) and every section and subsection has one
(``#sec-command-and-control``), so each link the analyst report makes lands.

The JSON form carries the same content for a program: the notes, the
evidence index and each section's Markdown under its anchor.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from malspark.reporting.models import (
    MalwareReport,
    OpenPoint,
    SubjectSection,
    UnnamedStatement,
    VerdictGround,
)
from malspark.reporting.renderers.analyst import (
    SIGNALS_TITLE,
    CitationNote,
    bundle_anchor,
    left_to_the_bundle,
    unique_anchor,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, BUNDLE_HTML
from malspark.reporting.renderers.markdown import (
    _PIPE,
    ASSESSED,
    MEASURED,
    OWNED_TITLES,
    REPORT_MODEL,
    SECTION_5_PROSE,
    _appendix_heading,
    _inline_safe,
    _item,
    _prose_item,
    _shown_by,
    heading_under,
    report_title,
    stored_report_id,
)
from malspark.reporting.renderers.moved_parts import moved_section
from malspark.reporting.verdict_grounds import LISTED_TITLE as GROUNDS_TITLE
from malspark.reporting.verdict_grounds import MEANING, POINTS_WORDS, no_ground_sentence
from malspark.schemas.evidence import ENTRY_ID_RE

if TYPE_CHECKING:
    from malspark.reporting.renderers.markdown import MarkdownRenderer, _Context

FORMAT = "malspark-evidence-bundle/1"
NOTES_TITLE = "Notes cited by the analyst report"
LOOKS_TITLE = "What an analyst's answer left open"
SUBJECTS_OPEN_TITLE = "What the writers of lateral movement and impact left open"

# The analyst report's sections, by the key a note records, as its headings
# name them.
SECTION_TITLES: dict[str, str] = {
    "title": "Title block",
    "summary": "Executive summary",
    "scope": "Introduction and scope",
    "metadata": "Sample metadata",
    "flow": "Execution flow",
    "signals": SIGNALS_TITLE,
    "functionality": "Functionality",
    "c2": "Command and control",
    "conclusion": "Conclusion",
    "detection": "Detection",
    "recommendations": "Recommendations",
    "attack": "MITRE ATT&CK mapping",
    "limitations": "Limitations",
    "appendix": "Appendix",
}

# The heading of each section ``SubjectSection`` names.
_SUBJECT_TITLES = {SECTION_5_PROSE[number][0]: title for number, title in OWNED_TITLES.items()}

_H2 = re.compile(r"^## ", re.MULTILINE)
_HEADING_TITLE = re.compile(r"^(?:\d+(?:\.\d+)*\.?\s+" + _PIPE + r"Appendix [A-Z]\.\s+)")


def bundle_sections(
    renderer: MarkdownRenderer,
    report: MalwareReport,
    ctx: _Context,
    sections: list[str],
    notes: list[CitationNote],
    cited: set[int] | None = None,
) -> list[str]:
    """The single-file report's sections under the bundle's title, then the notes.

    ``cited`` holds the numbers of the notes the analyst report prints a marker for; only
    those are listed, the others counted (every note, where it is ``None``)."""
    title, _, rest = sections[0].partition("\n") if sections else ("", "", "")
    heading = "# Evidence bundle: " + title.removeprefix("# ").strip()
    shown = [note for note in notes if cited is None or note.number in cited]
    unheld = _unindexed(report, shown)
    intro = (
        "_The record behind the analyst report of the same name: every section the "
        "single-file report prints, as it prints it, and a list of the notes the analyst "
        "report cites (Appendix E), "
        + (
            "each linked to the evidence entries it rests on._"
            if not unheld
            else "each with the evidence entries it rests on; Appendix E names each cited id "
            "the evidence index does not hold._"
        )
    )
    out = ["\n".join([heading, "", intro, rest]), *sections[1:]]
    out.append(
        renderer._safe_section(
            "bundle_notes", lambda: _notes_section(report, shown, len(notes) - len(shown))
        )
    )
    if looks := open_looks_records(report):
        out.append(renderer._safe_section("bundle_open_looks", lambda: _looks_section(looks)))
    letters = iter("GHIJK" if looks else "FGHIJK")
    if report.verdict_grounds is not None or _grounds_unanswered(report):
        at = next(letters)
        out.append(
            renderer._safe_section("bundle_grounds", lambda: _grounds_section(report, ctx, at))
        )
    # Last, over what every section before it prints.
    letter = next(letters)
    moved = renderer._safe_section(
        "bundle_moved_parts",
        lambda: moved_section(left_to_the_bundle(renderer, report, ctx), out, letter, ctx.restore),
    )
    if moved:
        out.append(moved)
        letter = next(letters)
    # After it: a sentence quoted here is printed nowhere for the parts moved.
    if report.statements_without_entry:
        out.append(
            renderer._safe_section(
                "bundle_unnamed_statements", lambda: _unnamed_section(report, ctx, letter)
            )
        )
        letter = next(letters)
    if report.open_points:
        out.append(
            renderer._safe_section(
                "bundle_open_points", lambda: _open_points_section(report, ctx, letter)
            )
        )
        letter = next(letters)
    if any(_open_of(row) for row in report.subject_sections):
        out.append(
            renderer._safe_section(
                "bundle_subjects_open", lambda: _subjects_open_section(report, ctx, letter)
            )
        )
    return out


def _open_of(row: SubjectSection) -> list[str]:
    return [said for said in row.open if said.strip()]


def _subjects_open_section(report: MalwareReport, ctx: _Context, letter: str) -> str:
    """What the writers of the sections on lateral movement and impact could not establish."""
    lines = [
        _appendix_heading(letter, SUBJECTS_OPEN_TITLE, REPORT_MODEL),
        "",
        "_Each writer set these apart from its text. They are no findings: what a writer calls "
        "open may stand in an entry it was not given._",
    ]
    for row in report.subject_sections:
        if said := _open_of(row):
            title = heading_under(_SUBJECT_TITLES[row.section], report)
            lines.extend(["", f"**{title}:**", ""])
            lines.extend(_prose_item(ctx.line(one)) for one in said)
    return "\n".join(lines)


# The groups of the list, the findings first.
_NATURES = (
    ("finding", "Findings"),
    ("advice", "Advice"),
    ("report", "What the report says of itself: the judge's decision, how far the analysis went"),
)


def _unnamed_section(report: MalwareReport, ctx: _Context, letter: str) -> str:
    """Every statement of the report that names no evidence entry, by what it is."""
    from malspark.reporting.unnamed_statements import LISTED_TITLE

    lines = [
        _appendix_heading(letter, LISTED_TITLE, MEASURED),
        "",
        "_Read by code from the finished report: these statements name no evidence entry, neither "
        "themselves nor by the record or table row they stand in. Whether the run holds one that "
        "shows them was not looked for. Entries cited in the same paragraph stand behind other "
        "sentences and are named beside._",
    ]

    def item(row: UnnamedStatement) -> str:
        subject = f"{ctx.value(row.subject, pipes=True)}: " if row.subject else ""
        said = f"{_inline_safe(row.where)}: {subject}{ctx.value(row.statement, pipes=True)}"
        if row.paragraph_cites:
            said += f" (its paragraph cites {', '.join(map(_inline_safe, row.paragraph_cites))})"
        return _item(said)

    for nature, title in _NATURES:
        rows = [row for row in report.statements_without_entry if row.nature == nature]
        if rows:
            beside = sum(bool(row.paragraph_cites) for row in rows)
            of_them = f", of them {beside} in a paragraph that cites entries" if beside else ""
            lines.extend(["", f"**{title} ({len(rows)}{of_them}):**", "", *map(item, rows)])
    return "\n".join(lines)


def _open_points_section(report: MalwareReport, ctx: _Context, letter: str) -> str:
    """What the analysis left open, as it stood in the sections, under the place it stood in."""
    from malspark.reporting.open_points import LISTED_TITLE

    lines = [
        _appendix_heading(letter, LISTED_TITLE, ASSESSED),
        "",
        "_What the report model wrote in the sections of what the analysis did not read and which "
        "question it left open, taken out of them by code: it is no finding on the file. Each "
        "stands as written, under its place, with what stayed there of its sentence and the "
        "entries that cites; whether the run holds an answer was not looked for. What the "
        "analysis as a whole did not cover stands under Limitations._",
    ]
    indexed = {row.id for row in report.evidence_index}

    def said(text: str) -> str:
        """A model's words as text, each id the index holds linked to its row."""
        out, at = "", 0
        for found in ENTRY_ID_RE.finditer(text):
            if (entry := found.group()) in indexed:
                out += ctx.value(text[at : found.start()], pipes=True) + f"[{entry}](#{entry})"
                at = found.end()
        return out + ctx.value(text[at:], pipes=True)

    places: dict[str, list[OpenPoint]] = {}
    for row in report.open_points:
        places.setdefault(row.where, []).append(row)
    for where, rows in places.items():
        lines.extend(["", f"**{_inline_safe(where)}**", ""])
        for row in rows:
            # What the sentence left behind cites stands in it.
            cites = [one for one in row.cites if one not in row.left.lower()]
            beside = f" ({said(', '.join(cites))})" if cites else ""
            stayed = f" Left in the section: {said(row.left)}" if row.left else ""
            stop = "." if stayed and (beside or not row.text.endswith((".", "!", "?"))) else ""
            lines.append(_item(said(row.text) + beside + stop + stayed))
    return "\n".join(lines)


def _grounds_unanswered(report: MalwareReport) -> str:
    """Why the judge's grounds are not in the report though the run was to ask for them."""
    said = (report.run_summary or {}).get("verdict_grounds")
    return str(said.get("why") or "") if isinstance(said, Mapping) else ""


def _grounds_section(report: MalwareReport, ctx: _Context, letter: str) -> str:
    """Every ground the judge named for the verdict: those that hold, and each one left out of
    the report with the reason; or why there are none."""
    lines = [_appendix_heading(letter, GROUNDS_TITLE, ASSESSED), ""]
    grounds = report.verdict_grounds
    if grounds is None:
        why = ctx.value(_grounds_unanswered(report), pipes=True)
        lines.append(
            "The judge was to be asked what its verdict rests on, and no grounds are listed: "
            f"{why}."
        )
        return "\n".join(lines)

    def item(ground: VerdictGround) -> str:
        words = POINTS_WORDS.get(ground.points_to, "Not said what it points to")
        said = f"{words}: {ctx.value(ground.sentence, pipes=True) or 'no sentence'}"
        if ground.evidence_ids:
            said += f" [{', '.join(_inline_safe(one) for one in ground.evidence_ids)}]"
        said += _shown_by(ground, ctx)
        if ground.shows_nothing_of_it:
            beside = ", ".join(_inline_safe(one) for one in ground.shows_nothing_of_it)
            said += f"; named beside them, and not found to show it: {beside}"
        if ground.reason:
            said += f". Left out: {ctx.value(ground.reason, pipes=True)}"
        return _item(said)

    lines.append(f"_Asked once the verdict stood, the judge named these. {MEANING}_")
    for title, held in (("Printed as holding", grounds.standing), ("Left out", grounds.left_out)):
        if held:
            lines.extend(["", f"**{title}:**", "", *map(item, held)])
    if said := no_ground_sentence(grounds):
        lines.extend(["", said])
    elif grounds.not_read:
        lines.extend(["", f"{grounds.not_read} more the judge listed were not read."])
    second = ((report.run_summary or {}).get("verdict_grounds") or {}).get("second")
    if second:
        lines.extend(
            ["", f"The question back got no answer: {ctx.value(str(second), pipes=True)}."]
        )
    return "\n".join(lines)


def open_looks_records(report: MalwareReport) -> dict[str, dict[str, Any]]:
    """Each analyst's record of what it read and no claim states, by its name."""
    budget = (report.run_summary or {}).get("budget")
    held = budget.items() if isinstance(budget, Mapping) else ()
    return {
        str(name): dict(row["open_looks"])
        for name, row in held
        if isinstance(row, Mapping) and isinstance(row.get("open_looks"), Mapping)
    }


def _rows(record: Mapping[str, Any], key: str) -> list[Mapping[str, Any]]:
    held = record.get(key)
    return [row for row in held if isinstance(row, Mapping)] if isinstance(held, list) else []


def _count_of(record: Mapping[str, Any], key: str) -> int:
    held = record.get(key)
    return held if isinstance(held, int) else 0


def _look_item(row: Mapping[str, Any]) -> str:
    """One open or declined item: what it is, where it stands, and the reason it was declined."""
    kinds = {
        "texts": "texts of the function",
        "functions": "functions nobody opened",
        "gaps": "functions its own claim calls unread",
    }
    kind = kinds.get(str(row.get("kind") or ""), "")
    quoted = row.get("quoted")
    said = f"{kind} " if kind else ""
    said += str(row.get("what") or "")
    if isinstance(quoted, list) and quoted:
        said += f", such as {', '.join(str(q) for q in quoted)}"
    entries = row.get("entries")
    if isinstance(entries, list) and entries:
        said += f" [{', '.join(str(e) for e in entries)}]"
    return said + _outcome(row)


def _partly(row: Mapping[str, Any]) -> bool:
    """Whether an item is closed for some of the values it stands for and not for all."""
    return 0 < _count_of(row, "closed") < _count_of(row, "count")


def _outcome(row: Mapping[str, Any]) -> str:
    reason = f" ({row['reason']})" if row.get("reason") else ""
    if _partly(row):
        done = "stated by a claim" if row.get("kind") in ("texts", "sandbox") else "opened"
        return f": {row['closed']} of {row['count']} {done}{reason}"
    said = f", said of it without a claim: {row['said']}" if row.get("said") else ""
    return f": {row.get('outcome') or 'open'}{reason}{said}"


def _looks_section(records: Mapping[str, Mapping[str, Any]]) -> str:
    """What each analyst's answer left open: the counts, then every item not closed as a whole.

    The analyst report says nothing of it: an open item is no finding and holds
    nothing against a claim.
    """
    from malspark.agents.open_looks import DROPPED_SHOWN

    lines = [
        _appendix_heading("F", LOOKS_TITLE, MEASURED),
        "",
        "_What each analyst was shown at the end of its work: what it read and no claim wrote, "
        "and functions not read. Claims are compared by their characters, so an open item is not "
        "proof that anything is missing. An item is closed by a claim that writes a value of it, "
        "by an entry that opened a function of it, or by a reason._",
    ]
    for name, record in records.items():
        lines.extend(["", f"**{_inline_safe(name)}**", ""])
        questions = _rows(record, "questions")
        items = [row for question in questions for row in _rows(question, "items")]
        declined = sum(row.get("outcome") == "declined" for row in items)
        still_open = sum(row.get("outcome") == "open" for row in items)
        partly = sum(map(_partly, items))
        if questions:
            most = _count_of(record, "asked_at_most")
            lines.append(
                _item(
                    f"Asked {len(questions)} time(s) (at most {most}; the bound is on the "
                    f"question, not on the analyst's calls): {len(items)} item(s), "
                    f"{len(items) - declined - still_open} closed by a claim or an entry"
                    + (f" ({partly} of them in part), " if partly else ", ")
                    + f"{declined} declined, {still_open} open."
                )
            )
        if record.get("not_run"):
            lines.append(_item(f"Not put at a turn it was due: {_inline_safe(record['not_run'])}."))
        if left := _count_of(record, "not_put"):
            lines.append(_item(f"{left} item(s) open at its last turn were not put to it."))
        lines.extend(
            _item(_inline_safe(_look_item(row)))
            for row in items
            if row.get("outcome") in ("declined", "open") or _partly(row)
        )
        values = _rows(record, "dropped_values")
        waiting = _count_of(record, "dropped_not_asked")
        if values or waiting:
            lines.append(
                _item(
                    f"Values an earlier wording stated and its entry holds: {len(values)} asked "
                    f"about, {waiting} not asked (at most {DROPPED_SHOWN} a turn, and only beside "
                    "another question)."
                )
            )
        lines.extend(
            _item(
                _inline_safe(f"{row.get('value')} [{row.get('entry')}]")
                + _inline_safe(_outcome(row) if row in values else ": not asked")
            )
            for row in (*values, *_rows(record, "dropped_waiting"))
        )
    return "\n".join(lines)


# What may stand between the ids one item of a note joins ("ev_0142; ev_0212", "ev_0142 and
# ev_0212"), once the ids are taken out.
_ID_SEPARATORS = re.compile(r"(?:[\s,;]" + _PIPE + r"\band\b)*", re.IGNORECASE)


def note_ids(note: CitationNote) -> list[str]:
    """The evidence ids a note rests on, each once, as the citation reader reads them
    (``ENTRY_ID_RE``, in the spelling the counter issues): every id it finds in an item, and the
    item itself as written where it holds anything beyond ids and separators, so no id is lost
    and none is made up."""
    out: list[str] = []
    for item in note.evidence_ids:
        text = str(item).strip()
        parts = [found.lower() for found in ENTRY_ID_RE.findall(text)]
        if not parts or not _ID_SEPARATORS.fullmatch(ENTRY_ID_RE.sub("", text)):
            parts.append(text)
        out.extend(part for part in parts if part and part not in out)
    return out


def _unindexed(report: MalwareReport, notes: list[CitationNote]) -> list[str]:
    """The ids the notes rest on that no entry of the evidence index carries, each once."""
    indexed = {row.id for row in report.evidence_index}
    return list(dict.fromkeys(i for note in notes for i in note_ids(note) if i not in indexed))


def _noted_section(note: CitationNote, report: MalwareReport) -> str:
    """The heading, as the analyst report prints it, of the section ``note`` stands in."""
    return heading_under(SECTION_TITLES.get(note.section, note.section), report)


def _notes_section(report: MalwareReport, notes: list[CitationNote], uncited: int = 0) -> str:
    """Each note with its ids linked to the index; an id the index does not hold, said so;
    the notes numbered for a passage the analyst report does not print, counted."""
    lines = [_appendix_heading("E", NOTES_TITLE, MEASURED), ""]
    left = (
        f"{uncited} further note{' was' if uncited == 1 else 's were'} numbered for a passage "
        "the analyst report does not print; no marker cites "
        f"{'it' if uncited == 1 else 'them'}, and {'it is' if uncited == 1 else 'they are'} "
        "not listed."
    )
    if not notes:
        lines.append("The analyst report cites no evidence entry.")
        if uncited:
            lines.extend(["", left])
        return "\n".join(lines)
    indexed = {row.id for row in report.evidence_index}
    missing = _unindexed(report, notes)
    lines.append(
        "_Each note the analyst report cites, the section it stands in, and the "
        + (
            "evidence entries it rests on, each linked to its row in Appendix A._"
            if not missing
            else "evidence entries it rests on, each the evidence index holds linked to its row "
            "in Appendix A._"
        )
    )
    lines.append("")
    for note in notes:
        # An id no entry carries is the cited text as written, by the inline rule.
        ids = ", ".join(f"[{i}](#{i})" if i in indexed else _inline_safe(i) for i in note_ids(note))
        section = _noted_section(note, report)
        lines.append(_item(f"**Note {note.number}** ({section}): {ids}"))
    if uncited:
        lines.extend(["", left])
    if missing:
        lines.extend(
            ["", "Cited by the analyst report and not in this report's evidence index:", ""]
        )
        lines.extend(
            _item(f"**{_inline_safe(i)}**: no entry of the evidence index carries this id.")
            for i in missing
        )
    return "\n".join(lines)


def section_index(markdown: str) -> list[dict[str, str]]:
    """The bundle's Markdown split at its H2 headings: each part with its title and anchor."""
    parts = _H2.split(markdown)
    out = [{"anchor": "title", "title": "Title", "markdown": parts[0].rstrip()}]
    seen: set[str] = set()
    for part in parts[1:]:
        heading = part.split("\n", 1)[0]
        title = _HEADING_TITLE.sub("", heading.split(" · ", 1)[0]).strip()
        anchor = unique_anchor(bundle_anchor(title), seen)
        out.append({"anchor": anchor, "title": title, "markdown": ("## " + part).rstrip()})
    return out


def bundle_json(report: MalwareReport) -> str:
    """The evidence bundle as JSON: the notes, the evidence index and every section."""
    from malspark.reporting.renderers.markdown import MarkdownRenderer

    markdown, notes = MarkdownRenderer(layout=BUNDLE).render_with_notes(report)
    document: dict[str, Any] = {
        "format": FORMAT,
        "report": {
            "title": report_title(report),
            "sha256": report.identity.hashes.sha256,
            "report_id": stored_report_id(report),
            "generated_at": report.generated_at.isoformat(),
        },
        "notes": [
            {
                "number": note.number,
                "anchor": f"cite-{note.number}",
                "section": _noted_section(note, report),
                "evidence_ids": note_ids(note),
            }
            for note in notes
        ],
        "evidence_index": [row.model_dump(mode="json") for row in report.evidence_index],
        "sections": section_index(markdown),
    }
    return json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


@dataclass(frozen=True)
class Products:
    """The analyst report and its evidence bundle, rendered from one report."""

    report_markdown: str
    report_html: str
    bundle_markdown: str
    bundle_html: str
    bundle_json: str


def render_products(report: MalwareReport) -> Products:
    """Both products of one report, in every form they are served in."""
    from malspark.reporting.renderers.html import HtmlRenderer
    from malspark.reporting.renderers.markdown import MarkdownRenderer

    return Products(
        report_markdown=MarkdownRenderer(layout=ANALYST).render(report),
        report_html=HtmlRenderer(layout=ANALYST).render(report),
        bundle_markdown=MarkdownRenderer(layout=BUNDLE).render(report),
        bundle_html=HtmlRenderer(layout=BUNDLE).render(report),
        bundle_json=bundle_json(report),
    )


# A note marker the analyst report writes (``CitationNotes.marker``, ``.linked``): its number
# or an id, linked to the note in the bundle, set aside whole under its own token.
_NOTE_MARKER = re.compile(
    r"\[(?:\[\d+\]"
    + _PIPE
    + r"(?:"
    + ENTRY_ID_RE.pattern
    + r"))\]\("
    + re.escape(BUNDLE_HTML)
    + r"#cite-(\d+)\)",
    re.IGNORECASE,
)


def marker_numbers(kept: Iterable[str]) -> list[int]:
    """The note numbers cited by the texts a render set aside (``_Context.kept_in``) that are
    each a whole note marker, in order: a marker is read only as the platform writes it, never
    from text a model wrote (a draft rule's body is set aside too, and is never one)."""
    return [int(found.group(1)) for text in kept if (found := _NOTE_MARKER.fullmatch(text))]
