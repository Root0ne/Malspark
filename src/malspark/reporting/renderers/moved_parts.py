"""The bundle's section of what the analyst report of a verdict leaves to it.

The bundle prints most of it already, in the sections of the single-file report. This
section prints the rest: each paragraph, item, row or fenced block of a part the analyst
report leaves out (``analyst.left_to_the_bundle``) that no section of the bundle holds. A
sentence is held where the bundle prints the same words, a row where one row of it holds
every cell; citations, marks of emphasis and white space are not compared. So the analyst
report and its bundle together hold everything the report prints for a verdict that leaves
nothing out. Linear in the text: each side is cut once and looked up by its words.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass

from malspark.reporting.renderers.markdown import _PIPE, MEASURED, _appendix_heading

MOVED_TITLE = "What the analyst report leaves to this bundle"

_FENCE = re.compile(r"^\s*(`{3,}" + _PIPE + r"~{3,})")
_HEADING = re.compile(r"^#{2,4}\s+(?:\d+(?:\.\d+)*\.?\s+)?(.*)$")
_CITED = re.compile(r"\[\s*ev_\d+[^\[\]]*\]", re.IGNORECASE)
_LINK_TARGET = re.compile(r"\]\([^()\s]*\)")
_REFERENCE = re.compile(r"&#?\w{1,8};")
_QUOTED = re.compile(r"`([^`]+)`")
_NOT_A_WORD = re.compile(r"[\W_]+")
_SENTENCE = re.compile(r"(?<=[.!?;])\s+")
_CELL = re.compile(r"(?<!\\)" + re.escape(_PIPE))
_NUMBERED = re.compile(r"^\s*(?:\d+\.\s+" + _PIPE + r"[-*+]\s+)")
_WHERE_LINE = "_In the evidence bundle: "
_ABOVE = "_(printed in a section above)_"


def _words(text: str) -> str:
    """``text`` as it is compared: its letters and digits, in one case."""
    text = _LINK_TARGET.sub("]", _CITED.sub(" ", text))
    return _NOT_A_WORD.sub("", _REFERENCE.sub(" ", text)).casefold()


def _is_row(line: str) -> bool:
    return line.lstrip().startswith(_PIPE)


def _cells(line: str) -> list[str]:
    return [words for cell in _CELL.split(line.strip())[1:-1] if (words := _words(cell))]


def _is_divider(line: str) -> bool:
    return _is_row(line) and not line.strip().strip("-: " + _PIPE)


@dataclass(frozen=True)
class _Held:
    """What a text prints: its sentences and lines, the values it quotes, each cell's rows."""

    sentences: frozenset[str]
    quoted: frozenset[str]
    rows: dict[str, set[int]]

    @classmethod
    def of(cls, sections: Iterable[str]) -> _Held:
        sentences: set[str] = set()
        quoted: set[str] = set()
        rows: dict[str, set[int]] = {}
        number = 0
        for section in sections:
            for line in section.splitlines():
                if _is_row(line):
                    number += 1
                    for cell in _cells(line):
                        rows.setdefault(cell, set()).add(number)
                else:
                    sentences.add(_words(line))
                    quoted.update(_words(value) for value in _QUOTED.findall(line))
                    body = _NUMBERED.sub("", line)
                    sentences.update(_words(part) for part in _SENTENCE.split(body))
        return cls(frozenset(sentences), frozenset(quoted), rows)

    def line(self, line: str) -> bool:
        if _words(line) in self.sentences:
            return True
        parts = (_words(part) for part in _SENTENCE.split(_NUMBERED.sub("", line)))
        return all(part in self.sentences for part in parts if part)

    def label(self, line: str) -> bool:
        """Whether every value the label of a fenced block quotes is quoted, such as a name."""
        named = [_words(value) for value in _QUOTED.findall(line)]
        return all(name in self.quoted for name in named) if named else self.line(line)

    def row(self, line: str) -> bool:
        found = sorted((self.rows.get(cell, set()) for cell in _cells(line)), key=len)
        if not found:
            return True
        # The smallest set first: what is looked up never exceeds it.
        return any(all(at in others for others in found[1:]) for at in found[0])


def _blocks(text: str) -> Iterator[tuple[str, list[str]]]:
    """The blocks of one part, each with its kind: ``heading``, ``table``, ``fence``, ``line``."""
    lines = text.splitlines()
    at = 0
    while at < len(lines):
        line = lines[at]
        start = at
        at += 1
        if found := _FENCE.match(line):
            while at < len(lines) and lines[at].strip() != found.group(1):
                at += 1
            at += 1
            yield "fence", lines[start:at]
        elif _is_row(line):
            while at < len(lines) and _is_row(lines[at]):
                at += 1
            yield "table", lines[start:at]
        elif heading := _HEADING.match(line):
            yield "heading", [heading.group(1).strip()]
        elif line.strip() and not line.startswith(_WHERE_LINE):
            yield "line", [line]


def _left_of(kind: str, block: list[str], held: _Held, read: Callable[[str], str]) -> list[str]:
    """What of one block no section holds."""
    if kind == "table":
        body = [row for row in block if not _is_divider(row)]
        rest = [row for row in body[1:] if not held.row(read(row))]
        return [*block[:2], *rest] if rest else []
    if kind == "fence":
        body = read("\n".join(block[1:-1])).splitlines()
        return [] if all(_words(line) in held.sentences for line in body) else block
    return [] if held.line(read(block[0])) else block


def not_held(
    parts: Sequence[str], sections: Iterable[str], read: Callable[[str], str] = str
) -> list[str]:
    """The lines of ``parts`` no text of ``sections`` holds, each under its heading as a label.

    A line that opens what follows it (it ends with a colon, or a fenced block comes next) stands
    where that is printed; where a section holds what follows, the line stands with a word on
    that, unless the section holds it too.
    ``read`` gives a text with what the render set aside in it (``_Context.restore``): the
    texts are compared so, and printed as they came.
    """
    held = _Held.of(read(section) for section in sections)
    out: list[str] = []
    labels: list[str] = []
    lead: list[str] = []

    def put(lines: list[str], item: bool = False) -> None:
        follows = item and not labels and not lead and bool(out) and _is_item(out[-1])
        for before in (*labels, *lead):
            out.extend(["", before])
        out.extend(lines if follows else ["", *lines])
        labels.clear()
        lead.clear()

    def close_lead(known: Callable[[str], bool]) -> None:
        if lead and not known(read(lead[0])):
            alone = f"{lead[0]} {_ABOVE}"
            lead.clear()
            put([alone])
        lead.clear()

    for part in parts:
        blocks = list(_blocks(part))
        for at, (kind, block) in enumerate(blocks):
            item = kind == "line" and _is_item(block[0])
            fenced = kind == "line" and at + 1 < len(blocks) and blocks[at + 1][0] == "fence"
            if kind == "heading" or fenced or (kind == "line" and not item):
                close_lead(held.line)
            if kind == "heading":
                labels[:] = [f"**{block[0]}**"]
            elif fenced or (kind == "line" and block[0].rstrip(" _*").endswith(":")):
                lead[:] = block
            elif rest := _left_of(kind, block, held, read):
                put(rest, item)
            elif not item:
                close_lead(held.label if kind == "fence" else held.line)
        close_lead(held.line)
        labels.clear()
    return out


def _is_item(line: str) -> bool:
    return bool(_NUMBERED.match(line))


def moved_section(
    parts: Sequence[str], sections: Sequence[str], letter: str, read: Callable[[str], str] = str
) -> str:
    """The appendix, or ``""`` where the sections hold every word of ``parts``."""
    body = not_held(parts, sections, read)
    if not body:
        return ""
    return "\n".join(
        [
            _appendix_heading(letter, MOVED_TITLE, MEASURED),
            "",
            "_The analyst report of this verdict does not print the parts below. What a section "
            "above prints in the same words is not repeated here._",
            *body,
        ]
    )
