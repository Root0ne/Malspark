"""The content blocks of an MCP answer, as the parts a model reads.

A server may answer with text, with a resource that holds text, with an image
or a sound, with a link, or with only a structured object. Every block is said:
text and embedded text as they are, a structured object as JSON where no block
holds text, and anything else as one line that names its type, its MIME type
and its size, so an answer that cannot be shown never reads as an empty one.

The server's own text is the answer, and it stands alone. It is read as one
thing (a JSON document, an error line, a code listing), and with another
block's text in it it no longer is one. What else the answer holds stands
beside it: the text of each embedded resource under a line that names it, and
the lines of the blocks no text can show. It takes the room the answer's own
text leaves of the call's limit, and what does not fit is said.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, NamedTuple

from malspark.agents.tool_fence import cut_length, escapes, fenced, view_room
from malspark.llm.context_window import Beside
from malspark.schemas.evidence import EMBEDDED_TEXT
from malspark.utils.written_forms import controls_written_out

# How much of a value the server wrote about a block its line holds.
_SAID_CHARS = 200
# How many blocks no text can show are named one by one.
_NAMED = 20
# What stands above the parts of an answer shown under its text.
_LEAD = "\n\nThe answer also holds:\n"
# How the lines the platform writes for a block begin and end.
_EMBEDDED = f"[{EMBEDDED_TEXT}"
_UNSHOWN_END = "; not shown as text]"
_MORE_END = " more such blocks]"
# Embedded text cut shorter than this is left out whole.
_LEAST_SHOWN = 200


def _said(value: Any) -> str:
    """A server's word about a block, on one line and held to a bound; "" for none."""
    if value is None:
        return ""
    text = str(value)
    cut = text[:_SAID_CHARS]
    return controls_written_out(cut).strip() + ("..." if len(text) > len(cut) else "")


def _size_of(block: Any) -> str:
    """How large a block's content is, from its base64 data or the size it states."""
    data = getattr(block, "data", None)
    if not isinstance(data, str):
        data = getattr(getattr(block, "resource", None), "blob", None)
    if isinstance(data, str):
        padding = len(data) - len(data.rstrip("="))
        return f"{max(0, len(data) * 3 // 4 - padding):,} bytes"
    stated = getattr(block, "size", None)
    if isinstance(stated, int) and not isinstance(stated, bool):
        return f"{stated:,} bytes"
    return "size not stated"


def _written_about(block: Any) -> tuple[str, str]:
    """The MIME type and the address a server gives a block, each ``""`` where it gives none."""
    held = getattr(block, "resource", None)
    mime = _said(getattr(block, "mimeType", None) or getattr(held, "mimeType", None))
    return mime, _said(getattr(block, "uri", None) or getattr(held, "uri", None))


def _line_of(block: Any) -> str:
    """The line that stands for a block no text can show."""
    kind = _said(getattr(block, "type", None)) or "unnamed"
    mime, where = _written_about(block)
    said = f"[{kind} content, {mime or 'no MIME type stated'}, {_size_of(block)}"
    return f"{said}, at {where}{_UNSHOWN_END}" if where else f"{said}{_UNSHOWN_END}"


def _under_its_line(block: Any, text: str) -> str:
    """An embedded resource's text under the line that names it."""
    named = ", ".join(part for part in (EMBEDDED_TEXT, *_written_about(block)) if part)
    return f"[{named}]\n{text}"


def texts_in(text: str) -> list[str]:
    """The texts in ``text``, each by itself, without the lines the platform wrote for its blocks.

    Each embedded text, where a line names one, else ``text`` itself. The lines
    before and behind them that stand for the blocks no text can show belong to
    none, and a ``text`` of only such lines holds none. ``text`` is an entry's
    answer, its embedded text or all that stood beside it, in any case.
    """
    return _texts_and_lines(text)[0]


def read_apart(beside: str) -> tuple[str, ...]:
    """What stood ``beside`` an answer as the texts to read by themselves: each embedded text
    as its server wrote it, then the lines the platform wrote, as one."""
    texts, lines = _texts_and_lines(beside)
    return (*texts, "\n".join(lines)) if lines else tuple(texts)


def _texts_and_lines(text: str) -> tuple[list[str], list[str]]:
    lines = text.split("\n")
    first, last = 0, len(lines)
    while first < last and _is_no_text(lines[first]):
        first += 1
    while last > first and _is_no_text(lines[last - 1]):
        last -= 1
    said = [line for line in (*lines[:first], *lines[last:]) if line.strip()]
    if first == last:
        return [], said
    if not _names_a_text(lines[first]):
        return [text], []
    texts: list[list[str]] = []
    for line in lines[first:last]:
        if _names_a_text(line):
            texts.append([])
            said.append(line)
        else:
            texts[-1].append(line)
    return ["\n".join(held) for held in texts], said


def _is_no_text(line: str) -> bool:
    """Whether a line is blank or stands for blocks no text can show."""
    stands = line.startswith("[") and line.endswith((_UNSHOWN_END, _MORE_END))
    return stands or not line.strip()


def _names_a_text(line: str) -> bool:
    return line.startswith(_EMBEDDED) and line.endswith("]")


class AnswerParts(NamedTuple):
    """An answer: the text it is read by, and what stands beside that text.

    ``documents`` are the embedded texts, each under the line that names it,
    and ``lines`` name the ``unshown`` blocks no text can show: ``_NAMED`` of
    them at most, and the count of the rest.
    """

    text: str
    documents: tuple[str, ...] = ()
    lines: tuple[str, ...] = ()
    unshown: int = 0

    def beside(self) -> str:
        """All that stands beside the text, the embedded texts first."""
        return "\n".join((*self.documents, *self.lines))

    def whole(self) -> str:
        """Every part of the answer, one after the other."""
        beside = self.beside()
        return f"{self.text}\n{beside}" if beside else self.text


def _read(blocks: Sequence[Any] | None) -> tuple[str, list[tuple[Any, str]], list[Any]]:
    """The server's own text, each embedded text with its block, and the blocks of no text."""
    own: list[str] = []
    embedded: list[tuple[Any, str]] = []
    unshown: list[Any] = []
    for block in blocks or ():
        text = getattr(block, "text", None)
        held = getattr(getattr(block, "resource", None), "text", None)
        if isinstance(text, str):
            own.append(text)
        elif not isinstance(held, str):
            unshown.append(block)
        elif held.strip():
            embedded.append((block, held))
    return "\n".join(own), embedded, unshown


def held_text(blocks: Sequence[Any] | None) -> str:
    """The text the blocks hold: the server's own, or, where it wrote none, what is embedded."""
    own, embedded, _unshown = _read(blocks)
    return own if own.strip() else "\n".join(text for _block, text in embedded)


def answer_parts(blocks: Sequence[Any] | None, structured: Any = None) -> AnswerParts:
    """What an answer says, every block of it.

    ``text`` is the server's own text. Where it wrote none, it is what the
    embedded resources hold (one alone as it is, several each under its line),
    then ``structured``, the answer's ``structuredContent``, as JSON, then the
    lines of the blocks no text can show. A structured object beside a text is
    not repeated here: the text is the server's own words for it.
    """
    answer, embedded, unshown = _read(blocks)
    left = len(unshown) - _NAMED
    more = [f"[{left:,}{_MORE_END}"] if left > 0 else []
    lines = (*map(_line_of, unshown[:_NAMED]), *more)
    documents = tuple(_under_its_line(block, text) for block, text in embedded)
    if not answer.strip() and embedded:
        answer = embedded[0][1] if len(embedded) == 1 else "\n".join(documents)
        documents = ()
    if not answer.strip() and isinstance(structured, dict):
        answer = json.dumps(structured, ensure_ascii=False)
    if not answer.strip() and lines:
        return AnswerParts("\n".join(lines))
    return AnswerParts(answer, documents, lines, len(unshown))


def held_beside(parts: AnswerParts, room: int) -> Beside:
    """What stands beside an answer's text, held to the ``room`` it is shown in.

    The lines first, since each names a block and all of them are short, then
    the embedded text, cut at its end where it does not fit. ``room`` holds
    the sentence above them and the fence around them too
    (:func:`beside_shown`).
    """
    from malspark.agents.mcp_client import TRUNCATION_MARKER

    def fits(text: str) -> bool:
        length = len(_LEAD) + len(text)
        return length < room and length + view_room(text) <= room

    whole = parts.beside()
    lines, documents = "\n".join(parts.lines), "\n".join(parts.documents)
    if fits(whole):
        return Beside(documents, lines, whole)
    if not fits(lines):
        lines = ""
    taken = len(_LEAD) + len(TRUNCATION_MARKER)
    taken += len(lines) + 1 + escapes(lines) if lines else 0
    kept = cut_length(documents, room - taken)
    if kept < min(_LEAST_SHOWN, len(documents)):
        kept = 0
    shown = documents[:kept] + (TRUNCATION_MARKER if 0 < kept < len(documents) else "")
    unnamed = 0 if lines else parts.unshown
    return Beside(shown, lines, whole, dropped=len(documents) - kept, unnamed=unnamed)


def beside_shown(entry_id: str, beside: Beside) -> str:
    """What stands under an answer's text: the rest of what it holds, else ``""``.

    The server wrote the texts, and the types and addresses in the lines, so
    they are shown as its answers are (``agents.tool_fence``).
    """
    said = beside.shown()
    return f"{_LEAD}{fenced(entry_id, said)}" if said else ""


def beside_left_out(beside: Beside) -> str:
    """The platform's sentence on what stood beside an answer and is not shown, else ``""``."""
    left = []
    if beside.dropped:
        left.append(f"{beside.dropped:,} more characters of embedded text")
    if beside.unnamed:
        blocks = "block" if beside.unnamed == 1 else "blocks"
        left.append(f"{beside.unnamed:,} more {blocks} no text can show")
    if not left:
        return ""
    return (
        f"\n\nThe answer holds {' and '.join(left)}, which the platform left out to fit the room "
        "for a tool answer. Anything not shown here is unknown, not absent."
    )
