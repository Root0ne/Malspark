"""The content blocks of an MCP answer, written as the text a model reads.

A server may answer with text, with a resource that holds text, with an image
or a sound, with a link, or with only a structured object. Every block is said:
text and embedded text as they are, a structured object as JSON where no block
holds text, and anything else as one line that names its type, its MIME type
and its size, so an answer that cannot be shown never reads as an empty one.

A JSON document and an error line are read as one thing: with a line more, the
one no longer parses and the other no longer says that the call failed. Such an
answer keeps to the server's own text, and the lines stand beside it.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, NamedTuple

from malspark.core.undeclared_tools import prose_error
from malspark.schemas.evidence import parse_structured
from malspark.utils.written_forms import controls_written_out

# How much of a value the server wrote about a block its line holds.
_SAID_CHARS = 200
# How many blocks are named beside an answer, which no output limit cuts.
_NAMED_BESIDE = 20


def _said(value: Any) -> str:
    """A server's word about a block, on one line and held to a bound; "" for none."""
    if value is None:
        return ""
    text = str(value)
    cut = text[:_SAID_CHARS]
    return controls_written_out(cut).strip() + ("..." if len(text) > len(cut) else "")


def _text_of(block: Any) -> str | None:
    """The text a block holds, its own or its embedded resource's; ``None`` for a block of none."""
    text = getattr(block, "text", None)
    if isinstance(text, str):
        return text
    text = getattr(getattr(block, "resource", None), "text", None)
    return text if isinstance(text, str) else None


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


def _line_of(block: Any) -> str:
    """The line that stands for a block no text can show."""
    kind = _said(getattr(block, "type", None)) or "unnamed"
    held = getattr(block, "resource", None)
    mime = _said(getattr(block, "mimeType", None) or getattr(held, "mimeType", None))
    where = _said(getattr(block, "uri", None) or getattr(held, "uri", None))
    said = f"[{kind} content, {mime or 'no MIME type stated'}, {_size_of(block)}"
    return f"{said}, at {where}; not shown as text]" if where else f"{said}; not shown as text]"


def embedded_text(blocks: Sequence[Any] | None) -> str:
    """The text of the blocks that hold any, one after the other. Nothing is said of the rest."""
    return "\n".join(text for text in map(_text_of, blocks or ()) if text is not None)


class AnswerParts(NamedTuple):
    """An answer as a model reads it, what is said beside it, and the object given with it."""

    text: str
    beside: str
    structure: dict[str, Any] | None


def answer_parts(blocks: Sequence[Any] | None, structured: Any = None) -> AnswerParts:
    """What an answer says, every block of it.

    ``text`` is what a model reads as the answer, a block no text can show as
    its line in the block's place. ``structured`` is the answer's
    ``structuredContent``. It is written as JSON where no block holds text;
    beside a text it is not repeated here, since the answer's text is the
    server's own words for it.

    ``beside`` holds the lines where the text is a JSON document or only an
    error line, which is then given without them: no more than
    ``_NAMED_BESIDE`` lines and the count of the rest. It is ``""`` otherwise.

    ``structure`` is ``structured``, or, where the server gave none, the JSON
    object its text blocks hold beside an embedded text: the two texts together
    are no JSON, so the object is kept as one given beside them.
    """
    said: list[str] = []
    texts: list[str] = []
    lines: list[str] = []
    own: list[str] = []
    for block in blocks or ():
        text = _text_of(block)
        if text is None:
            lines.append(_line_of(block))
            said.append(lines[-1])
            continue
        said.append(text)
        texts.append(text)
        if getattr(block, "resource", None) is None:
            own.append(text)
    structure = structured if isinstance(structured, dict) else None
    if structure is None and 0 < len(own) < len(texts):
        held = parse_structured("\n".join(own))
        structure = held if isinstance(held, dict) else None
    answer = "\n".join(texts)
    if not answer.strip() and isinstance(structured, dict):
        answer = json.dumps(structured, ensure_ascii=False)
    elif not lines or (parse_structured(answer) is None and prose_error(answer) is None):
        return AnswerParts("\n".join(said), "", structure)
    left = len(lines) - _NAMED_BESIDE
    more = [f"[{left:,} more such blocks]"] if left > 0 else []
    return AnswerParts(answer, "\n".join([*lines[:_NAMED_BESIDE], *more]), structure)


def answer_text(blocks: Sequence[Any] | None, structured: Any = None) -> str:
    """What an answer says, without what is said beside it (:func:`answer_parts`)."""
    return answer_parts(blocks, structured).text
