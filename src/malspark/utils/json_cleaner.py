"""JSON cleanup utilities for LLM structured output.

LLMs often return markdown-wrapped JSON, trailing commas, or single-quoted
strings, and leave a line break, a quote or a backslash unescaped inside a
string. This module provides best-effort repair before Pydantic/STIX
validation. A fault with two readings is never decided here: nothing is read,
and the writer is told what the decoder said (:func:`json_decode_error`).

Design notes — ReDoS hardening:
    The previous implementation used greedy ``.*`` with ``DOTALL`` to locate
    JSON blocks, which is catastrophically slow on long mismatched input.
    The current implementation walks the string once with a bracket counter
    so worst-case behaviour is O(n) regardless of pathological input.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

# Hard limit on the input size we'll attempt to repair. Anything larger
# almost certainly is a logging artefact, not a JSON payload.
MAX_INPUT_CHARS: int = 2 * 1024 * 1024  # 2 MB


_OPEN_CLOSE = {"{": "}", "[": "]"}


def _find_balanced(text: str, start: int) -> int | None:
    """Return the index of the matching closer for ``text[start]`` or ``None``.

    Walks the string respecting double-quoted JSON strings, so braces inside
    a string literal do not affect nesting. The quote scan starts at ``start``,
    so a stray quote in prose before the payload hides nothing. This is
    intentionally a single forward scan, no regex, to guarantee linear time.
    """
    opener = text[start]
    closer = _OPEN_CLOSE.get(opener)
    if closer is None:
        return None
    depth = 0
    in_string = False
    escape = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
            continue
        if ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return i
    return None


def extract_json(text: str) -> str:
    """Return the JSON object/array substring in ``text`` that is the payload.

    The function strips Markdown fences first, then locates the first
    ``{`` or ``[`` and walks forward until the matching closer. That span is
    the payload unless it is the prose's own bracket, which is skipped for the
    next one: a span that is not JSON and looks like prose (no ``"`` and no
    ``:``: ``{placeholder}``, ``[see below]``), or one that reads as JSON but
    is a list of numbers only (``[1]``, ``[0, 1]``) inside a line of prose, in which case a later
    object or list of structures wins. A payload that begins the answer or a
    line (or follows a fence), broken or not, is always the answer, so the
    repair and the decode error read it. Each candidate is scanned from its own
    opener, and a skipped span is passed whole, so the walk is linear.
    """
    return _payload(text)[0]


def _payload(text: str) -> tuple[str, str, int]:
    """``(payload, text, at)``: :func:`extract_json`'s payload, and where it opens.

    ``text`` is the answer with its fence taken off, and ``at`` the opener in it
    the payload begins with, or the first one that never closes; -1 for none.
    """
    if len(text) > MAX_INPUT_CHARS:
        text = text[:MAX_INPUT_CHARS]

    # Strip ```json fences if present — uses non-greedy with limited search.
    fence_match = re.match(r"\s*```(?:json)?\s*", text, flags=re.IGNORECASE)
    if fence_match:
        text = text[fence_match.end() :]
        if text.endswith("```"):
            text = text[:-3]

    first: str | None = None
    weak: str | None = None
    unclosed = -1
    at = 0
    # Whether the current line holds text other than blanks before ``at``, kept
    # as ``at`` advances rather than read off a slice of the prefix.
    line_text = False
    while at < len(text):
        ch = text[at]
        if ch not in _OPEN_CLOSE:
            if ch == "\n":
                line_text = False
            elif not ch.isspace():
                line_text = True
            at += 1
            continue
        end = _find_balanced(text, at)
        if end is None:
            unclosed = at
            break
        span = text[at : end + 1].strip()
        if first is None:
            first = span
        # Inside a line of prose (a citation, a range); a span that begins its
        # own line is an answer, whatever it holds.
        after_prose = line_text
        parsed = _parsed(span)
        if parsed is _UNREAD:
            if '"' in span or ":" in span:
                # A payload that does not read: the repair and the error read it.
                return span, text, at
            line_text = _line_text_after(text, at, end)
            at = end + 1
            continue
        if not (after_prose and _is_marker(parsed)):
            return span, text, at
        if weak is None:
            weak = span
        line_text = _line_text_after(text, at, end)
        at = end + 1
    if weak is not None:
        return weak, text, unclosed
    if first is not None:
        return first, text, unclosed
    return text.strip(), text, unclosed


def _line_text_after(text: str, at: int, end: int) -> bool:
    """Whether the line holds text other than blanks after the span ``text[at:end + 1]``."""
    newline = text.rfind("\n", at, end + 1)
    if newline < 0:
        return True  # the span itself is text on the line
    return bool(text[newline + 1 : end + 1].strip())


_UNREAD = object()


def _parsed(span: str) -> Any:
    for candidate in (span, repair_json(span)):
        try:
            return json.loads(candidate)
        except (json.JSONDecodeError, RecursionError):
            continue
    return _UNREAD


def _is_marker(value: Any) -> bool:
    """Whether a parsed span is only numbers in a list, a citation or range: ``[1]``, ``[0, 1]``."""
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(v, int | float) and not isinstance(v, bool) for v in value)
    )


# The repairs work outside double-quoted strings only: a string is matched whole
# and left as written, so a URL's ``//`` or a comma before a bracket inside one
# is never taken for a comment or a stray comma. Every repeat is possessive and
# a string or comment without its end is matched to where it stops, so no
# position is scanned twice — safe against ReDoS.
_STRING = r'"(?:[^"\\]|\\.)*+"?'
_COMMENT_OR_QUOTED_RE = re.compile(
    rf"(?P<string>{_STRING})"
    r"|//[^\n]*+"
    r"|/\*(?:[^*]|\*(?!/))*+(?P<block_end>\*/)?"
    r"|'(?P<single>(?:[^'\\\n]|\\[^\n])*+)(?P<single_end>')?",
    re.DOTALL,
)
_TRAILING_COMMA_RE = re.compile(rf"(?P<string>{_STRING})|,(?P<rest>\s*+[}}\]])", re.DOTALL)


def _without_comment_or_single_quotes(match: re.Match[str]) -> str:
    """A comment gone, a single-quoted string in double quotes, anything else as written."""
    found = match.group()
    if match["string"] is not None:
        return found
    if match["single"] is not None:
        if match["single_end"] is None:
            return found
        inner = match["single"].replace('"', '\\"')
        return f'"{inner}"'
    if found.startswith("/*") and match["block_end"] is None:
        return found
    return ""


def _without_trailing_comma(match: re.Match[str]) -> str:
    return match.group() if match["string"] is not None else match["rest"]


def repair_json(text: str) -> str:
    """Apply bounded LLM JSON repair heuristics, leaving double-quoted strings as written."""
    if len(text) > MAX_INPUT_CHARS:
        text = text[:MAX_INPUT_CHARS]

    text = _COMMENT_OR_QUOTED_RE.sub(_without_comment_or_single_quotes, text)
    text = _TRAILING_COMMA_RE.sub(_without_trailing_comma, text)
    return text.strip()


# An answer whose strings hold a character the writer left unescaped. Every
# pattern is possessive, and what follows a quote is looked at no further than
# the second quote after it, so a scan passes each character a fixed number of
# times at most.
_GAP = r"[ \t\r\n]*+"
_STOPS_RE = re.compile(r'["\\\x00-\x1f]')
_ESCAPE_RE = re.compile(r'\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4})')
_BARE_WORD_RE = re.compile(r'[^\s{}\[\]:,"]++')
_KEY_RE = re.compile(rf'"[^"\\\x00-\x1f]*+"(?={_GAP}:)')
_COLON_RE = re.compile(rf"{_GAP}:")
_NOTHING_MORE_RE = re.compile(rf"{_GAP}\Z")
# What goes on with the document after a quote, which therefore ends its string:
# after a value the end of its object or the next key, after an item the end of
# its list or the next value. A comma left before a bracket is the repair's.
_AFTER_VALUE_RE = re.compile(rf'{_GAP}(?:\}}|,{_GAP}(?:\}}|"(?:[^"\\]|\\.)*+"{_GAP}:))', re.DOTALL)
_AFTER_ITEM_RE = re.compile(rf'{_GAP}(?:\]|,{_GAP}(?:["{{\[\]]|-?\d|(?:true|false|null)\b))')
_JSON_MARK_RE = re.compile(r'["{}\[\]]')


@dataclass(slots=True)
class _Taken:
    """What a reading took as the writer wrote it, counted."""

    controls: int = 0
    quotes: int = 0
    backslashes: int = 0
    closed: int = 0
    # Whether the answer holds an escape other than a quote's.
    escapes: bool = False

    def __bool__(self) -> bool:
        return bool(self.controls or self.quotes or self.backslashes or self.closed)

    def said(self) -> str:
        """The counts in words, for the log; the answer's text is never quoted."""
        named = (
            (self.controls, "control character"),
            (self.quotes, "quote"),
            (self.backslashes, "backslash"),
        )
        words = [
            f"{count} {name}{'' if count == 1 else 'es' if name.endswith('sh') else 's'}"
            for count, name in named
            if count
        ]
        left = [f"{' and '.join(words)} its strings left unescaped"] if words else []
        if self.closed:
            left.append(f"{self.closed} object(s) or list(s) left open at its end")
        return " and ".join(left)


def _string_as_written(
    text: str, at: int, in_list: bool, ended: bool, taken: _Taken
) -> tuple[str, int] | None:
    """The string whose text begins at ``at``, as JSON writes it, and where it ends.

    ``None`` where a quote in it may be something else than text: the end of a
    key (a colon follows it), the start of the next item (a comma stands before
    it in a list), or one with no partner among the string's quotes.
    """
    follows = _AFTER_ITEM_RE if in_list else _AFTER_VALUE_RE
    out = ['"']
    quotes = bare = 0
    kept = at
    while (stop := _STOPS_RE.search(text, at)) is not None:
        index = stop.start()
        char = text[index]
        if char == "\\" and (escape := _ESCAPE_RE.match(text, index)) is not None:
            if text[index + 1] == '"':
                quotes += 1
            else:
                taken.escapes = True
            at = escape.end()
            continue
        out.append(text[kept:index])
        at = kept = index + 1
        if char == "\\":
            taken.backslashes += 1
            out.append("\\\\")
        elif char != '"':
            taken.controls += 1
            out.append(json.dumps(char)[1:-1])
        elif follows.match(text, at) or (ended and _NOTHING_MORE_RE.match(text, at)):
            if bare and quotes % 2:
                return None
            out.append('"')
            return "".join(out), at
        elif _COLON_RE.match(text, at) or (in_list and _comma_before(text, index)):
            return None
        else:
            quotes += 1
            bare += 1
            taken.quotes += 1
            out.append('\\"')
    return None


def _comma_before(text: str, index: int) -> bool:
    index -= 1
    while index >= 0 and text[index] in " \t\r\n":
        index -= 1
    return index >= 0 and text[index] == ","


def _as_written(text: str, start: int, ended: bool, taken: _Taken) -> str | None:
    """The JSON that opens at ``text[start]`` with its strings' faults escaped, or ``None``.

    Every string is read by :func:`_string_as_written`; what stands between
    them is passed on as it is, for the decoder to judge. A backslash that
    begins no escape is a backslash, unless the answer holds an escape other
    than a quote's: its writer left one backslash single, so ``\\t`` or ``\\\\``
    may be two more characters of a path. ``ended`` says that the writer
    ended the answer itself (it was not cut): objects and lists still open
    where the text ends, after a whole string or bracket, are closed there.
    """
    out: list[str] = []
    open_: list[str] = []
    key_next = whole = False
    at = start
    while at < len(text):
        char = text[at]
        after = at + 1
        if char in _OPEN_CLOSE:
            open_.append(char)
            key_next, whole = char == "{", False
        elif char in "}]":
            if _OPEN_CLOSE[open_.pop()] != char:
                return None
            key_next, whole = False, True
        elif char == ",":
            key_next, whole = open_[-1] == "{", False
        elif char == '"' and key_next:
            key = _KEY_RE.match(text, at)
            if key is None:
                return None
            after, key_next = key.end(), False
        elif char == '"':
            read = _string_as_written(text, after, open_[-1] == "[", ended, taken)
            if read is None:
                return None
            out.append(read[0])
            at, whole = read[1], True
            continue
        elif not char.isspace():
            word = _BARE_WORD_RE.match(text, at)
            after, whole = word.end() if word else after, False
        out.append(text[at:after])
        at = after
        if not open_:
            break
    if open_:
        # Beside a quote taken as text the end may be the text's own.
        if not (ended and whole) or taken.quotes:
            return None
        taken.closed = len(open_)
        out.extend(_OPEN_CLOSE[opener] for opener in reversed(open_))
    else:
        # Where the document may go on, its end was read off a quote in the text.
        rest = text[at:] if taken.quotes else text[at:].partition("\n")[0]
        if _JSON_MARK_RE.search(rest):
            return None
    if taken.backslashes and taken.escapes:
        return None
    return "".join(out)


def _read_as_written(text: str, at: int, ended: bool) -> Any:
    """The value of the answer in ``text`` whose strings hold unescaped characters, or ``None``."""
    if at < 0:
        return None
    if ended:
        text = text.rstrip().removesuffix("```")
    taken = _Taken()
    written = _as_written(text, at, ended, taken)
    if written is None or not taken:
        return None
    value = _parsed(written)
    if value is _UNREAD:
        return None
    logger.info("An answer's JSON was read with %s.", taken.said())
    return value


def safe_parse_json(text: str, *, ended: bool = False) -> Any:
    """Best-effort parse of LLM output into a Python value.

    The cleaned text is read as written first and repaired only when it does
    not parse, so an answer that is JSON already keeps every character. Where
    neither reads, a line break, a quote or a backslash a string holds
    unescaped is taken as the character it is, wherever it can be nothing
    else (:func:`_as_written`). ``ended`` is for a caller that knows the writer
    ended the answer itself, not an output limit: then what the answer leaves
    open at its very end is closed there. Returns ``None`` when nothing reads.
    """
    if not text:
        return None
    cleaned, body, at = _payload(text)

    try:
        return json.loads(cleaned)
    except (json.JSONDecodeError, RecursionError):
        pass

    try:
        return json.loads(repair_json(cleaned))
    except json.JSONDecodeError:
        return _read_as_written(body, at, ended and len(text) <= MAX_INPUT_CHARS)
    except RecursionError:
        return None


def json_decode_error(text: str) -> tuple[str, int, str] | None:
    """Why :func:`safe_parse_json` reads nothing from ``text``: ``(complaint, position, json)``.

    The decoder's own complaint about the JSON this reader found in ``text``
    (fence and surrounding words taken off by :func:`extract_json`, as the
    reader takes them off), the 0-based position it stopped at in that JSON,
    and the JSON itself, before the repair pass, which is what the writer
    wrote. A control character inside a string is no complaint while another
    one stands: the reader takes it as written. ``None`` when the reader reads
    ``text``, or when the JSON it found decodes and only the reader's own rules
    took nothing from it. Linear in ``text``.
    """
    if safe_parse_json(text) is not None:
        return None
    cleaned = extract_json(text)
    for strict in (False, True):
        try:
            json.loads(cleaned, strict=strict)
        except json.JSONDecodeError as exc:
            return exc.msg, exc.pos, cleaned
        except RecursionError:
            return None
    return None
