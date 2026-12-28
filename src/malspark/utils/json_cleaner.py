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
# An object that opens on a key, or a list of such objects or of strings: no
# bracket of a line of prose.
_OPENS_JSON_RE = re.compile(r'\{\s*+"|\[\s*+(?:\{\s*+)?"')


def find_balanced(text: str, start: int, end: int | None = None) -> int | None:
    """Return the index of the matching closer for ``text[start]`` before ``end``, or ``None``.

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
    for i in range(start, len(text) if end is None else end):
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
    object or list of structures wins, one that never closes too, where it opens
    as JSON does (:data:`_OPENS_JSON_RE`). A payload that begins the answer or a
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
        end = find_balanced(text, at)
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
    if weak is not None and unclosed >= 0 and _OPENS_JSON_RE.match(text, unclosed):
        # The prose's own marker stands before the answer, which was cut or
        # holds a fault: it is what the repair and the decode error read.
        return text[unclosed:].strip(), text, unclosed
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
        except (ValueError, RecursionError):  # ValueError alone: a number of too many digits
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
_BRACE_RE = re.compile(r"[{}]")

# What follows a quote that opens a pair in a text: the first character of what
# it quotes. A blank, a separator, a bracket's end, another quote or a comment
# there is what follows the end of a string whose next comma or key is broken.
_QUOTED_RE = re.compile(r'(?!//|/\*)[^\s",;:+)\]}]')
_WORD_RE = re.compile(r"\w")
# What may follow a string's end whatever is broken there.
_END_LIKE_RE = re.compile(rf'{_GAP}(?:[",\]}}]|\Z)')

# Where the backslash of an escape may be a path's: after a drive, a variable
# or a relative path's dots, inside a word, and before a small letter. An
# escaped backslash that begins a name may be the two a share's name begins with.
_PATH_BEFORE_RE = re.compile(r"""(?<=%)|(?<=\.\.)|(?<=(?<!\w)[A-Za-z]:)|(?<=(?<![^\s"'`(=])\.)""")
_IN_A_WORD_RE = re.compile(r"(?<=\w)\\.(?=\w)")
_SMALL_AFTER_RE = re.compile(r"\\.[^\W\dA-Z]")
_TAB_IN_RE = re.compile(r"(?<=\S)\\t(?=\S)")
_SHARE_RE = re.compile(r"""(?<![^\s"'`(=])\\\\(?=\w)""")


@dataclass(slots=True)
class _Taken:
    """What a reading took as the writer wrote it, counted."""

    controls: int = 0
    quotes: int = 0
    backslashes: int = 0
    # Whether the document's own last brace was missing and was added.
    closed: bool = False
    # Whether the answer holds an escape other than a quote's, and whether one
    # of them may be a path's backslash and the letter after it.
    escapes: bool = False
    paths: bool = False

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
            left.append("the one brace missing at its end")
        return " and ".join(left)


def _may_be_a_path_s(text: str, index: int, end: int) -> bool:
    """Whether the escape ``text[index:end]`` may be a path's backslash and the letter after it.

    Asked of an answer that leaves other characters unescaped. A line break
    between two sentences or before a list's next line is no such place: the
    escape stands after a drive (``C:``), a variable or a relative path's dots,
    between two characters of a word, or before a small letter, and a tab
    between any two that are not blank. A backspace, a form feed and a carriage
    return alone are in nobody's prose.
    """
    letter = text[index + 1]
    if letter == "/":
        return False
    if letter == "\\":
        return _SHARE_RE.match(text, index) is not None
    if letter == "u":
        return _PATH_BEFORE_RE.match(text, index) is not None
    if letter in "bf" or (letter == "r" and not text.startswith("\\n", end)):
        return True
    return any(
        place.match(text, index) is not None
        for place in (_PATH_BEFORE_RE, _IN_A_WORD_RE, _SMALL_AFTER_RE, _TAB_IN_RE)
    )


def _string_as_written(
    text: str, at: int, in_list: bool, ended: bool, taken: _Taken
) -> tuple[str, int] | None:
    """The string whose text begins at ``at``, as JSON writes it, and where it ends.

    ``None`` where a quote in it may be something else than text. A quote that
    does not end the string is text only as one of a pair: the first directly
    before what it quotes, the second directly after it, with a word between
    them, and none of the two before a colon (the end of a key) or, in a list,
    after a comma (the start of the next item). Two strings whose comma is
    missing are never one.
    """
    follows = _AFTER_ITEM_RE if in_list else _AFTER_VALUE_RE
    out = ['"']
    kept = at
    quotes = 0  # taken as text, escaped or bare; while the count is odd a pair is open
    opened = -1  # where, when a bare quote opened it
    bare = lone = False
    within = False  # whether the open pair holds an escape that may be written as it is
    broke = -1  # where the last line break or tab written as an escape ended
    while (stop := _STOPS_RE.search(text, at)) is not None:
        index = stop.start()
        char = text[index]
        if char == "\\" and (escape := _ESCAPE_RE.match(text, index)) is not None:
            at = escape.end()
            if text[index + 1] == '"':
                if opened >= 0:
                    return None  # the end of the pair, or a backslash before it
                if quotes % 2 == 0 and _PATH_BEFORE_RE.match(text, index):
                    taken.paths = True
                quotes += 1
                within = False
                continue
            if quotes % 2 and text[index + 1] in "nrtu":
                if opened >= 0:
                    return None  # a text whose quotes are bare may be written as it is
                within = True
            taken.escapes = True
            if index != broke and _may_be_a_path_s(text, index, at):
                taken.paths = True
            if text[index + 1] in "nrt":
                broke = at
            continue
        out.append(text[kept:index])
        at = kept = index + 1
        if char == "\\":
            if text[at : at + 1] in "'`" or text[at] < " ":
                return None  # another language's escape, or a line that goes on
            lone = True
            taken.backslashes += 1
            out.append("\\\\")
        elif char != '"':
            taken.controls += 1
            out.append(json.dumps(char)[1:-1])
        elif follows.match(text, at) or (ended and _NOTHING_MORE_RE.match(text, at)):
            if quotes % 2 and (bare or lone):
                return None
            out.append('"')
            return "".join(out), at
        elif _COLON_RE.match(text, at) or (in_list and _comma_before(text, index)):
            return None
        else:
            if quotes % 2 == 0:
                if _QUOTED_RE.match(text, at) is None:
                    return None
                opened = index
            else:
                if index == broke or text[index - 1].isspace() or _WORD_RE.match(text, at):
                    return None
                if opened < 0 and within:
                    return None  # what the pair holds may be written as its end is
                if opened < 0 and _END_LIKE_RE.match(text, at):
                    return None  # the escaped quote may stand alone, and this one end its string
                if opened >= 0 and _WORD_RE.search(text, opened + 1, index) is None:
                    return None
                opened = -1
            quotes += 1
            bare = True
            taken.quotes += 1
            out.append('\\"')
    return None


def _comma_before(text: str, index: int) -> bool:
    index -= 1
    while index >= 0 and text[index] in " \t\r\n":
        index -= 1
    return index >= 0 and text[index] == ","


def _as_written(text: str, start: int, ended: bool, taken: _Taken) -> tuple[str, int] | None:
    """The JSON that opens at ``text[start]`` with its strings' faults escaped, and where it ends.

    Every string is read by :func:`_string_as_written`; what stands between
    them is passed on as it is, for the decoder to judge. A backslash that
    begins no escape is a backslash, unless the answer holds an escape other
    than a quote's: its writer left one backslash single, so ``\\t`` or ``\\\\``
    may be two more characters of a path. Beside a quote or a control character
    left unescaped an escape is what JSON says, unless it stands where a path's
    backslash may (:func:`_may_be_a_path_s`) or in a text whose own quotes are
    left unescaped. ``ended`` says that the writer ended the answer itself (it
    was not cut): the one brace that is missing where the text ends, after a
    whole value, is added there.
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
        elif char in "'`":
            return None  # another language's string, whose quotes and escapes are its own
        elif not char.isspace():
            word = _BARE_WORD_RE.match(text, at)
            after, whole = word.end() if word else after, False
        out.append(text[at:after])
        at = after
        if not open_:
            break
    if open_:
        # Beside a quote taken as text the end may be the text's own.
        if open_ != ["{"] or not (ended and whole) or taken.quotes:
            return None
        taken.closed = True
        out.append("}")
    if taken.escapes and taken.backslashes:
        return None
    if taken.paths and (taken.quotes or taken.controls):
        return None
    return "".join(out), at


def _goes_on(rest: str, quotes: bool) -> bool:
    """Whether what stands after a document may be more of it.

    Then its end was read off a bracket in a text, and the rest would be lost.
    ``quotes`` says that a quote was taken as text on the way there, which leaves
    no JSON mark after the end unasked; without one, prose may quote and cite.
    """
    return (
        _JSON_MARK_RE.search(rest if quotes else rest.partition("\n")[0]) is not None
        or _BRACE_RE.search(rest) is not None
        or _KEY_RE.search(rest) is not None
        or rest.lstrip().startswith(",")
        or rest.rstrip().endswith("]")
    )


def _read_as_written(text: str, at: int, ended: bool, alone: bool) -> Any:
    """The value of the answer in ``text`` whose strings hold unescaped characters, or ``None``."""
    if at < 0 or (alone and text[:at].strip()):
        return None
    if ended:
        text = text.rstrip().removesuffix("```")
    taken = _Taken()
    written = _as_written(text, at, ended, taken)
    if written is None or not taken:
        return None
    rest = text[written[1] :]
    if rest.strip() if alone else _goes_on(rest, bool(taken.quotes)):
        return None
    value = _parsed(written[0])
    if value is _UNREAD:
        return None
    logger.info("An answer's JSON was read with %s.", taken.said())
    return value


def safe_parse_json(text: str, *, ended: bool = False, alone: bool = False) -> Any:
    """Best-effort parse of LLM output into a Python value.

    The cleaned text is read as written first and repaired only when it does
    not parse, so an answer that is JSON already keeps every character. Where
    neither reads, a line break, a quote or a backslash a string holds
    unescaped is taken as the character it is, wherever it can be nothing
    else (:func:`_as_written`). Returns ``None`` when nothing reads.

    ``ended`` is for a caller that knows the writer ended the answer itself, not
    an output limit: then the one brace an object lacks at the very end is added
    there. Where in the object it was left out is not known, so the caller has
    to look whether each part holds what belongs to it. ``alone`` is for a text
    that is to be the JSON and nothing beside it: with anything before or after
    it nothing is read.
    """
    if not text:
        return None
    cleaned, body, at = _payload(text)

    if not alone or cleaned == body.strip():
        try:
            return json.loads(cleaned)
        except (ValueError, RecursionError):
            pass

        try:
            return json.loads(repair_json(cleaned))
        except RecursionError:
            return None
        except ValueError:
            pass
    return _read_as_written(body, at, ended and len(text) <= MAX_INPUT_CHARS, alone)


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
        except (ValueError, RecursionError):
            return None
    return None
