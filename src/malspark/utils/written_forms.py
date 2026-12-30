"""The spellings one value takes in the texts a run records.

A tool answers in JSON, so the string ``/c query "Example Operators" /all`` reaches
the ledger and the corpus as ``/c query \\"Example Operators\\" /all``, and a path
``C:\\Windows\\x.exe`` as ``C:\\\\Windows\\\\x.exe``. The triage pack quotes a
decoded string on one line, so a quote in it is written ``\\"``, a control
character as an escape and a backslash that would end the string as ``\\x5c``.
A model reads either text and writes the value back plainly. A search for the
plain value in the escaped text finds nothing, and a check built on that search
told a judge that two strings the pack had shown it appear nowhere in the
evidence.

This module answers one question, for every search that compares a value a
model wrote with a text a tool wrote: which spellings mean this value. It does
not decide anything, and it never rewrites the value; a caller asks each
spelling the question it was already asking of one. :func:`code_literal_forms`
gives the spellings one more escape level down, which a caller asks only of a
code listing stored as JSON.
"""

from __future__ import annotations

import functools
import json
import re
import sys
import unicodedata
from collections.abc import Iterable
from typing import Any

# How the triage pack writes a character that would break its line or its
# quoting. One table, read by the pack when it writes a string and by every
# search that has to find the string again.
PACK_ESCAPES: dict[str, str] = {'"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def code_escape(ch: str) -> str:
    """``ch`` by its code point, in digits of one width per form, so the text after it stays apart.

    ``\\xNN`` below U+0100, ``\\uNNNN`` in the rest of the basic plane and
    ``\\UNNNNNNNN`` beyond it.
    """
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


def _escape(ch: str) -> str:
    return PACK_ESCAPES.get(ch, ch if ch.isprintable() else code_escape(ch))


# Every escape below U+00A0, where control characters run long in practice,
# as one translate table: a run of them is written in C, one output string.
_LOW_ESCAPES = {code: _escape(chr(code)) for code in range(0xA0)}


def _members(chars: Iterable[str]) -> str:
    """The members of a character class holding ``chars``, neighbours as one range.

    ``chars`` come in ascending order, each once. A class compares a character
    with each member beyond the basic plane in turn, so a reading of a long
    text costs by their number.
    """
    ranges: list[tuple[int, int]] = []
    for code in map(ord, chars):
        if ranges and ranges[-1][1] == code - 1:
            ranges[-1] = (ranges[-1][0], code)
        else:
            ranges.append((code, code))
    return "".join(
        re.escape(chr(a)) if a == b else f"{re.escape(chr(a))}-{re.escape(chr(b))}"
        for a, b in ranges
    )


@functools.lru_cache(maxsize=1)
def _unprintable() -> re.Pattern[str]:
    """Runs of the characters ``pack_escaped`` writes out: the quote and every
    character that is not printable. Built once, from ``str.isprintable``
    itself, so the two can never disagree."""
    held = (ch for ch in map(chr, range(sys.maxunicode + 1)) if ch == '"' or not ch.isprintable())
    return re.compile(f"[{_members(held)}]+")


def _escaped_run(match: re.Match[str]) -> str:
    run = match.group()
    if max(run) < "\xa0":
        return run.translate(_LOW_ESCAPES)
    return "".join(_escape(ch) for ch in run)


# The characters a model's chat template builds its control tokens from
# (``<|im_start|>``, ``[INST]``, ``<s>``), written out the way a control
# character is when ``pack_escaped`` is asked to defang them: a tokenizer that
# parses special tokens inside message text then finds none in the value.
TOKEN_DELIMITERS: dict[str, str] = {ch: f"\\x{ord(ch):02x}" for ch in "<>|[]"}
_TOKEN_DELIMITERS = str.maketrans(TOKEN_DELIMITERS)


def controls_written_out(text: str) -> str:
    """``text`` with only its unprintable characters written out, as ``pack_escaped`` writes them.

    The quote and every printable character are left as they are, so a text
    with no control character comes back unchanged. A line built of it can
    never break into two.
    """
    if text.isprintable():  # the common case, decided in one pass in C
        return text
    return "".join(ch if ch.isprintable() else _escape(ch) for ch in text)


# Format characters (Unicode ``Cf``) that are seen: the Arabic, Syriac and Kaithi
# signs that stand over or before a number or a verse.
_SEEN_FORMATS = frozenset(
    chr(code)
    for code in (
        *range(0x0600, 0x0606),
        *(0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD),
    )
)
# Characters of other kinds that are not: the line and paragraph separators, the
# grapheme joiner, the Hangul fillers and two Khmer vowels no text is written with.
_UNSEEN_OTHERS = "\u2028\u2029\u034f\u115f\u1160\u3164\uffa0\u17b4\u17b5"
# The characters that choose a form of the one before them and show nothing themselves.
_MONGOLIAN_SELECTORS = "\u180b\u180c\u180d\u180f"
_VARIATIONS = [*range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)]
_SELECTORS = frozenset([*map(chr, _VARIATIONS), *_MONGOLIAN_SELECTORS])
# Braille cells side by side, over the spaces and line breaks between them, and the
# cell without a dot, which is their blank.
_CELLS = "[\u2800-\u28ff]+(?:[ \n]+[\u2800-\u28ff]+)*"
_EMPTY_CELL = "\u2800"


@functools.lru_cache(maxsize=1)
def _unseen() -> re.Pattern[str]:
    """The characters that show nothing, one at a time, but the newline, the tab and the
    carriage return of a ``\\r\\n``; Braille cells as one run."""
    held = [
        chr(code)
        for code in range(sys.maxunicode + 1)
        if unicodedata.category(chr(code)) in ("Cc", "Cf")
        and chr(code) not in "\n\t\r"
        and chr(code) not in _SEEN_FORMATS
    ]
    unseen = _members(sorted({*held, *_UNSEEN_OTHERS, *_SELECTORS}))
    return re.compile(f"{_CELLS}|[{unseen}]|\r(?!\n)")


_NON_JOINER, _JOINER = "\u200c", "\u200d"
# The scripts whose words are spelled with a joiner or a non-joiner, by their code
# points: Arabic, then the Indic scripts from Devanagari to Sinhala.
_JOINING_SCRIPTS: tuple[tuple[tuple[int, int], ...], ...] = (
    ((0x0600, 0x06FF), (0x0750, 0x077F), (0x0870, 0x08FF), (0xFB50, 0xFDFF), (0xFE70, 0xFEFE)),
    ((0x0900, 0x097F), (0xA8E0, 0xA8FF)),
    *(((first, first + 0x7F),) for first in range(0x0980, 0x0E00, 0x80)),
)
# Where the pictographs a joiner makes one emoji of stand, and what may follow one
# before the joiner: a skin tone, the selector of its coloured form.
_PICTOGRAPHS = (
    *((ord(ch), ord(ch)) for ch in "\u00a9\u00ae\u2122\u24c2\u3297\u3299"),
    *((0x2190, 0x21FF), (0x2300, 0x23FF), (0x25A0, 0x27BF), (0x2900, 0x297F)),
    *((0x2B00, 0x2BFF), (0x1F000, 0x1FAFF)),
)
_SKIN_TONES = "\U0001f3fb\U0001f3fc\U0001f3fd\U0001f3fe\U0001f3ff"
_COLOURED = "\ufe0f"
# Signs of other kinds that have a coloured form too, and those a keycap is made of.
_COLOURED_SIGNS = "\u203c\u2049\u2139\u3030\u303d"
_KEYS, _KEYCAP = "0123456789#*", "\u20e3"
_IDEOGRAPHS = ((0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xF900, 0xFAFF), (0x20000, 0x3FFFF))
_MONGOLIAN = ((0x1800, 0x18AF),)
# What else the first selector, or the first two, choose a form of: the dotted letters
# of Khamti and Aiton, a sign of mathematics, a stop or comma's place in its square.
_MYANMAR = ((0x1000, 0x109F), (0xA9E0, 0xA9FF), (0xAA60, 0xAA7F))
_MATHEMATICAL = ((0x2200, 0x22FF), (0x2A00, 0x2AFF))
_CJK_STOPS = "\u3001\u3002\uff01\uff0c\uff0e\uff1a\uff1b\uff1f"
# The sign that splits a last vowel off a Mongolian word.
_VOWEL_SEPARATOR = "\u180e"
# A black flag, the letters and digits of a region in tags, and the tag that ends them.
_BLACK_FLAG = "\U0001f3f4"
_TAGS = "\U000e0030-\U000e0039\U000e0061-\U000e007a"
_FLAG = re.compile(f"{_BLACK_FLAG}[{_TAGS}]{{2,6}}\U000e007f")


def _within(ch: str, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(first <= ord(ch) <= last for first, last in ranges)


def _letter_of(text: str, at: int, step: int) -> int | None:
    """The joining script of the letter next to ``at`` on one side, past its marks, or ``None``."""
    at += step
    while 0 <= at < len(text):
        script = next((n for n, s in enumerate(_JOINING_SCRIPTS) if _within(text[at], s)), None)
        kind = unicodedata.category(text[at])[0]
        if script is None or kind != "M":
            return script if kind == "L" else None
        at += step
    return None


def _pictograph(ch: str) -> bool:
    return _within(ch, _PICTOGRAPHS) and unicodedata.category(ch) in ("So", "Sm")


def _belongs(text: str, at: int) -> bool:
    """Whether the joiner or non-joiner at ``at`` is spelling, not a character put in to hide.

    Between two letters of one script that is written with it, or, a joiner,
    between two pictographs it makes one emoji of. Each mark beside a letter is
    read for the one joiner on its either side at most, so a text's joiners are
    read in linear time.
    """
    script = _letter_of(text, at, -1)
    if script is not None and script == _letter_of(text, at, 1):
        return True
    if text[at] != _JOINER or at + 1 >= len(text) or not _pictograph(text[at + 1]):
        return False
    before = text[max(at - 3, 0) : at].removesuffix(_COLOURED)
    if before and before[-1] in _SKIN_TONES:
        before = before[:-1]
    return bool(before) and _pictograph(before[-1])


def _selects(text: str, at: int) -> bool:
    """Whether the selector at ``at`` stands behind a character of the kind it has a form of.

    The two of the plain and the coloured form behind a pictograph or in a keycap,
    the first three and the ideographic ones behind an ideograph, the Mongolian ones
    behind a Mongolian letter; the first also behind a Myanmar letter or a sign of
    mathematics, and the first two behind a CJK stop or comma. No other has a
    character it belongs to here.
    """
    ch, before = text[at], text[at - 1 : at]
    if not before:
        return False
    if ch in "\ufe0e\ufe0f":
        if before in _KEYS:
            return text[at + 1 : at + 2] == _KEYCAP
        return _pictograph(before) or before in _SKIN_TONES or before in _COLOURED_SIGNS
    kind = unicodedata.category(before)
    letter = kind[0] == "L"
    if ch in _MONGOLIAN_SELECTORS:
        return letter and _within(before, _MONGOLIAN)
    if ch == "\ufe00" and letter and _within(before, _MYANMAR):
        return True
    if ch == "\ufe00" and kind == "Sm" and _within(before, _MATHEMATICAL):
        return True
    if ch in "\ufe00\ufe01" and before in _CJK_STOPS:
        return True
    chosen = ch <= "\ufe02" or ch >= "\U000e0100"
    return letter and chosen and _within(before, _IDEOGRAPHS)


def _separates(text: str, at: int) -> bool:
    """Whether the vowel separator at ``at`` stands between two Mongolian letters."""
    beside = text[at - 1 : at] + text[at + 1 : at + 2]
    return len(beside) == 2 and all(
        _within(ch, _MONGOLIAN) and unicodedata.category(ch)[0] == "L" for ch in beside
    )


def _in_a_flag(text: str, at: int) -> bool:
    """Whether the tag character at ``at`` is one of a flag's, which holds seven at most."""
    start = text.rfind(_BLACK_FLAG, max(at - 7, 0), at)
    flag = _FLAG.match(text, start) if start >= 0 else None
    return flag is not None and at < flag.end()


def _needed(text: str, at: int) -> bool:
    """Whether the character at ``at``, which shows nothing, is part of how the text is written."""
    ch = text[at]
    if ch in (_NON_JOINER, _JOINER):
        return _belongs(text, at)
    if ch in _SELECTORS:
        return _selects(text, at)
    if ch == _VOWEL_SEPARATOR:
        return _separates(text, at)
    return "\U000e0020" <= ch <= "\U000e007f" and _in_a_flag(text, at)


def _unseen_written(found: re.Match[str]) -> str:
    ch = found.group()
    if "\u2800" <= ch[0] <= "\u28ff":
        # Beside a cell with dots the empty one is seen for what it is: its blank.
        blank = not ch.strip(f"{_EMPTY_CELL} \n")
        return ch.replace(_EMPTY_CELL, code_escape(_EMPTY_CELL)) if blank else ch
    if _needed(found.string, found.start()):
        return ch
    return _escape(ch) if not ch.isprintable() else code_escape(ch)


def unseen_written_out(text: str) -> str:
    """A text of several lines with every character a reader cannot see written out.

    A direction override shows ``inv\\u202efdp.exe`` as another name, and a
    zero-width or blank character splits one that looks whole: each is written as
    ``pack_escaped`` writes it (``\\u202e``), never dropped, so what the reader
    sees says it is there. Line breaks and tabs stand, and so does a joiner or a
    non-joiner where the writing needs it (:func:`_belongs`): in a Persian or a
    Hindi word, in an emoji made of several; a selector behind a character it
    chooses the form of (:func:`_selects`), a vowel separator inside a Mongolian
    word, the tags of a flag and an empty Braille cell among cells with dots.
    Idempotent, linear.
    """
    return _unseen().sub(_unseen_written, text)


# How ``ids_written_out`` writes the underscore it takes out of an id, in the
# form a control character takes.
ENTRY_ID_JOIN_ESCAPE = f"\\x{ord('_'):02x}"


def ids_written_out(text: str) -> str:
    """``text`` with the underscore of every ledger id in it written ``\\x5f``.

    The id shape is ``schemas.evidence.ENTRY_ID_JOIN_RE``: only where
    ``ENTRY_ID_RE`` would begin one, or right after an escape. Run it after the
    control characters are written out (``controls_written_out``), never
    before: a control character between ``e`` and ``v`` is an escape whose
    last digit can read as the ``e``. Afterwards the text holds no citation
    ``ENTRY_ID_RE`` or a reader would take for the platform's. Linear.
    """
    from malspark.schemas.evidence import ENTRY_ID_JOIN_RE

    return ENTRY_ID_JOIN_RE.sub(lambda m: m.group()[:-1] + ENTRY_ID_JOIN_ESCAPE, text)


# The platform's run-state markers (``pipeline.run_state.RUN_STATE_BEGIN`` /
# ``RUN_STATE_END``): a rule of three or more equals signs, the words, and the
# rule that closes the line, wherever a text carries one, in any case and spacing.
_RUN_STATE_MARKER_RE = re.compile(
    r"(?<!=)(={3,}+)(\s*+(?:end\s+)?run\s+state\b[^=\n]*+)(=*+)", re.IGNORECASE
)


# How much of a dashed line's end its last words are looked for in.
_HEADING_TAIL = 64


def _dashed(match: re.Match[str]) -> str:
    return "-" * len(match.group(1)) + match.group(2) + "-" * len(match.group(3))


# The headings the platform writes over the parts of a judge's or mediator's
# prompt, each alone on its line: a rule of equals signs around a block's name
# (``=== ISR SUMMARIES ===``), a rule of dashes around an analyst's name or a
# history entry's number (``--- STATIC ANALYST ---``, ``--- Mediator (entry 1
# of 2) ---``), and the name of a part with its colon. Exact shapes only: a
# certificate's rule or a table's is no heading of the platform's.
_RULED_HEADING_RE = re.compile(
    r"^([^\S\n]*+)(={3,}+)([^\S\n]*+(?:end[^\S\n]++)?(?:isr[^\S\n]++summaries|"
    r"structured[^\S\n]++claims|evidence[^\S\n]++summary|sample[^\S\n]++identity|"
    r"long-term[^\S\n]++memory|(?:an[^\S\n]++)?earlier[^\S\n]++run)\b[^=\n]*+)(=*+)",
    re.IGNORECASE | re.MULTILINE,
)
_DASHED_HEADING_RE = re.compile(
    r"^([^\S\n]*+)(-{3,}+)([^\S\n]++[^\n]*[^\n-])(-{3,}+)([^\S\n]*+)$", re.MULTILINE
)
_DASHED_HEADING_WORDS_RE = re.compile(
    r"\banalyst[^\S\n]*+$|\bentry[^\S\n]++\d++[^\S\n]++of[^\S\n]++\d++[^\S\n]*+\)?[^\S\n]*+$",
    re.IGNORECASE,
)
_NAMED_PART_RE = re.compile(
    r"^([^\S\n]*+(?:expert[^\S\n]++reports|negotiation[^\S\n]++history|"
    r"previous[^\S\n]++discussion)[^\S\n]*+):(?=[^\S\n]*+$)",
    re.IGNORECASE | re.MULTILINE,
)
# The first words of the evidence summary's and the triage pack's headings, each
# with the character that sets it off from the rest.
_SUMMARY_HEADING_RE = re.compile(r"^([^\S\n]*+evidence[^\S\n]++summary[^\S\n]++)—", re.I | re.M)
_PACK_HEADING_RE = re.compile(
    r"^([^\S\n]*+facts[^\S\n]++read[^\S\n]++before[^\S\n]++analysis[^\S\n]++)\(",
    re.IGNORECASE | re.MULTILINE,
)


def _tilded(match: re.Match[str]) -> str:
    """A dashed heading with ``~`` for its rule's dashes, or the line as it was."""
    indent, opened, words, closed, after = match.groups()
    # The heading's last words stand at the end of its line: a short tail is read.
    if _DASHED_HEADING_WORDS_RE.search(words, max(0, len(words) - _HEADING_TAIL)) is None:
        return match.group(0)
    return f"{indent}{'~' * len(opened)}{words}{'~' * len(closed)}{after}"


def _headings_written_out(text: str) -> str:
    """``text`` with the platform's own prompt headings in it written so none reads as one."""
    if "===" in text:
        text = _RULED_HEADING_RE.sub(
            lambda m: m[1] + "-" * len(m[2]) + m[3] + "-" * len(m[4]), text
        )
    if "---" in text:
        text = _DASHED_HEADING_RE.sub(_tilded, text)
    if "—" in text:
        text = _SUMMARY_HEADING_RE.sub(r"\1-", text)
    if "(" in text:
        text = _PACK_HEADING_RE.sub(r"\1[", text)
    return _NAMED_PART_RE.sub(r"\1;", text) if ":" in text else text


def hint_escaped(text: str) -> str:
    """A name in a prompt hint: control characters, quotes and chat-template tokens written out.

    Only what could end the line, close a quote or pose as a control token
    (``<|...|>``) is written out; ``<``, ``>``, ``|`` and brackets stay as
    they are, so ``std::vector<int>::push_back`` and ``operator<<`` read and
    copy as the names they are.
    """
    return template_tokens_written_out(pack_escaped(text))


def template_tokens_written_out(text: str) -> str:
    """``text`` with a chat template's control-token brackets (``<|``, ``|>``) written out."""
    return text.replace("<|", "\\x3c|").replace("|>", "|\\x3e")


def markers_written_out(text: str) -> str:
    """``text`` with every run-state marker and platform heading in it written out.

    The platform's block is recognised by its markers; a sample or a tool that
    writes one would otherwise open a block the model reads as derived from
    the ledger, or end a text on one the platform takes back off. The headings
    it writes over a prompt's parts (another analyst's report, the negotiation
    history) are written out the same way: a string an analyst quotes from a
    sample never reads as another analyst's section. A rule's ``=`` becomes
    ``-``, a dashed heading's ``-`` becomes ``~``, a part name's colon ``;``,
    the summary's dash ``-`` and the pack heading's bracket ``[``, one character for
    one, so a text's length and every offset in it are unchanged; text with
    none of them comes back as it was. Idempotent.
    """
    if "=" in text:
        text = _RUN_STATE_MARKER_RE.sub(_dashed, text)
    return _headings_written_out(text)


def sample_written_out(text: str) -> str:
    """Bare text a sample wrote, as a line holds it: its controls, then its ids, written out."""
    return markers_written_out(ids_written_out(controls_written_out(text)))


def quoted_backslashes_written_out(text: str) -> str:
    """``text`` with every backslash that stands right before a quote written ``\\x5c``.

    A backslash before a quote would read as escaping it, and so close the
    quote the value sits in. Run before the quote itself is written out; a
    text with no quote, or no backslash, comes back as it was. Linear.
    """
    if '"' not in text or "\\" not in text:
        return text
    pieces = text.split('"')
    # Every piece but the last ends where a quote stood; its trailing run of
    # backslashes is the one before that quote. No pattern: one pass.
    for at, piece in enumerate(pieces[:-1]):
        kept = piece.rstrip("\\")
        pieces[at] = kept + "\\x5c" * (len(piece) - len(kept))
    return '"'.join(pieces)


def pack_escaped(text: str, *, delimiters: bool = False, ids: bool = False) -> str:
    """``text`` as the pack writes it between its quotes, without the quotes.

    The quote and the control characters are written out and every other
    character is left as it is, backslashes included, so a Windows path reads
    as a path; a backslash that would end the string is written ``\\x5c``,
    where it would otherwise read as escaping the closing quote; so is every
    backslash that stands right before a quote in the value, so no text can
    close the quote it sits in. A path with no quote in it is unchanged. With
    ``delimiters`` the characters of a chat template's control tokens
    (``TOKEN_DELIMITERS``) are written out too, for a value that may carry
    one. With ``ids`` every ledger id in it is written out
    (``ids_written_out``), for a value the sample controls. Without either,
    the output is as it always was, except that a run-state marker in it is
    always written out (``markers_written_out``).
    """
    text = quoted_backslashes_written_out(text)
    if text.isprintable():  # the common case, decided in one pass in C
        out = text.replace('"', PACK_ESCAPES['"'])
    else:
        out = _unprintable().sub(_escaped_run, text)
    if delimiters:
        out = out.translate(_TOKEN_DELIMITERS)
    if ids:
        # After every escape is written: an id may stand right after one.
        out = ids_written_out(out)
    # A run-state marker is the platform's alone, whoever wrote the value.
    out = markers_written_out(out)
    if out.endswith("\\"):
        out = out[:-1] + "\\x5c"
    return out


def _json_body(text: str, *, ascii_only: bool) -> str:
    """``text`` as a JSON string carries it, without the surrounding quotes."""
    return json.dumps(text, ensure_ascii=ascii_only)[1:-1]


def _json_read(text: str) -> str | None:
    """``text`` read as the inside of a JSON string, or ``None`` when it is not one.

    A model that copied a value out of a tool's JSON sometimes keeps the
    escapes; read back, it is the value the tool meant.
    """
    if "\\" not in text:
        return None
    try:
        value = json.loads(f'"{text}"')
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, str) and value != text else None


# A path a JSON text writes with single backslashes: its reader takes each backslash with the
# letter behind it for a line break or a tab. It opens with a drive, a variable or a separator of
# its own, and goes on over the characters those escapes stand for. Dots open none: a listing
# writes ``.`` and ``..`` on lines of their own, before its names.
_PATH_READ_AS_BREAKS_RE = re.compile(
    r"(?:(?<![^\W_])[a-z]:|%[\w()]+%|(?<![^\s\"'`(=])\\[^\s\\/\"'`]++)"
    r"(?:[\b\t\n\f\r][^\s\b\\/\"'`]++)++",
    re.IGNORECASE,
)
_BREAKS_WRITTEN = str.maketrans({"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"})


# A character a JSON text may write as an escape: a quote, a slash, a backslash, a control
# character and all beyond ASCII.
_MAY_BE_ESCAPED_RE = re.compile(r"[\"/\\\x00-\x1f\x7f-\U0010ffff]")


def json_document(text: str) -> Any:
    """The JSON object or list ``text`` is as a whole, or ``None``."""
    if text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def json_strings(text: str) -> tuple[str, ...]:
    """The strings of a JSON document that read otherwise in it, as the characters they are.

    Its values, in order, that hold a character JSON may write as an escape: any other string
    reads the same in the document. A string that is a document itself is read for its own
    strings instead, every one of them: once for each level a text really has. ``()`` for a
    text that is no such document, or escapes nothing. A path written with single backslashes
    from its drive on keeps them (``C:\\new`` is no ``C:`` before a line ``ew``). Linear: each
    level more doubles the backslashes that write it.
    """
    out: list[str] = []
    if "\\" not in text:
        # Nothing in it is escaped.
        return ()
    # Each value with whether it stands in a document written as a string.
    stack: list[tuple[Any, bool]] = [(json_document(text), False)]
    while stack:
        node, inner = stack.pop()
        if isinstance(node, dict):
            stack.extend((item, inner) for item in reversed(node.values()))
        elif isinstance(node, list):
            stack.extend((item, inner) for item in reversed(node))
        elif not isinstance(node, str) or not (inner or _MAY_BE_ESCAPED_RE.search(node)):
            continue
        elif (document := json_document(node)) is not None:
            stack.append((document, True))
        else:
            out.append(_PATH_READ_AS_BREAKS_RE.sub(lambda m: m[0].translate(_BREAKS_WRITTEN), node))
    return tuple(out)


# The escapes the pack writes, read back: ``\x``, ``\u`` and ``\U`` by their code
# point and the short forms of ``PACK_ESCAPES``. A text stored before the last
# two were written has ``\x`` with as many hex digits as the code point takes.
_PACK_READS = {escaped: plain for plain, escaped in PACK_ESCAPES.items()}
_HEX_DIGITS = len(f"{sys.maxunicode:x}")
_PACK_ESCAPE_RE = re.compile(
    rf"\\(?:x([0-9a-fA-F]{{2,{_HEX_DIGITS}}})|u([0-9a-fA-F]{{4}})|U([0-9a-fA-F]{{8}})|[ntr\"])"
)
# The printable characters the pack writes as a ``\x`` escape: a token
# delimiter, an id's underscore and a final backslash (and the quote, by any
# spelling).
_ESCAPED_PRINTABLE = frozenset(TOKEN_DELIMITERS) | {"_", "\\", '"'}


def _written_as_escape(code: int) -> bool:
    """Whether the pack writes the character ``code`` as a ``\\x`` escape.

    A printable character only when it is one of ``_ESCAPED_PRINTABLE``. An
    unprintable one only when it is assigned, so the digits after a narrow
    escape (``\\x5f`` then ``0003``) are not read as an unassigned code point.
    """
    if code > sys.maxunicode:
        return False
    ch = chr(code)
    if ch.isprintable():
        return ch in _ESCAPED_PRINTABLE
    return unicodedata.category(ch) != "Cn"


def pack_reads(text: str) -> tuple[str, ...]:
    """``text`` with the escapes the pack writes read back: each distinct reading, or none.

    A model that copied a value out of a pack line in its written-out form
    (``prev\\x5f2024.doc``, ``invoice\\u202efdp.exe``, ``a\\nb``) is citing
    the value the sample wrote. ``\\u`` and ``\\U`` have one width each. A
    ``\\x`` of a stored text may have more digits than two, and the digits after
    an escape may be text: each ``\\x`` run is read at the widest width, from
    six digits down to two, whose character the pack would have written as an
    escape. The reading at two digits throughout is asked too. Linear: each
    escape tries at most six widths.
    """
    if "\\" not in text:
        return ()

    def fixed(match: re.Match[str]) -> str:
        digits = match.group(2) or match.group(3)
        if digits is None:
            return _PACK_READS[match.group()]
        code = int(digits, 16)
        return chr(code) if _written_as_escape(code) else match.group()

    def widest(match: re.Match[str]) -> str:
        digits = match.group(1)
        if digits is None:
            return fixed(match)
        for width in range(len(digits), 1, -1):
            code = int(digits[:width], 16)
            if _written_as_escape(code):
                return chr(code) + digits[width:]
        return match.group()

    def narrow(match: re.Match[str]) -> str:
        digits = match.group(1)
        if digits is None:
            return fixed(match)
        return chr(int(digits[:2], 16)) + digits[2:]

    readings: list[str] = []
    for read in (widest, narrow):
        value = _PACK_ESCAPE_RE.sub(read, text)
        if value != text and value not in readings:
            readings.append(value)
    return tuple(readings)


def plain_readings(value: str) -> tuple[str, ...]:
    """``value`` as written, then each value the escapes it carries spell (JSON's, the pack's)."""
    text = str(value or "")
    read = (text, _json_read(text), *pack_reads(text))
    return tuple(dict.fromkeys(one for one in read if one))


def _wider_escapes(text: str) -> str:
    """``text`` with each character above U+00FF the pack writes out in the ``\\x`` of an older
    stored text, which has as many digits as the code point takes; ``text`` where it has none."""
    if text.isprintable():
        return text
    return "".join(
        f"\\x{ord(ch):x}" if ord(ch) > 0xFF and not ch.isprintable() else ch for ch in text
    )


def written_forms(value: str) -> tuple[str, ...]:
    """Every spelling of ``value`` a run's texts may hold it in, the value first.

    The value as written; as a JSON string carries it, with and without
    non-ASCII characters escaped; as the triage pack quotes it; and, when the
    value itself carries JSON escapes, the value they spell and that value's
    own spellings. Distinct and in that order, so a caller that stops at the
    first hit asks the plain question first.

    Last, the pack's spellings with the wider ``\\x`` of an older stored text
    (:func:`_wider_escapes`). Each is the whole value as that writer wrote it,
    every other character in its place, so it is found only where a text spells
    this value so. No character is written with more than two digits behind
    ``\\x`` any more, so a newer text spells it only as a control character
    with the further digits behind it, which the older writer printed alike.
    """
    text = str(value or "")
    if not text:
        return ()
    bases = plain_readings(text)
    forms: list[str] = []
    for base in bases:
        # A text escaped before it was lower-cased — the run's corpus is — keeps
        # the case of a non-ASCII capital in its escape (``Ú`` is ``\\u00da``,
        # ``ú`` is ``\\u00fa``), while a caller folds the value first. The
        # escape of the capitals is asked too, folded as the corpus folds it.
        # A value mixing capital and small non-ASCII letters is the case this
        # does not cover.
        capitals = (
            _json_body(base.upper(), ascii_only=True).lower()
            if any(ord(ch) > 127 for ch in base)
            else ""
        )
        for form in (
            base,
            _json_body(base, ascii_only=False),
            _json_body(base, ascii_only=True),
            capitals,
            pack_escaped(base),
            pack_escaped(base, delimiters=True),
            pack_escaped(base, ids=True),
            pack_escaped(base, delimiters=True, ids=True),
            sample_written_out(base),
        ):
            if form and form not in forms:
                forms.append(form)
    for base in bases:
        wider = _wider_escapes(base)
        if wider == base:
            continue
        for form in (
            pack_escaped(wider),
            pack_escaped(wider, delimiters=True),
            pack_escaped(wider, ids=True),
            pack_escaped(wider, delimiters=True, ids=True),
            sample_written_out(wider),
        ):
            if form not in forms:
                forms.append(form)
    return tuple(forms)


def code_literal(value: str) -> str:
    """``value`` as a C-family string literal writes it between its quotes.

    Each backslash doubled and each double quote escaped, nothing else: no
    control character, no ``\\x`` escape, no other language's convention.
    """
    return str(value or "").replace("\\", "\\\\").replace('"', '\\"')


def code_literal_forms(value: str) -> tuple[str, ...]:
    """``value`` as a code listing stored as JSON writes it in a string literal, or ``()``.

    Two escape levels: the C literal (:func:`code_literal`), then the JSON
    string that carries the listing, with and without non-ASCII characters
    escaped. Only the forms :func:`written_forms` does not already give; none
    for a value without a backslash or a double quote. A caller asks these only
    of a text it knows is a code listing stored as JSON: in a listing printed as
    plain text the one-level literal is already a JSON spelling, and the
    two-level one would read a literal whose run-time string doubles its
    backslashes as the value.
    """
    text = str(value or "")
    literal = code_literal(text)
    if literal == text:
        return ()
    known = set(written_forms(text))
    forms: list[str] = []
    for form in (_json_body(literal, ascii_only=False), _json_body(literal, ascii_only=True)):
        if form not in known and form not in forms:
            forms.append(form)
    return tuple(forms)
