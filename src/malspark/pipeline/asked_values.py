"""Where a tool's answer records a value its own call asked for, and where it only repeats it.

An answer often names what it was asked: "No strings matching 'X' found." holds ``X`` as
surely as "0x140012a0  X" does, and only the second is a record of it. A JSON answer tells
the two apart by its keys (``validation._without_call_echoes``: a string at the key path the
call gave it at is the call's). A plain text has no keys. It is read line by line, by the
form of the line and never by what its words say: whether a sentence says that a thing was
found or was not is in its words, in the language and the manner of whichever tool wrote it,
and no list of phrases would end.

A line that names the value records it (:data:`RECORDED`) or is not told apart
(:data:`NOT_TOLD_APART`). A reader that publishes the value, or offers the entry as its
source, needs a record.

One that would say that the entry does not hold the value has nothing to read here: a line
that is not told apart may record it. For that reader a plain text that names the value holds
it.

A line records the value it was asked for in one of these forms, and in no other:

* **Alone.** Nothing stands beside the value but quotes, brackets, the mark or the number of
  a list's row: a match printed by itself, a text decoded to what the call gave. Not where
  a line of the answer says that nothing was found and every other one says so too, names the
  value or is a heading that ends in a colon: the value is the question then. Beside any other
  line it is one row of a list, of which another may say "file not found".
* **A row.** Beside it stand only places and names: an address, a number or an offset
  before it, a file's, a section's or a text encoding's name, a name made of an address. A
  ``$name`` counts as a list's mark does. A number behind it, or a zero or a number below it
  before it, with no address on the line may be a count of none or an error's code, and an
  empty pair of brackets or quotes says none: neither is a row.
* **Code.** The answer is a listing of code (``core.undeclared_tools.holds_code``,
  ``holds_source``) and the line is one of its statements or instructions, the value in a
  text it passes, compares or refers to and not in a comment.
* **Found in a file.** The line opens with the file and the line number a search over files
  writes, and what stands behind them is the value alone, a row or a statement of code.

Every other line that names the value is running text about it: a sentence, a heading, a
field that says what was looked for, a table's row, a cell of which may say no. A true
sentence of a tool ("the mutex X was created", to a call that named ``X``) is one too: it is
neither published on nor denied. So is a row with a word beside its address ("0x140012a0 hit0_0
X", "140012a0 ds X"): no form tells such a word from "missing". A heading alone ("Not found:")
over a list tells nothing here of what the list holds. A line that holds the value only inside
a longer word is no line about it and stays as it is.

A JSON answer is read the same way where it is one text in an envelope (one string and
nothing beside it but flags and zeros, or a tool server's text blocks). In any other a string
that names the value beside words is a field of a record ("X --run") and stands, but for one
that is no row of several and says that nothing was found (``agents.listing_notes``' one
reading of such a sentence).
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable, Iterator
from functools import lru_cache
from typing import Any, NamedTuple

from malspark.agents._indicator_denylists import IOC_FILE_EXTENSIONS
from malspark.core.undeclared_tools import holds_code, holds_source

# What stands for the value in a line that is read for what stands beside it.
_HERE = "\0"
# How deep a JSON answer is read: an envelope in an envelope, never a hostile nesting.
_DEPTH = 12

# What a line that names the value its call asked for tells of it.
RECORDED, NOT_TOLD_APART = "recorded", "not told apart"


def without_the_question(
    text: str,
    forms: Iterable[str],
    asked: Collection[str] = (),
    *,
    whole: str | None = None,
    found_nothing: bool = False,
    value_alone: bool = False,
) -> str:
    """``text`` without each line that names one of ``forms`` and does not record it.

    ``forms`` are the spellings of one value the call asked for, compared without regard to
    case, and ``asked`` is all it wrote (:func:`asked_texts`): a row of a longer text it
    asked for records each part of that text. The text itself where no line is left out.
    ``whole`` is the answer ``text`` was taken from, where the call's echo is out of it
    already: what the answer is, one text or a record, is read there. With ``found_nothing``,
    the answer of a tool whose own rows are empty to a call that asked for the value itself:
    every line that names the value repeats the question. With ``value_alone`` such a line
    keeps the rest of its words, in lower case: for a text other values are looked for in too.
    """
    wanted = _spellings(forms)
    low = text.lower()
    # A text that escapes its characters may write the value in none of its spellings.
    if "\\" not in low and not any(form in low for form in wanted):
        return text
    question = _Asked(wanted, _longer(asked, wanted), nothing=found_nothing, alone=value_alone)
    return _read(text, question, whole=whole)


def says_more_than_the_question(text: str, forms: Iterable[str], asked: Collection[str]) -> bool:
    """Whether a plain answer says something of its own beside repeating what it was asked.

    A line that does not only say that nothing was found, and names none of ``forms``,
    records the value, or gives an address the call did not (``asked``, :func:`asked_texts`):
    what a listing says of the thing it was asked about.
    """
    wanted = _spellings(forms)
    told = _readings(text, wanted, _longer(asked, wanted))
    given: set[int] | None = None
    for at, line in enumerate(text.lower().split("\n")):
        if not line.strip() or _says_none(line) or _NO_VALUE_RE.search(line):
            continue
        if told.get(at, RECORDED) == RECORDED:
            return True
        if said := _addresses_in(line):
            given = given or {number for one in asked for number in _addresses_in(one)}
            if said - given:
                return True
    return False


def the_one_text(text: str) -> str | None:
    """The one text a JSON answer is an envelope of; ``None`` for a record and any other text."""
    document = _document(text)
    return None if document is None else _one_text(document)


def is_a_record(text: str) -> bool:
    """Whether a text is a JSON document whose fields can be told apart."""
    return _document(text) is not None


class _Asked(NamedTuple):
    """What a text is read without: the spellings the call asked for (:func:`_spellings`), the
    longer texts it asked for with one in them (:func:`_longer`), whether the answer found
    nothing, and whether the value alone is taken out."""

    forms: tuple[str, ...]
    longer: tuple[str, ...]
    nothing: bool
    alone: bool

    def left_out(self, line: str) -> str:
        """What stays of a line that only repeats the question."""
        return _named(self.forms).sub(" ", line.lower()) if self.alone else ""


def _spellings(forms: Iterable[str]) -> tuple[str, ...]:
    """The forms a value is looked for in, a longer one before one it holds."""
    return tuple(sorted({form.lower() for form in forms if form.strip()}, key=_longest_first))


def _longest_first(form: str) -> tuple[int, str]:
    return -len(form), form


def _longer(asked: Collection[str], wanted: tuple[str, ...]) -> tuple[str, ...]:
    """Those of the ``asked`` texts a line can write whole and that name the value beside more.
    Not a search for this or that (``|``): it is written whole by its own echo alone."""
    return _spellings(
        one
        for one in _with_one_of(asked, wanted)
        if "\n" not in one and "|" not in one and _marked(one, wanted) not in ("", _HERE)
    )


def _with_one_of(texts: Collection[str], wanted: tuple[str, ...]) -> Iterator[str]:
    """Those of ``texts`` that hold a spelling anywhere, one twice where it holds two."""
    for form in wanted:
        yield from [one for one in texts if form in one]


# ---------------------------------------------------------------------------
# A JSON answer
# ---------------------------------------------------------------------------


def _read(text: str, asked: _Asked, depth: int = 0, whole: str | None = None) -> str:
    document = _document(text) if depth < _DEPTH else None
    if document is None:
        return _read_lines(text, asked)
    answer = document if whole is None else _document(whole)
    one_text = asked.nothing or _one_text(answer) is not None
    rest = _read_document(document, asked, depth, one_text)
    # Written as the two texts a value is looked for in are (``_without_call_echoes``).
    return text if rest == document else json.dumps(rest, ensure_ascii=False, indent=1)


def _document(text: str) -> Any:
    """The JSON object or array ``text`` is; ``None`` for any other text and for one that
    writes a key twice, of which a parser would keep the last alone."""
    if text.lstrip()[:1] not in ("{", "["):
        return None

    def _each_key_once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(dict(pairs)) != len(pairs):
            raise ValueError("a key written twice")
        return dict(pairs)

    try:
        read = json.loads(text, object_pairs_hook=_each_key_once)
    except (ValueError, RecursionError):
        return None
    return read if isinstance(read, dict | list) else None


def _one_text(node: Any) -> str | None:
    """The one text of a JSON answer: the one string beside which stand only flags, zeros and
    empty fields, or a tool server's text blocks, joined."""
    while isinstance(node, dict):
        told = [item for item in node.values() if item and not isinstance(item, bool)]
        if len(told) != 1:
            return None
        node = told[0]
    return _text_or_blocks(node)


def _text_or_blocks(node: Any) -> str | None:
    """A string, or a tool server's text blocks joined; ``None`` for anything else."""
    if isinstance(node, list) and node and all(_is_a_text_block(item) for item in node):
        return "\n".join(item["text"] for item in node)
    return node if isinstance(node, str) else None


def _read_document(node: Any, asked: _Asked, depth: int, one_text: bool, rows: int = 0) -> Any:
    """``node`` with each of its strings read: as an answer in plain text (``one_text``), else
    left out where it says that nothing was found. ``rows`` is how many stand in the list it is
    in, ``0`` for none: one of several is a row, whatever it says, and a document in a list is
    no answer of its own."""
    if depth > _DEPTH:
        return node
    if isinstance(node, dict):
        text = one_text or _is_a_text_block(node)
        return {
            key: _read_document(item, asked, depth + 1, text, rows) for key, item in node.items()
        }
    if isinstance(node, list):
        several = max(rows, len(node))
        return [_read_document(item, asked, depth + 1, one_text, several) for item in node]
    if not isinstance(node, str) or not _marked(node.lower(), asked.forms):
        return node
    document = None if one_text else _document(node)
    if one_text or (document is not None and not rows):
        return _read(node, asked, depth + 1)
    if document is not None:
        rest = _read_document(document, asked, depth + 1, False, rows)
        return node if rest == document else json.dumps(rest, ensure_ascii=False)
    return asked.left_out(node) if rows < 2 and _finds_nothing(node) else node


def _is_a_text_block(node: Any) -> bool:
    """Whether a value is a block of text as a tool server's answer writes one."""
    from malspark.pipeline.validation import _a_text_block

    return _a_text_block(node)


def _finds_nothing(text: str) -> bool:
    """Whether a text says that nothing was found, by the platform's one reading of such an
    answer."""
    from malspark.agents.listing_notes import _says_nothing

    return _says_nothing(None, text)


def _says_none(line: str) -> bool:
    """Whether a line says that nothing was found, in words or as a count of none ("hits: 0"). A
    field of any other name may be a setting that is zero."""
    return _finds_nothing(line) or _NONE_COUNTED_RE.search(line) is not None


_NONE = r"(?:0+|\[\s*+\]|\{\s*+\}|\"\"|'')"
_NONE_COUNTED_RE = re.compile(
    r"(?<![^\W_])(?:total|count|found|match(?:es)?|hits?|results?)(?![^\W_])[^:=]{0,200}"
    rf"[:=]\s*+{_NONE}\s*+\Z",
    re.IGNORECASE,
)
# A line that ends in a field's name and no value: a zero, or nothing between its marks.
_NO_VALUE_RE = re.compile(rf"[:=]\s*+{_NONE}?+\s*+\Z")


# ---------------------------------------------------------------------------
# A plain text, line by line
# ---------------------------------------------------------------------------


def _read_lines(text: str, asked: _Asked) -> str:
    lines = text.split("\n")
    left = False
    for at, told in _readings(text, asked.forms, asked.longer).items():
        if asked.nothing or told != RECORDED:
            lines[at], left = asked.left_out(lines[at]), True
    return "\n".join(lines) if left else text


def _readings(text: str, wanted: tuple[str, ...], longer: tuple[str, ...]) -> dict[int, str]:
    """What each line of a plain answer that names the value on its own tells of it, by the
    line's number: :data:`RECORDED` or :data:`NOT_TOLD_APART`."""
    low = text.lower()
    named = {
        at: marked
        for at, line in _lines_with_one_of(low, wanted)
        if (marked := _marked(line, wanted, longer))
    }
    if not named:
        return {}
    code = _code_lines(text)
    told = {
        at: _told_of(marked, _marked(code[at], wanted, longer) if code else None)
        for at, marked in named.items()
    }
    if _ALONE in told.values():
        alone = NOT_TOLD_APART if _says_none_beside(low, named) else RECORDED
        told = {at: alone if one == _ALONE else one for at, one in told.items()}
    return told


def _says_none_beside(low: str, named: dict[int, str]) -> bool:
    """Whether a text says that nothing was found and no line of it says anything else: each one
    beside those that name the value (``named``) says so too, or is a heading."""
    none, other = _lines_told(low)
    beside = named.keys()
    return beside >= other and (not beside >= none or any(map(_says_none, named.values())))


@lru_cache(maxsize=4)
def _code_lines(text: str) -> tuple[str, ...]:
    """The lines of a code listing with its comments out, ``()`` for any other text. Kept for
    the next value."""
    if not (holds_code(text) or holds_source(text)):
        return ()
    return tuple(_without_comments(text.lower()).split("\n"))


@lru_cache(maxsize=4)
def _lines_told(low: str) -> tuple[frozenset[int], frozenset[int]]:
    """The numbers of a text's lines that say that nothing was found, and of those that say
    anything else. A heading is neither: what it says holds of the lines below it, which nothing
    here tells. Kept for the next value."""
    told = {
        at: _says_none(line)
        for at, line in enumerate(low.split("\n"))
        if line.strip() and not line.rstrip().endswith(":")
    }
    return (
        frozenset(at for at, none in told.items() if none),
        frozenset(at for at, none in told.items() if not none),
    )


def _lines_with_one_of(low: str, wanted: tuple[str, ...]) -> Iterator[tuple[int, str]]:
    """The lines of a text that hold a spelling anywhere, each with its number."""
    begins: dict[int, int] = {}
    for form in wanted:
        at = low.find(form)
        while at != -1:
            end = low.find("\n", at)
            end = len(low) if end == -1 else end
            begins[low.rfind("\n", 0, at) + 1] = end
            at = low.find(form, end + 1)
    number = counted = 0
    for begin in sorted(begins):
        number += low.count("\n", counted, begin)
        counted = begin
        yield number, low[begin : begins[begin]]


# A value alone on its line, which other lines of the answer may be about.
_ALONE = "alone"


def _told_of(marked: str, statement: str | None) -> str:
    """What one line tells of the value: one of the two, or :data:`_ALONE`. ``statement`` is
    the line of a code listing with its comments out, ``None`` in any other text."""
    row = _row_of(marked)
    if row:
        return row
    if _is_found_in_a_file(marked) or (statement is not None and _is_code(marked, statement)):
        return RECORDED
    return NOT_TOLD_APART


def _marked(line: str, wanted: tuple[str, ...], longer: tuple[str, ...] = ()) -> str:
    """``line`` with each place that names the value on its own replaced by one mark, and so
    each ``longer`` text the call asked for with the value in it; ``""`` where it names the
    value nowhere, or only inside a longer word."""
    if not any(form in line for form in wanted):
        return ""
    line = line.replace(_HERE, " ")
    if not _named(wanted).search(line):
        return ""
    return _named(longer + wanted).sub(_HERE, line)


@lru_cache(maxsize=256)
def _named(wanted: tuple[str, ...]) -> re.Pattern[str]:
    """The places a line names the value at: no letter, digit or ``_`` touches it, but one an
    escape before it is written with."""
    forms = "|".join(map(re.escape, wanted))
    return re.compile(rf"(?:(?<!\w)|(?<=\\[nrtbf]))(?:{forms})(?!\w)")


# A row's own mark or number before what it lists: "- ", "12:", "[3]", "4)".
_ROW_OPENS_RE = re.compile(r"\s*(?:[-*•·]\s+|[\[(#]?\d{1,9}[\]).:](?![\d.])\s*)?")
# The characters a row is written with beside its names; a line with any other ("?", "!", "…",
# a cross) says something of the value this reading does not know.
_ROW_WRITTEN_RE = re.compile(r"[\w\s\0\"'`“”‘’«»()\[\]{}<>|,;:=@/\\.\-+$#*•·\u2500-\u257f]*")
# What says none beside a value: an empty pair of marks, a mark alone in brackets, an ellipsis.
_SAYS_NONE_RE = re.compile(
    r"\[\s*\]|\{\s*\}|(?<!\0)\(\s*\)|\"\s*\"|'\s*'|``|\[[^\w\s\0\"'`\[\]]{1,3}\]|\.\.+"
)
# What closes a value; behind these a mark that waits for what follows makes the line a heading.
_CLOSERS = " \t\r\"'`”’»)]}>,;|"
_WAITS = (":", "=", "-", ".")
# What a value is written behind that is no word: a drive, a URL's scheme, a literal's prefix.
_ROOT_RE = re.compile(r"\b(?:[a-z][a-z0-9+.-]{1,20}://|[a-z]:(?=[\\/])|(?:l|u8?)(?=[\"']))")
_TOKEN_RE = re.compile(r"[^\s\"'`“”‘’«»()\[\]{}<>|,;:=@]+")
_NUMBER_RE = re.compile(r"[+-]?\d[\d.]*")
_NOT_ABOVE_ZERO_RE = re.compile(r"-.*|\+?(?:0x)?[0.]+")
# The offset in a file a listing of strings leads its row with: hex digits, a letter among them
# and a number, shorter than an address.
_OFFSET_RE = re.compile(r"(?=[a-f]*\d)(?=\d*[a-f])[0-9a-f]{3,5}")
_HEX_RE = re.compile(r"(0x)?([0-9a-f]{1,16})h?")
_IP_RE = re.compile(r"(?!0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?")
_SECTION_RE = re.compile(r"\.[a-z][\w$]{0,15}")
_ENCODING_RE = re.compile(
    r"ascii|ansi|unicode|wide|latin-?1|utf-?(?:8|16|32)[-_]?(?:le|be)?", re.IGNORECASE
)
# The name a rule or a script gives a text of its own.
_VARIABLE_RE = re.compile(r"\$\w+")
_OF_AN_ADDRESS_RE = re.compile(r"(?:[a-z]{1,12}[._]){1,3}(?:0x)?(?=[a-f]*\d)[0-9a-f]{6,16}")
# The least an address in a program is; a hex number of eight digits with the top bit set is a
# system's error code as well ("0x80070002").
_LEAST_ADDRESS = 0x1000
_SYSTEM_ERRORS = range(0x80000000, 0x100000000)
# Digits alone are an address from this many on ("00401000"), a size or a count below it.
_ADDRESS_DIGITS = 8

_WORD, _NAME, _NUMBER, _ADDRESS = "word", "name", "number", "address"


def _row_of(marked: str) -> str:
    """:data:`_ALONE` for a line the value stands alone on, :data:`RECORDED` for one where it
    stands beside places and names alone, ``""`` for any other."""
    if not _ROW_WRITTEN_RE.fullmatch(marked) or _SAYS_NONE_RE.search(marked):
        return ""
    if marked.rstrip(_CLOSERS).endswith(_WAITS):
        return ""
    row = _ROOT_RE.sub(" ", marked[_ROW_OPENS_RE.match(marked).end() :])  # type: ignore[union-attr]
    before: set[str] = set()
    behind: set[str] = set()
    seen = before
    zero = False
    for match in _TOKEN_RE.finditer(row):
        token = match.group(0)
        if _HERE in token:
            seen = behind
            continue
        if not any(map(str.isalnum, token)) or _VARIABLE_RE.fullmatch(token):
            continue
        what = _what_is(token)
        if what == _WORD and seen is before and before <= {_NAME} and _OFFSET_RE.fullmatch(token):
            what = _NUMBER
        if what == _WORD:
            return ""
        zero = zero or (what == _NUMBER and _NOT_ABOVE_ZERO_RE.fullmatch(token) is not None)
        seen.add(what)
    if _ADDRESS in before | behind:
        return RECORDED
    if zero or _NUMBER in behind:
        return ""
    return RECORDED if _NAME in before | behind else _ALONE


def _what_is(token: str) -> str:
    """What one piece of a line is beside a value: a place, a number, a name, or a word."""
    if _IP_RE.fullmatch(token):
        return _ADDRESS
    written = _HEX_RE.fullmatch(token)
    if written is not None:
        digits, value = written.group(2), int(written.group(2), 16)
        if written.group(1) or (
            len(digits) >= 6 and any(map(str.isdigit, digits)) and not digits.isdigit()
        ):
            if value in _SYSTEM_ERRORS or (written.group(1) and 0 < value < _LEAST_ADDRESS):
                return _WORD
            return _ADDRESS if value else _NUMBER
        if digits.isdigit() and len(digits) >= _ADDRESS_DIGITS and value:
            return _ADDRESS
    if _NUMBER_RE.fullmatch(token):
        return _NUMBER
    if (
        _SECTION_RE.fullmatch(token)
        or _ENCODING_RE.fullmatch(token)
        or _OF_AN_ADDRESS_RE.fullmatch(token)
        or token.endswith(_FILE_ENDS)
    ):
        return _NAME
    return _WORD


_FILE_ENDS = tuple(sorted(IOC_FILE_EXTENSIONS))

# A line of code that is a comment alone, of those :func:`_without_comments` does not know.
_COMMENT_RE = re.compile(r"\s*(?:\*|#(?!\w)|;|--|\Z)")
# A text of a statement, and the two comments it may stand beside or in. One never closed is
# read as code: a shell's path may write its opening.
_TEXT_OR_COMMENT_RE = re.compile(
    r"\"(?:\\.|[^\"\\\n])*+\"|'(?:\\.|[^'\\\n])*+'|(?<!:)//[^\n]*+"
    r"|/\*(?:[^*]|\*(?!/))*+(?:\*/|\Z)"
)
# A text a statement passes, compares, returns or sets, the value in it.
_IN_A_LITERAL_RE = re.compile(
    r"(?:^|[(,=<>&|?+\[{)]|\breturn)\s*(?:l|u8?|r|@)?(?:\"[^\"\0]*\0|'[^'\0]*\0)"
)
_STATEMENT_ENDS = (";", "{", "}", ",", "(", ")", "&&", "||")
# An instruction's line, led by its address, with the value in an operand behind a comma or in
# brackets, or in the note a listing writes behind the instruction.
_INSTRUCTION_RE = re.compile(
    r"\s*+[*>|]*+\s*+(?:[\w.]{1,32}:)?(?:0x)?[0-9a-f]{4,16}h?:?\s"
    r"(?P<said>(?:(?:(?!//)[^\0;])*[,\[(]|[^\0]*(?:;|//))"
    r"\s*(?:[\w.*&]{1,64}\s+){0,2}[\w.$]{0,64}(?:\"[^\"\0]*|'[^'\0]*)?\0.*)",
    re.DOTALL,
)
# The place a search over files writes before the line it found: the file, of any kind, and the
# line's number. A zero is no line's: it may be the count of a file that has none.
_FOUND_AT_RE = re.compile(
    r"\s*(?:[a-z]:)?[^\s:\"'\0]{1,260}\.[a-z]\w{0,4}:(?!0+:)\d{1,7}:(?:\d{1,5}:)?"
)
# How a statement opens: a text returned, a name set, or one called, the bracket at its name.
_STATEMENT_RE = re.compile(
    r"\s*(?:return\b|(?:(?:if|while|switch)\s*\([\s!(]*)?(?:[\w:<>,*&\[\]]++\s+){0,4}"
    r"[\w.:<>*&\[\]-]++(?:\s*=(?!=)|\())"
)


def _is_code(marked: str, statement: str) -> bool:
    """Whether a line of a listing states the value in its code."""
    instruction = _INSTRUCTION_RE.match(marked)
    if instruction is not None:
        return not _finds_nothing(_outside_texts(instruction["said"]))
    if _COMMENT_RE.match(statement) or not _IN_A_LITERAL_RE.search(statement):
        return False
    return holds_source(statement) or statement.rstrip().endswith(_STATEMENT_ENDS)


def _is_found_in_a_file(marked: str) -> bool:
    """Whether a line is the value alone, a row, or a statement with the value in a text of it,
    behind the file and the line number a search over files writes."""
    found_at = _FOUND_AT_RE.match(marked)
    if found_at is None:
        return False
    found = marked[found_at.end() :]
    if _row_of(found):
        return True
    said = _without_comments(found)
    return (
        said.rstrip().endswith(";")
        and _STATEMENT_RE.match(said) is not None
        and _IN_A_LITERAL_RE.search(said) is not None
        and not _finds_nothing(_outside_texts(said))
    )


def _outside_texts(said: str) -> str:
    """A line of code without the texts in quotation marks it writes."""
    return " ".join(re.split(r"[\"']", said)[::2])


def _without_comments(code: str) -> str:
    """``code`` with a blank for each character of a comment, its line breaks kept."""

    def _blank(found: re.Match[str]) -> str:
        said = found.group(0)
        if said.startswith("//") or (said.startswith("/*") and said.endswith("*/")):
            return _NO_BREAK_RE.sub(" ", said)
        return said

    return _TEXT_OR_COMMENT_RE.sub(_blank, code)


_NO_BREAK_RE = re.compile(r"[^\n]")


def _addresses_in(text: str) -> set[int]:
    """The addresses a text writes, as numbers."""
    found = (_HEX_RE.fullmatch(token) for token in _TOKEN_RE.findall(text))
    return {int(one[2], 16) for one in found if one is not None and _what_is(one[0]) == _ADDRESS}


# ---------------------------------------------------------------------------
# What a call asked for
# ---------------------------------------------------------------------------

# A mark a regular expression writes with a backslash before it.
_ESCAPED_MARK_RE = re.compile(r"\\([^\w\s])")


def asked_texts(arguments: Any) -> tuple[str, ...]:
    """What a call's arguments write, each in lower case, and as the expression it may be reads:
    "Qwz\\.dll" asks for "qwz.dll". A number says how much is asked for, never what."""
    out: dict[str, None] = {}
    for given in _written(arguments):
        low = given.lower()
        out[low] = None
        if "\\" in low:
            out[_ESCAPED_MARK_RE.sub(r"\1", low)] = None
    return tuple(out)


def asked_for(asked: Collection[str], forms: Iterable[str]) -> bool:
    """Whether a call whose arguments write ``asked`` (:func:`asked_texts`) asked for a value
    spelled ``forms``: an argument names it on its own."""
    wanted = _spellings(forms)
    return any(_marked(given, wanted) for given in _with_one_of(asked, wanted))


def _written(arguments: Any) -> Iterator[str]:
    pending = [arguments]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, dict):
            pending.extend(node.values())
        elif isinstance(node, list | tuple):
            pending.extend(node)
