"""Which row of which ledger entry shows an act, and which entries the judge is offered for one.

The question asked after the verdict (``JudgeAgent.decide_techniques``) wants
one entry and one row of it for every technique the judge keeps or maps.
:func:`row_stands` checks the row it names, by what the entry already declares
and never by a tool's name:

- the entry is one the run's ledger holds, its call answered, and it is no
  lookup of the reference catalogue;
- the row is found in the entry's answer, as the ledger keeps it or as the
  judge was shown it (:func:`folded`: white space, JSON escapes, quotation
  marks, doubled backslashes, line numbers and cut marks aside; the fields of
  a record in any order, a cut one by its pieces; lines of code with the
  judge's own words around them), or is one record of it told in words
  (``extractors.told_rows``);
- the row's kind can show an act: a line of code or of a script, or a record of
  the run: a process, a flow, a query, a file, or what a signature was seen on.

Refused is only what is seen to show no act by itself: a rule match, a
signature's name or count, a string, stored bytes, a cross-reference, a decoded
text, an import. Where the check cannot settle a row's kind or its place, the
row stands and :attr:`RowCheck.note` says so: a miscopied line, an entry stored
shortened or a tool nobody declared is no reason to lose a technique. It reads
the kind of a row, never whether the act in it is the one the technique names:
that is the judge's to say. A row not found where the judge says it is may stand in
another entry it was shown for the technique (:meth:`ActRows.elsewhere`). Found nowhere,
it stands with the note beside signatures as beside any other record, unless it holds a
signature's name and states nothing that signature was seen on; a technique that no analyst
claims, on a row of code or beside signatures found nowhere, is refused by the caller
(``capability_matrix.settle_mapped_techniques``).

:func:`offered_entries` names the code the claiming analyst read on the routine
a technique's claims speak of and did not cite.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from functools import cached_property
from typing import TYPE_CHECKING, Any, NamedTuple

from malspark.core.safe_json import dumps
from malspark.extractors.told_rows import LEAST_TOLD_CHARS, records_in, tells_a_line, tells_a_record
from malspark.schemas.evidence import (
    ENTRY_ID_RE,
    answer_not_shown,
    is_guard_answer,
    read_text,
    repeat_holders,
)
from malspark.schemas.isr_models import (
    ROW_KIND_UNREAD,
    ROW_NOT_FOUND,
    ROW_OF_THE_FILE,
    ROW_SHORTENED,
)
from malspark.schemas.sandbox_document import DNS_NAME_KEYS
from malspark.utils.marked_cut import CUT_MARK

if TYPE_CHECKING:
    from malspark.pipeline.validation import Violation

# The code of the check that a kept or mapped technique names a row that can
# show an act, as the judge's answer keeps it (``TechniqueDecision``).
NO_ROW_CODE = "technique.no_row_shows_it"

# How much of a quoted row is compared: a row is one line or one field, and an
# answer that copies a whole routine is found by its beginning.
ROW_CHARS = 2_000
# The shortest piece, folded, that says where in an answer a row is. A shorter
# one stands in any answer.
LEAST_ROW_CHARS = 6
# The shortest event, folded, a quoted row is read for.
LEAST_EVENT_CHARS = 4
# How many entries one technique is offered.
MAX_OFFERED = 6


class RowCheck(NamedTuple):
    """What the check of one named row found: ``refused`` is ``""`` when the row stands.

    ``found`` is whether the row stands in the entry's answer as quoted.
    ``note`` is what the check could not settle of a row that stands
    (:data:`ROW_NOT_FOUND`, :data:`ROW_SHORTENED`, :data:`ROW_KIND_UNREAD`,
    :data:`ROW_OF_THE_FILE`), for the reader; ``""`` where it settled all.
    """

    refused: str = ""
    found: bool = True
    note: str = ""


def row_not_found(entry_id: str) -> str:
    """Why a row does not stand that the check did not find, which is all it knows of it."""
    return f"the row it copied was not found in {entry_id}"


def refusal_finding(checked: RowCheck) -> Violation:
    """The finding a row that shows no act is recorded as, held to the rule of every finding."""
    from malspark.pipeline.events import safe_finding_value
    from malspark.pipeline.validation import Violation

    return Violation(code=NO_ROW_CODE, message=safe_finding_value(checked.refused, whole=True))


# ---------------------------------------------------------------------------
# A row, found in an answer
# ---------------------------------------------------------------------------

_BACKSLASHES_RE = re.compile(r"\\{2,}")
# A JSON or C escape of a white-space character, and of one character by its code.
_BREAK_ESCAPE_RE = re.compile(r"\\[nrt]", re.IGNORECASE)
_CODE_ESCAPE_RE = re.compile(r"\\(?:u([0-9a-f]{4})|x([0-9a-f]{2}))", re.IGNORECASE)
# The two halves one character outside the basic plane is written in.
_HALF_CHARACTER_RE = re.compile("[\ud800-\udfff]")
_NOT_COMPARED_RE = re.compile(r"[\s\\\"'`\u2018\u2019\u201c\u201d]+")
# The number a listing writes before each of its lines (``12: ``, ``12 | ``).
_LINE_NUMBER_RE = re.compile(r"^[ \t]*\d{1,6}[ \t]*[:|][ \t]", re.MULTILINE)
# Where a text was cut, by the platform's marks and the ones a quotation uses.
_CUT_RE = re.compile(
    rf"\[(?:\.\.\.|\u2026|OUTPUT TRUNCATED)\]|{re.escape(CUT_MARK)}|\u2026|\.\.\.", re.IGNORECASE
)


def folded(text: str) -> str:
    """``text`` as two copies of one row are compared: what a copy changes, left out.

    White space, quotation marks, backslashes, the escapes of a line break or a
    tab, line numbers and cut marks are left out; a character written by its
    code is the character, and one written in two parts is one; case is one.
    Linear in the text.
    """
    said = _LINE_NUMBER_RE.sub("", str(text or ""))
    said = _BACKSLASHES_RE.sub(r"\\", said)
    said = _CODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), said)
    if _HALF_CHARACTER_RE.search(said):
        said = said.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    said = _CUT_RE.sub("", _BREAK_ESCAPE_RE.sub("", said))
    return unicodedata.normalize("NFC", _NOT_COMPARED_RE.sub("", said).lower())


# What a row of code is read by beside its words: a string, an escaped character, a bracket.
_CODE_PART_RE = re.compile(r'"(?:[^"\\\n]|\\.)*+"|\\.|[()]')
# A bracket opened behind a space or at the start of a row, and a call by its name.
_ASIDE_RE = re.compile(r"(?<!\S)\(")
_CALL_RE = re.compile(r"[A-Za-z_$][\w.$]*+\((?!e?s\))")
# A name given a value, with that value: a string, or the text up to a space or the line's end.
_ASSIGNED_RE = re.compile(
    r'(?<![\w\])])[\w\])]++\s*+=(?!=)\s*+(?:[A-Za-z]{0,2}"(?:[^"\\\n]|\\.)*+"?|[^\s;,()"]++)'
)
_GIVEN_TO_RE = re.compile(r"(?<![\w\])])[\w\])]++\s*+=\s*+\Z")
# What a line of code has to hold to say which one it is, beside a call with its arguments: a
# string, an address, a number of three digits or a name put together from words
# ("CreateService"). "return 0;" stands in any routine.
_TELLING_RE = re.compile(
    r'"[^"\s]|0x[0-9a-f]|(?<!\w)\d{3}|(?<![0-9a-z])(?=[a-f]*\d)[0-9a-f]{6}'
    r"|(?-i:[A-Z][a-z]{2,}+[A-Z][a-z]{2})",
    re.IGNORECASE,
)
# A name or a number with a digit in it: a variable, a routine, an address, a constant.
_NUMBERED_NAME_RE = re.compile(r"\b[A-Za-z_]*+\d\w*+")
# Where one line of code ends and the next begins in a row; and what a row opens a line with
# to say where it stands ("load_plugin, the loop: ").
_LINE_END_RE = re.compile(rf";|\n|{_CUT_RE.pattern}", re.IGNORECASE)
_PLACE_RE = re.compile(r"[\w ,.]{1,80}+:\s")


def _bracketed(text: str) -> dict[int, int]:
    """Where each bracket ``text`` opens is closed: behind it, or the end of the text for one
    left open. Brackets in a string are the string's."""
    closed: dict[int, int] = {}
    waiting: list[int] = []
    for part in _CODE_PART_RE.finditer(text):
        if part.group() == "(":
            waiting.append(part.start())
        elif part.group() == ")" and waiting:
            closed[waiting.pop()] = part.end()
    return {**closed, **dict.fromkeys(waiting, len(text))}


def _tells_which(line: str) -> bool:
    """Whether a line of code holds enough to be told from the lines of any other routine."""
    if _TELLING_RE.search(line):
        return True
    closed = _bracketed(line)
    return any(
        folded(line[call.end() : closed[call.end() - 1] - 1])
        for call in _CALL_RE.finditer(line)
        if call.end() - 1 in closed
    )


# A field of a JSON object as a quotation writes it, its text whole or cut.
_FIELD_RE = re.compile(
    r'"([^"\\\n]{1,80})"\s*+:\s*+(?:"((?:[^"\\]|\\.)*+)|(-?\d[\w.+-]*+|(?i:true|false)\b))',
    re.DOTALL,
)


# A string of a JSON text, whole or cut, or one of its marks.
_JSON_PART_RE = re.compile(r'"(?:[^"\\]|\\.)*+"?|[{}\[\],]', re.DOTALL)
# What is left of a field that a copy ends in: its name, or no string of its value.
_FIELD_BEGUN_RE = re.compile(
    r'\s*+(?:"(?:[^"\\]|\\.)*+"?\s*+(?::\s*+[\w.+-]*+)?)?\s*+(?:\u2026|\.{3})?', re.DOTALL
)


def _object_in(text: str) -> Mapping[str, Any]:
    """The JSON object ``text`` is a copy of, with or without its braces, or ``{}``.

    A copy that ends early is closed where it ends, or else after its last
    whole field.
    """
    from malspark.schemas.evidence import parse_structured

    for said in (text, "{" + text.strip(",") + "}"):
        if isinstance(whole := parse_structured(said), Mapping):
            return whole
    said = text if text.startswith("{") else "{" + text
    open_marks: list[str] = []
    fields_end = field = 0
    last = ""
    for part in _JSON_PART_RE.finditer(said):
        last = part.group()
        if last in "{[":
            open_marks.append("}" if last == "{" else "]")
        elif last in "}]" and (not open_marks or open_marks.pop() != last):
            return {}
        if last in "{}[],":
            fields_end, field = part.start() if last == "," else part.end(), part.end()
    closing = "".join(reversed(open_marks))
    in_string = last.startswith('"') and not (len(last) > 1 and last.endswith('"'))
    ends = [said.rstrip("\\") + '"' if in_string else said]
    if _FIELD_BEGUN_RE.fullmatch(said, field):
        ends.append(said[:fields_end])
    for end in ends:
        if isinstance(whole := parse_structured(end + closing), Mapping):
            return whole
    return {}


def _leaves(value: Any) -> Iterator[tuple[tuple[str, ...], str]]:
    """Every text and number ``value`` holds with the lower-cased keys it stands under."""
    waiting: list[tuple[tuple[str, ...], Any]] = [((), value)]
    while waiting:
        keys, node = waiting.pop()
        if isinstance(node, Mapping):
            waiting.extend(((*keys, str(k).lower()), held) for k, held in node.items())
        elif isinstance(node, list | tuple):
            waiting.extend((keys, held) for held in node)
        elif node not in (None, "", True, False):
            yield keys, str(node)


class _Quoted:
    """One quoted row, read once for every comparison it is put to."""

    def __init__(self, row: str):
        given = str(row or "").strip()
        text = given[:ROW_CHARS].strip()
        # The row as it was given, or nothing where a part of it is not read.
        self.text = text if text == given else ""
        self.whole = folded(text)
        # The pieces a cut leaves; one too short to place is not asked for.
        self.pieces = _pieces(text)
        self.is_cut = len(_CUT_RE.split(text)) > 1
        # Its fields, where it is a copy of a JSON object, with or without the
        # braces, whole or cut.
        self.fields: Any = _object_in(text)
        self.said = list(_leaves(self.fields))
        # Whether its fields are read out of a copy whose form is lost: then
        # none says any more which part of the record it stood in.
        self.is_loose = not self.said
        if self.is_loose:
            self.said = [
                ((m[1].lower(),), m[2] or m[3] or "")
                for m in _FIELD_RE.finditer(text)
                if not _is_flag(m[3])
            ]
            self.fields = {keys[0]: held for keys, held in self.said}
            # Its flags by the field each stands in: a record that states another is not
            # the one copied.
            self.flags = [
                (m[1].lower(), _flag(m[3])) for m in _FIELD_RE.finditer(text) if _is_flag(m[3])
            ]
        else:
            self.flags = [
                (key, _flag(held)) for key, held in _fields_of(self.fields) if _is_flag(held)
            ]
        # A copy that ends in a digit may have been cut in a longer number.
        self.last_digit = text[-1:] if text[-1:].isdigit() else ""

    def in_text(self, answer: str, *, pieces: bool = False) -> bool:
        """Whether the folded ``answer`` holds the row whole, or its ``pieces`` in their order."""
        if len(self.whole) < LEAST_ROW_CHARS:
            return False
        if self.whole in answer:
            return True
        if not (pieces and self.is_cut and self.pieces):
            return False
        at = 0
        for piece in self.pieces:
            at = answer.find(piece, at)
            if at < 0:
                return False
            at += len(piece)
        return True

    def _without_remarks(self, answer: str) -> str:
        """The row without its remarks: a bracket behind a space that does not stand in the
        folded code ``answer``, unless the code opens one there itself, a call with other
        arguments."""
        text, closed = self.text, _bracketed(self.text)
        said, at = "", 0
        for opened in _ASIDE_RE.finditer(text):
            start = opened.start()
            end = closed.get(start, start)
            if start < at or folded(text[start:end]) in answer:
                continue
            before = folded(_LINE_END_RE.split(text[at:start])[-1])
            if before and f"{before}(" in answer:
                continue
            said, at = f"{said}{text[at:start]} ", end
        return said + text[at:]

    def lines_in_code(self, answer: str) -> list[str]:
        """The lines of code the row is, without its remarks and the place each is said to stand
        in, where every one of them stands in the folded code ``answer``; else none."""
        said = self._without_remarks(answer)
        lines = [line for line in _LINE_END_RE.split(said) if len(folded(line)) >= LEAST_ROW_CHARS]
        held = [
            line if folded(line) in answer else _behind_its_place(line, answer) for line in lines
        ]
        return held if all(held) else []

    def in_code(self, answer: str) -> bool:
        """Whether the row is lines of the folded code ``answer`` with words of its own around them.

        The row stands where every line of it does (:meth:`lines_in_code`) and one of them says
        which it is (:func:`_tells_which`), or else where it makes a call with its arguments, and
        every call, every value given to a name and every name or number with a digit beside them
        stands: what the words say proves nothing.
        """
        if any(map(_tells_which, self.lines_in_code(answer))):
            return True
        said = self._without_remarks(answer)
        calls: list[str] = []
        named: list[str] = []
        beside, at, closed = "", 0, _bracketed(said)
        for call in _CALL_RE.finditer(said):
            if call.start() < at or call.end() - 1 not in closed:
                continue
            before = said[at : call.start()]
            given_to = _GIVEN_TO_RE.search(before)
            start = at + given_to.start() if given_to else call.start()
            beside, at = f"{beside}{said[at:start]} ; ", closed[call.end() - 1]
            if folded(said[call.end() : at - 1]):
                calls.append(folded(said[start:at]))
            else:
                named.append(folded(said[start : call.end()]))
        beside += said[at:]
        named += [folded(given.rstrip(".:")) for given in _ASSIGNED_RE.findall(beside)]
        numbered = {name.lower() for name in _NUMBERED_NAME_RE.findall(beside)}
        named += [name for name in numbered if not ENTRY_ID_RE.fullmatch(name)]
        return bool(calls) and all(one in answer for one in [*calls, *named])

    def in_a_line(self, text: str) -> bool:
        """Whether one line of ``text`` holds every piece of a row cut in places."""
        return self.is_cut and any(
            self.in_text(folded(line), pieces=True) for line in text.splitlines()
        )

    @cached_property
    def _asked(self) -> list[str]:
        """What one record has to hold, longest first: each field's text, or each piece."""
        texts = [
            piece
            for _keys, held in self.said
            for piece in (_pieces(held) if _CUT_RE.search(held) else [folded(held)])
        ]
        return sorted({t for t in texts or self.pieces if t}, key=len, reverse=True)

    def in_a_record(self, data: Any) -> bool:
        """Whether one of the records ``data`` holds has every text the row gives.

        A copy may give the fields in another order, leave some out or cut a
        long one: a short text stands as it is, a longer one also inside its
        field. A record that gives a flag of the row's another value is not the
        one copied (:meth:`_contradicted`). Linear in ``data``.
        """
        asked = self._asked
        if not asked or len(asked[0]) < LEAST_ROW_CHARS:
            return False
        return any(
            all(
                t in held or (len(t) >= LEAST_ROW_CHARS and any(t in text for text in held))
                for t in asked
            )
            and not (self.flags and self._contradicted(fields))
            for held, fields in _records(data)
        )

    def _contradicted(self, fields: Sequence[tuple[str, Any]]) -> bool:
        """Whether a record's ``fields`` hold a flag's field and never with its value."""
        stated: dict[str, list[Any]] = {}
        for key, held in fields:
            stated.setdefault(key, []).append(held)
        return any(
            key in stated
            and not any(
                _flag(held) == flag
                or (
                    flag == self.last_digit
                    and len(text := str(held)) > 1
                    and text.isdigit()
                    and text.startswith(flag)
                )
                for held in stated[key]
            )
            for key, flag in self.flags
        )

    def states(self, events: Iterable[str]) -> bool:
        """Whether the row holds one of the ``events`` of its entry, or a part of one.

        A copied record is compared by its own fields: what names its actor or
        grades it is no event, though another row's event reads the same.
        """
        own = [held for keys, held in self.said if _may_state(keys)]
        whole = {folded(held) for held in own} - {""}
        parts = [p for held in own for p in _pieces(held)] if self.said else self.pieces
        for event in dict.fromkeys(events):
            text = folded(event)
            if text in whole:
                return True
            if not self.said and (
                (len(text) >= LEAST_EVENT_CHARS and text in self.whole)
                or (len(self.whole) >= LEAST_ROW_CHARS and self.whole in text)
            ):
                return True
            if any(part in text for part in parts):
                return True
        return False

    def gives(self, values: Iterable[str]) -> bool:
        """Whether one field of the row is one of the ``values``, whatever it is named."""
        given = {folded(held) for _keys, held in self.said} - {""}
        return any(folded(value) in given for value in values)

    def calls(self, name: str) -> bool:
        """Whether the row holds the folded ``name``, or the beginning of it where the row is cut
        or ends: a piece that is no more, or enough of it to say which name is meant."""
        begun = name[:LEAST_TOLD_CHARS]
        return name in self.whole or any(
            name.startswith(piece)
            or ((at := piece.rfind(begun)) >= 0 and name.startswith(piece[at:]))
            for piece in self.pieces
        )

    @property
    def is_label(self) -> bool:
        """Whether every field the row gives is a name, a grade or an actor: no act among them."""
        return bool(self.said) and all(
            _is_label(keys) or _is_head(keys) for keys, _held in self.said
        )

    @property
    def may_state_more(self) -> bool:
        """Whether a copy whose form is lost gives a field that may be its event's."""
        return self.is_loose and any(
            keys[0] not in _LABEL_FIELDS and not _is_head(keys) for keys, _held in self.said
        )

    def is_among(self, labels: Sequence[str], others: Sequence[str]) -> bool:
        """Whether what the row gives is only in the ``labels`` of an answer, both folded."""
        given = [folded(held) for _keys, held in self.said] or [self.whole]
        return all(any(t in label for label in labels) for t in given) and not any(
            t in other for t in given for other in others
        )


def _behind_its_place(line: str, answer: str) -> str:
    """What a line of a row holds behind the words that place it, where that stands in
    ``answer``, or ``""``."""
    place = _PLACE_RE.match(line.lstrip())
    rest = line.lstrip()[place.end() :] if place else ""
    said = folded(rest)
    return rest if len(said) >= LEAST_ROW_CHARS and said in answer else ""


def _flag(held: Any) -> str:
    """A yes, a no, a nought or a one as two copies of a record are compared, else ``""``."""
    said = str(held).strip().lower()
    if said in ("true", "false"):
        return "1" if said == "true" else "0"
    try:
        value = float(said)
    except ValueError:
        return ""
    return str(int(value)) if value in (0, 1) else ""


def _is_flag(held: Any) -> bool:
    """Whether the bare value of a field is a yes, a no, a nought or a one, which is not
    looked for among a record's texts (:func:`_leaves`, :func:`_records`)."""
    return bool(_flag(held))


def _fields_of(value: Any) -> Iterator[tuple[str, Any]]:
    """Each value ``value`` holds that is no text, with the lower-cased key it stands under."""
    waiting: list[tuple[str, Any]] = [("", value)]
    while waiting:
        key, node = waiting.pop()
        if isinstance(node, Mapping):
            waiting.extend((str(k).lower(), held) for k, held in node.items())
        elif isinstance(node, list | tuple):
            waiting.extend((key, held) for held in node)
        elif not isinstance(node, str):
            yield key, node


def _pieces(text: str) -> list[str]:
    """``text`` folded, in the pieces its cut marks leave, those long enough to place."""
    return [p for part in _CUT_RE.split(text) if len(p := folded(part)) >= LEAST_ROW_CHARS]


def _records(data: Any) -> Iterator[tuple[set[str], list[tuple[str, Any]]]]:
    """The texts, folded, of each record ``data`` lists, the records it holds itself aside,
    and its fields: each value with the lower-cased key it stands under."""
    waiting = [data]
    while waiting:
        node = waiting.pop()
        if isinstance(node, list | tuple):
            waiting.extend(node)
            continue
        if not isinstance(node, Mapping):
            if node not in (None, "", True, False):
                yield {folded(str(node))}, []
            continue
        if node and all(isinstance(held, Mapping) for held in node.values()):
            # Records listed under their ids.
            waiting.extend(node.values())
            continue
        own: set[str] = set()
        fields: list[tuple[str, Any]] = []
        inner = [(str(key).lower(), held) for key, held in node.items()]
        while inner:
            key, held = inner.pop()
            if isinstance(held, Mapping):
                inner.extend((str(k).lower(), one) for k, one in held.items())
            elif isinstance(held, list | tuple):
                if any(isinstance(row, Mapping) for row in held):
                    waiting.append(held)
                else:
                    inner.extend((key, one) for one in held)
            else:
                fields.append((key, held))
                if held not in (None, "", True, False):
                    own.add(folded(str(held)))
        yield own, fields


# ---------------------------------------------------------------------------
# What an entry's rows can show
# ---------------------------------------------------------------------------

# The declared kinds whose answer records what the run did, row by row: each
# row found there is a process, a flow, a query, a file, a key, a service or a
# call the run recorded, which is its event.
_RECORD_KINDS = frozenset(
    {
        "sandbox_processes",
        "sandbox_network",
        "sandbox_dropped_files",
        "sandbox_registry",
        "sandbox_api_calls",
        "sandbox_mutexes",
        "sandbox_services",
        "pcap",
        "packet_overview",
        "dns",
        "http",
    }
)

# The declared kinds whose rows are records of the run only where they hold an
# event: a signature's indicator, the fields a rule matched on an event.
_SIGNATURE_KINDS = frozenset(
    {"sandbox_signatures", "sandbox_items", "sandbox_report_section", "event_rules"}
)

# The fields a row names its actor in, and the ones it states an event in, as
# any sandbox's process, event or indicator rows spell them.
_COMMAND_FIELDS = frozenset({"command_line", "commandline", "cmd_line", "cmdline", "cmd"})
_ACTOR_FIELDS = frozenset(
    {"process", "process_name", "process_id", "processid", "processname", "procid", "pid"}
    | {"ppid", "tid", "image", "guest_pid"}
)
_EVENT_FIELDS = frozenset(
    {"event", "description", "values", "api", "api_call", "call", "arguments", "args"}
    | {"operation", "action", "ioc", "path", "file", "key", "url"}
    | (set(DNS_NAME_KEYS) - {"name"})
)
# The fields that name, grade, sort, count or date a row: none states what was done.
_LABEL_FIELDS = frozenset(
    {"signature", "severity", "score", "confidence", "weight", "category", "categories"}
    | {"family", "families", "tags", "ttp_tags", "ttp", "ttps", "technique", "techniques"}
    | {"technique_ids", "attck", "mitre", "mbc", "reference", "references", "label", "labels"}
    | {"author", "date", "id", "time", "times", "timestamp", "first_seen", "last_seen"}
    | {"task", "tasks", "type", "kind", "source", "alert", "count", "markcount", "offset"}
    | {"left_out", "total", "matched", "section", "namespace", "rule_id"}
    | {"sample_process_tree", "platform_lineage", "acted_by", "marked", "not_listed"}
    | {"indicators_stated", "indicators_read", "indicators_left_out"}
)
# The fields that name the process an act was done to, under ``target``.
_TARGET_FIELDS = frozenset({"image", "name", "process", "process_name"})
# The fields a signature or a rule states itself in, beside those.
_HEAD_FIELDS = frozenset({"name", "rule", "title"})
# The lists a signature keeps what it was seen on in.
_INDICATOR_LISTS = frozenset({"indicators", "marks", "iocs", "events", "calls", "signs"})
# A key under which signatures or rule matches stand, and one under which names
# out of the file do.
_RULES_KEY_RE = re.compile(r"signature|rule|capabilit|yara|sigma")
_NAMES_KEY_RE = re.compile(r"(?:import|export|string|xref)s?(?:_\w+)?")
# A row that is a flow, a query or a request by its own fields: one field of
# each set stands in it. An address alone is a string somebody found.
_TRAFFIC_FIELDS: tuple[tuple[frozenset[str], frozenset[str]], ...] = (
    (
        frozenset({"src", "src_ip", "source", "source_ip", "saddr", "local_address"}),
        frozenset({"dst", "dst_ip", "dest_ip", "destination", "destination_ip", "daddr"})
        | {"remote_address"},
    ),
    (
        frozenset({*DNS_NAME_KEYS, "qname", "rrname"}),
        frozenset({"answers", "answer", "qtype", "rrtype", "rcode", "response"}),
    ),
    (
        frozenset({"method", "http_method"}),
        frozenset({"uri", "url", "path", "host"}),
    ),
)
# A line of an undeclared tool's text that records a process: its id, labelled.
_PID_LINE_RE = re.compile(r"\bpid\b\W{0,4}\d+", re.IGNORECASE)
# What such a line has to hold beside it: a path, a command or a call. A slash
# between two words is no path, and a plural in brackets no call.
_EVENT_WORD_RE = re.compile(
    r"(?<![\w)])/\w|\\\w|\.(?:exe|dll|bat|ps1|sh)\b|\w\((?!e?s\))", re.IGNORECASE
)
# A line of it that records a flow: one address, an arrow, another address.
_FLOW_LINE_RE = re.compile(
    r"\b\d{1,3}(?:\.\d{1,3}){3}[:.]?\d{0,5}\s{0,4}(?:-?>|\u2192)\s{0,4}\d{1,3}(?:\.\d{1,3}){3}\b"
)
# A value that is only bytes, a number or an address.
_NUMBER_RE = re.compile(r"(?:0x)?[0-9a-f\s.]*", re.IGNORECASE)

# What an entry that shows no act by itself is called, by its declared kind.
_NAMED: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"capability_rules", "signature_rules"}), "a rule match"),
    (
        frozenset(
            {"strings", "listing_strings", "string_search", "file_iocs", "text_iocs"}
            | {"embedded_strings"}
        ),
        "a list of the file's strings",
    ),
    (
        frozenset({"decoded_strings", "emulated_strings", "transform", "directed_text"}),
        "decoded text",
    ),
    (frozenset({"import_listing", "api_hash_resolution"}), "a list of imported names"),
    (frozenset({"callers", "callees"}), "a list of cross-references"),
)
_NO_EVENT = "a list with no event in it"
_LABELS = "a list of names and labels"
# The kinds that read the sample's own layout: what one says is no row of code
# or of the run, and may be the act all the same (a payload packed in it).
_LAYOUT_KINDS = frozenset(
    {"identification", "format_info", "document_info", "document_indicators"}
    | {"archive_listing", "embedded_chunks", "extracted_files", "resource_listing"}
    | {"carve", "unpack"}
)
# The kinds the platform knows whose rows tell of the file and not of an act:
# its layout, its routines by name, what a scan found where in it.
_FILE_KINDS = _LAYOUT_KINDS | {
    "program_info",
    "listing",
    "function_matches",
    "crypto_constants",
    "iocs_with_context",
    "behaviour_scan",
}


def _is_label(keys: Sequence[str]) -> bool:
    """Whether what stands under ``keys`` names an actor, or grades or dates a row."""
    return any(k in _LABEL_FIELDS or k in _ACTOR_FIELDS for k in keys)


def _is_head(keys: Sequence[str]) -> bool:
    """Whether ``keys`` are where a signature or a rule writes its own name."""
    return bool(keys) and keys[-1] in _HEAD_FIELDS and set(keys[:-1]) <= {"fields"}


def _may_state(keys: Sequence[str]) -> bool:
    """Whether what a copied record holds under ``keys`` may be its event."""
    if "target" in keys[:-1]:
        return keys[-1] in _TARGET_FIELDS
    return not (_is_label(keys) or _is_head(keys))


def _targets(value: Any) -> Iterator[str]:
    """What ``value`` calls the process an act was done to: its image or name, or its own text."""
    for node in value if isinstance(value, list | tuple) else [value]:
        if isinstance(node, Mapping):
            yield from (
                text
                for key, held in node.items()
                if str(key).lower() in _TARGET_FIELDS
                for text in _texts(held)
            )
        else:
            yield from _texts(node)


def _texts(value: Any) -> Iterator[str]:
    """Every text and number ``value`` holds, at any depth. Never recursive."""
    waiting = [value]
    while waiting:
        node = waiting.pop()
        if isinstance(node, Mapping):
            waiting.extend(node.values())
        elif isinstance(node, list | tuple):
            waiting.extend(node)
        elif node not in (None, "", True, False):
            yield str(node)


def _mappings(
    value: Any, *, but_under: Collection[str] = frozenset()
) -> Iterator[Mapping[str, Any]]:
    """Every record ``value`` holds, at any depth, those under the keys ``but_under`` aside."""
    waiting = [value]
    while waiting:
        node = waiting.pop()
        if isinstance(node, Mapping):
            yield node
            waiting.extend(h for key, h in node.items() if str(key).lower() not in but_under)
        elif isinstance(node, list | tuple):
            waiting.extend(node)


def _ends_of(named: Mapping[str, Any]) -> set[str]:
    """The fields a flow, a query or a request says where it went in, none for another row."""
    for one, other in _TRAFFIC_FIELDS:
        if not one.isdisjoint(named) and not other.isdisjoint(named):
            return set(other & named.keys())
    return set()


def _event_of(row: Mapping[str, Any]) -> list[str]:
    """The event a row states: a command line, a flow, or an act beside its process."""
    named = {str(key).lower(): held for key, held in row.items() if held not in (None, "", [], {})}
    if ends := _ends_of(named):
        return [t for key in sorted(ends) for t in _texts(named[key])]
    commands = [t for key in _COMMAND_FIELDS for t in _texts(named.get(key))]
    if commands:
        return commands
    if _ACTOR_FIELDS.isdisjoint(named):
        return []
    return [t for key in _EVENT_FIELDS for t in _texts(named.get(key))]


def _tells_an_act(description: str) -> bool:
    """Whether a signature's own description names what it saw: a process, a path, a command."""
    return bool(_EVENT_WORD_RE.search(description) or _PID_LINE_RE.search(description))


def _signature_events(data: Any, *, heads: bool = True) -> list[str]:
    """What the signatures in ``data`` were seen on, in the words of their rows.

    A signature's indicator states an event by any field that is no name, no
    grade and no actor, whichever sandbox wrote it, a process beside it or not.
    What a signature says of itself (its name, its rule's description) is none,
    unless that description names a process, a path or a command.

    ``heads`` is whether a name, a rule or a title is a signature's. In an
    answer nobody declared it may be an import's or a section's, so there it
    opens no event, and a list of indicators is a signature's only beside one.
    """
    events: list[str] = []
    waiting: list[tuple[Any, bool]] = [(data, False)]
    while waiting:
        node, seen = waiting.pop()
        if isinstance(node, list | tuple):
            waiting.extend((held, seen) for held in node)
            continue
        if not isinstance(node, Mapping):
            if seen and node not in (None, "", True, False):
                events.append(str(node))
            continue
        named = {str(key).lower(): held for key, held in node.items()}
        seen = seen or bool(named.get("signature"))
        titled = not _HEAD_FIELDS.isdisjoint(named)
        head = heads and titled and not seen
        acts = not _ACTOR_FIELDS.isdisjoint(named)
        for key, held in named.items():
            if key == "target":
                # The process an act was done to.
                if heads or seen:
                    events.extend(_targets(held))
            elif key in _LABEL_FIELDS or key in _ACTOR_FIELDS:
                continue
            elif seen:
                if key != "name" or not acts:
                    waiting.append((held, True))
            elif isinstance(held, list | tuple | Mapping):
                listed = key in _INDICATOR_LISTS and (heads or titled)
                waiting.append((held, head or listed))
            elif head and key not in _HEAD_FIELDS and isinstance(held, str):
                if key != "description" or _tells_an_act(held):
                    events.append(held)
    return events


def _signatures_called(data: Any) -> Iterator[tuple[set[str], Mapping[str, Any]]]:
    """Each signature, rule or row of one in ``data`` with what it is called, folded; the name
    of a process or of what an act was done on is none."""
    for node in _mappings(data, but_under=_ACTOR_FIELDS | _EVENT_FIELDS | {"target"}):
        named = {str(key).lower(): held for key, held in node.items()}
        heads = _HEAD_FIELDS if _ACTOR_FIELDS.isdisjoint(named) else frozenset()
        names = {folded(t) for key in ("signature", *heads) for t in _texts(named.get(key))}
        if names := {name for name in names if len(name) >= LEAST_ROW_CHARS}:
            yield names, node
    # A listed event that stands beside its signature's name, not under it.
    for row in _indicators(data):
        names = {folded(t) for t in _texts(row.get("signature"))}
        if names := {name for name in names if len(name) >= LEAST_ROW_CHARS}:
            yield names, row


def _indicators(data: Any) -> Iterator[Mapping[str, Any]]:
    """The rows in ``data`` that say what a signature was seen on: each names its signature or
    stands in a signature's list of them, and then is given that signature's id and name."""
    waiting: list[tuple[Any, bool, dict[str, Any]]] = [(data, False, {})]
    while waiting:
        node, listed, signature = waiting.pop()
        if isinstance(node, list | tuple):
            waiting.extend((held, listed, signature) for held in node)
        elif isinstance(node, Mapping):
            named = {str(key).lower(): held for key, held in node.items()}
            if listed or named.get("signature"):
                yield {**signature, **node}
                continue
            fields = named.get("fields")
            heads = [named, fields if isinstance(fields, Mapping) else {}]
            names = [one.get(key) for one in heads for key in ("id", *_HEAD_FIELDS)]
            if any(names):
                signature = {"signature": [name for name in names if isinstance(name, str)]}
            waiting.extend(
                (held, key in _INDICATOR_LISTS, signature) for key, held in named.items()
            )


def _seen_on(indicator: Mapping[str, Any]) -> list[str]:
    """The event of one such row, without the process it was done to."""
    own = {key: held for key, held in indicator.items() if str(key).lower() != "target"}
    return _signature_events({"signature": "-", **own})


def _labels_and_rest(data: Any) -> tuple[list[str], list[str]]:
    """The texts of an undeclared answer that only name something, folded, and the others.

    A rule's or a signature's own fields, an import, an export and a listed
    string are names, by the keys they stand under.
    """
    labels: list[str] = []
    rest: list[str] = []
    waiting: list[tuple[Any, bool, bool]] = [(data, False, False)]
    while waiting:
        node, rules, names = waiting.pop()
        if isinstance(node, list | tuple):
            waiting.extend((held, rules, names) for held in node)
            continue
        if not isinstance(node, Mapping):
            if node not in (None, "", True, False):
                (labels if names else rest).append(folded(str(node)))
            continue
        named = {str(key).lower(): held for key, held in node.items()}
        rules = rules or "rule" in named or "signature" in named
        for key, held in named.items():
            label = rules and (
                key in _HEAD_FIELDS
                or key in _LABEL_FIELDS
                or (key == "description" and isinstance(held, str) and not _tells_an_act(held))
            )
            waiting.append(
                (
                    held,
                    rules or bool(_RULES_KEY_RE.search(key)),
                    names or label or bool(_NAMES_KEY_RE.fullmatch(key)),
                )
            )
    return labels, rest


class _Shown(NamedTuple):
    """What an entry's rows can show.

    ``any_row``: every row of it does (code, a list of flows). Else a row does
    that stands in ``records`` or states one of ``events``. A row found in it
    that is none of these is refused, unless the check cannot settle what the
    entry is (``unsettled``): then only one of its ``labels`` is, a text none of
    the ``others`` holds. ``lenient``: a row not found as quoted is let
    stand whoever names the technique, else only where an analyst claims it.
    ``note``: what a row of an entry that is not settled is told as.
    ``signatures``: its rows are a sandbox's signatures or a rule's matches.
    ``matched``: its ``events`` are the values a rule matched in the fields of an
    event, so a field that gives one states it, one that names a process too.
    ``calls``: the calls of the code a function index states with the texts each is handed,
    told as the analysts are told them: such a row is a line of the code.
    ``named`` is what the entry is, for the reader.
    """

    any_row: bool = False
    events: tuple[str, ...] = ()
    records: tuple[Any, ...] = ()
    lenient: bool = False
    unsettled: bool = False
    labels: tuple[str, ...] = ()
    others: tuple[str, ...] = ()
    note: str = ROW_KIND_UNREAD
    signatures: bool = False
    matched: bool = False
    calls: tuple[str, ...] = ()
    code: bool = False
    named: str = _NO_EVENT

    @property
    def can(self) -> bool:
        return self.any_row or self.unsettled or bool(self.events) or bool(self.records)


_CODE_SHOWN = _Shown(any_row=True, lenient=True, code=True)
_UNSETTLED = _Shown(unsettled=True, lenient=True)


def _data(entry: Any, text: str) -> Any:
    held = getattr(entry, "structured", None)
    if held is not None:
        return held
    from malspark.schemas.evidence import parse_structured

    return parse_structured(text)


def _items_shown(data: Any) -> _Shown:
    """What the item reader's items show, each by its own kind.

    An item of a signature shows an act by an event alone, whatever stands
    beside it in the answer; an item of any other kind is a record of the run.
    """
    items = data.get("items") if isinstance(data, Mapping) else None
    rows = [r for r in items if isinstance(r, Mapping)] if isinstance(items, list) else []
    section = str(data.get("section") or "") if isinstance(data, Mapping) else ""
    signatures: list[Any] = []
    records: list[Any] = []
    for row in rows:
        kind = str(row.get("kind") or section).lower()
        (signatures if "signature" in kind else records).append(row)
    if records and not signatures:
        return _Shown(any_row=True, lenient=True)
    return _Shown(
        events=tuple(_signature_events(signatures)), records=tuple(records), signatures=True
    )


def _undeclared_shown(entry: Any, text: str, data: Any) -> _Shown:
    """What the rows of an answer show whose kind nobody declared, or the check does not know."""
    from malspark.core.undeclared_tools import code_strings, holds_code, holds_source

    if data is None:
        if holds_code(text) or holds_source(text):
            return _CODE_SHOWN
        lines = tuple(
            line
            for line in text.splitlines()
            if (_PID_LINE_RE.search(line) and _EVENT_WORD_RE.search(line))
            or _FLOW_LINE_RE.search(line)
        )
        return _UNSETTLED._replace(events=lines)
    events = [t for m in _mappings(data) for t in _event_of(m)]
    events += _signature_events(data, heads=False)
    # A decompiler nobody declared, whatever its name.
    if not events and (
        code_strings(data) or any("\n" in t and holds_source(t) for t in _texts(data))
    ):
        return _CODE_SHOWN
    labels, rest = _labels_and_rest(data)
    if not events and all(_NUMBER_RE.fullmatch(t) for t in rest):
        return _Shown(named=_LABELS if labels else "a list of bytes and numbers")
    return _UNSETTLED._replace(
        events=tuple(events),
        labels=tuple(dict.fromkeys(labels)),
        others=tuple(dict.fromkeys(rest)),
    )


def shown_by(entry: Any, text: str) -> _Shown:
    """What the rows of ``entry`` can show, by its declared kind, or by its answer for none.

    ``text`` is the entry's answer as read. Refused is what is seen to show no
    act; where the check cannot settle what an entry is, a row of it stands and
    says so. Linear in the text.
    """
    from malspark.agents.listing_notes import lists_told
    from malspark.analysis.program_map import INDEX_KIND, answer_map
    from malspark.core.builtin_declarations import UNREAD_KINDS
    from malspark.core.declared_reading import facts_of
    from malspark.core.undeclared_tools import (
        SOURCE_TEXT_KINDS,
        entry_is_strings_source,
        entry_lists_any_code,
        prose_error,
        reads_xrefs,
    )

    if not text.strip() or answer_not_shown(entry):
        return _Shown(named="an answer the run does not hold")
    if prose_error(text) is not None:
        return _Shown(named="a call that answered with a failure")
    facts = facts_of(entry)
    kind = str(getattr(facts, "kind", "") or "")
    if entry_lists_any_code(entry) or kind in SOURCE_TEXT_KINDS:
        return _CODE_SHOWN
    if reads_xrefs(facts, getattr(entry, "tool", "")):
        return _Shown(named="a list of cross-references")
    for kinds, words in _NAMED:
        if kind in kinds:
            return _Shown(named=words)
    if entry_is_strings_source(entry):
        return _Shown(named="a list of the file's strings")
    if kind in UNREAD_KINDS and kind not in _LAYOUT_KINDS:
        return _Shown(named=f"an answer that {UNREAD_KINDS[kind]}")
    data = _data(entry, text)
    if kind in _RECORD_KINDS or (kind and getattr(facts, "observes", False)):
        held = not isinstance(data, Mapping) or any(_rows_held(data))
        return _Shown(any_row=held, lenient=True)
    if kind in _SIGNATURE_KINDS and data is None:
        # Stored cut: what its rows are is read off the quoted row itself.
        return _UNSETTLED._replace(signatures=True)
    if kind == "event_rules":
        fields = [m.get("matched_fields") for m in _mappings(data)]
        events = tuple(t for f in fields for t in _texts(f))
        return _Shown(events=events, signatures=True, matched=True, named="a rule match")
    if kind == "sandbox_signatures":
        return _Shown(events=tuple(_signature_events(data)), signatures=True)
    if kind == "sandbox_items":
        return _items_shown(data)
    if kind == "sandbox_report_section":
        section = data.get("section") if isinstance(data, Mapping) else ""
        if "signature" in str(section or "").lower():
            return _Shown(events=tuple(_signature_events(data)), signatures=True)
    shown = _undeclared_shown(entry, text, data)
    if kind == INDEX_KIND:
        return shown._replace(calls=tuple(lists_told(answer_map(_id_of(entry), data))))
    return shown._replace(note=ROW_OF_THE_FILE) if kind in _FILE_KINDS else shown


def _rows_held(data: Any) -> Iterator[bool]:
    """Whether each list or text of a record's answer holds anything."""
    for value in data.values() if isinstance(data, Mapping) else [data]:
        if isinstance(value, list | Mapping | str):
            yield bool(value)


def _only_named(whole: str, answer: str) -> bool:
    """Whether the folded ``answer`` holds ``whole`` only as a signature's or a rule's name."""
    stands = answer.count(whole)
    named = sum(answer.count(f"{key}:{whole}") for key in ("signature", *sorted(_HEAD_FIELDS)))
    return 0 < stands <= named


class ActRows:
    """The rows of one run's ledger, each entry's answer read once.

    ``texts`` is the answer of an entry as the judge was shown it, by its
    lower-cased id: read where the ledger keeps none, and beside what it keeps
    for a page the judge was shown and the ledger does not hold. A repeat is
    read as the entry that holds its answer. Dies with the step that made it.
    """

    def __init__(self, ledger: Iterable[Any] | None, texts: Mapping[str, str] | None = None):
        self._entries: dict[str, Any] = {}
        for entry in ledger or ():
            self._entries.setdefault(_id_of(entry), entry)
        self._holders = repeat_holders(self._entries.values())
        self._texts = {str(k).lower(): str(v or "") for k, v in (texts or {}).items()}
        self._shown: dict[str, _Shown] = {}
        self._answers: dict[str, tuple[str, str]] = {}
        self._parts: dict[str, str] = {}

    @cached_property
    def _lookups(self) -> set[str]:
        """The entries that only looked the technique catalogue up."""
        from malspark.analysis.evidence_roots import reading_branch
        from malspark.extractors.capability_matrix import _catalogue_lookups

        entries = list(self._entries.values())
        return _catalogue_lookups(entries) | {
            _id_of(e) for e in entries if reading_branch(e) == "reference"
        }

    def _read(self, entry_id: str) -> tuple[Any, str]:
        """The entry holding ``entry_id``'s answer and that answer, or ``(None, "")``."""
        holder = self._holders.get(entry_id, entry_id)
        entry = self._entries.get(holder)
        if entry is None:
            return None, ""
        text = read_text(entry) or self._texts.get(holder, "")
        data = getattr(entry, "structured", None)
        if not text and data is not None:
            text = dumps(data, default=str, ensure_ascii=False)
        return entry, text

    def _beside(self, entry_id: str) -> str:
        """What the judge was shown of the entry beside the answer the ledger keeps, or ``""``."""
        entry, text = self._read(entry_id)
        shown = self._texts.get(self._holders.get(entry_id, entry_id), "")
        if entry is None or shown == text:
            return ""
        # The stored answer stands before its later pages, in lower case.
        return shown[len(text) :] if shown.startswith(text.lower()) else shown

    def _is_cut(self, entry_id: str) -> bool:
        """Whether the ledger holds only a part of the entry's answer."""
        entry, _text = self._read(entry_id)
        return bool(getattr(entry, "truncated", False) or getattr(entry, "chars_dropped", 0))

    def _of(self, entry_id: str) -> _Shown:
        if entry_id not in self._shown:
            entry, text = self._read(entry_id)
            shown = shown_by(entry, text)
            if shown.signatures and (self._is_cut(entry_id) or self._beside(entry_id)):
                # What is not held may state an event: the quoted row says.
                shown = shown._replace(unsettled=True)
            self._shown[entry_id] = shown
        return self._shown[entry_id]

    def _refused(self, entry_id: str) -> str:
        """Why no row of ``entry_id`` can stand, or ``""``."""
        if entry_id not in self._entries:
            return f"{entry_id} is not in this run's ledger"
        entry, _text = self._read(entry_id)
        if entry is None or is_guard_answer(self._entries[entry_id]):
            return f"{entry_id} holds no answer"
        if not getattr(entry, "ok", True):
            return f"the call {entry_id} failed"
        if entry_id in self._lookups:
            return f"{entry_id} is a lookup of the catalogue"
        shown = self._of(entry_id)
        return "" if shown.can else f"{entry_id} is {shown.named}"

    def can_show(self, entry_id: str) -> bool:
        """Whether ``entry_id`` holds a row that can show an act."""
        return not self._refused(str(entry_id or "").strip().lower())

    def is_code(self, entry_id: str) -> bool:
        """Whether the rows of ``entry_id`` are lines of code."""
        return self.can_show(entry_id) and self._of(str(entry_id).strip().lower()).code

    def _answer(self, entry_id: str) -> tuple[str, str]:
        """The entry's answer as the ledger keeps it and what was shown beside it, folded."""
        if entry_id not in self._answers:
            self._answers[entry_id] = (
                folded(self._read(entry_id)[1]),
                folded(self._beside(entry_id)),
            )
        return self._answers[entry_id]

    def _finds(self, entry_id: str, row: _Quoted) -> bool:
        """Whether the row stands in the entry as the ledger keeps it or as it was shown."""
        code = self._of(entry_id).code
        for answer in self._answer(entry_id):
            if row.in_text(answer, pieces=code) or (code and row.in_code(answer)):
                return True
        entry, text = self._read(entry_id)
        data = _data(entry, text)
        if row.in_a_record(data) or row.in_a_line(self._beside(entry_id)):
            return True
        return data is None and row.in_a_line(text)

    def _is_a_record(self, entry_id: str, row: _Quoted) -> bool:
        """Whether the row stands in one of the entry's records of the run."""
        records = self._of(entry_id).records
        if not records:
            return False
        if entry_id not in self._parts:
            said = dumps(list(records), default=str, ensure_ascii=False)
            self._parts[entry_id] = folded(said)
        return row.in_text(self._parts[entry_id]) or row.in_a_record(records)

    def _tells(self, entry_id: str, row: _Quoted) -> bool:
        """Whether the row is one of the entry's records of what a process did, told in words."""
        shown = self._of(entry_id)
        if shown.code or row.said:
            return False
        data = _data(*self._read(entry_id))
        records: list[tuple[Mapping[str, Any], list[str]]] = []
        if shown.signatures:
            if shown.events and not shown.matched:
                records += [(one, _seen_on(one)) for one in _indicators(data)]
            data = list(shown.records)
        if shown.any_row or shown.events or shown.records:
            acts = (
                one for one in records_in(data) if not _ends_of({str(k).lower(): 0 for k in one})
            )
            records += [(one, _event_of(one)) for one in acts]
        return tells_a_record(row.text, records)

    def _names_only(self, entry_id: str, row: _Quoted) -> bool:
        """Whether the found row is seen to be a name, a grade or a label alone."""
        shown = self._of(entry_id)
        if shown.signatures:
            return row.is_label or any(
                _only_named(row.whole, answer) for answer in self._answer(entry_id)
            )
        return row.is_among(shown.labels, shown.others)

    def _tells_a_name(self, entry_id: str, row: _Quoted) -> bool:
        """Whether a row not found is labels alone, or a signature's name with other words around
        it: it states nothing that signature was seen on. One too short to say anything ("n/a")
        is no more."""
        if len(row.whole) < LEAST_ROW_CHARS:
            return True
        if row.said:
            return row.is_label
        called = False
        for names, node in _signatures_called(_data(*self._read(entry_id))):
            if not any(map(row.calls, names)):
                continue
            called = True
            is_row = any(str(key).lower() == "signature" for key in node)
            seen = _seen_on(node) if is_row else _signature_events(node)
            if row.states(event for event in seen if folded(event) not in names):
                return False
        return called

    def refuses_a_map(self, entry_id: str, checked: RowCheck) -> bool:
        """Whether a technique no analyst claims falls with the ``checked`` row of ``entry_id``:
        refused, or not found beside what signatures or rules were seen on."""
        return bool(checked.refused) or (
            checked.note == ROW_NOT_FOUND and not self._of(str(entry_id).strip().lower()).lenient
        )

    def check(self, entry_id: str, row: str) -> RowCheck:
        """Whether the row named of ``entry_id`` stands, and what could not be settled of it."""
        entry_id = str(entry_id or "").strip().lower()
        if not entry_id:
            return RowCheck("it named no entry", False)
        if not ENTRY_ID_RE.fullmatch(entry_id):
            return RowCheck("the entry it named is no ledger entry", False)
        refused = self._refused(entry_id)
        if refused:
            return RowCheck(refused, False)
        if not str(row or "").strip():
            return RowCheck(f"it copied no row of {entry_id}", False)
        shown = self._of(entry_id)
        quoted = _Quoted(row)
        if tells_a_line(quoted.text, shown.calls):
            return RowCheck()
        no_event = f"the row it quoted of {entry_id} states no event of the run"
        if not self._finds(entry_id, quoted):
            if self._tells(entry_id, quoted):
                return RowCheck()
            if self._is_cut(entry_id) and not (shown.signatures and quoted.is_label):
                return RowCheck("", False, ROW_SHORTENED)
            if not shown.lenient and self._tells_a_name(entry_id, quoted):
                return RowCheck(row_not_found(entry_id), False)
            return RowCheck("", False, ROW_NOT_FOUND)
        if (
            shown.any_row
            or quoted.states(shown.events)
            or (shown.matched and quoted.gives(shown.events))
            or self._is_a_record(entry_id, quoted)
            or (shown.signatures and shown.unsettled and _signature_events(quoted.fields))
        ):
            return RowCheck()
        if quoted.may_state_more:
            return RowCheck(note=ROW_KIND_UNREAD)
        if not shown.unsettled or self._names_only(entry_id, quoted):
            return RowCheck(no_event)
        return RowCheck(note=shown.note)

    def holds_every_line(self, entry_id: str, row: str) -> bool:
        """Whether every line of code of ``row`` stands in ``entry_id``, though none of them may
        say which one it is ("return 0;")."""
        quoted = _Quoted(row)
        return any(quoted.lines_in_code(answer) for answer in self._answer(entry_id))

    def elsewhere(self, entry_id: str, row: str, others: Iterable[str], read: ReadCode) -> str:
        """The entry a row not found in ``entry_id`` stands in, or ``""``.

        Looked for in the ``others`` and in the code listing a routine that entry lists, where
        nothing of the row is left to settle. A line of code that says nothing by itself is
        looked for in no other code, and lines that stand in several entries with no routine in
        common say of none that it is the one meant.
        """
        entry_id = str(entry_id or "").strip().lower()
        first = [str(other or "").strip().lower() for other in others]
        found: dict[str, str] = {}
        for other in dict.fromkeys([*first, *read.beside(entry_id)]):
            holder = self._holders.get(other, other)
            if other == entry_id or holder in found:
                continue
            if self.is_code(other) and not _tells_which(str(row)[:ROW_CHARS]):
                continue
            checked = self.check(other, row)
            if checked.found and not checked.refused and not checked.note:
                found[holder] = other
        if len(found) > 1 and all(self._of(other).code for other in found.values()):
            if not frozenset.intersection(*(read.routines(holder) for holder in found)):
                return ""
        return next(iter(found.values()), "")


def _id_of(entry: Any) -> str:
    return str(getattr(entry, "id", "") or "").strip().lower()


def row_stands(entry: Any, row: str) -> str:
    """``""`` when ``row`` of ``entry`` stands, or why it does not (:class:`ActRows`)."""
    return ActRows([entry]).check(_id_of(entry), row).refused


# ---------------------------------------------------------------------------
# The entries a technique's question offers
# ---------------------------------------------------------------------------


class OfferedEntry(NamedTuple):
    """One entry the question offers beside a technique's cited ones."""

    entry_id: str
    tool: str
    # The routine it lists or refers to, as the entry or its call names it.
    routine: str
    # Whether it lists that routine itself; else its code refers to it.
    same: bool
    agent: str


# A call or a jump to an address in a disassembly.
_BRANCH_RE = re.compile(r"\b(?:call|bl|jmp|b)[ \t]+(?:0x)?([0-9a-f]{4,16})\b", re.IGNORECASE)
_WORD_RE = re.compile(r"[A-Za-z_][\w.$@?]*")
# The lowest address read as a routine's: a smaller number is a size or a flag.
_LEAST_ADDRESS = 0x1000


class _Code(NamedTuple):
    """One code entry: the routines it lists, and what its text refers to."""

    entry_id: str
    tool: str
    agent: str
    routines: dict[int, str]
    names: tuple[str, ...]
    addresses: frozenset[int]
    words: frozenset[str]


class _Wanted(NamedTuple):
    addresses: set[int]
    words: set[str]


class ReadCode:
    """The code one run's analysts read, for the entries a technique is offered.

    Each entry's routines and what its text refers to are read once, so every
    question after the first costs its own claims and the entries' sets.
    """

    def __init__(self, ledger: Sequence[Any] | None):
        self._ledger = list(ledger or ())
        self._by_id = {_id_of(e): e for e in self._ledger}

    @cached_property
    def _bases(self) -> tuple[int, ...]:
        from malspark.pipeline.validation import image_bases_in

        return image_bases_in(self._ledger)

    @cached_property
    def _auto_name(self) -> re.Pattern[str]:
        from malspark.core.undeclared_tools import declared_auto_name_pattern

        return declared_auto_name_pattern()

    @cached_property
    def _code(self) -> list[_Code]:
        from malspark.core.undeclared_tools import entry_lists_any_code, prose_error
        from malspark.pipeline.validation import _entry_functions

        found: list[_Code] = []
        for entry in self._ledger:
            text = str(getattr(entry, "output", "") or "")
            if (
                not getattr(entry, "ok", True)
                or getattr(entry, "repeated_of", None)
                or not text.strip()
                or not entry_lists_any_code(entry)
                or answer_not_shown(entry)
                or prose_error(text) is not None
            ):
                continue
            routines: dict[int, str] = {}
            names: list[str] = []
            for address, named in _entry_functions(entry):
                names.extend(named)
                if address is not None:
                    routines.setdefault(address, named[0] if named else hex(address))
            found.append(
                _Code(
                    _id_of(entry),
                    str(getattr(entry, "tool", "") or ""),
                    str(getattr(entry, "agent", "") or ""),
                    routines,
                    tuple(dict.fromkeys(names)),
                    frozenset(self._routines_in(text)),
                    frozenset(_WORD_RE.findall(text)),
                )
            )
        return found

    def _routines_in(self, text: str) -> set[int]:
        """The routines a code listing or a cross-reference list refers to by address."""
        return {
            int(match.group(1), 16)
            for pattern in (self._auto_name, _BRANCH_RE)
            for match in pattern.finditer(text)
        }

    def routines(self, entry_id: str) -> frozenset[int | str]:
        """The routines ``entry_id`` lists, each by its address and by its names."""
        code = next((c for c in self._code if c.entry_id == entry_id), None)
        return frozenset({*code.routines, *code.names}) if code is not None else frozenset()

    def beside(self, entry_id: str) -> list[str]:
        """The other entries that list a routine ``entry_id`` lists, in the ledger's order."""
        holder = self._holder(entry_id)
        listed = self.routines(_id_of(holder) if holder is not None else entry_id)
        return [
            code.entry_id
            for code in self._code
            if code.entry_id != entry_id
            and (not listed.isdisjoint(code.routines) or not listed.isdisjoint(code.names))
        ]

    @cached_property
    def _own_names(self) -> frozenset[str]:
        """The names the listed routines have of their own: no decompiler's name, no short word."""
        return frozenset(
            name
            for code in self._code
            for name in code.names
            if len(name) >= 4 and not self._auto_name.fullmatch(name)
        )

    def _wanted(
        self, texts: Iterable[str], cited: Iterable[str], rules_naming: str = ""
    ) -> _Wanted:
        """The routines the ``texts`` and the ``cited`` entries name, by address and by name."""
        from malspark.core.undeclared_tools import (
            entry_address_arguments,
            entry_facts,
            entry_lists_any_code,
            reads_xrefs,
        )
        from malspark.pipeline.validation import _addresses_written

        addresses: set[int] = set()
        words: set[str] = set()
        for text in texts:
            addresses.update(_addresses_written(text))
            words.update(_WORD_RE.findall(text))
        by_code = {code.entry_id: code for code in self._code}
        for entry_id in cited:
            entry = self._by_id.get(entry_id)
            if entry is None:
                continue
            if entry_id in by_code:
                addresses.update(by_code[entry_id].routines)
                words.update(by_code[entry_id].names)
                continue
            output = str(getattr(entry, "output", "") or "")
            xrefs = reads_xrefs(entry_facts(entry), getattr(entry, "tool", ""))
            if xrefs or entry_lists_any_code(entry):
                args = getattr(entry, "args", None) or {}
                for name in entry_address_arguments(entry):
                    addresses.update(_addresses_written(str(args.get(name) or "")))
            if xrefs:
                addresses.update(self._routines_in(output))
                words.update(_WORD_RE.findall(output))
            elif rules_naming:
                addresses.update(_match_places(entry, rules_naming))
        around = {
            a + step
            for a in addresses
            for step in (0, *self._bases, *(-b for b in self._bases))
            if a + step >= _LEAST_ADDRESS
        }
        return _Wanted(around, words & self._own_names)

    def offered(
        self,
        texts: Iterable[str],
        cited: Collection[str],
        *,
        agents: Collection[str] | None,
        rules_naming: str = "",
    ) -> list[OfferedEntry]:
        """The code read on the routines ``texts`` and ``cited`` name, and not cited.

        Of the ``agents`` that claim the technique, or of any where that is
        ``None``. An entry listing such a routine comes before one whose code
        refers to it, each in the ledger's order, :data:`MAX_OFFERED` at most.
        ``rules_naming`` is the technique whose rule matches in a cited rule
        entry name their routines.
        """
        held = {str(i).strip().lower() for i in cited}
        held |= {_id_of(e) for e in map(self._holder, held) if e is not None}
        wanted = self._wanted(texts, sorted(held), rules_naming)
        if not wanted.addresses and not wanted.words:
            return []
        same: list[OfferedEntry] = []
        refers: list[OfferedEntry] = []
        for code in self._code:
            if code.entry_id in held or (agents is not None and code.agent not in agents):
                continue
            listed = next((n for a, n in code.routines.items() if a in wanted.addresses), "")
            listed = listed or next((n for n in code.names if n in wanted.words), "")
            if listed:
                same.append(OfferedEntry(code.entry_id, code.tool, listed, True, code.agent))
                continue
            named = sorted(code.words & wanted.words)
            address = min(code.addresses & wanted.addresses, default=None)
            if named or address is not None:
                refers.append(
                    OfferedEntry(
                        code.entry_id,
                        code.tool,
                        named[0] if named else hex(address or 0),
                        False,
                        code.agent,
                    )
                )
        return [*same, *refers][:MAX_OFFERED]

    def _holder(self, entry_id: str) -> Any:
        entry = self._by_id.get(entry_id)
        first = str(getattr(entry, "repeated_of", "") or "").strip().lower()
        return self._by_id.get(first) if first else None


def _match_places(entry: Any, technique_id: str) -> set[int]:
    """The routines, or else the places, of a rule answer's matches that name ``technique_id``."""
    from malspark.pipeline.validation import _addresses_written

    found: set[int] = set()
    for row in _mappings(getattr(entry, "structured", None)):
        own = " ".join(t for k, v in row.items() if k != "routines" for t in _flat(v))
        if technique_id not in own.upper():
            continue
        routines = row.get("routines")
        places = (
            [r.get("routine") for r in routines if isinstance(r, Mapping)]
            if isinstance(routines, list)
            else row.get("addresses") or []
        )
        for place in places if isinstance(places, list) else []:
            found.update(_addresses_written(str(place or "")))
    return found


def _flat(value: Any) -> list[str]:
    """The texts a field holds itself: one, or a list of them."""
    if isinstance(value, str):
        return [value]
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []
