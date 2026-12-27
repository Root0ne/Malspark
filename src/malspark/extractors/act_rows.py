"""Which row of which ledger entry shows an act, and which entries the judge is offered for one.

The question asked after the verdict (``JudgeAgent.decide_techniques``) wants
one entry and one row of it for every technique the judge keeps or maps.
:func:`row_stands` checks the row it names, by what the entry already declares
and never by a tool's name:

- the entry is one the run's ledger holds, its call answered, and it is no
  lookup of the reference catalogue;
- the row is found in the entry's answer (:func:`folded`: white space, JSON
  escapes, quotation marks, doubled backslashes, line numbers and cut marks
  aside);
- the row's kind can show an act: a line of code, or a record of the run in
  which a process, a flow or a query stands beside an event. A rule match, a
  signature's name or count, a string, stored bytes, a cross-reference, a
  decoded text and an import show none by themselves.

A row not found as quoted is not refused where the entry is code or a process
list: a miscopied line is no reason to lose the technique, and the check says
the row was not found. It reads the kind of a row, never whether the act in it
is the one the technique names: that is the judge's to say.

:func:`offered_entries` names the code the claiming analyst read on the routine
a technique's claims speak of and did not cite.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from functools import cached_property
from typing import Any, NamedTuple

from malspark.core.safe_json import dumps
from malspark.schemas.evidence import (
    ENTRY_ID_RE,
    answer_not_shown,
    is_guard_answer,
    read_text,
    repeat_holders,
)
from malspark.utils.marked_cut import CUT_MARK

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

    ``found`` is whether the row stands in the entry's answer as quoted; a row
    that stands and was not found is one of a code listing or a process list.
    """

    refused: str = ""
    found: bool = True


# ---------------------------------------------------------------------------
# A row, found in an answer
# ---------------------------------------------------------------------------

_BACKSLASHES_RE = re.compile(r"\\{2,}")
# A JSON or C escape of a white-space character, and of one character by its code.
_BREAK_ESCAPE_RE = re.compile(r"\\[nrt]", re.IGNORECASE)
_CODE_ESCAPE_RE = re.compile(r"\\(?:u([0-9a-f]{4})|x([0-9a-f]{2}))", re.IGNORECASE)
_NOT_COMPARED_RE = re.compile(r"[\s\\\"'`\u2018\u2019\u201c\u201d]+")
# The number a listing writes before each of its lines (``12: ``, ``12 | ``).
_LINE_NUMBER_RE = re.compile(r"^[ \t]*\d{1,6}[ \t]*[:|][ \t]", re.MULTILINE)
# Where a text was cut, by the platform's marks and the ones a quotation uses.
_CUT_RE = re.compile(rf"(?:{re.escape(CUT_MARK)}|\.\.\.|\[OUTPUT TRUNCATED\])", re.IGNORECASE)


def folded(text: str) -> str:
    """``text`` as two copies of one row are compared: what a copy changes, left out.

    White space, quotation marks, backslashes, the escapes of a line break or a
    tab, line numbers and cut marks are left out; a character written by its
    code is the character; case is one. Linear in the text.
    """
    said = _LINE_NUMBER_RE.sub("", str(text or ""))
    said = _BACKSLASHES_RE.sub(r"\\", said)
    said = _CODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), said)
    said = _CUT_RE.sub("", _BREAK_ESCAPE_RE.sub("", said))
    return _NOT_COMPARED_RE.sub("", said).lower()


def _quoted_in(row: str, answer: str) -> bool:
    """Whether the ``answer`` (folded) holds the quoted ``row``, whole or cut in places.

    A quotation that leaves a middle out is found by its pieces, in their order.
    """
    cut = str(row or "")[:ROW_CHARS]
    whole = folded(cut)
    if len(whole) < LEAST_ROW_CHARS:
        return False
    if whole in answer:
        return True
    pieces = [p for p in (folded(part) for part in _CUT_RE.split(cut)) if p]
    if len(pieces) < 2 or max(map(len, pieces)) < LEAST_ROW_CHARS:
        return False
    at = 0
    for piece in pieces:
        at = answer.find(piece, at)
        if at < 0:
            return False
        at += len(piece)
    return True


def _record_in(row: str, data: Any) -> bool:
    """Whether ``row``, copied as a JSON object, is one of the records ``data`` holds.

    A copy may give the fields in another order or leave some out: every text
    it does give stands in that one record. Linear in ``data``.
    """
    from malspark.schemas.evidence import parse_structured

    text = str(row or "")[:ROW_CHARS].strip()
    copied = parse_structured(text) if text.startswith("{") else None
    said = {folded(t) for t in _texts(copied)} if isinstance(copied, Mapping) else set()
    if max(map(len, said), default=0) < LEAST_ROW_CHARS:
        return False
    return any(said <= held for held in _records(data))


# ---------------------------------------------------------------------------
# What an entry's rows can show
# ---------------------------------------------------------------------------

# The declared kinds whose answer records what the run did, row by row: each
# row found there is a flow, a query, a file, a key, a service or a call the
# run recorded, which is its event.
_RECORD_KINDS = frozenset(
    {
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
# event: a process with its command line, a signature's indicator, the fields a
# rule matched on an event of the run.
_EVENT_KINDS = frozenset(
    {
        "sandbox_processes",
        "sandbox_signatures",
        "sandbox_items",
        "sandbox_report_section",
        "event_rules",
    }
)
# The sections of the item reader whose items are events only by such a row.
_ITEMS_BY_EVENT = frozenset({"processes", "signatures"})

# The fields a row names its actor in, and the ones it states an event in, as
# any sandbox's process, event or indicator rows spell them.
_COMMAND_FIELDS = frozenset({"command_line", "commandline", "cmd_line", "cmdline", "cmd"})
_ACTOR_FIELDS = frozenset(
    {"process", "process_name", "process_id", "processid", "processname", "procid", "pid"}
    | {"image", "guest_pid"}
)
_EVENT_FIELDS = frozenset(
    {"event", "description", "values", "api", "api_call", "call", "arguments", "args"}
    | {"operation", "action", "ioc", "path", "file", "key", "url", "query", "request"}
)
# A row that is a flow, a query or a request by its own fields: one field of
# each set stands in it. An address alone is a string somebody found.
_TRAFFIC_FIELDS: tuple[tuple[frozenset[str], frozenset[str]], ...] = (
    (
        frozenset({"src", "src_ip", "source", "source_ip", "saddr", "local_address"}),
        frozenset({"dst", "dst_ip", "dest_ip", "destination", "destination_ip", "daddr"})
        | {"remote_address"},
    ),
    (
        frozenset({"query", "qname", "rrname", "request"}),
        frozenset({"answers", "answer", "qtype", "rrtype", "rcode", "response"}),
    ),
    (
        frozenset({"method", "http_method"}),
        frozenset({"uri", "url", "path", "host"}),
    ),
)
# A line of an undeclared tool's text that records a process: its id, labelled.
_PID_LINE_RE = re.compile(r"\bpid\b\W{0,4}\d+", re.IGNORECASE)
# What such a line has to hold beside it: a path, a command or a call.
_EVENT_WORD_RE = re.compile(r"[\\/]\w|\.(?:exe|dll|bat|ps1|sh)\b|\w\(", re.IGNORECASE)
# A line of it that records a flow: one address, an arrow, another address.
_FLOW_LINE_RE = re.compile(
    r"\b\d{1,3}(?:\.\d{1,3}){3}[:.]?\d{0,5}\s{0,4}(?:->|>|\u2192)\s{0,4}\d{1,3}(?:\.\d{1,3}){3}\b"
)

# What an entry that shows no act by itself is called, by its declared kind.
_NAMED: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"capability_rules", "signature_rules"}), "a rule match"),
    (
        frozenset({"strings", "listing_strings", "string_search", "file_iocs", "text_iocs"}),
        "a list of the file's strings",
    ),
    (
        frozenset({"decoded_strings", "emulated_strings", "transform", "directed_text"}),
        "decoded text",
    ),
    (frozenset({"import_listing", "api_hash_resolution"}), "a list of imported names"),
)
_NO_ACT = "no code and no record of the run"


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


def _mappings(value: Any) -> Iterator[Mapping[str, Any]]:
    waiting = [value]
    while waiting:
        node = waiting.pop()
        if isinstance(node, Mapping):
            yield node
            waiting.extend(node.values())
        elif isinstance(node, list | tuple):
            waiting.extend(node)


def _records(data: Any) -> Iterator[set[str]]:
    """The texts, folded, of each record ``data`` lists: a mapping that holds no list of them."""
    for node in _mappings(data):
        if not any(
            isinstance(held, list | tuple) and any(isinstance(row, Mapping) for row in held)
            for held in node.values()
        ):
            yield {folded(t) for t in _texts(node)}


def _event_of(row: Mapping[str, Any]) -> list[str]:
    """The event a row states: a command line, a flow, or an act beside its process."""
    named = {str(key).lower(): held for key, held in row.items() if held not in (None, "", [], {})}
    for one, other in _TRAFFIC_FIELDS:
        if not one.isdisjoint(named) and not other.isdisjoint(named):
            return [t for key in sorted(other & named.keys()) for t in _texts(named[key])]
    commands = [t for key in _COMMAND_FIELDS for t in _texts(named.get(key))]
    if commands:
        return commands
    if _ACTOR_FIELDS.isdisjoint(named):
        return []
    return [t for key in _EVENT_FIELDS for t in _texts(named.get(key))]


class _Shown(NamedTuple):
    """What an entry's rows can show.

    ``any_row``: every row of it does (code, a list of flows). Else ``events``
    are the texts its events are stated in. ``lenient``: a row not found as
    quoted is let stand. ``named`` is what the entry is, for the reader.
    """

    any_row: bool = False
    events: tuple[str, ...] = ()
    lenient: bool = False
    named: str = _NO_ACT

    @property
    def can(self) -> bool:
        return self.any_row or bool(self.events)


def _data(entry: Any, text: str) -> Any:
    held = getattr(entry, "structured", None)
    if held is not None:
        return held
    from malspark.schemas.evidence import parse_structured

    return parse_structured(text)


def _item_events(data: Any) -> tuple[bool, list[str]]:
    """What the item reader's items show: whether each is a record itself, and the events held."""
    items = data.get("items") if isinstance(data, Mapping) else None
    rows = [r for r in items if isinstance(r, Mapping)] if isinstance(items, list) else []
    section = str(data.get("section") or "") if isinstance(data, Mapping) else ""
    kinds = {str(r.get("kind") or section).lower() for r in rows}
    events = [t for r in rows for m in _mappings(r) for t in _event_of(m)]
    return bool(rows) and not (kinds & _ITEMS_BY_EVENT), events


def shown_by(entry: Any, text: str) -> _Shown:
    """What the rows of ``entry`` can show, by its declared kind, or by its answer for none.

    ``text`` is the entry's answer as read. Linear in it.
    """
    from malspark.core.declared_reading import facts_of
    from malspark.core.undeclared_tools import (
        code_strings,
        declares_a_kind,
        entry_is_strings_source,
        entry_lists_any_code,
        holds_code,
        prose_error,
        reads_xrefs,
    )

    if not text.strip() or answer_not_shown(entry):
        return _Shown(named="an answer the run does not hold")
    if prose_error(text) is not None:
        return _Shown(named="a call that answered with a failure")
    facts = facts_of(entry)
    kind = str(getattr(facts, "kind", "") or "")
    if entry_lists_any_code(entry):
        return _Shown(any_row=True, lenient=True)
    if reads_xrefs(facts, getattr(entry, "tool", "")):
        return _Shown(named="a list of cross-references")
    for kinds, words in _NAMED:
        if kind in kinds:
            return _Shown(named=words)
    if entry_is_strings_source(entry):
        return _Shown(named="a list of the file's strings")
    data = _data(entry, text)
    if kind in _RECORD_KINDS or (kind and getattr(facts, "observes", False)):
        return _Shown(any_row=not isinstance(data, Mapping) or any(_rows_held(data)))
    if kind == "event_rules":
        fields = [m.get("matched_fields") for m in _mappings(data)]
        return _Shown(events=tuple(t for f in fields for t in _texts(f)), named="a rule match")
    if kind == "sandbox_items":
        records, events = _item_events(data)
        return _Shown(any_row=records, events=tuple(events), named="a list with no event in it")
    if kind in _EVENT_KINDS or not declares_a_kind(facts):
        events = [t for m in _mappings(data) for t in _event_of(m)]
        if not events and not declares_a_kind(facts):
            # A decompiler nobody declared, whatever its name.
            if code_strings(data) if data is not None else holds_code(text):
                return _Shown(any_row=True, lenient=True)
            events = [
                line
                for line in text.splitlines()
                if (_PID_LINE_RE.search(line) and _EVENT_WORD_RE.search(line))
                or _FLOW_LINE_RE.search(line)
            ]
        return _Shown(
            events=tuple(events),
            lenient=kind == "sandbox_processes",
            named="a list with no event in it" if kind in _EVENT_KINDS else _NO_ACT,
        )
    return _Shown()


def _rows_held(data: Mapping[str, Any]) -> Iterator[bool]:
    """Whether each list or text of a record's answer holds anything."""
    for value in data.values():
        if isinstance(value, list | Mapping | str):
            yield bool(value)


class ActRows:
    """The rows of one run's ledger, each entry's answer read once.

    ``texts`` is the answer of an entry as the judge was shown it, by its
    lower-cased id, read where the ledger keeps none; a repeat is read as the
    entry that holds its answer. Dies with the step that made it.
    """

    def __init__(self, ledger: Iterable[Any] | None, texts: Mapping[str, str] | None = None):
        self._entries: dict[str, Any] = {}
        for entry in ledger or ():
            self._entries.setdefault(_id_of(entry), entry)
        self._holders = repeat_holders(self._entries.values())
        self._texts = {str(k).lower(): str(v or "") for k, v in (texts or {}).items()}
        self._shown: dict[str, _Shown] = {}
        self._answers: dict[str, str] = {}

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

    def _of(self, entry_id: str) -> _Shown:
        if entry_id not in self._shown:
            entry, text = self._read(entry_id)
            self._shown[entry_id] = shown_by(entry, text)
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

    def check(self, entry_id: str, row: str) -> RowCheck:
        """Whether the row named of ``entry_id`` stands, and whether it was found as quoted."""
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
        if entry_id not in self._answers:
            self._answers[entry_id] = folded(self._read(entry_id)[1])
        if not _quoted_in(row, self._answers[entry_id]) and not _record_in(
            row, _data(*self._read(entry_id))
        ):
            if shown.lenient:
                return RowCheck("", False)
            return RowCheck(f"the row it quoted is not in {entry_id}", False)
        if shown.any_row or _states_an_event(row, shown.events):
            return RowCheck()
        return RowCheck(f"the row it quoted of {entry_id} states no event of the run")


def _id_of(entry: Any) -> str:
    return str(getattr(entry, "id", "") or "").strip().lower()


def _states_an_event(row: str, events: Iterable[str]) -> bool:
    """Whether the quoted ``row`` holds one of the ``events`` of its entry, or a part of one."""
    said = folded(str(row or "")[:ROW_CHARS])
    for event in dict.fromkeys(events):
        text = folded(event)
        if len(text) < LEAST_EVENT_CHARS:
            continue
        if text in said if len(text) < len(said) else said in text:
            return True
    return False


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
