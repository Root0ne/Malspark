"""Where each piece of evidence comes from: the roots of a ledger entry's facts.

Two analysts that both cite the same string at the same place in the file are
two layers and one piece of evidence. Counting layers alone counts that
string twice. This module states, for every ledger entry, the places in the
sample its facts were read from, so a capability can say how many distinct
places stand behind it beside how many layers named it.

A root is derived from what the entry already holds, never guessed:

* **a place in the image**, written as its offset from the image base and the
  section that holds it (``0x1a40 in .text``): a ``strings`` row's file
  offset, a FLOSS row's call site, a ``decode_string_blobs`` row's blob, a
  ``resolve_api_hashes`` occurrence, a capa match address, a function index
  row, an address a decompile, disassembly or memory read was given, an
  address a Ghidra IOC row states, the start of the range a
  ``transform_bytes`` call read (or the ``no:`` sentence its answer states
  for a range no section holds), the start of the compressed data an
  ``unpack_upx`` call read (or the ``no:`` sentence of a file it did not
  unpack). A FLOSS row whose call site and decoded
  text the blob decoder states for a blob (``floss.called_at_rva``) has the
  blob as its root, so the two tools reading one encoded string are one root;
  a call site holding blobs none of which decodes to the row's text gives
  that row no root;
* **a function**, for a place inside a range the file's own exception
  directory states (the function index carries the ranges beside its answer,
  ``LedgerEntry.function_ranges``), when the range lies inside one section
  and holds no other function start the run knows;
* **a table of the file**: the PE header, the import table, the export
  table, the resource table, the debug directory, the overlay, a section by
  name (``pe_info``, and a disassembler's import or export listing);
* **a sandbox process** (``sandbox process 84``), the one process a Sigma
  match's command line or a LOLBin hit's command line belongs to, and the
  process that acted and the one acted on of each indicator row of a sandbox
  signature, wherever the entry's kind declares its answer holds them
  (``RECORD_PARTS_OF_KIND``): a process is its task and the report's own id
  (``schemas.process_identity``), written with its task where another task
  lists the same id (``sandbox process 87 in task behavioral1``);
* **a network flow** (``network flow tcp to 192.0.2.1:443``), the same label
  whether the sandbox or the capture states it and for both directions of
  one connection, and a DNS query by name;
* **an item of the sandbox report** a statement cites by its id, in
  brackets or in its citing field (``analysis.sandbox_sections``): a process
  item's root is that sandbox
  process, a TCP or UDP item's its flow, a DNS item's its query; the row of a
  network item is read from a ``sandbox_items`` answer or the whole
  ``sandbox_network`` answer of the same ledger, and an item id is read only
  in a run whose ledger holds the section index, against that index;
* **the whole file**: hashes, file identification, signing;
* **an external assessment of the whole file**: a file reputation answer, a
  third party's verdict on the file and no reading of its bytes.

What an entry is read as comes from its tool's declared kind and reader
(``core.declared_reading``), never from its name: a tool of any server
declared with a kind below is read as that kind is; an entry written before
sources were recorded is read by the facts the platform ships for its name.
A tool whose kind has no reading of its own here gives the roots its declared
``rows`` and ``places`` state, else the address its call was given.

Each file has its own layout: an entry is about the sample only when the
path it names is the sample's, or it names no path and its server's program
is the sample (``_Files``); an entry about any other file is placed against
that file's own section table and image base, and its roots name the file.
An entry whose root cannot be read has none, and says why in a ``no:``
sentence in the reader's voice, saying what was read and what the reading
gave: a reference lookup reads nothing of the sample, a failed call read
nothing, an entry whose reading placed nothing says its reading gave no root,
a file offset with no section table to place it against the file's
addresses.

A statement's roots are those of the entries it cites. An entry holding one
root gives it. An entry holding several gives the ones the statement picks
out: by a number it writes, read in the coordinate the entry's rows state,
or by a quoted value or a name written as one that only one of the entry's
roots holds, or a sandbox process by the number written after ``pid`` or a
field a sandbox reader declares names a process (the report's id or the
guest's pid) that names one process of the run. A name, value or number
several of them hold, or a prose word, picks out none.
A statement that picks out none of them gives no root for that entry and
says so: which row it read is not a fact.

Every pass is linear in the entries and their rows: roots are kept in dicts
keyed by address, value and name, never compared pairwise, and the whole
reading is done once per step that owns the run, from that run's ledger alone.
"""

from __future__ import annotations

import bisect
import json
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from malspark.analysis.launch_ordered import launch_ordered
from malspark.analysis.sandbox_sections import (
    NETWORK_KINDS,
    SECTION_OF_PREFIX,
    ItemIndex,
    cited_item_ids,
    is_item_id,
    item_index_of,
    split_qualifier,
)
from malspark.analysis.technique_ids import asserts_of_the_sample
from malspark.core.declared_reading import (
    facts_of,
    kind_of,
    reader_reference_facts,
    reads_as,
)
from malspark.core.program_reading import name_words, program_kind
from malspark.core.undeclared_tools import (
    entry_address_arguments,
    entry_lists_any_code,
)
from malspark.schemas.evidence import repeat_holders
from malspark.schemas.process_identity import (
    ProcessIdentities,
    ProcessKey,
    held_at_path,
    indicator_processes,
)
from malspark.schemas.sandbox_document import dns_row_name, pid_of

WHOLE_FILE = "the whole file"
EXTERNAL_ASSESSMENT = "an external assessment of the whole file"
PE_HEADER = "the PE header"
IMPORT_TABLE = "the import table"
EXPORT_TABLE = "the export table"
RESOURCE_TABLE = "the resource table"
DEBUG_DIRECTORY = "the debug directory"
OVERLAY = "the overlay"

# How each kind of root is written. A name the sample wrote (a section's, a
# host's, a queried name) is escaped as the pack writes one, so a root stays
# one line wherever it is shown.
PLACE_IN_SECTION = "{address} in {section}"
PLACE_OUTSIDE = "{address} outside every section"
FUNCTION_ROOT = "function {place}"
SECTION_ROOT = "section {name}"
PROCESS_ROOT = "sandbox process {pid}"
FLOW_ROOT = "network flow {proto} to {host}:{port}"
DNS_ROOT = "DNS query {name}"
FILE_OFFSET_ROOT = "file offset {offset}"
FILE_ROOT = "{root} of file {file}"
WHOLE_OTHER_FILE = "the whole of file {file}"

NO_ENTRY = "no: {entry} is not an entry of this run's ledger"
NO_CITATION = "no: the statement cites no ledger entry"
FAILED = "no: the call failed, so it read nothing"
REFERENCE = "no: {tool} is a reference lookup and reads nothing of the sample"
# Each reason says what the reading did and what it gave, in its own voice:
# never what an answer, a row or a statement holds or names.
NOTHING_TO_PLACE = "no: reading {tool}'s answer gave no root"
# A row of an entry that gives roots, picked out for a statement by its words
# or for a technique the row names, in which the reading found nothing to
# place. One wording for both: a technique's row counts each reason once.
ROW_NOTHING_TO_PLACE = (
    "no: the reading found nothing to place in a row of {tool}'s answer that the statement's "
    "words or the technique pick out"
)
# A call of no reading of its own that gave no root and was given a name: with
# no address argument, or with one not read as a number (one read as a number
# that gave no root lies outside the named program: ``OUTSIDE_PROGRAM``).
BY_NAME_ONLY = "no: the call is given a name and no address, and reading its answer gave no root"
ADDRESS_NOT_NUMBER = (
    "no: the call's address argument is not read as a number, and reading its answer gave no root"
)
REPEAT_LOOP = "no: {entry} repeats an entry that holds no answer"
# A signatures answer that gave no root: an indicator row the reading found no
# process in; no signature row, or no named one, and no indicator row read.
# The first is one wording with a signature item's no indicator row: the two
# meet in one item reader's answer, whose reasons are counted once each.
SIGNATURE_UNPLACED = (
    "no: the reading found no process in an indicator row of a sandbox signature, or no "
    "indicator row for the signature item in the answers it indexed"
)
SIGNATURES_NONE = "no: the reading found no signature row and read no indicator row in the answer"
SIGNATURE_NAMES_NONE = (
    "no: the reading found no signature name and read no indicator row in the answer"
)
# A signature item whose indicator rows no answer the reading indexed gave it,
# said where the item is the citation (``of_item``); in an item reader's answer
# it is ``SIGNATURE_UNPLACED``.
SIGNATURE_ITEM_UNREAD = (
    "no: the reading found no indicator row of the signature item in the answers it indexed"
)
# A signature item recorded with a part of its indicators and no word of whose
# the others are, or with more processes than it names: what it lists does not
# say which process the item is of.
SIGNATURE_ITEM_CUT = (
    "no: the answer lists a part of the indicators of {entry} and does not say which processes "
    "the others name"
)
# An indicator row whose processes the report's process list does not settle:
# an id the task does not list, or lists more than once.
INDICATOR_UNSETTLED = (
    "no: the process a sandbox signature's indicator names is not one the report's process "
    "list settles"
)
# A sandbox signature or rule row placed by its own name: a statement that
# names the signature places it.
SIGNATURE_ROOT = "sandbox signature {name}"
# What an entry's answer states as a whole (a count, a scheme, the routine an
# emulator ran, a value every row holds), as a source a statement places by
# writing that value (``RunRoots.sources_of_statement``).
WHOLE_ANSWER_ROOT = "the whole answer of {entry}"
# A match the reading joined to no process by its command line: where a
# process listing was read, and where none was.
MATCH_UNPLACED = (
    "no: the reading joined the match by command line to none of the process rows it indexed"
)
MATCH_NO_LISTING = (
    "no: the reading joined the match by command line to no process, and it indexed no "
    "listing of processes"
)
SHARED_COMMAND = "no: more than one process the sandbox recorded has this command line"
NAMES_NO_ROW = "no: the statement's words, as read, pick out none of {entry}'s rows"
# A signature item of several roots, read where no statement is.
ROWS_UNCHOSEN = (
    "no: reading {entry} gave more than one root, and which one is meant is not read here"
)
NO_ROW_NAMES_TECHNIQUE = "no: no row of {entry} that gives a root names the technique"
FILE_UNTOLD = "no: the call's carved_path names no one file"
OUTSIDE_PROGRAM = "no: the address lies outside the program the server last named"
OFFSET_UNPLACED = (
    "no: the file states an image base and no section table, so a file offset cannot be "
    "placed against its addresses"
)
NO_ITEM = "no: {item} is not an item of this run's sandbox report"
# A network item whose row no answer the reading indexed gave: an item
# reader's network answer, or a network answer read whole.
ITEM_ROW_UNREAD = "no: the reading found no row of {item} in the answers it indexed"
ITEM_UNPLACED = "no: a sandbox `{section}` item names no process, flow or query to place"
# An item of a further detonation: its processes and flows are that run's own, and a root
# of the first run would join two that share a number.
ITEM_LATER_RUN = "no: {item} is an item of a further detonation, whose rows are given no root"
ITEM_NO_PID = "no: the report states no pid for this process"
# A process item whose id the indexed listings of processes hold, but not as one
# process at the item's place: an id a task lists twice, or a repeat past the
# ones listed; and a repeat part that is no place (``proc:87.0``).
ITEM_UNSETTLED = (
    "no: the reading found no single process at {item} in the listings of processes it indexed"
)
REPEAT_UNPLACED = "no: the reading takes no place from the repeat part of {item}"
BLOB_UNMATCHED = (
    "no: the call site holds blobs the blob decoder read, and none of them decodes to this text"
)

# The consumer tables of ``builtin_declarations.CONSUMER_KINDS`` this module
# reads an entry's declared kind by (``core.declared_reading``): a fact about
# the file as a whole; a third party's assessment of the whole file (a
# reputation lookup by hash); an answer that says what something is rather than
# reading the sample; a disassembler's import and export listings; a statement
# of which program a disassembler's server holds, and an open of one.
_WHOLE_FILE = "evidence_roots._WHOLE_FILE_TOOLS"
_FILE_ASSESSMENT = "evidence_roots.FILE_ASSESSMENT_TOOLS"
_REFERENCE = "evidence_roots._REFERENCE_TOOLS"
_IMPORT_LISTING = "evidence_roots._IMPORT_LISTINGS"
_EXPORT_LISTING = "evidence_roots._EXPORT_LISTINGS"
_PROGRAM_STATEMENT = "evidence_roots._PROGRAM_TOOLS"
_OPEN = "evidence_roots._OPEN_TOOLS"
# The argument names a call gives one address under: the one its tool
# declares, then the shared list (``core.undeclared_tools.address_arguments``);
# and a list of them under.
_ADDRESS_LIST_ARGS = ("functions", "addresses")
_NAME_ARGS = ("name", "function_name", "function", "symbol")
# The argument that names a file the run carved.
_CARVED_ARG = "carved_path"


_WORD = re.compile(r"[A-Za-z_.$?@][\w.$?@]*")
# A word of prose: small letters alone. A name a statement writes as an
# identifier carries a capital, a digit or one of ``_.$?@``.
_PROSE_WORD = re.compile(r"[a-z]+")
# What opens a quoted value, with what closes it and the fewest characters it holds.
_QUOTES = {"`": ("`", 1), '"': ('"', 1), "“": ("”", 1), "'": ("'", 2)}
_QUOTE = re.compile(r"[`\"“']")
# A capture's packet line and a DNS name line, as the network server writes them.
_PACKET_LINE = re.compile(
    r"^Packet \d+: (?P<src>\S+) -> (?P<dst>\S+) "
    r"\((?P<proto>[A-Za-z]+) (?P<sport>\d+)->(?P<port>\d+)\)"
)
_DNS_NAME_LINE = re.compile(r"^(?P<name>(?:[A-Za-z0-9_-]+\.)+[A-Za-z0-9_-]+)\.?$")
_HEX_TEXT = re.compile(r"\s*(?:0x)?([0-9a-fA-F]{1,16})\s*")
# A row of the function index as the analysis server serves it: its address,
# then the names it holds, each quoted with the pack's escaping.
_SERVED_ROW = re.compile(r"^- (0x[0-9a-fA-F]{1,16})\b(.*)$")
# The second group is empty where nothing closes the name, which is then none.
_SERVED_NAME = re.compile(r"\"((?:[^\"\\]++|\\.)*+)(\")?")
# A process a statement names by its number: written right after ``pid`` or a
# field a registered reader declares its source names a process under
# (``PID 1496``, ``<field>: 87``), the report's id or the guest's pid.
_PID_WORD = "pid"
_PID_NUMBER = r"\s*[:#=]?\s*(\d{1,10})\b"


def _quoted(text: str) -> Iterator[str]:
    """What ``text`` writes in quotes (``_QUOTES``) on one line, in the order written.

    Each closing mark is looked for once, so a line of marks nothing closes is read once.
    """
    ahead: dict[str, int] = {}

    def _next(mark: str, start: int) -> int:
        if ahead.get(mark, -1) < start:
            found = text.find(mark, start)
            ahead[mark] = found if found >= 0 else len(text)
        return ahead[mark]

    at = 0
    while opened := _QUOTE.search(text, at):
        at = opened.end()
        closing, least = _QUOTES[opened[0]]
        end = _next(closing, at)
        if at + least <= end < len(text) and end < _next("\n", at):
            yield text[at:end]
            at = end + 1


def _pid_written() -> re.Pattern[str]:
    """``pid`` or a declared process-id field, then the number (:data:`_PID_WORD`)."""
    from malspark.schemas.sandbox_report import declared_process_id_fields

    words = sorted({_PID_WORD, *declared_process_id_fields()}, key=len, reverse=True)
    return re.compile(r"\b(?:" + "|".join(map(re.escape, words)) + ")" + _PID_NUMBER, re.IGNORECASE)


# An image base sits on a 64 KiB boundary.
_BASE_ALIGNMENT = 0x10000


def _hex(value: Any) -> int | None:
    """An address as a tool writes it: an integer as it is, a string as hex."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    match = _HEX_TEXT.fullmatch(str(value or ""))
    return int(match.group(1), 16) if match else None


def _measure(value: Any) -> int | None:
    """A size or an offset as a tool writes it: an integer as it is, a string as decimal.

    Hex only with the ``0x`` prefix, so ``"4096"`` is 4096 and ``"0x1000"`` is 4096.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    text = str(value or "").strip()
    if text[:2].lower() == "0x":
        return _hex(text)
    return int(text) if text.isascii() and text.isdigit() else None


def _fold(text: Any) -> str:
    return str(text or "").strip().casefold()


def _written(text: Any) -> str:
    """A name the sample wrote, escaped as the pack writes it, without quotes."""
    from malspark.utils.written_forms import pack_escaped

    return pack_escaped(str(text or ""))


@dataclass(frozen=True)
class _Section:
    name: str
    rva: int
    size: int
    raw: int
    raw_size: int
    # Whether the section table marks it as code (:func:`_marks_code`).
    executable: bool = False


# The section flags that mark code in a PE section table (execute, contains code), as a
# number or by the names a parser writes them under ("EXECUTE|READ|CODE").
_CODE_FLAGS = 0x20000000 | 0x00000020
_CODE_FLAG_NAMES = frozenset({"EXECUTE", "CODE", "MEM_EXECUTE", "CNT_CODE"})


def _marks_code(value: Any) -> bool:
    """Whether a section's characteristics as an answer writes them mark it as code."""
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, int):
        return bool(value & _CODE_FLAGS)
    words = [str(v) for v in value] if isinstance(value, list | tuple) else [str(value)]
    for word in words:
        number = _measure(word.strip())
        if number is not None:
            if number & _CODE_FLAGS:
                return True
            continue
        if any(
            part.upper().removeprefix("IMAGE_SCN_") in _CODE_FLAG_NAMES
            for part in re.split(r"[^A-Za-z_]+", word)
        ):
            return True
    return False


@dataclass
class Layout:
    """One file's section table, image bases and function ranges, as its answers state them."""

    sections: tuple[_Section, ...] = ()
    bases: tuple[int, ...] = ()
    # ``(begin, end, function start)`` per range the file's own exception
    # directory states, offsets from the image base, end exclusive. A sample
    # can shape its own table, so a range is used only when it lies inside
    # one section and holds no other function start the run knows.
    functions: tuple[tuple[int, int, int], ...] = ()
    # Every function start the run knows in this file, offsets from the base.
    starts: tuple[int, ...] = ()
    # The image's size as an answer states it, 0 when none does; with none,
    # the section table's span stands for it.
    extent: int = 0
    _starts: list[int] = field(default_factory=list)
    _raw_starts: list[int] = field(default_factory=list)
    _by_raw: list[_Section] = field(default_factory=list)
    # The kept ranges cut into disjoint segments, each with the one function
    # every range holding it names, or ``None`` where ranges of two functions
    # overlap: ``_cuts[i]`` begins segment ``i``, ``_owners[i]`` owns it.
    _cuts: list[int] = field(default_factory=list)
    _owners: list[int | None] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.sections = tuple(sorted(self.sections, key=lambda s: s.rva))
        self.bases = tuple(sorted(set(self.bases)))
        self._starts = [s.rva for s in self.sections]
        self._by_raw = sorted((s for s in self.sections if s.raw_size > 0), key=lambda s: s.raw)
        self._raw_starts = [s.raw for s in self._by_raw]
        known = sorted({*self.starts, *(start for _b, _e, start in self.functions)})
        self.functions = tuple(
            sorted(
                {
                    r
                    for r in self.functions
                    if self._inside_a_section(r[0], r[1]) and not _holds_another(known, *r)
                }
            )
        )
        self._cut_segments()

    def _inside_a_section(self, begin: int, end: int) -> bool:
        """Whether ``[begin, end)`` lies inside one section, no larger than it."""
        if end <= begin:
            return False
        section = self.section_at(begin)
        return section is not None and section is self.section_at(end - 1)

    def _cut_segments(self) -> None:
        """One sweep over the range ends: O(n log n) to build, O(log n) to look up."""
        events: list[tuple[int, int, int]] = []
        for begin, end, start in self.functions:
            events.append((begin, 1, start))
            events.append((end, -1, start))
        events.sort()
        active: dict[int, int] = {}
        index = 0
        while index < len(events):
            at = events[index][0]
            while index < len(events) and events[index][0] == at:
                _at, step, start = events[index]
                held = active.get(start, 0) + step
                if held:
                    active[start] = held
                else:
                    active.pop(start, None)
                index += 1
            owner = next(iter(active)) if len(active) == 1 else None
            if self._cuts and self._cuts[-1] == at:
                self._owners[-1] = owner
            else:
                self._cuts.append(at)
                self._owners.append(owner)

    def function_at(self, rva: int) -> int | None:
        """The start of the function a kept range puts ``rva`` in, or ``None``.

        A place kept ranges of two different functions both hold is in
        neither, since which one is not a fact.
        """
        index = bisect.bisect_right(self._cuts, rva) - 1
        return self._owners[index] if index >= 0 else None

    def section_at(self, rva: int) -> _Section | None:
        index = bisect.bisect_right(self._starts, rva) - 1
        if index < 0:
            return None
        section = self.sections[index]
        return section if rva < section.rva + max(section.size, section.raw_size, 1) else None

    def rva_of_offset(self, offset: int) -> int | None:
        index = bisect.bisect_right(self._raw_starts, offset) - 1
        if index < 0:
            return None
        section = self._by_raw[index]
        if offset < section.raw + section.raw_size:
            return section.rva + offset - section.raw
        return None

    def holds(self, value: int) -> bool:
        """Whether ``value`` can lie in this image, read as an address or an offset.

        As an address, at or above the image base and, where the image's size
        is stated or its section table spans it, below the end; as an offset,
        below that size. With no base stated nothing is ruled out.
        """
        if not self.bases:
            return True
        size = self.extent or max(
            (s.rva + max(s.size, s.raw_size) for s in self.sections), default=0
        )
        base = self.bases[0]
        if size:
            return value < size or base <= value < base + size
        return value >= base

    def offsets_unplaceable(self) -> bool:
        """Whether a file offset cannot be placed: a base is stated and no section table."""
        return not self.sections and bool(self.bases)

    def rvas_of(self, value: int) -> list[int]:
        """The offsets from the image base ``value`` reads as, the virtual reading first.

        A value at or above a base the file states reads as a virtual address
        against the nearest such base, found by bisection. With a section
        table, a reading lying in no section is dropped when the other lies
        in one.
        """
        readings: list[int] = []
        index = bisect.bisect_right(self.bases, value) - 1
        if index >= 0:
            readings.append(value - self.bases[index])
        if not readings or readings[0] != value:
            readings.append(value)
        if self.sections:
            placed = [r for r in readings if self.section_at(r) is not None]
            if placed:
                return placed
        return readings

    def _place_label(self, rva: int) -> str:
        if not self.sections:
            return f"{rva:#x}"
        section = self.section_at(rva)
        if section is None:
            return PLACE_OUTSIDE.format(address=f"{rva:#x}")
        return PLACE_IN_SECTION.format(address=f"{rva:#x}", section=_written(section.name))

    def label(self, rva: int) -> str:
        """A place as its root is written: the offset from the image base and its section.

        A place inside a function a kept range holds is that function:
        ``function 0x2c10 in .text``. Two places in one function with no
        range kept stay two roots.
        """
        start = self.function_at(rva)
        if start is not None:
            return FUNCTION_ROOT.format(place=self._place_label(start))
        return self._place_label(rva)


def _holds_another(known: list[int], begin: int, end: int, start: int) -> bool:
    """Whether ``[begin, end)`` holds a known function start other than its own."""
    held = bisect.bisect_left(known, end) - bisect.bisect_left(known, begin)
    if begin <= start < end:
        held -= 1
    return held > 0


@dataclass
class EntryRoots:
    """One entry's roots, and how a statement citing it can name each."""

    roots: list[str] = field(default_factory=list)
    reason: str = ""
    by_rva: dict[int, str] = field(default_factory=dict)
    # Where a text a ``strings`` pattern matched inside a run starts in the
    # file (the row's ``match_offsets``), with the root of the run holding it.
    by_match_offset: dict[int, str] = field(default_factory=dict)
    by_value: dict[str, set[str]] = field(default_factory=dict)
    by_word: dict[str, set[str]] = field(default_factory=dict)
    # The same names as written, for a statement naming one as an identifier.
    by_name: dict[str, set[str]] = field(default_factory=dict)
    # Each signature's name as folded with the root its own row gives: the name
    # stands on each of its indicators too, whose processes are other roots.
    by_signature: dict[str, set[str]] = field(default_factory=dict)
    # The coordinate the entry's rows state a place in: ``offset`` for a
    # file offset (strings, YARA), ``address`` otherwise.
    coordinate: str = "address"
    by_technique: dict[str, set[str]] = field(default_factory=dict)
    # The same of the rows that assert no technique of the sample
    # (``asserts_of_the_sample``): only processes outside its tree raised them,
    # or the detonation's launch text asked for them.
    by_technique_outside: dict[str, set[str]] = field(default_factory=dict)
    _outside_row: bool = field(default=False, repr=False)
    # The signatures this entry's detonation was launched to raise (``launch_ordered``).
    ordered_signatures: frozenset[str] = frozenset()
    # The techniques a row names that the row gives no root for, with why.
    unplaced: dict[str, str] = field(default_factory=dict)
    # The values of rows that give no root, with why.
    unplaced_values: dict[str, str] = field(default_factory=dict)
    # Each root's position in ``roots``: membership and order by dict.
    order: dict[str, int] = field(default_factory=dict)
    # The first reason a row gave no root, the entry's own when none gives one.
    first_reason: str = ""
    # The file the entry is about: its layout, and how its roots name it.
    layout: Layout = field(default_factory=Layout)
    file: str = ""
    # Placed by its server's last named program rather than by a path.
    by_program: bool = False

    def techniques_of(self, row: Any) -> set[str]:
        """The techniques ``row`` names, the roots added next being that row's."""
        self._outside_row = not asserts_of_the_sample(row, self.ordered_signatures)
        return _row_techniques(row)

    def ordered(self, roots: set[str]) -> list[str]:
        """``roots`` in the order this entry holds them."""
        return sorted(roots, key=lambda r: self.order.get(r, len(self.order)))

    def named(self, root: str) -> str:
        """``root`` as this entry's file writes it: as it is for the sample, else naming it."""
        if not self.file:
            return root
        if root == WHOLE_FILE:
            return WHOLE_OTHER_FILE.format(file=self.file)
        return FILE_ROOT.format(root=root, file=self.file)

    def add(
        self,
        root: str,
        *,
        rva: int | None = None,
        values: Iterable[Any] = (),
        words: Iterable[Any] = (),
        techniques: Iterable[str] = (),
    ) -> None:
        root = self.named(root)
        if root not in self.order:
            self.order[root] = len(self.roots)
            self.roots.append(root)
        if rva is not None:
            self.by_rva.setdefault(rva, root)
        for value in values:
            folded = _fold(value)
            if folded:
                self.by_value.setdefault(folded, set()).add(root)
        for word in words:
            folded = _fold(word)
            if folded:
                self.by_word.setdefault(folded, set()).add(root)
                self.by_name.setdefault(str(word).strip(), set()).add(root)
        for tid in techniques:
            held = self.by_technique_outside if self._outside_row else self.by_technique
            held.setdefault(tid, set()).add(root)

    def unplace(
        self,
        reason: str,
        *,
        values: Iterable[Any] = (),
        techniques: Iterable[str] = (),
        alone: str = "",
    ) -> None:
        """A row that gives no root: its values and techniques say why when named.

        ``alone`` is the entry's reason where no row of it gives a root, when
        it is not the row's own.
        """
        for value in values:
            folded = _fold(value)
            if folded:
                self.unplaced_values.setdefault(folded, reason)
        for tid in techniques:
            if not self._outside_row:
                self.unplaced.setdefault(tid, reason)
        self.first_reason = self.first_reason or alone or reason


def _structured(entry: Any) -> Any:
    return getattr(entry, "structured", None)


def _tool(entry: Any) -> str:
    """The entry's tool name, for the sentences that name it: never what it is read as."""
    return str(getattr(entry, "tool", "") or "").rsplit("__", 1)[-1]


def _kind(entry: Any) -> str:
    """What kind of fact the entry's answer is, as its tool declares (``core.declared_reading``)."""
    return kind_of(entry)


def _reader(entry: Any) -> str:
    """The answer shape the entry's tool declares a reader for, ``""`` for none."""
    facts = facts_of(entry)
    return facts.reader if facts is not None else ""


def _rows(data: Any, key: str) -> list[Mapping[str, Any]]:
    rows = data.get(key) if isinstance(data, Mapping) else None
    listed = rows if isinstance(rows, list | tuple) else ()
    return [row for row in listed if isinstance(row, Mapping)]


def _row_techniques(row: Any) -> set[str]:
    from malspark.pipeline.evidence_summary import _technique_ids

    return _technique_ids(row)


def _usable(entry: Any) -> bool:
    return getattr(entry, "ok", True) is not False and not getattr(entry, "repeated_of", None)


# -- which file an entry is about ------------------------------------------------


def _unquoted(value: str) -> str:
    from malspark.tools.arguments import unquoted

    return unquoted(value).strip()


# The answer keys and arguments that name the file a program statement or an
# open names.
_PROGRAM_KEYS = ("path", "executable_path", "file_path", "program_path", "name", "program")
_PATH_ARGS = ("path", "file_path", "file", "filename", "binary_path")
_PIPELINE = "pipeline"
# The words an argument's name says a file by, and the words that make it a
# property of one, a place in one or another file than the one read.
_FILE_WORDS = frozenset(
    {
        *("program", "binary", "sample", "executable", "exe", "module", "image", "dump"),
        *("file", "filename", "filepath", "path", "target", "carved", "artifact", "sha256"),
    }
)
_NO_FILE_WORDS = frozenset(
    {
        *("type", "kind", "format", "mode", "offset", "size", "base", "address", "addr"),
        *("function", "symbol", "output", "out", "rule", "folder", "dir"),
    }
)
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _argument_words(argument: Any) -> set[str]:
    """The words of an argument's name, each also without its last letter (``files``)."""
    split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(argument)).lower()
    return {word for part in re.split(r"[^a-z0-9]+", split) for word in (part, part[:-1]) if word}


def names_a_file(argument: Any) -> bool:
    """Whether an argument's name says its value is a file: ``program``, ``binary_name``."""
    words = _argument_words(argument)
    return bool(words & _FILE_WORDS) and not words & _NO_FILE_WORDS


# What :meth:`_Files.surely_the_sample` reads. The words a name says one by of
# the things a server may hold beside the sample; the first group's are
# numbered, so no value under them is an address.
_NUMBERED_WORDS = frozenset(
    {
        *("process", "processes", "pid", "session", "database", "databases", "db", "item"),
        *("instance", "detonation"),
    }
)
_HELD_WORDS = (
    _FILE_WORDS
    | _NUMBERED_WORDS
    | {"bin", "idb", "payload", "blob", "uri", "source", "input", "sha1", "md5", "digest"}
)
_ID_WORDS = frozenset({"id", "ids", "i", "uid", "uuid", "handle", "handl"})
_MEASURE_WORDS = frozenset(
    {
        *("count", "limit", "max", "min", "length", "len", "timeout", "page", "level", "depth"),
        *("arch", "cpu", "bits", "baddr", "language", "encoding", "option", "analysis"),
    }
)
# An argument of these holds what is looked for or written, and a command's
# holds words of which one may be a file.
_SOUGHT_WORDS = frozenset(
    {
        *("search", "query", "q", "pattern", "filter", "find", "contains", "needle", "regex"),
        *("regexp", "term", "keyword", "substring", "literal", "text", "string", "comment"),
        *("description", "reason", "question", "prompt"),
    }
)
_COMMAND_WORDS = frozenset({"command", "cmd", "script", "code", "expression"})
# An argument of these holds a name in a program, with dots and slashes as in
# ``os/exec.(*Cmd).Run``; one of ``_NAME_WORDS`` may also hold a file's.
_PLACED_WORDS = frozenset(
    {
        *("function", "func", "symbol", "label", "routine", "method", "class", "api", "export"),
        *("section", "segment", "variable", "type", "kind", "mode", "format", "version"),
    }
)
_NAME_WORDS = frozenset(
    {"name", "location", "where", "place", "to", "from", "at", "start", "ref", "reference"}
)
_LIBRARY_WORDS = frozenset({"dll", "library", "lib", "module", "import"})
_NO_VALUES = frozenset({"", "null", "none", "true", "false"})
_DIGEST = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", re.IGNORECASE)
# An item written as its kind and number (``dropped:3``), as none of the run's own.
_NUMBERED_ITEM = re.compile(r"[a-z][a-z_]*:(?:0|[1-9]\d{0,5})", re.IGNORECASE)
_ROOTED = re.compile(
    r"/[^/\s]|~/|\.{1,2}[\\/]|[a-z]:[\\/]|\\\\[^\\]|[a-z][a-z0-9+.-]*://", re.IGNORECASE
)
_RELATIVE = re.compile(r"[\w .~@()+-]+(?:[\\/][\w .~@()+-]+)+")
_FILE_NAME = re.compile(
    r"[^\\/:*?\"<>|\n]*[^\\/:*?\"<>|\n.]\.(?:exe|dll|sys|ocx|drv|cpl|scr|com|bin|dat|dmp|dump|mem|raw"
    r"|elf|so|o|ko|dylib|app|apk|dex|jar|class|msi|cab|zip|7z|rar|gz|tar|iso|img|docx?|docm|xlsx?"
    r"|xlsm|pptx?|pdf|rtf|jse?|vb[se]|psm?1|bat|cmd|hta|wsf|lnk|pyc?|sh|html?|idb|i64|gpr|gzf|bndb"
    r"|rzdb|pdb|pcap|pcapng|tmp|efi|wasm|swf|eml|msg|txt|json|xml)",
    re.IGNORECASE,
)
_ANY_FILE_NAME = re.compile(r"[\w .~@()+-]*[\w)~-]\.[a-z][a-z0-9]{0,4}", re.IGNORECASE)
_LONG_PATH = re.compile(r"(?:/[\w.~@+-]+){2,}|[a-z]:[\\/].+|\\\\[^\\].+", re.IGNORECASE)
_COMMAND_PART = re.compile(r"[^\s;|,\"'()=<>@]+")
# An address, or a label that holds one, as disassemblers write it.
_PLACE_VALUE = re.compile(
    r"0x[0-9a-f]{1,16}|[0-9a-f]{4,16}h|[\w.]+:(?:0x)?[0-9a-f]{8,16}"
    r"|(?:sym\.|obj\.|thunk_)?(?:fun|fcn|func|sub|loc|lab|dat|data|unk|off|byte|word|dword|qword"
    r"|xmmword|str|ptr|switchd|cased)[_.](?:0x)?[0-9a-f]{4,16}"
    r"|(?:ptr|s|u|str)_\w*?_[0-9a-f]{6,16}",
    re.IGNORECASE,
)
_BARE_PLACE = re.compile(r"[0-9a-f]{8}|[0-9a-f]{16}", re.IGNORECASE)
_BETWEEN = re.compile(r"[\s,;]+")
_LONGEST_NAME = 1_024
# The kinds of a tool that takes up a program, the words other names say it by,
# and the objects that make it take up something in the program instead.
_OPENING_KINDS = frozenset(
    {"open_sample", "select_sample", "file_import", "project_load", "project_navigation"}
)
_OPENING_WORDS = frozenset({"open", "reopen", "load", "reload", "switch", "attach"})
_TAKING_WORDS = frozenset(
    {
        *("set", "use", "activate", "change", "choose", "start", "create", "new", "restore", "add"),
        *("upload", "import", "goto", "select"),
    }
)
_CLOSING_KIND = "sample_close"
_INSIDE_WORDS = frozenset({"function", "address", "symbol", "range", "type", "signature", "view"})


def _values(args: Any) -> Iterator[tuple[set[str], set[str], Any]]:
    """Each value of a call's arguments, nested ones as well, with its name's words and the
    words of the names it stands under. A text that is a JSON object or list is read as one."""
    stack: list[tuple[set[str], set[str], Any, int]] = [(set(), set(), args, 0)]
    while stack:
        words, above, value, depth = stack.pop()
        if isinstance(value, str) and value.lstrip()[:1] in ("{", "[") and depth < 8:
            try:
                value = json.loads(value)
            except (ValueError, RecursionError):
                pass
        if isinstance(value, Mapping):
            stack.extend(
                (_argument_words(key), above | words, held, depth + 1)
                for key, held in value.items()
            )
        elif isinstance(value, list | tuple | set | frozenset):
            stack.extend((words, above, held, depth + 1) for held in value)
        elif value is not None and not isinstance(value, bool):
            yield words, above, value


def _takes_up_a_program(entry: Any) -> bool:
    """Whether a call's tool opens, loads, selects, switches to or imports a program.

    By its kind, else by the words of its name.
    """
    name = _tool(entry)
    if _kind(entry) in _OPENING_KINDS or reads_as(entry, _OPEN):
        return True
    words, said = name_words(name), _argument_words(name)
    held = bool(said & (_HELD_WORDS | {"project"}))
    if not words or (said & _INSIDE_WORDS and not held):
        return False
    if program_kind(name) in _OPENING_KINDS or words == ("import",):
        return True
    if not _OPENING_WORDS.isdisjoint(words):
        return held or words[-1] in _OPENING_WORDS
    return held and words[0] in _TAKING_WORDS


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


class _Files:
    """Which file each entry is about: the sample, or another file the run read.

    The sample is ``""``. An entry is about the sample when the path it names
    is the sample's (the path the triage pack states, or with no pack entry
    the first path the ledger states; or a path whose file name is the
    sample's, or whose stem is the sample's SHA-256), or when it names no
    path and its server's program is the sample: the program a server holds
    is the one its latest program statement or open names, the sample until
    one names another file, read in the order the calls were made. Any other
    file is named by the leading digits of the SHA-256 the run states for it
    (a carving's, an unpacking's or a hash answer's), or by its path, quoted. A call whose
    ``carved_path`` is not one path is about no file that can be told
    (``None``).
    """

    def __init__(self, entries: Sequence[Any], known: Collection[str] | None = None) -> None:
        self._digest: dict[str, str] = {}
        for entry in entries:
            if not _usable(entry):
                continue
            data = _structured(entry)
            kind = _kind(entry)
            if kind == "carve":
                for row in _rows(data, "payloads"):
                    digest = str(row.get("sha256") or "").strip().lower()
                    for key in ("carved_path", "path"):
                        if digest and isinstance(row.get(key), str) and row[key].strip():
                            self._digest.setdefault(_unquoted(row[key]), digest)
            elif kind == "unpack" and isinstance(data, Mapping):
                child = data.get("child")
                child = child if isinstance(child, Mapping) else {}
                digest = str(child.get("sha256") or "").strip().lower()
                for key in ("carved_path", "path"):
                    if digest and isinstance(child.get(key), str) and child[key].strip():
                        self._digest.setdefault(_unquoted(child[key]), digest)
            elif kind == "identity" and isinstance(data, Mapping):
                digest = str(data.get("sha256") or "").strip().lower()
                path = self._path_named(entry)
                if digest and path:
                    self._digest.setdefault(path, digest)
        stated = [p for e in entries if (p := self._path_named(e))]
        pack = [
            p
            for e in entries
            if str(getattr(e, "agent", "") or "") == _PIPELINE and (p := self._path_named(e))
        ]
        self._sample_paths = set(pack or stated[:1])
        self._sample_names = {_basename(p) for p in self._sample_paths}
        self._sample_digests = {self._digest[p] for p in self._sample_paths if p in self._digest}
        self._pack = [e for e in entries if str(getattr(e, "agent", "") or "") == _PIPELINE]
        self._pack_paths = frozenset(pack)
        self._own_digests = set(self._sample_digests)
        for entry in self._pack:
            data = _structured(entry)
            if _kind(entry) == "identity" and _usable(entry) and isinstance(data, Mapping):
                if self._path_named(entry) in self._sample_paths:
                    self._own_digests.update(
                        str(data[key]).strip().lower()
                        for key in ("md5", "sha1", "sha256")
                        if data.get(key)
                    )
        self._file: dict[int, str | None] = {}
        # The entries placed by their server's stated program, not by a path.
        self.by_program: set[int] = set()
        program: dict[Any, str | None] = {}
        # The order the calls were made in: ``seq``, then the start time, then
        # the ledger's own order.
        made = sorted(
            enumerate(entries),
            key=lambda pair: (
                int(getattr(pair[1], "seq", 0) or 0),
                float(getattr(pair[1], "started_at", 0.0) or 0.0),
                pair[0],
            ),
        )
        for _index, entry in made:
            server = getattr(entry, "server", None)
            held = self._program_named(entry)
            if held is not None:
                program[server] = held
                self._file[id(entry)] = held
                continue
            names, said = self._named(entry)
            self._file[id(entry)] = said if names else program.get(server, "")
            if not names and program.get(server):
                self.by_program.add(id(entry))
        # Read only for one who asks what is certain (``surely_of_the_sample``).
        self._certain: dict[int, bool] = {}
        if known is not None:
            self._certain = self._certainty((entry for _index, entry in made), known)

    @staticmethod
    def _path_named(entry: Any) -> str:
        args = getattr(entry, "args", None) or {}
        for key in _PATH_ARGS:
            if isinstance(args.get(key), str) and args[key].strip():
                return _unquoted(args[key])
        return ""

    def _file_of_path(self, path: str) -> str:
        """The file a path names: ``""`` for the sample, else its digest or the path quoted."""
        digest = self._digest.get(path, "")
        stem = _basename(path).split(".", 1)[0].lower()
        if (
            path in self._sample_paths
            or _basename(path) in self._sample_names
            or (digest and digest in self._sample_digests)
            or (stem and stem in self._sample_digests)
        ):
            return ""
        if digest:
            return f"sha256 {digest[:12]}"
        return f'"{_written(path)}"'

    def _program_named(self, entry: Any) -> str | None:
        """The file a program statement or open names, or ``None`` for any other entry."""
        if reads_as(entry, _PROGRAM_STATEMENT) and _usable(entry):
            data = _structured(entry)
            for key in _PROGRAM_KEYS:
                value = data.get(key) if isinstance(data, Mapping) else None
                if isinstance(value, str) and value.strip():
                    return self._file_of_path(_unquoted(value))
        if reads_as(entry, _OPEN) and _usable(entry):
            path = self._path_named(entry)
            if path:
                return self._file_of_path(path)
        return None

    def _named(self, entry: Any) -> tuple[bool, str | None]:
        """Whether the entry's own arguments name a file, and the file they name."""
        args = getattr(entry, "args", None) or {}
        carved = args.get(_CARVED_ARG)
        if carved not in (None, ""):
            if not isinstance(carved, str):
                return True, None
            path = _unquoted(carved)
            if path and path.casefold() != "null":
                return True, self._file_of_path(path)
        path = self._path_named(entry)
        return (True, self._file_of_path(path)) if path else (False, "")

    def of(self, entry: Any) -> str | None:
        if id(entry) in self._file:
            return self._file[id(entry)]
        return self._named(entry)[1]

    def surely_the_sample(self, entry: Any) -> bool:
        """Whether ``entry`` is certainly about the sample; see :meth:`_certainty`."""
        return self._certain.get(id(entry), False)

    def _certainty(self, made: Iterable[Any], names: Collection[str]) -> dict[int, bool]:
        """Whether each call of ``made``, in their order, is certainly about the sample.

        :meth:`of` places a call by the arguments that are paths. Here every
        value a call gives is read (:meth:`_speaks_of`), and what a source holds
        is certain only while no call of it named another file or opened one:
        from such a call on, until one that ran names the sample. ``names`` are
        more names the sample goes by. An answer served again is its holder's.
        """
        certain: dict[int, bool] = {}
        holds: dict[str, bool] = {}
        by_id: dict[str, bool] = {}
        for entry in made:
            source = str(getattr(entry, "source", None) or getattr(entry, "server", None) or "")
            speaks = self._speaks_of(entry, names)
            repeated = str(getattr(entry, "repeated_of", None) or "")
            closes = _CLOSING_KIND in (_kind(entry), program_kind(_tool(entry)))
            if speaks is False or closes:
                holds[source] = False
            elif speaks and getattr(entry, "ok", True) and not repeated:
                holds[source] = True
            sure = holds.get(source, True) if speaks is None else speaks
            certain[id(entry)] = by_id.get(repeated, sure) if repeated else sure
            by_id.setdefault(str(getattr(entry, "id", "") or ""), sure)
        return certain

    def _speaks_of(self, entry: Any, names: Collection[str]) -> bool | None:
        """Whether a call names the sample, ``False`` for another file, ``None`` for none.

        Another file is a digest, a path, a file's name or a sandbox item that
        is not the sample's, under any name but one for what is looked for; any
        value, a number too, under a name for a file, a program, a process, a
        dump, a session, a database or an item; and any value a tool that opens
        a program is given with no word of the sample. An address, a place and
        a measure are no file.
        """
        opens = _takes_up_a_program(entry)
        own = given = False
        for words, above, value in _values(getattr(entry, "args", None) or {}):
            said = _unquoted(value) if isinstance(value, str) else str(value)
            if said.strip().lower() in _NO_VALUES:
                continue
            about = words & (_NO_FILE_WORDS | _MEASURE_WORDS)
            named = not about and bool(
                (words | above) & _HELD_WORDS or (words and words <= _ID_WORDS)
            )
            if words & _SOUGHT_WORDS and not named and not opens:
                continue
            written = isinstance(value, str) and _reads_as_a_file(said, words)
            # A sample's bare name may be a function's too (``setup``, ``main``).
            if (named or opens or written) and self._is_the_sample(said, names):
                own = True
                continue
            if not words & (_NUMBERED_WORDS | _ID_WORDS) and (
                all(_PLACE_VALUE.fullmatch(part) for part in _BETWEEN.split(said))
                or ("target" in words and _BARE_PLACE.fullmatch(said))
            ):
                continue
            if words & _LIBRARY_WORDS and said.lower() in self._libraries:
                continue
            if named or written:
                return False
            given = given or not about
        if reads_as(entry, _PROGRAM_STATEMENT) and _usable(entry):
            data = _structured(entry)
            for key in _PROGRAM_KEYS:
                value = data.get(key) if isinstance(data, Mapping) else None
                if isinstance(value, str) and value.strip():
                    return self._is_the_sample(_unquoted(value), names)
        if opens and given and not own:
            return False
        return own or None

    @cached_property
    def _libraries(self) -> frozenset[str]:
        """The libraries the pack read in the sample's import table."""
        from malspark.reporting.ledger_projection import whole_import_reads

        reads = whole_import_reads(self._pack)
        modules = {module.lower() for _id, rows in reads for module, _function in rows if module}
        return frozenset(modules | {module.rsplit(".", 1)[0] for module in modules})

    def _is_the_sample(self, value: str, names: Collection[str]) -> bool:
        """Whether ``value`` names the sample: by a path the pack read it under, one of
        ``names``, or a digest."""
        name = _basename(value)
        if (name and (value in names or name in names)) or value.lower() in self._own_digests:
            return True
        if not self._pack_paths:
            return False
        # A server may hold the program under its digest, or without its extension.
        stems = {_basename(path).split(".", 1)[0].lower() for path in self._pack_paths}
        stem = name.split(".", 1)[0].lower()
        if stem in stems and (stem == name.lower() or _SHA256.fullmatch(stem)):
            return True
        return self._file_of_path(value) == ""


def _reads_as_a_file(value: str, words: Collection[str]) -> bool:
    """Whether a value is written as a digest, a path, a file's name or a sandbox item.

    ``words`` are its argument's: a command is read word by word, and a name
    or a place in a program may hold a dot or a slash.
    """
    if not _COMMAND_WORDS.isdisjoint(words):
        return any(
            _DIGEST.fullmatch(part) or _FILE_NAME.fullmatch(part) or _LONG_PATH.fullmatch(part)
            for part in _COMMAND_PART.findall(value)
        )
    if len(value) > _LONGEST_NAME:
        return False
    if _DIGEST.fullmatch(value) or _ROOTED.match(value):
        return True
    if is_item_id(value) or _NUMBERED_ITEM.fullmatch(value):
        return True
    if not _PLACED_WORDS.isdisjoint(words):
        return False
    if _FILE_NAME.fullmatch(_basename(value)):
        return True
    if not _NAME_WORDS.isdisjoint(words):
        return False
    return bool(_RELATIVE.fullmatch(value) or _ANY_FILE_NAME.fullmatch(value))


def surely_of_the_sample(
    entries: Sequence[Any], names: Collection[str] = ()
) -> Callable[[Any], bool]:
    """Whether each of ``entries`` is certainly about the sample (:meth:`_Files.surely_the_sample`).

    For a sentence that would be false of another file. What places a row or a
    root asks :func:`files_read`, which takes a call that names no path as the
    program its server holds. Ask it only of the entries it was built from.
    """
    return _Files(list(entries), names).surely_the_sample


def files_read(entries: Sequence[Any]) -> Callable[[Any], str | None]:
    """Which file each of ``entries`` is about, as one lookup (:class:`_Files`).

    The lookup answers ``""`` for the sample, another file's name (the leading
    digits of its SHA-256, or its path quoted) for any other, and ``None`` for
    a call whose ``carved_path`` names no one file. Ask it only of the entries
    it was built from.
    """
    return _Files(list(entries)).of


# -- each file's layout ------------------------------------------------------------


@dataclass
class _Stated:
    """What the run's answers state of one file's layout, gathered in one pass."""

    sections: dict[str, _Section] = field(default_factory=dict)
    bases: dict[int, None] = field(default_factory=dict)
    ranges: list[tuple[int, int, int]] = field(default_factory=list)
    starts: dict[int, None] = field(default_factory=dict)
    # Function starts written as virtual addresses, read against the bases.
    virtual_starts: list[int] = field(default_factory=list)
    extent: int = 0


def _gather(entry: Any, stated: _Stated) -> None:
    data = _structured(entry)
    reader = _reader(entry)
    for start, spans in (getattr(entry, "function_ranges", None) or {}).items():
        first = _hex(start)
        for span in spans if isinstance(spans, list) else ():
            if first is not None and isinstance(span, list | tuple) and len(span) == 2:
                begin, end = _hex(span[0]), _hex(span[1])
                if begin is not None and end is not None and end > begin:
                    stated.ranges.append((begin, end, first))
    if not isinstance(data, Mapping):
        return
    for holder in (data, data.get("meta")):
        if not isinstance(holder, Mapping):
            continue
        for key in ("image_base", "imagebase"):
            base = _hex(holder.get(key)) if holder.get(key) is not None else None
            if base and base % _BASE_ALIGNMENT == 0:
                stated.bases.setdefault(base, None)
        for key in ("size_of_image", "image_size"):
            size = _measure(holder.get(key))
            if size:
                stated.extent = max(stated.extent, size)
    if reader == "pe_header":
        for row in _rows(data, "sections"):
            rva = _hex(row.get("virtual_address"))
            name = str(row.get("name") or "").strip()
            if rva is None or not name or name in stated.sections:
                continue
            stated.sections[name] = _Section(
                name=name,
                rva=rva,
                size=_measure(row.get("virtual_size")) or 0,
                raw=_measure(row.get("raw_offset")) or 0,
                raw_size=_measure(row.get("raw_size")) or 0,
                executable=_marks_code(row.get("characteristics")),
            )
        for row in _rows(data, "export_rows"):
            rva = _hex(row.get("rva"))
            if rva is not None:
                stated.starts.setdefault(rva, None)
        entry_point = data.get("entry_point")
        if isinstance(entry_point, int) and not isinstance(entry_point, bool) and entry_point > 0:
            stated.starts.setdefault(entry_point, None)
    elif reader == "function_table":
        for row in _rows(data, "rows"):
            rva = _hex(row.get("offset"))
            if rva is not None:
                stated.starts.setdefault(rva, None)
        callees = data.get("other_callees")
        for start, called in callees.items() if isinstance(callees, Mapping) else ():
            stated.virtual_starts.extend(
                v
                for v in (_hex(start), *map(_hex, called if isinstance(called, list) else ()))
                if v is not None
            )
        for key in ("callers", "callees"):
            stated.virtual_starts.extend(
                v
                for v in map(_hex, data.get(key) or [] if isinstance(data.get(key), list) else [])
                if v is not None
            )


def layouts_of(entries: Iterable[Any], files: _Files) -> dict[str, Layout]:
    """Each file's layout as the ledger states it, read once: the sample under ``""``."""
    stated: dict[str, _Stated] = {}
    for entry in entries:
        if not _usable(entry):
            continue
        file = files.of(entry)
        if file is None:
            continue
        _gather(entry, stated.setdefault(file, _Stated()))
    out: dict[str, Layout] = {}
    for file, held in stated.items():
        plain = Layout(sections=tuple(held.sections.values()), bases=tuple(held.bases))
        starts = dict(held.starts)
        for value in held.virtual_starts:
            starts.setdefault(plain.rvas_of(value)[0], None)
        out[file] = Layout(
            sections=plain.sections,
            bases=plain.bases,
            functions=tuple(held.ranges),
            starts=tuple(starts),
            extent=held.extent,
        )
    return out


@dataclass(frozen=True)
class PlacedText:
    """A text a declared row states at a file offset, placed through its file's own section
    table: the file (``""`` the sample), the offset from the image base, the file offset,
    the section holding it, the text and the entry stating it."""

    file: str
    rva: int
    offset: int
    section: str
    text: str
    entry: str


def placed_texts(entries: Iterable[Any]) -> tuple[dict[str, Layout], list[PlacedText]]:
    """Each file's layout (:func:`layouts_of`), and each text a declared row of a usable entry
    states at a file offset, placed through its file's own section table
    (:meth:`Layout.rva_of_offset`).

    A row is read by its tool's declared paths (``core.tool_declarations.select``), never by
    the tool's name: its ``rows``, a ``places`` key naming a file offset
    (:data:`_OFFSET_PLACES`) and its ``text`` value. A tool declaring no such row places
    none, nor does a file whose answers state no section table. A row lying in a section its
    file marks as code is left out: bytes of code a strings pass read as printable are no
    text the file stores. One pass over the entries and their rows.
    """
    from malspark.core.tool_declarations import select

    entries = list(entries)
    files = _Files(entries)
    layouts = layouts_of(entries, files)
    out: list[PlacedText] = []
    for entry in entries:
        if not _usable(entry):
            continue
        facts = facts_of(entry)
        if facts is None or not facts.rows or "text" not in (facts.values or {}):
            continue
        offsets = [path for name, path in (facts.places or {}).items() if name in _OFFSET_PLACES]
        file = files.of(entry) if offsets else None
        layout = layouts.get(file) if file is not None else None
        if file is None or layout is None or not layout.sections:
            continue
        for row in select(_structured(entry), facts.rows):
            if not isinstance(row, Mapping):
                continue
            texts = [
                t
                for t in _flat(select(row, facts.values["text"]))
                if isinstance(t, str) and t.strip()
            ]
            for path in offsets if texts else ():
                for value in _flat(select(row, path)):
                    offset = _hex(value)
                    rva = layout.rva_of_offset(offset) if offset is not None else None
                    section = layout.section_at(rva) if rva is not None else None
                    if offset is None or rva is None or section is None or section.executable:
                        continue
                    out.extend(
                        PlacedText(file, rva, offset, section.name, text, str(entry.id))
                        for text in texts
                    )
    return layouts, out


# -- facts one answer states that place another's rows ------------------------------


@dataclass
class _Joins:
    """Facts one answer states that place another's rows: read in a first pass."""

    # ``(file, call site, decoded text)`` to the blob the decoder read there.
    blob_of: dict[tuple[str, int, str], int] = field(default_factory=dict)
    # ``(file, call site)`` for every call site the decoder ties to a blob.
    blob_calls: set[tuple[str, int]] = field(default_factory=set)
    # A command line to every process the sandbox recorded with it.
    processes_of_command: dict[str, dict[int, None]] = field(default_factory=dict)
    # A connection, its two ends in either order, to the end it was first seen going to.
    flow_ends: dict[tuple[str, tuple[str, str], tuple[str, str]], tuple[str, str]] = field(
        default_factory=dict
    )
    # A sandbox network item's id to its kind and row, as an answer in the ledger holds it.
    network_items: dict[str, tuple[str, Any]] = field(default_factory=dict)
    # Every process the run's answers name, by its task and id and by the
    # guest's pid (``schemas.process_identity``).
    identities: ProcessIdentities = field(default_factory=ProcessIdentities)
    # Each id a process listing states, with the processes of that id in the
    # listing's order: a process item's repeat (``proc:87.2``) is the second.
    listed: dict[str, list[ProcessKey]] = field(default_factory=dict)
    # A sandbox signature item's id to the item, as an answer holds it.
    signature_items: dict[str, Mapping[str, Any]] = field(default_factory=dict)
    # Whether the run read a process listing a command line is joined against.
    listing_read: bool = False


def _flow_key(
    proto: Any, src: Any, sport: Any, dst: Any, dport: Any
) -> tuple[str, tuple[str, str], tuple[str, str]] | None:
    if src in (None, "") or sport in (None, "") or dst in (None, "") or dport in (None, ""):
        return None
    one, other = (str(src), str(sport)), (str(dst), str(dport))
    return (str(proto or "").lower(), min(one, other), max(one, other))


def _flow_rows(entry: Any) -> list[dict[str, Any]]:
    """The connections one answer states, as ``proto, src, sport, dst, dport`` rows.

    A flow table (``reader: flow_table``) states them as conversation, TCP and
    UDP rows of its structured answer; a packet listing (``reader:
    packet_lines``) as one packet per line of its text.
    """
    reader = _reader(entry)
    if reader == "flow_table":
        data = _structured(entry)
        rows = [dict(r) for r in _rows(data, "conversations")]
        rows += [{**r, "proto": "tcp"} for r in _rows(data, "tcp")]
        rows += [{**r, "proto": "udp"} for r in _rows(data, "udp")]
        return rows
    if reader == "packet_lines":
        out: list[dict[str, Any]] = []
        for line in str(getattr(entry, "output", "") or "").splitlines():
            match = _PACKET_LINE.match(line.strip())
            if match:
                out.append(
                    {
                        "proto": match["proto"],
                        "src": match["src"],
                        "sport": match["sport"],
                        "dst": match["dst"],
                        "dport": match["port"],
                    }
                )
        return out
    return []


def _joins(entries: Iterable[Any], files: _Files) -> _Joins:
    found = _Joins()
    for entry in entries:
        if not _usable(entry):
            continue
        kind = _kind(entry)
        data = _structured(entry)
        if kind == "decoded_strings":
            file = files.of(entry)
            if file is None:
                continue
            from malspark.tools.string_blobs import decoder_row

            for row in _rows(data, "results"):
                link = decoder_row(row)
                call = _hex(link.get("called_at_rva")) if isinstance(link, Mapping) else None
                blob = _hex(row.get("rva"))
                if call is not None and blob is not None:
                    found.blob_calls.add((file, call))
                    found.blob_of.setdefault((file, call, _fold(row.get("text"))), blob)
        elif kind == "sandbox_processes":
            found.listing_read = True
            rows = _rows(data, "processes")
            for row in rows:
                command = str(row.get("command_line") or "").strip()
                if command and isinstance(row.get("pid"), int):
                    found.processes_of_command.setdefault(command, {})[int(row["pid"])] = None
            # One listing's processes of each id in its order, a pair it holds
            # twice at both places; a process an earlier answer listed is kept
            # where it was.
            here: dict[str, list[ProcessKey]] = {}
            for listed in found.identities.add_listing(
                (row.get("pid"), row.get("task"), row.get("guest_pid")) for row in rows
            ):
                if listed is not None:
                    here.setdefault(listed.id, []).append(listed)
            for held_id, keys in here.items():
                order = found.listed.setdefault(held_id, [])
                order.extend([key for key in keys if key not in order] if order else keys)
        found.identities.read_answer(data, _indicator_paths(entry))
        if (
            _reader(entry) == "report_items"
            and isinstance(data, Mapping)
            and data.get("section") == "signatures"
        ):
            for row in _rows(data, "items"):
                if isinstance(row.get("id"), str) and isinstance(row.get("indicators"), list):
                    found.signature_items.setdefault(row["id"].lower(), row)
        if (
            _reader(entry) == "report_items"
            and isinstance(data, Mapping)
            and data.get("section") == "network"
        ):
            for row in _rows(data, "items"):
                if isinstance(row.get("id"), str):
                    found.network_items.setdefault(
                        row["id"].lower(), (str(row.get("kind") or ""), row.get("fields"))
                    )
        elif kind == "sandbox_network" and _whole_network_answer(entry):
            number = 0
            for kind in NETWORK_KINDS:
                rows = data.get(kind)
                for row in rows if isinstance(rows, list) else ():
                    number += 1
                    found.network_items.setdefault(f"net:{number}", (kind, row))
        for row in _flow_rows(entry):
            key = _flow_key(
                row.get("proto"), row.get("src"), row.get("sport"), row.get("dst"), row.get("dport")
            )
            if key is not None:
                found.flow_ends.setdefault(key, (str(row["dst"]), str(row["dport"])))
    return found


def _indicator_paths(entry: Any) -> tuple[str, ...]:
    """Where the entry's kind declares its answer holds a signature's indicator rows."""
    from malspark.core.builtin_declarations import RECORD_PARTS_OF_KIND

    if not _usable(entry):
        return ()
    return RECORD_PARTS_OF_KIND.get(_kind(entry), ())


def _process_root(joins: _Joins, pid: Any, task: Any = "") -> str:
    """The root of the process ``pid`` names in ``task``, as the run's identities write it.

    A row that states no task names the process of its id in the one task
    that lists it; ``""`` where several tasks do, and where a listing holds
    the id twice in its task, with the task stated or without.
    """
    number = pid_of(pid)
    if not number:
        return _process(pid)
    if task:
        key = ProcessKey(str(task), number)
    else:
        held = joins.identities.keys(number, alias=False)
        if len(set(held)) > 1:
            return ""
        key = held[0] if held else ProcessKey("", number)
    if joins.identities.twice(key):
        return ""
    return _process(joins.identities.written(key))


def _indicator_roots(
    found: EntryRoots,
    indicators: Iterable[Any],
    joins: _Joins,
    values: Iterable[Any] = (),
    *,
    by_image: bool = True,
) -> None:
    """Each indicator row's roots: the process that acted and the one acted on.

    A row naming processes the report does not settle gives none and says so;
    a row naming no process gives none either (``SIGNATURE_UNPLACED``).
    ``by_image`` says whether a process's image names its root.
    """
    shared = list(values)
    for row in indicators:
        if not isinstance(row, Mapping):
            continue
        said = [row.get("description"), row.get("signature"), *shared]
        roots = [
            (root, process)
            for process, task in indicator_processes(row)
            if (root := _process_root(joins, process.get("id"), task))
        ]
        for root, process in roots:
            found.add(root, values=[*said, process.get("image")] if by_image else said)
        if roots:
            continue
        named = any(isinstance(row.get(key), Mapping) for key in ("process", "target"))
        found.unplace(INDICATOR_UNSETTLED if named else SIGNATURE_UNPLACED, values=said)


def _item_indicator_roots(
    found: EntryRoots, item: str, row: Mapping[str, Any], joins: _Joins, values: Iterable[Any]
) -> None:
    """The roots of every indicator the report states for a signature item, listed or not.

    An item lists the head of its indicators and names the processes the others
    name (``indicators_left_out``, ``SignatureIndicators.of_item``): each is a
    root as a listed row's is. One recorded without those names does not say
    whose the others are (:data:`SIGNATURE_ITEM_CUT`), nor does one that counts
    more processes than it names (``processes_total``): an image it holds may
    be one of theirs too, so only a process's number names a root there.
    """
    said = list(values)
    every = True
    rows = [one for one in row.get("indicators") or [] if isinstance(one, Mapping)]
    rest = row.get("indicators_left_out")
    if rows and isinstance(rest, Mapping):
        held = rest.get("processes")
        if not isinstance(held, list):
            found.unplace(SIGNATURE_ITEM_CUT.format(entry=item), values=said)
        else:
            named = [one for one in held if isinstance(one, Mapping)]
            rows += [{"task": one.get("task"), "process": one} for one in named]
            rows += [{}] if rest.get("naming_no_process") else []
            every = not rest.get("processes_total")
    if not every:
        images = [
            process.get("image") for one in rows for process, _task in indicator_processes(one)
        ]
        found.unplace(SIGNATURE_ITEM_CUT.format(entry=item), values=images)
    _indicator_roots(found, rows, joins, values=said, by_image=every)


def _whole_network_answer(entry: Any) -> bool:
    """Whether a ``sandbox_network`` answer lists every row: asked for no page, and cut nowhere."""
    data = _structured(entry)
    args = getattr(entry, "args", None) or {}
    if not isinstance(data, Mapping) or args.get("offset") or args.get("limit"):
        return False
    return not any(str(key).endswith(("_total", "_next_offset", "shortened")) for key in data)


def _item_root(item: str, joins: _Joins) -> tuple[str, str]:
    """``(root, "")`` for a sandbox item id the run's index holds, or ``("", why none)``."""
    if split_qualifier(item)[0]:
        return "", ITEM_LATER_RUN.format(item=item)
    prefix, _, rest = item.partition(":")
    section = SECTION_OF_PREFIX.get(prefix, "")
    if section == "processes":
        pid, dot, repeat = rest.partition(".")
        if not pid.isdigit():
            return "", ITEM_NO_PID
        if dot and not (repeat.isdigit() and int(repeat) >= 1):
            # A repeat is counted from 2 (``proc:87.2``); ``.0`` is no place.
            return "", REPEAT_UNPLACED.format(item=item)
        order = joins.listed.get(pid_of(pid)) or []
        if not order:
            # No listing in the ledger holds the id: the item's own number.
            return _process(pid), ""
        at = int(repeat) - 1 if dot else 0
        if at < len(order) and not joins.identities.twice(order[at]):
            return _process(joins.identities.written(order[at])), ""
        return "", ITEM_UNSETTLED.format(item=item)
    if section == "signatures":
        roots = _signature_item_roots(item, joins)
        if roots is not None and len(roots.roots) > 1:
            # Which of its processes a statement read is the statement's to say.
            return "", ROWS_UNCHOSEN.format(entry=item)
        if roots is None or not roots.roots or roots.unplaced_values:
            return "", (roots.first_reason if roots is not None else "") or SIGNATURE_ITEM_UNREAD
        return roots.roots[0], ""
    if section != "network":
        return "", ITEM_UNPLACED.format(section=section)
    held = joins.network_items.get(item)
    if held is None:
        return "", ITEM_ROW_UNREAD.format(item=item)
    kind, row = held
    if not isinstance(row, Mapping):
        return "", ITEM_UNPLACED.format(section=section)
    if kind in ("tcp", "udp"):
        label = _flow_of({**row, "proto": kind}, joins)
        return (label, "") if label else ("", ITEM_UNPLACED.format(section=section))
    if kind == "dns":
        name = dns_row_name(row).rstrip(".")
        return (
            (DNS_ROOT.format(name=_written(name)), "")
            if name
            else (
                "",
                ITEM_UNPLACED.format(section=section),
            )
        )
    return "", ITEM_UNPLACED.format(section=section)


def _signature_item_roots(item: str, joins: _Joins) -> EntryRoots | None:
    """The roots a signature item's indicator rows give, ``None`` where no answer holds them."""
    row = joins.signature_items.get(item)
    if row is None or not row.get("indicators"):
        return None
    found = EntryRoots()
    _item_indicator_roots(found, item, row, joins, values=(item,))
    return found


def signature_root(name: Any) -> str:
    """The root a sandbox signature's row gives by its name."""
    return SIGNATURE_ROOT.format(name=_written(name))


def is_run_root(root: str) -> bool:
    """Whether a root is what a sandbox or a capture recorded, a signature's name included."""
    return str(root).startswith((*_RUN_ROOT_OPENINGS, SIGNATURE_ROOT.split("{", 1)[0]))


def _process(pid: Any) -> str:
    return PROCESS_ROOT.format(pid=pid)


def picks_none(citation: str) -> str:
    """The reason of a citation of several rows a statement's words pick out none of."""
    return NAMES_NO_ROW.format(entry=citation)


def no_row_names_technique(entry: str) -> str:
    """The reason of an asserting entry none of whose rows that give a root names the technique."""
    return NO_ROW_NAMES_TECHNIQUE.format(entry=entry)


def _flow(proto: Any, dst: Any, port: Any) -> str:
    return FLOW_ROOT.format(proto=str(proto or "").lower(), host=_written(dst), port=port)


def _flow_of(row: Mapping[str, Any], joins: _Joins) -> str | None:
    """The flow a connection row belongs to: one label for both of its directions."""
    key = _flow_key(
        row.get("proto"), row.get("src"), row.get("sport"), row.get("dst"), row.get("dport")
    )
    if key is not None and key in joins.flow_ends:
        host, port = joins.flow_ends[key]
        return _flow(row.get("proto"), host, port)
    if row.get("dst") and row.get("dport") not in (None, ""):
        return _flow(row.get("proto"), row["dst"], row["dport"])
    return None


def _address_list(value: Any) -> list[Any]:
    """The addresses a list argument gives: its items, or a string's comma-separated parts."""
    return list(value) if isinstance(value, list | tuple) else str(value or "").split(",")


def _addresses_given(entry: Any, args: Mapping[str, Any]) -> list[Any]:
    """The address values a call was given, as ``_read_entry`` tries them, empty ones left out."""
    given = [args[key] for key in entry_address_arguments(entry) if args.get(key) not in (None, "")]
    for key in _ADDRESS_LIST_ARGS:
        given += [i for i in _address_list(args.get(key)) if i is not None and str(i).strip()]
    return given


def _place(found: EntryRoots, rva: int, **kwargs: Any) -> None:
    found.add(found.layout.label(rva), rva=rva, **kwargs)


def _address_root(found: EntryRoots, value: Any, **kwargs: Any) -> bool:
    """Add the root of an address a tool wrote, read as its file's coordinates allow."""
    number = _hex(value)
    if number is None:
        return False
    # An entry placed by its server's last named program, at an address that
    # program cannot hold, is about some other program: no root of this one.
    if found.by_program and not found.layout.holds(number):
        found.unplace(
            OUTSIDE_PROGRAM,
            values=kwargs.get("values", ()),
            techniques=kwargs.get("techniques", ()),
        )
        return False
    _place(found, found.layout.rvas_of(number)[0], **kwargs)
    return True


def _offset_root(found: EntryRoots, offset: int, **kwargs: Any) -> bool:
    """Add the root of a file offset, or say why it has none. ``True`` when placed."""
    layout = found.layout
    rva = layout.rva_of_offset(offset)
    if rva is not None:
        _place(found, rva, **kwargs)
        return True
    if layout.offsets_unplaceable():
        found.unplace(
            OFFSET_UNPLACED,
            values=kwargs.get("values", ()),
            techniques=kwargs.get("techniques", ()),
        )
        return False
    found.add(FILE_OFFSET_ROOT.format(offset=f"{offset:#x}"), **kwargs)
    return True


def _match_offsets_root(found: EntryRoots, row: Mapping[str, Any], offset: int) -> None:
    """Tie each of a strings row's ``match_offsets`` to the root its run's ``offset`` placed.

    A text the pattern matched inside the run is the run's text: where it
    starts names the run's root as the run's start does.
    """
    inner = row.get("match_offsets")
    for at in inner if isinstance(inner, list) else ():
        number = _hex(at)
        if number is not None:
            found.by_match_offset.setdefault(number, _offset_label(found, offset))


def _offset_label(found: EntryRoots, offset: int) -> str:
    """The root :func:`_offset_root` placed a file offset at, as the entry names it."""
    rva = found.layout.rva_of_offset(offset)
    if rva is not None:
        return found.named(found.layout.label(rva))
    return found.named(FILE_OFFSET_ROOT.format(offset=f"{offset:#x}"))


def _read_pe_info(found: EntryRoots, data: Mapping[str, Any]) -> None:
    found.add(PE_HEADER)
    imports = _rows(data, "imports")
    if imports:
        found.add(
            IMPORT_TABLE,
            words=[r.get("function") for r in imports] + [r.get("dll") for r in imports],
        )
    exports = [e for e in data.get("exports") or [] if isinstance(e, str | Mapping)]
    if exports:
        found.add(
            EXPORT_TABLE,
            words=[e.get("name") if isinstance(e, Mapping) else e for e in exports],
        )
    for row in _rows(data, "sections"):
        name = str(row.get("name") or "").strip()
        if name:
            found.add(SECTION_ROOT.format(name=_written(name)), words=(name,))
    resources = data.get("resources") or []
    if resources:
        found.add(
            RESOURCE_TABLE,
            words=[r.get("name") if isinstance(r, Mapping) else r for r in resources],
        )
    if data.get("pdb_path"):
        found.add(DEBUG_DIRECTORY, values=(data.get("pdb_path"),))
    overlay = data.get("overlay")
    if isinstance(overlay, Mapping) and overlay.get("present"):
        found.add(OVERLAY)


def _read_function_index(found: EntryRoots, data: Any) -> None:
    """The pack's index answer by its rows; the served one by the rows its lines state."""
    for row in _rows(data, "rows"):
        rva = _hex(row.get("offset"))
        if rva is None:
            continue
        words = list(row.get("names") or [])
        values: list[Any] = []
        for key in ("imports", "slot_calls", "resolved"):
            words += [c.get("name") for c in _rows(row, key)]
        for key in ("decoded_strings", "plain_strings"):
            values += [c.get("text") for c in _rows(row, key)]
        _place(found, rva, words=words, values=values)
    if not isinstance(data, Mapping):
        return
    lines: list[str] = []
    for key in ("table", "row"):
        if isinstance(data.get(key), str):
            lines += data[key].splitlines()
    for line in lines:
        match = _SERVED_ROW.match(line.strip())
        if match is None:
            continue
        address = _hex(match.group(1))
        if address is None:
            continue
        # The names as the row quotes them, in the pack's escaping.
        names = [name for name, closed in _SERVED_NAME.findall(match.group(2)) if closed]
        _place(found, found.layout.rvas_of(address)[0], words=names, values=names)


def _read_transform(found: EntryRoots, data: Any) -> None:
    """A byte transform's root: where its input range starts, or the sentence saying why none.

    The answer states the range's offset from the image base when a section
    holds its start, and a ``no:`` sentence when none does or the file is not
    an image; the steps and the output add no place of their own.
    """
    held = data.get("input") if isinstance(data, Mapping) else None
    if not isinstance(held, Mapping):
        return
    rva = _hex(held.get("rva")) if held.get("rva") is not None else None
    if rva is not None:
        _place(found, rva)
        return
    place = held.get("place")
    if isinstance(place, str) and place.startswith("no:"):
        found.reason = place


def _read_unpack(found: EntryRoots, data: Any) -> None:
    """An unpacking's root: where the compressed data it read starts, or why it read none.

    The packed file's own layout places the offset (in the section UPX wrote
    the stream to); the unpacked program is a file of its own, named by the
    digest the answer states, and adds no place to this entry. A file the
    reader did not unpack gives the ``no:`` sentence its answer states.
    """
    if not isinstance(data, Mapping):
        return
    header = data.get("pack_header")
    offset = _hex(header.get("compressed_data_offset")) if isinstance(header, Mapping) else None
    if offset is not None:
        _offset_root(found, offset)
        return
    said = data.get("unpacked")
    if isinstance(said, str) and said.startswith("no:"):
        found.reason = said


def _command_root(
    found: EntryRoots, command: str, joins: _Joins, techniques: Iterable[str]
) -> None:
    """The one process a command line belongs to, or why it gives none."""
    pids = list(joins.processes_of_command.get(command, ()))
    if len(pids) == 1:
        found.add(_process(pids[0]), values=(command,), techniques=techniques)
    elif pids:
        found.unplace(SHARED_COMMAND, values=(command,), techniques=techniques)
    else:
        found.unplace(
            MATCH_UNPLACED if joins.listing_read else MATCH_NO_LISTING,
            values=(command,),
            techniques=techniques,
        )


# The declared places a row's root is read from, by the coordinate each states
# (``ToolFacts.places``): a file offset; an offset from the image base (a
# place, a call site, the start of the function a row is in); an address as a
# tool writes it, one or a list; a sandbox process id; a command line, joined
# to the process that ran it.
_OFFSET_PLACES = frozenset({"offset", "instance_offset"})
_RVA_PLACES = frozenset({"rva", "call_site", "function"})
_ADDRESS_PLACES = frozenset({"address", "addresses"})
_PROCESS_PLACES = frozenset({"pid"})
_COMMAND_PLACES = frozenset({"command_line"})


def _flat(values: Iterable[Any]) -> list[Any]:
    """The values a path named, a list among them read as its items."""
    out: list[Any] = []
    for value in values:
        out.extend(value if isinstance(value, list | tuple) else (value,))
    return out


def _read_declared_rows(found: EntryRoots, facts: Any, data: Any, tool: str, joins: _Joins) -> None:
    """The roots of an answer whose kind has no reader of its own, read by its declared paths.

    Each row (``rows``) gives a root per place its declared ``places`` name,
    read in the coordinate the place's name states, with the row's declared
    ``values`` and the technique ids it names; a row that gives none says why.
    """
    from malspark.core.tool_declarations import select

    for row in select(data, facts.rows):
        if not isinstance(row, Mapping):
            continue
        values = [v for path in facts.values.values() for v in _flat(select(row, path))]
        tids = found.techniques_of(row)
        placed = False
        for name, path in facts.places.items():
            for value in _flat(select(row, path)):
                if name in _OFFSET_PLACES:
                    offset = _hex(value)
                    if offset is not None:
                        found.coordinate = "offset"
                        placed = (
                            _offset_root(found, offset, values=values, techniques=tids) or placed
                        )
                elif name in _RVA_PLACES:
                    rva = _hex(value)
                    if rva is not None:
                        _place(found, rva, values=values, techniques=tids)
                        placed = True
                elif name in _ADDRESS_PLACES:
                    placed = _address_root(found, value, values=values, techniques=tids) or placed
                elif name in _PROCESS_PLACES and value not in (None, ""):
                    found.add(_process(value), values=values, techniques=tids)
                    placed = True
                elif name in _COMMAND_PLACES and isinstance(value, str) and value.strip():
                    _command_root(found, value.strip(), joins, tids)
                    placed = True
        if not placed:
            found.unplace(
                ROW_NOTHING_TO_PLACE.format(tool=tool),
                values=values,
                techniques=tids,
                alone=NOTHING_TO_PLACE.format(tool=tool),
            )


# The readings ``_read_entry`` gives an entry, in the order they are tried:
# each is a declared kind, reader or consumer table of
# ``builtin_declarations.CONSUMER_KINDS``; ``declared_rows`` is a kind with no
# reading of its own whose declaration gives rows and places; ``call_address``
# is everything else, placed by the address its call was given.
_KIND_BRANCHES: tuple[tuple[str, str], ...] = (
    ("strings", "strings"),
    ("decoded_strings", "decoded_strings"),
    ("api_hash_resolution", "api_hash_resolution"),
    ("capability_rules", "capability_rules"),
    ("iocs_with_context", "iocs_with_context"),
    ("sandbox_processes", "sandbox_processes"),
    ("event_rules", "event_rules"),
    ("command_match", "command_match"),
    ("sandbox_signatures", "sandbox_signatures"),
    ("signature_rules", "signature_rules"),
)
_READER_BRANCHES: dict[str, str] = {
    "emulated_strings_with_call_sites": "emulated_strings_with_call_sites",
    "function_table": "function_table",
    "byte_transform": "byte_transform",
    "unpacked_image": "unpacked_image",
    "flow_table": "flows",
    "packet_lines": "flows",
    "dns_query_lines": "dns_query_lines",
    "report_items": "report_items",
}
# The order the chain tries them in, the reader branches among the kinds.
BRANCH_ORDER: tuple[str, ...] = (
    "reference",
    "whole_file",
    "assessment",
    "pe_header",
    "import_listing",
    "export_listing",
    "strings",
    "emulated_strings_with_call_sites",
    "decoded_strings",
    "api_hash_resolution",
    "capability_rules",
    "function_table",
    "byte_transform",
    "unpacked_image",
    "iocs_with_context",
    "sandbox_processes",
    "flows",
    "dns_query_lines",
    "event_rules",
    "command_match",
    "sandbox_signatures",
    "report_items",
    "signature_rules",
)


def _shaped_otherwise(facts: Any) -> bool:
    """Whether a tool declares rows and places other than its kind's reader was written for.

    Such a tool's answer has another shape than its kind's own reading reads,
    so it is read by its declared paths; a tool shaped as the built-in of its
    kind is read by that kind's reading. The reference is the shape that
    reading's code was written for (``declared_reading.reader_reference_facts``),
    for a live entry and a stored one alike, never the declarations shipped
    now, so a run reads the same whatever they say.
    """
    if not (facts.rows and facts.places):
        return False
    reference = reader_reference_facts(facts.kind)
    if reference is None:
        return False
    return (facts.rows, facts.places) != (reference.rows, reference.places)


def reading_branch(entry: Any) -> str:
    """The reading ``_read_entry`` gives ``entry``, by its tool's declared kind and reader.

    The first branch of :data:`BRANCH_ORDER` the entry's facts select;
    ``declared_rows`` for a kind with none whose declaration gives rows and
    places; ``call_address`` otherwise.
    """
    if reads_as(entry, _REFERENCE):
        return "reference"
    if reads_as(entry, _WHOLE_FILE):
        return "whole_file"
    if reads_as(entry, _FILE_ASSESSMENT):
        return "assessment"
    facts = facts_of(entry)
    if facts is not None and _shaped_otherwise(facts):
        return "declared_rows"
    kind = facts.kind if facts is not None else ""
    reader = facts.reader if facts is not None else ""
    selected = {name for k, name in _KIND_BRANCHES if k == kind}
    if reader in _READER_BRANCHES:
        selected.add(_READER_BRANCHES[reader])
    if reader == "pe_header":
        selected.add("pe_header")
    if reads_as(entry, _IMPORT_LISTING):
        selected.add("import_listing")
    if reads_as(entry, _EXPORT_LISTING):
        selected.add("export_listing")
    for name in BRANCH_ORDER:
        if name in selected:
            return name
    if facts is not None and facts.rows and facts.places:
        return "declared_rows"
    return "call_address"


def _read_entry(entry: Any, found: EntryRoots, joins: _Joins) -> EntryRoots:
    """One entry's roots, read from its own answer and arguments against its file's layout."""
    tool = _tool(entry)
    if getattr(entry, "ok", True) is False:
        found.reason = FAILED
        return found
    branch = reading_branch(entry)
    if branch == "reference":
        found.reason = REFERENCE.format(tool=tool)
        return found
    if branch == "whole_file":
        found.add(WHOLE_FILE)
        return found
    if branch == "assessment":
        found.add(EXTERNAL_ASSESSMENT)
        return found
    data = _structured(entry)
    args = getattr(entry, "args", None) or {}
    facts = facts_of(entry)
    if branch == "pe_header" and isinstance(data, Mapping):
        _read_pe_info(found, data)
    elif branch == "import_listing":
        found.add(IMPORT_TABLE, words=_WORD.findall(str(getattr(entry, "output", "") or "")))
    elif branch == "export_listing":
        found.add(EXPORT_TABLE, words=_WORD.findall(str(getattr(entry, "output", "") or "")))
    elif branch == "strings":
        found.coordinate = "offset"
        for row in _rows(data, "strings"):
            offset = _hex(row.get("offset"))
            if offset is not None and _offset_root(found, offset, values=(row.get("text"),)):
                _match_offsets_root(found, row, offset)
    elif branch == "emulated_strings_with_call_sites":
        for row in _rows(data, "strings"):
            text = row.get("string")
            call = _hex(row.get("called_at_rva"))
            if call is not None:
                blob = joins.blob_of.get((found.file, call, _fold(text)))
                if blob is not None:
                    _place(found, blob, values=(text,))
                elif (found.file, call) in joins.blob_calls:
                    found.unplace(BLOB_UNMATCHED, values=(text,))
                else:
                    _place(found, call, values=(text,))
                continue
            at = _hex(row.get("function_rva"))
            if at is not None:
                _place(found, at, values=(text,))
    elif branch == "decoded_strings":
        for row in _rows(data, "results"):
            blob = _hex(row.get("rva"))
            if blob is not None:
                _place(found, blob, values=(row.get("text"),))
    elif branch == "api_hash_resolution":
        for hit in _rows(data, "hits"):
            names = [r.get("name") for r in _rows(hit, "readings")]
            for place in _rows(hit, "occurrences"):
                rva = _hex(place.get("rva"))
                if rva is not None:
                    _place(found, rva, words=names)
    elif branch == "capability_rules":
        for row in _rows(data, "capabilities"):
            tids = found.techniques_of(row)
            rule = (row.get("rule"),)
            placed = False
            for address in row.get("addresses") or []:
                if _address_root(found, address, values=rule, techniques=tids):
                    placed = True
            if not placed:
                found.unplace(
                    ROW_NOTHING_TO_PLACE.format(tool=tool),
                    values=rule,
                    techniques=tids,
                    alone=NOTHING_TO_PLACE.format(tool=tool),
                )
    elif branch == "function_table":
        _read_function_index(found, data)
    elif branch == "byte_transform":
        _read_transform(found, data)
    elif branch == "unpacked_image":
        _read_unpack(found, data)
    elif branch == "iocs_with_context":
        for row in _rows(data, "iocs"):
            _address_root(found, row.get("address"), values=(row.get("value"),))
    elif branch == "sandbox_processes":
        for row in _rows(data, "processes"):
            if row.get("pid") is None:
                continue
            # A row naming no one process (an id two tasks or one task twice
            # list) gives no root.
            root = _process_root(joins, row["pid"], row.get("task"))
            if root:
                found.add(root, values=(row.get("command_line"), row.get("name")))
    elif branch == "flows":
        for row in _flow_rows(entry):
            label = _flow_of(row, joins)
            if label is not None:
                found.add(label, values=(row.get("dst"),))
        for row in _rows(data, "dns"):
            name = dns_row_name(row)
            if name:
                said = name.rstrip(".")
                found.add(DNS_ROOT.format(name=_written(said)), values=(said,))
    elif branch == "dns_query_lines":
        for line in str(getattr(entry, "output", "") or "").splitlines():
            match = _DNS_NAME_LINE.match(line.strip())
            if match:
                found.add(DNS_ROOT.format(name=match["name"]), values=(match["name"],))
    elif branch == "event_rules":
        for row in _rows(data, "matches"):
            fields = row.get("matched_fields")
            command = (
                str(fields.get("CommandLine") or "").strip() if isinstance(fields, Mapping) else ""
            )
            _command_root(found, command, joins, found.techniques_of(row))
    elif branch == "command_match":
        tids = _row_techniques(data)
        for command in args.get("command_lines") or []:
            _command_root(found, str(command or "").strip(), joins, tids)
    elif branch == "sandbox_signatures":
        for row in _rows(data, "signatures"):
            name = str(row.get("name") or "").strip()
            if name:
                found.add(
                    signature_root(name),
                    values=(name,),
                    techniques=found.techniques_of(row),
                )
                found.by_signature.setdefault(_fold(name), set()).add(
                    found.named(signature_root(name))
                )
        for path in _indicator_paths(entry):
            _indicator_roots(found, held_at_path(data, path), joins)
        if not found.roots:
            found.reason = found.first_reason or (
                SIGNATURE_NAMES_NONE if _rows(data, "signatures") else SIGNATURES_NONE
            )
    elif branch == "report_items":
        for row in _rows(data, "items"):
            item = str(row.get("id") or "").lower()
            fields = row.get("fields")
            values = (
                [fields.get(key) for key in ("command_line", "name", "process_name")]
                if isinstance(fields, Mapping)
                else []
            )
            indicators = row.get("indicators")
            if row.get("kind") == "signatures" and isinstance(indicators, list) and indicators:
                _item_indicator_roots(found, item, row, joins, values=[item, *values])
                continue
            label, reason = _item_root(item, joins)
            if label:
                found.add(label, values=[item, *values])
            else:
                # Beside its indicator rows' own reason, in one wording.
                if reason == SIGNATURE_ITEM_UNREAD:
                    reason = SIGNATURE_UNPLACED
                found.unplace(reason or ITEM_UNPLACED.format(section="report"), values=[item])
    elif branch == "signature_rules":
        found.coordinate = "offset"
        for row in _rows(data, "matches"):
            tids = found.techniques_of(row)
            rule = (row.get("rule"),)
            offsets = 0
            for hit in _rows(row, "strings"):
                for instance in [hit, *_rows(hit, "instances")]:
                    offset = _hex(instance.get("offset"))
                    if offset is None:
                        continue
                    offsets += 1
                    _offset_root(found, offset, values=rule, techniques=tids)
            if not offsets:
                found.add(WHOLE_FILE, values=rule, techniques=tids)
        if not found.roots and not found.first_reason:
            found.add(WHOLE_FILE)
    else:
        if facts is not None and facts.rows and facts.places:
            _read_declared_rows(found, facts, data, tool, joins)
        placed = bool(found.roots)
        for key in () if placed else entry_address_arguments(entry):
            if args.get(key) not in (None, "") and _address_root(found, args[key]):
                placed = True
                break
        if not placed:
            for key in _ADDRESS_LIST_ARGS:
                for item in _address_list(args.get(key)):
                    placed = _address_root(found, item) or placed
                if placed:
                    break
        if not placed and any(args.get(key) for key in _NAME_ARGS):
            # Every address given was tried above: one read as a number gave
            # no root only by lying outside the named program.
            given = _addresses_given(entry, args)
            if not given:
                found.reason = BY_NAME_ONLY
            elif any(_hex(value) is not None for value in given):
                found.reason = OUTSIDE_PROGRAM
            else:
                found.reason = ADDRESS_NOT_NUMBER
            return found
    if not found.roots and not found.reason:
        found.reason = found.first_reason or NOTHING_TO_PLACE.format(tool=tool or "the tool")
    return found


@dataclass
class RootCount:
    """The distinct roots behind a set of statements, and why the rest gave none.

    ``not_read`` holds one ``<entry id>: no: <reason>`` per cited entry that
    gave no root, and the one sentence for a statement citing nothing.
    """

    roots: list[str] = field(default_factory=list)
    not_read: list[str] = field(default_factory=list)
    _held: set[str] = field(default_factory=set, repr=False, compare=False)
    _said: set[str] = field(default_factory=set, repr=False, compare=False)

    def add(self, roots: Iterable[str], reasons: Iterable[str]) -> None:
        for root in roots:
            if root not in self._held:
                self._held.add(root)
                self.roots.append(root)
        for reason in reasons:
            if reason not in self._said:
                self._said.add(reason)
                self.not_read.append(reason)


class RunRoots:
    """Every entry's roots for one ledger, read once."""

    def __init__(self, ledger: Sequence[Any] | None) -> None:
        entries = list(ledger or ())
        files = _Files(entries)
        self.layouts = layouts_of(entries, files)
        self.layout = self.layouts.get("") or Layout()
        joins = _joins(entries, files)
        ordered = launch_ordered(entries)
        self._joins = joins
        self._pid_written = _pid_written()
        # The reasons a statement's or an assertion's reading gives where it
        # picks out none of a citation's rows.
        self._picks_none = picks_none
        self._no_row_names_technique = no_row_names_technique
        # The run's sandbox section index: an item id is read only against it.
        self.items: ItemIndex | None = item_index_of(entries)
        self.entries: dict[str, EntryRoots] = {}
        # Each entry's tool, lower-cased, and the entries whose tool lists
        # code (decompiled or as instructions), for what kind of reading it is.
        self.tools: dict[str, str] = {}
        self._listings: set[str] = set()
        # What each entry's answer states as a whole (``answer_facts``).
        self.answers: dict[str, AnswerFacts] = {}
        # The entries whose answer is not about the file's bytes: a reference
        # lookup, a third party's assessment of the whole file.
        self._reads_nothing_of_the_file: set[str] = set()
        for entry in entries:
            eid = str(getattr(entry, "id", "") or "").strip().lower()
            if not eid or getattr(entry, "repeated_of", None):
                continue
            self.tools[eid] = _tool(entry).lower()
            if entry_lists_any_code(entry):
                self._listings.add(eid)
            if reads_as(entry, _REFERENCE) or reads_as(entry, _FILE_ASSESSMENT):
                self._reads_nothing_of_the_file.add(eid)
            self.answers[eid] = answer_facts(_structured(entry), self.tools[eid])
            file = files.of(entry)
            if file is None:
                self.entries[eid] = EntryRoots(reason=FILE_UNTOLD)
                continue
            found = EntryRoots(
                layout=self.layouts.get(file) or Layout(),
                file=file,
                by_program=id(entry) in files.by_program,
                ordered_signatures=ordered.get(eid, frozenset()),
            )
            self.entries[eid] = _read_entry(entry, found, joins)
        for repeat, holder in repeat_holders(entries).items():
            held = self.entries.get(holder) if holder else None
            self.entries[repeat] = held or EntryRoots(reason=REPEAT_LOOP.format(entry=repeat))
            if held and holder in self.tools:
                self.tools[repeat] = self.tools[holder]
                if holder in self._listings:
                    self._listings.add(repeat)

    def of_entry(self, entry_id: str) -> EntryRoots:
        eid = str(entry_id or "").strip().lower()
        return self.entries.get(eid) or EntryRoots(reason=NO_ENTRY.format(entry=eid))

    def _named(self, text: str, found: EntryRoots) -> tuple[set[str], list[str]]:
        """The roots ``text`` picks out of ``found``, and why the rows it names give none.

        A number written is read in the coordinate the entry's rows state (a
        file offset for a strings or YARA row, an address otherwise); one that
        names one row so and another in the other coordinate names neither. A
        strings row's ``match_offsets`` are offsets of that row's text.
        A quoted or backticked value or name, or a name written as an
        identifier in its own case, picks out a root only when that root
        alone holds it; a prose word picks out nothing. A quoted name of a
        signature the entry has a row of names that row, whatever processes the
        indicators listed under it name.
        """
        hits: set[str] = set()
        reasons: dict[str, None] = {}
        layout = found.layout
        if found.by_rva or found.coordinate == "offset":
            from malspark.pipeline.validation import _addresses_written

            for value in _addresses_written(text):
                by_address = {
                    label
                    for rva in layout.rvas_of(value)
                    if (label := found.named(layout.label(rva))) in found.order
                }
                by_offset: set[str] = set()
                offset = layout.rva_of_offset(value)
                for label in (
                    found.named(layout.label(offset)) if offset is not None else "",
                    found.named(FILE_OFFSET_ROOT.format(offset=f"{value:#x}")),
                    found.by_match_offset.get(value, ""),
                ):
                    if label and label in found.order:
                        by_offset.add(label)
                primary, other = (
                    (by_offset, by_address)
                    if found.coordinate == "offset"
                    else (by_address, by_offset)
                )
                if primary and not other - primary:
                    hits |= primary
        if found.by_value or found.by_word or found.unplaced_values:
            for quoted in _quoted(text):
                said = _fold(quoted)
                if len(own_row := found.by_signature.get(said, set())) == 1:
                    hits |= own_row
                    continue
                held = found.by_value.get(said, set()) | found.by_word.get(said, set())
                unplaced = found.unplaced_values.get(said)
                if len(held) == 1 and unplaced is None:
                    hits |= held
                elif not held and unplaced is not None:
                    reasons[unplaced] = None
        if found.by_name:
            for word in _WORD.findall(text):
                word = word.rstrip(".")
                if _PROSE_WORD.fullmatch(word):
                    continue
                held = found.by_name.get(word, set())
                if len(held) == 1:
                    hits |= held
        # A process named by its number: the one process of the run it names,
        # where the entry holds that process's root.
        for match in self._pid_written.finditer(text):
            key = self._joins.identities.resolve(match.group(1))
            if key is not None:
                label = found.named(_process(self._joins.identities.written(key)))
                if label in found.order:
                    hits.add(label)
        return hits, list(reasons)

    def names_a_row_of(self, entry_id: str, text: str) -> bool:
        """Whether ``text`` picks a row or a value out of the entry (:meth:`_named`)."""
        return bool(self._named(text, self.of_entry(entry_id))[0])

    def of_item(self, item: str) -> tuple[str, str]:
        """``(root, "")`` for a sandbox item id this run's index holds, or ``("", why none)``."""
        found = str(item or "").strip().lower()
        if self.items is None or not self.items.known(found):
            return "", NO_ITEM.format(item=found)
        return _item_root(found, self._joins)

    def _item_rows(self, item: str) -> EntryRoots | None:
        """The roots of a signature item whose indicator rows give more than one, else ``None``."""
        if self.items is None or not self.items.known(item):
            return None
        if SECTION_OF_PREFIX.get(item.partition(":")[0], "") != "signatures":
            return None
        found = _signature_item_roots(item, self._joins)
        if found is None or (len(found.roots) <= 1 and not found.unplaced_values):
            return None
        return found if found.roots else None

    def _citations(
        self, text: str, entry_ids: Iterable[str]
    ) -> list[tuple[str, list[str], list[str]]]:
        """``(citation, roots, no: reasons)`` per citation of one statement, in its order.

        Items first, then entries, as ``of_statement`` reads them. An empty
        list is a statement citing nothing.
        """
        written = list(dict.fromkeys(str(i).strip().lower() for i in entry_ids if str(i).strip()))
        ids = [i for i in written if not is_item_id(i)]
        items = (
            list(dict.fromkeys([*(i for i in written if is_item_id(i)), *cited_item_ids(text)]))
            if self.items is not None
            else []
        )
        out: list[tuple[str, list[str], list[str]]] = []
        for item in items:
            rows = self._item_rows(item)
            if rows is not None:
                # A signature item of several processes: the statement picks.
                named, unplaced = self._named(text, rows)
                reasons = [f"{item}: {reason}" for reason in unplaced]
                if not named and not unplaced:
                    reasons.append(f"{item}: {self._picks_none(item)}")
                out.append((item, rows.ordered(named), reasons))
                continue
            label, reason = self.of_item(item)
            out.append((item, [label] if label else [], [] if label else [f"{item}: {reason}"]))
        for eid in ids:
            found = self.of_entry(eid)
            if not found.roots:
                out.append(
                    (eid, [], [f"{eid}: {found.reason or NOTHING_TO_PLACE.format(tool=eid)}"])
                )
                continue
            # An entry of one root, every row of it placed, gives that root.
            if len(found.roots) == 1 and not found.unplaced_values and not found.unplaced:
                out.append((eid, list(found.roots), []))
                continue
            # Otherwise the statement picks its rows out; one picking none out
            # gives no root for the entry: which row it read is not a fact.
            named, unplaced = self._named(text, found)
            reasons = [f"{eid}: {reason}" for reason in unplaced]
            if not named and not unplaced:
                reasons.append(f"{eid}: {self._picks_none(eid)}")
            out.append((eid, found.ordered(named), reasons))
        return out

    def of_statement(self, text: str, entry_ids: Iterable[str]) -> tuple[list[str], list[str]]:
        """``(roots, no: reasons)`` for one statement citing ``entry_ids``.

        A sandbox item id is a citation where ``entry_ids`` carries it (read
        from a citing field) or the statement cites it in brackets, in a run
        whose ledger holds the section index; the statement's own words are
        never read for one.
        """
        cited = self._citations(text, entry_ids)
        if not cited:
            return [], [NO_CITATION]
        roots: dict[str, None] = {}
        reasons: list[str] = []
        for _citation, held, said in cited:
            roots.update(dict.fromkeys(held))
            reasons += said
        return list(roots), reasons

    def sources_of_statement(
        self, text: str, entry_ids: Iterable[str]
    ) -> dict[str, tuple[str, tuple[str, ...]]]:
        """``{citation: (reading, roots)}`` for every citation of the statement.

        A citation is a source of the statement, rooted or not: one ledger
        entry, or one sandbox item, is one source however many statements cite
        it. The reading is what the source is (``reading_of``) and the roots
        are the ones it gives this statement. A citation that is no entry of
        this ledger, or no item of its sandbox report, is no source.
        """
        out: dict[str, tuple[str, tuple[str, ...]]] = {}
        for citation, held, _said in self._citations(text, entry_ids):
            if not held and not self._known(citation):
                continue
            if not held and self._answer_places(citation, text):
                held = [WHOLE_ANSWER_ROOT.format(entry=citation)]
            out[citation] = (self.reading(citation, held), tuple(held))
        return out

    def _answer_places(self, citation: str, text: str) -> bool:
        """Whether ``text`` places ``citation`` by what its answer states as a whole.

        Only an answer about the file: a reference lookup, a reputation answer
        and an answer whose rows are a run's (sandbox processes, flows, DNS
        queries) are never placed so. The value has to sit in a piece of the
        statement (a sentence or an evidence item) that cites the entry.
        """
        facts = self.answers.get(citation)
        if facts is None or facts.empty():
            return False
        if citation in self._reads_nothing_of_the_file:
            return False
        found = self.of_entry(citation)
        if any(str(root).startswith(_RUN_ROOT_OPENINGS) for root in found.roots):
            return False
        pieces = [p for p in _PIECE_BREAK.split(str(text or "")) if citation in p.lower()]
        said = statement_values(" ".join(pieces) if pieces else str(text or ""))
        return facts.written_in(said, found.layout)

    def _known(self, citation: str) -> bool:
        """Whether a citation is an entry of this ledger or an item of its sandbox report."""
        found = str(citation or "").strip().lower()
        if is_item_id(found):
            return self.items is not None and self.items.known(found)
        return found in self.entries

    def sources_of_assertion(
        self, entry_id: str, technique_id: str
    ) -> dict[str, tuple[str, tuple[str, ...]]]:
        """``{entry: ("rule", roots)}`` for an asserting entry whose rows name the technique."""
        roots, _reasons = self.of_assertion(entry_id, technique_id)
        return {str(entry_id).strip().lower(): (READING_RULE, tuple(roots))}

    def reading(self, citation: str, roots: Sequence[str]) -> str:
        """What one cited source is (``reading_of``), from its tool and the roots it gives."""
        cited = str(citation).strip().lower()
        return reading_of(self.tools.get(cited, ""), roots, code=cited in self._listings)

    def of_assertion(self, entry_id: str, technique_id: str) -> tuple[list[str], list[str]]:
        """``(roots, no: reasons)`` for the rows of an asserting entry that name the technique."""
        found = self.of_entry(entry_id)
        tid = str(technique_id).upper()
        eid = str(entry_id).lower()
        held = found.by_technique.get(tid)
        unplaced = found.unplaced.get(tid)
        if held:
            return found.ordered(held), [f"{eid}: {unplaced}"] if unplaced else []
        if not found.roots:
            return [], [f"{eid}: {found.reason}"]
        if len(found.roots) == 1 and not found.unplaced_values and not unplaced:
            return list(found.roots), []
        return [], [f"{eid}: {unplaced or self._no_row_names_technique(eid)}"]


# A key of an answer whose integer is a count the answer states as a whole.
_ANSWER_COUNT_KEY = re.compile(r"total|count|decoded|recovered|matched", re.IGNORECASE)
# A value written as an identifier: four characters or more, a digit or ``_`` in it.
_ANSWER_TOKEN = re.compile(r"^(?=[\w.\-]*[\d_])[\w.\-]{4,64}$")
_STATEMENT_NUMBER = re.compile(r"(?<![\w.])\d+(?![\w])")
# Where a statement's sentences and its evidence line's items break.
_PIECE_BREAK = re.compile(r"(?<=[.!?;])\s+|\n+")
_STATEMENT_TOKEN = re.compile(r"[\w.\-]{4,64}")


@dataclass(frozen=True)
class StatementValues:
    """The numbers, addresses and identifier-shaped words one statement writes."""

    numbers: frozenset[int]
    addresses: frozenset[int]
    tokens: frozenset[str]
    # The lower-case letter runs of three or more (``it_loads-3 URLs`` gives
    # ``loads`` and ``urls``): what a count is read against.
    words: frozenset[str] = frozenset()


_FIELD_WORD = re.compile(r"[a-z]{3,}")
# The words a count's key may be made of without saying what it counts.
_GENERIC_COUNT_STEMS = frozenset({"tota", "coun", "matc", "deco", "reco", "cand"})


def _stem(word: str) -> str:
    """A word's first four letters, or all of a three-letter one."""
    return word[:4]


def statement_values(text: str) -> StatementValues:
    """What ``text`` writes, read once. Linear in the text."""
    from malspark.pipeline.validation import _addresses_written

    said = str(text or "")
    return StatementValues(
        numbers=frozenset(int(n) for n in _STATEMENT_NUMBER.findall(said) if len(n) <= 18),
        addresses=frozenset(_addresses_written(said)),
        tokens=frozenset(t.strip(".-").casefold() for t in _STATEMENT_TOKEN.findall(said)),
        words=frozenset(_FIELD_WORD.findall(said.casefold())),
    )


@dataclass(frozen=True)
class AnswerFacts:
    """What an entry's answer states as a whole: counts, addresses and identifier values.

    Read from the answer's top-level fields (and one level into a mapping), a
    top-level list of plain values, and the fields every row of its first list
    of rows holds alike: a count, a scheme, the routine an emulator ran.
    """

    numbers: frozenset[int] = frozenset()
    addresses: frozenset[int] = frozenset()
    tokens: frozenset[str] = frozenset()
    # Each count with the words of the field that stated it (``decoded_strings``
    # gives ``decoded`` and ``strings``): a number is only a statement of that
    # count where the statement also names what is counted.
    counted: frozenset[tuple[int, frozenset[str]]] = frozenset()

    def empty(self) -> bool:
        return not (self.numbers or self.addresses or self.tokens)

    def written_in(self, said: StatementValues, layout: Layout) -> bool:
        """Whether the statement writes one of these values.

        A count places the answer only where the statement writes the number
        and a word of the field that counted it (by its first four letters), so
        a number that merely equals a count does not.
        """
        if self.tokens & said.tokens:
            return True
        if self.counted and self.numbers & said.numbers:
            stems = {_stem(w) for w in said.words} | {w[:3] for w in said.words}
            if any(
                number in said.numbers and any(_stem(w) in stems for w in words)
                for number, words in self.counted
            ):
                return True
        if not self.addresses or not said.addresses:
            return False
        mine = {rva for value in self.addresses for rva in layout.rvas_of(value)} | set(
            self.addresses
        )
        return any(
            value in mine or any(rva in mine for rva in layout.rvas_of(value))
            for value in said.addresses
        )


def _answer_value(key: str, value: Any, facts: dict[str, set[Any]]) -> None:
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, int):
        # A count of zero is an absence: it places nothing.
        if value and _ANSWER_COUNT_KEY.search(str(key)):
            facts["numbers"].add(value)
            facts["counted"].add((value, frozenset(_FIELD_WORD.findall(str(key).lower()))))
        return
    if not isinstance(value, str):
        return
    text = value.strip()
    number = _hex(text) if text.lower().startswith("0x") else None
    if number is not None:
        facts["addresses"].add(number)
    elif _ANSWER_TOKEN.match(text):
        facts["tokens"].add(text.casefold())


def _counted_words(
    counted: set[tuple[int, frozenset[str]]], structured: Mapping[str, Any], tool: str
) -> frozenset[tuple[int, frozenset[str]]]:
    """Each count with the words that say what it counts.

    A key made only of generic words (``total``, ``count``, ``matched``,
    ``decoded``, ``recovered``, ``candidates``) says nothing of what it counts,
    so the words of the entry's tool name and of every top-level list of the
    answer whose length is the count are added.
    """
    lengths: dict[int, set[str]] = {}
    for key, value in structured.items():
        if isinstance(value, list) and value:
            lengths.setdefault(len(value), set()).update(_FIELD_WORD.findall(str(key).lower()))
    out: set[tuple[int, frozenset[str]]] = set()
    for number, words in counted:
        if all(_stem(w) in _GENERIC_COUNT_STEMS for w in words):
            words = (
                words
                | frozenset(_FIELD_WORD.findall(tool.lower()))
                | frozenset(lengths.get(number, ()))
            )
        out.add((number, frozenset(words)))
    return frozenset(out)


def answer_facts(structured: Any, tool: str = "") -> AnswerFacts:
    """The ``AnswerFacts`` of one entry's structured answer. Linear in the answer."""
    if not isinstance(structured, Mapping):
        return AnswerFacts()
    facts: dict[str, set[Any]] = {
        "numbers": set(),
        "addresses": set(),
        "tokens": set(),
        "counted": set(),
    }
    rows: list[Any] | None = None
    for key, value in structured.items():
        if isinstance(value, Mapping):
            for inner, held in value.items():
                _answer_value(str(inner), held, facts)
        elif isinstance(value, list):
            if value and all(not isinstance(v, Mapping | list) for v in value):
                for held in value:
                    _answer_value(str(key), held, facts)
            elif rows is None and value and all(isinstance(v, Mapping) for v in value):
                rows = value
        else:
            _answer_value(str(key), value, facts)
    if rows:
        shared = {
            k: v for k, v in rows[0].items() if not isinstance(v, Mapping | list) and v is not None
        }
        for row in rows[1:]:
            shared = {k: v for k, v in shared.items() if row.get(k) == v}
            if not shared:
                break
        for key, value in shared.items():
            _answer_value(str(key), value, facts)
    return AnswerFacts(
        numbers=frozenset(facts["numbers"]),
        addresses=frozenset(facts["addresses"]),
        tokens=frozenset(facts["tokens"]),
        counted=_counted_words(facts["counted"], structured, tool),
    )


# What a source of a statement is (``RunRoots.reading``).
READING_CODE = "code"
READING_RUN = "run"
READING_ARTEFACT = "artefact"
# An asserting tool's own row naming the technique: a rule match.
READING_RULE = "rule"
# A third party's assessment of the whole file: neither behaviour nor an
# artefact of the file.
READING_REPORT = "report"
# A citation that gives the statement no root: it is cited, and which of its
# facts the statement reads is not a fact.
READING_UNPLACED = "unplaced"
# The readings that are more than an artefact of the file: what the sample was
# seen doing, the code that does it, or a rule that matched it.
BEHAVIOUR_READINGS = frozenset({READING_CODE, READING_RUN, READING_RULE})
# The readings that add nothing to a technique's independent sources: a
# citation placed nowhere stands behind no fact, and an external assessment of
# the whole file states nothing about any one technique.
_NOT_INDEPENDENT_READINGS = frozenset({READING_UNPLACED, READING_REPORT})
# Which reading a source merged from several statements keeps: the strongest.
_READING_RANK = {
    READING_CODE: 5,
    READING_RUN: 5,
    READING_RULE: 5,
    READING_REPORT: 3,
    READING_ARTEFACT: 2,
    READING_UNPLACED: 1,
}
# The fixed openings of the roots a run observation gives.
_RUN_ROOT_OPENINGS = tuple(
    template.split("{", 1)[0] for template in (PROCESS_ROOT, FLOW_ROOT, DNS_ROOT)
)


def reading_of(tool: str, roots: Iterable[str], *, code: bool | None = None) -> str:
    """What one source is, read from what its tool lists and the roots it gives.

    ``code``: the tool lists code, decompiled or as instructions, by the kind
    it declares (``code``, as the caller read it from the entry's facts), or,
    for an undeclared tool, by its name (``schemas.evidence.lists_code``);
    ``run``: a root is a sandbox process, network flow or DNS query, what a
    sandbox or a capture recorded while the sample ran; ``report``: a root is
    an external assessment of the whole file; ``artefact``: its roots are
    places in the file, its tables or the file itself; ``unplaced``: it gives
    the statement no root.
    """
    from malspark.schemas.evidence import lists_code

    held = [str(root) for root in roots]
    if lists_code(tool) if code is None else code:
        return READING_CODE
    if any(root.startswith(_RUN_ROOT_OPENINGS) for root in held):
        return READING_RUN
    if any(root == EXTERNAL_ASSESSMENT or root.startswith(EXTERNAL_ASSESSMENT) for root in held):
        return READING_REPORT
    return READING_ARTEFACT if held else READING_UNPLACED


def stronger_reading(a: str, b: str) -> str:
    """The reading a source keeps when two statements read it differently."""
    return a if _READING_RANK.get(a, 0) >= _READING_RANK.get(b, 0) else b


@dataclass(frozen=True)
class SourceSummary:
    """A technique's sources, read once (``summary_of_sources``).

    ``sources`` names every cited entry or item; ``independent`` counts the
    ones that stand behind a fact about this technique, with citations of one
    reading kind whose roots overlap joined (two tools reading one string are
    one source; a rule match and an index row on one function are two): a
    citation placed nowhere stands behind no fact, and an external assessment
    of the whole file states nothing about any one technique, so both are
    listed and counted by kind and add nothing to ``independent``; ``kinds``
    counts the sources by reading; ``support`` is
    ``capability`` when no source is behaviour and the placed ones are all
    artefacts of the file, ``unobserved`` when no source is behaviour and one
    is an external assessment or none is placed, and ``""`` otherwise.
    """

    sources: tuple[str, ...]
    independent: int
    kinds: dict[str, int]
    support: str


SUPPORT_CAPABILITY = "capability"
SUPPORT_UNOBSERVED = "unobserved"


def summary_of_sources(held: Mapping[str, tuple[str, Sequence[str]]]) -> SourceSummary:
    """The ``SourceSummary`` of ``{source: (reading, roots)}``. Linear in the roots."""
    names = sorted(held)
    parent = {name: name for name in names}

    def find(name: str) -> str:
        while parent[name] != name:
            parent[name] = parent[parent[name]]
            name = parent[name]
        return name

    # Sources reading one place in one way are one: two artefact tools reading
    # one string, two listings of one function. A rule match and an index row
    # on one function are two readings by two methods, never joined.
    first: dict[tuple[str, str], str] = {}
    for name in names:
        for root in held[name][1]:
            other = first.setdefault((held[name][0], str(root)), name)
            if other != name:
                parent[find(name)] = find(other)
    independent = len(
        {find(name) for name in names if held[name][0] not in _NOT_INDEPENDENT_READINGS}
    )
    kinds: dict[str, int] = {}
    for name in names:
        kinds[held[name][0]] = kinds.get(held[name][0], 0) + 1
    support = ""
    if names and not any(k in BEHAVIOUR_READINGS for k in kinds):
        placed = {k for k in kinds if k != READING_UNPLACED}
        support = SUPPORT_CAPABILITY if placed == {READING_ARTEFACT} else SUPPORT_UNOBSERVED
    return SourceSummary(tuple(names), independent, kinds, support)


def run_roots(ledger: Sequence[Any] | None) -> RunRoots:
    """The roots of ``ledger``'s entries, read from that ledger alone.

    No module-level cache: a worker serves many jobs in one process, and entry
    ids repeat across jobs, so nothing read for one job may be handed to
    another. The caller that owns the run reads it once and keeps the result
    for as long as its step lasts; it dies with the step.
    """
    return RunRoots(list(ledger or ()))


def roots_phrase(roots: Sequence[str], not_read: Sequence[str]) -> str:
    """The roots as a row states them: ``one evidence root (0x1a40 in .text)``, or ``""``.

    One root says so in those words and names it; several are counted, and
    listed only in the record (``evidence_roots``); the cited entries whose
    root could not be read are counted beside them. Nothing is said for a row
    with neither.
    """
    if not roots and not not_read:
        return ""
    unread = len(not_read)
    unread_words = f"{unread} citation{'' if unread == 1 else 's'} whose root could not be read"
    if not roots:
        return f"no evidence root read ({unread_words})"
    if len(roots) == 1:
        said = f"one evidence root ({roots[0]})"
    else:
        said = f"{len(roots)} evidence roots"
    return f"{said}, and {unread_words}" if unread else said


def layers_and_roots(layers: int, roots: Sequence[str], not_read: Sequence[str]) -> str:
    """``2 layers, one evidence root (0x1a40 in .text)``: the layer count beside the roots."""
    phrase = roots_phrase(roots, not_read)
    if not phrase:
        return ""
    return f"{layers} layer{'' if layers == 1 else 's'}, {phrase}"
