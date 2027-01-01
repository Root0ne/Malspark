"""The function index: for every function of a PE the run knows, the artefacts it holds.

A reverser on a local model decompiles the functions it happens to pick. The
facts that say which functions hold the run's artefacts are already on the
ledger, spread over the answers of several kinds: an emulator's recovered
strings name the call site of each decoded string, the hash resolution and the
blob decoder name the function around each place, a rule matcher names where
each rule matched, a tool that lists functions names their starts, and the
file's own tables list the functions. Each comes in by its kind, never by the
tool that answered it. This module joins them per function, and adds what
the platform's x86 decoder (``tools.call_sites``) reads in each function: the
calls it makes, and the data it loads the address of.

What it states, and nothing else:

* **The functions.** The starts of the file's exception directory (x64, a
  chained fragment counted for the function it belongs to), its exports, its
  entry point, the function starts a listing answer gave, and every direct call target
  the decoder reaches in an executable section. A disassembler's function
  list is not read here: the pack runs before any analyst opens one, and the
  answer says so. Two sources only some files have:

  * **The file's own function table** (``tools.function_table``), which a Go
    program carries. It states every function's start, end and name, so a start
    or a call target inside one of its functions is that function's, and a
    start another source states there is counted, not added
    (``starts_inside_functions``). ``own_functions`` lists the functions of
    the program's own code with the bytes read of each, ``function_names``
    names the functions that are no row, ``named_by`` says what named them, and
    ``functions_without_owner`` counts those whose owner the file does not state,
    and ``packages_without_owner`` names the packages they are of.
    A name of more than ``NAME_KEPT`` characters is kept as its first ones and
    its length, and all of them together, in UTF-8, are no longer than twice the file;
    ``functions_with_unread_names`` counts those that stand without the name
    the table gives them, because it cannot be read or for that bound.
  * **Starts after padding** (``tools.padded_starts``), in a file with neither
    an exception directory nor a table of its own, and only in code no function
    from another source covers. Each is walked on from as any other start is.
    Padding only suggests a start, so neither it nor a call target found from
    it alone bounds another function: a function is read past it, and one that
    a branch of another function leads to is that function's code and no start.
* **What a function calls.** Every function start is collected first (a walk
  that adds each direct call target it reaches), then each function is read
  from its start with all of them known. A function in the exception
  directory, or in the file's own function table, is decoded instruction after
  instruction across its stated range; any other is decoded from its start
  along both sides of every branch, up to a return, a jump it cannot follow,
  another function's start, or the end of its section. A block the first walk
  reached, that such a start cuts off and no function has in the end, is read
  for the first function that branches to it.
  An unconditional jump to another function's start is that function's tail
  call: a callee, not more of the function the jump is in. A byte the decoder
  does not read ends that path, and the answer counts the functions where
  that happened, and lists them (``undecoded``). Where the code sections
  together are larger than the file, some name the same bytes, and those past
  the file's size share one reading of them: a byte already decoded for another
  of these ends the path too, and the answer says how many functions stopped
  there (``functions_in_shared_bytes``). A call names
  the import its slot or its jump thunk goes through (``imports``), or the function at its
  target (``callees``); a call through a register, or through a slot the
  import table does not fill, names nothing, and the answer counts those per
  function (``calls_unnamed``).
* **The strings it refers to.** An instruction that takes an address in a
  data section (x64: RIP-relative; x86: an absolute address as a memory
  operand or an immediate) refers to the text there when the bytes from that
  address read as printable ASCII or UTF-16LE of at least six characters up to
  their terminator, and the address is where that text starts: a plain
  string. A reference into the middle of such a text reads nothing, so these
  texts are disjoint and all of them are read in one pass of the section. A
  plain string is also a text whose length the program counts, beside the
  address in the code or in a header the code refers to, and a table of texts
  is stated as one (``text_tables``): ``tools.data_texts`` says how each is
  read and what bounds it. The lists of texts it builds and hands to a call
  (``text_lists``, ``tools.argument_lists``) are no artefacts of their own: a
  function that holds nothing else is no row, and its lists are not stated. A decoded
  string is one the blob decoder states this function refers to, or one an
  emulator decoded at a call site inside it (a stack or tight string: in the
  function the emulator names).
* **The names its hashes resolve to** where the hash resolution states the
  place inside it and chance does not explain the reading (``names_read``), and
  **the rules** that matched at its start or at an address inside it, under the
  name of the tool that matched them.
* **The calls it makes through slots the hash resolution fills.** In the
  straight-line run of code holding a hashed value (up to a transfer of
  control), the slot that value's name is stored to: after a call exactly one
  function-name hash reaches as an argument, a store of its return register
  before the register is overwritten; or, in a table of records laid out by
  frame offsets, the one record address some code calls or jumps through
  (``_name_slots``). The tie is read from what the code places, not from what
  the call does: a hash left live in an argument register across an unrelated
  call ties that call, and a store of its return value names the slot after
  the hash; the run's stores alone cannot tell the two calls apart. A call or
  jump through a named slot, direct or through a register a straight-line
  load from it set, is a call of that name (``slot_calls``), and leaves the
  count of calls that name nothing. A slot two names fill is ambiguous
  (``ambiguous_slots``) and names nothing. A table names nothing when a store
  of a pointer's width or more (or of a width not read, or a pop into the
  frame) lies outside its records; a narrower store (a loop counter, a flag)
  is no record's, except where a record's called pointer would sit one stride
  outside the table, where a store of any width makes it name nothing. On x86
  a 32-bit counter is a pointer's width, so a counter stored beside an x86
  table makes it name nothing.
* **The functions and imports that never return** (``functions_that_never_return``,
  ``imports_that_never_return``), where the code leaves no doubt of it, and the
  callers of such a function that may hold an exception handler
  (``their_callers_with_a_handler``; ``tools.no_return``).
* **Callers and callees**, and the **indirect artefacts**: how many of its
  direct callees hold artefacts of their own, and how many those are, each
  callee's own distinct count added. One call deep and added per callee, so
  the count costs one step per call: a union of the callees' artefacts would
  cost a callee's artefacts once per caller, which a file with one function
  holding many artefacts and called from many places makes quadratic. An
  artefact two callees, or the function and a callee, both hold is counted
  for each, and the answer says so.

Every walk is bounded by the file: in each of the two walks each instruction
start is decoded at most once, whichever functions, ranges and branches lead to
it (an instruction start another function's decoding already read ends the
path, so code two functions share is read for the first in the second walk's
order), and sections that repeat bytes of the file are read for at most twice
its size in all (``_Reader._place``); a section is found by bisection; every
list is built from the answers' own entries and the decoder's calls, and stored
once per distinct value. Nothing recurses.

A place is inside a function when an instruction the decoder read in that
function covers it, or else when the exception directory's range holds it; a
place no function holds is counted under ``unplaced`` by its source and given
to none. An artefact is counted once per function as a distinct value (an
import by its name, a string by its text, a rule by its name), and every entry
that states it is cited. A function with no artefact of its own is not a row.

The sample is only read; nothing in it is run.
"""

from __future__ import annotations

import re
from array import array
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from malspark.tools import function_table, pe_image
from malspark.tools.argument_lists import (
    ArgumentLists,
    FileText,
    FunctionLists,
    Made,
    TextList,
    certain,
    written_size,
)
from malspark.tools.call_sites import (
    _LEGACY_PREFIXES,
    _ONE_BYTE_MODRM,
    _TWO_BYTE_PLAIN,
    Instruction,
    _frame_ref,
    _frame_store,
    decode,
)
from malspark.tools.data_texts import (
    TABLE_TEXT_CHARS,
    TABLE_TEXTS_KEPT,
    CountReader,
    Counts,
    DataText,
    DataTexts,
    TextArray,
)
from malspark.tools.no_return import (
    Routine,
    import_never_returns,
    is_a_return,
    never_return,
    only_reads,
)
from malspark.tools.padded_starts import NOT_ALL_READ, PaddedStarts
from malspark.tools.pe_image import Code, Image, Section, read_as_bytes
from malspark.utils.answer_fields import cells as _cells_at
from malspark.utils.answer_fields import listed, mapped

if TYPE_CHECKING:
    from malspark.reporting.code_constants import HashStanding

__all__ = [
    "CALLS_UNNAMED",
    "COVERAGE_FIELDS",
    "FUNCTION_LISTS_ABSENT",
    "IMPORTS_CUT",
    "NOT_JOINED",
    "NOT_READ",
    "SELF",
    "SHARED_BYTES",
    "TEXTS_UNREAD",
    "LISTS_UNSURE",
    "TOOL",
    "UNDECODED_FUNCTIONS",
    "UNPLACED",
    "function_index",
    "index_image",
]

TOOL = "function_index"

# How a cell names this answer itself as its source: the entry's own id is not
# known until the entry is written, and the pack line puts it in.
SELF = "this entry"

# Said in every answer for the function lists the pack does not read.
FUNCTION_LISTS_ABSENT = (
    "a disassembler's function list: no: the pack runs before any analyst opens one"
)

# The sources of the functions, in the order the answer names them.
_EXCEPTION_DIRECTORY = "exception directory"
_FUNCTION_TABLE = "the file's own function table"
_EXPORTS = "exports"
_ENTRY_POINT = "entry point"
_CALL_TARGETS = "call targets the decoder reached"
_AFTER_PADDING = "starts after padding, in code no other source covers"
# How the answer names the functions a listed source gave: by the source's name.
LISTED_STARTS = "{label} function starts"

_HEX = re.compile(r"\s*0x([0-9a-fA-F]{1,16})\s*")


def _hex(value: Any) -> int | None:
    match = _HEX.fullmatch(str(value or ""))
    return int(match.group(1), 16) if match else None


def _short_import(name: str) -> str:
    """``KERNEL32.dll!CreateMutexW`` as ``CreateMutexW``; an ordinal keeps its library."""
    library, _, function = name.rpartition("!")
    if not library or function.startswith("#"):
        return name
    return function


@dataclass
class _Function:
    start: int
    sources: list[str] = field(default_factory=list)
    callees: set[int] = field(default_factory=set)
    imports: set[str] = field(default_factory=set)
    data_refs: set[int] = field(default_factory=set)
    # The data addresses among them that an instruction takes as a value, each
    # with the constants beside it that could count a text there (``CountReader``).
    counts: Counts = field(default_factory=dict)
    # Whether it counts its texts: it is a function of the file's own table.
    counted: bool = False
    # Whether it takes the image base's address, and the places in data sections
    # that the displacements of its indexed operands state as offsets from it.
    takes_base: bool = False
    indexed: set[int] = field(default_factory=set)
    undecoded: bool = False
    # Where its code was read, as ranges, and whether it takes the address of a slot of its
    # frame: only such a function hands on a list of texts (``ArgumentLists``).
    spans: list[list[int]] = field(default_factory=list)
    takes_frame: bool = False
    # How many bytes of arguments it takes off the stack where it returns.
    pops: int = 0
    # Whether a return was read in it.
    returns: bool = False
    lists: FunctionLists | None = None
    # The bytes of the instructions read in it, padding interrupts left out.
    size: int = 0
    # The decoding stopped at a byte of the file decoded for another section.
    shared: bool = False
    # Calls the decoder read whose target names neither an import nor a
    # function nor a slot the hash resolution fills: through a register no
    # straight-line load names, or through a slot nothing names.
    unnamed_calls: int = 0
    # Calls and jumps through a slot the import table does not fill, by slot:
    # directly, or through a register a load from the slot set in straight-line
    # code. Named after the walk where the hash resolution fills the slot.
    slot_calls: dict[int, int] = field(default_factory=dict)
    # The code addresses an instruction of this function takes as a value
    # (``lea``, an x86 immediate), never a call's target.
    taken: set[int] = field(default_factory=set)
    # Each call through an import or a slot made with a code address in an
    # argument: ``(call site, ("import", name) or ("slot", slot), {argument: address})``,
    # the argument counted from 1.
    passes: list[tuple[int, tuple[str, Any], dict[int, int]]] = field(default_factory=list)


@dataclass
class _Graph:
    functions: dict[int, _Function] = field(default_factory=dict)
    # For each place asked about, the functions whose decoded instructions cover it.
    covered: dict[int, set[int]] = field(default_factory=dict)
    # The section lookup the walk used, for the readers of the data sections.
    sections: Any = None
    # Each straight-line run of code that holds a hashed name, as its events
    # (``_SlotReading``), for the slots the resolution fills.
    runs: list[list[tuple[Any, ...]]] = field(default_factory=list)
    # The thread starts the code shows, ``(starter, started, API name, call site)``,
    # and, by function, the function starts it takes the address of otherwise.
    # Filled once the slots' names are known (``_relations``).
    thread_starts: list[tuple[int, int, str, int]] = field(default_factory=list)
    taken: dict[int, set[int]] = field(default_factory=dict)
    # How many stated starts lie inside a function of the file's own table.
    starts_inside: int = 0
    # The bytes of code of each function not read for the lists of texts it hands to a call.
    lists_unread: list[int] = field(default_factory=list)
    # The places after padding were not all looked at.
    padding_cut: bool = False
    # The imports whose slot an instruction may store to: what a call through one reaches is open.
    stored_to: set[str] = field(default_factory=set)
    # The functions that never return (``tools.no_return``).
    never_return: set[int] = field(default_factory=set)
    # Those of its callers a handler may bring back right behind the call.
    handling: set[int] = field(default_factory=set)


# -- reading the code -------------------------------------------------------


# x86: ``mov reg, esp`` in its two encodings, which takes the address of the
# frame's lowest slot as ``lea reg, [esp]`` does. Into ``ebp`` it lays the frame out.
_STACK_POINTER_TAKEN = frozenset(
    pair
    for reg in (0, 1, 2, 3, 6, 7)
    for pair in (bytes([0x89, 0xE0 | reg]), bytes([0x8B, 0xC4 | reg << 3]))
)

# How many code bytes one page of decoded-instruction marks covers: it bounds
# the memory a walk that reads a few bytes of a large section takes, never
# what the walk reads.
_MARK_PAGE = pe_image._WINDOW_BYTES

# How many bytes of code are read once more for the lists of texts a function hands to a call.
LISTS_CODE_READ = 8 << 20


class _Marks:
    """Which bytes of the code a walk has decoded an instruction at, a page at a time.

    Read as an array of numbers (zero for an unmarked byte); a page is made
    when the walk first marks a byte in it, so a section the walk barely
    enters costs a page and not its size. The number is the section's the byte
    was decoded for, two bytes wide where sections share marks (``shared``) and
    one, always 1, where none do.
    """

    __slots__ = ("empty", "pages")

    def __init__(self, shared: bool = False) -> None:
        self.empty = array("H" if shared else "B", bytes(_MARK_PAGE * (2 if shared else 1)))
        self.pages: dict[int, array[int]] = {}

    def __getitem__(self, at: int) -> int:
        page, inside = divmod(at, _MARK_PAGE)
        held = self.pages.get(page)
        return 0 if held is None else held[inside]

    def __setitem__(self, at: int, value: int) -> None:
        page, inside = divmod(at, _MARK_PAGE)
        held = self.pages.get(page)
        if held is None:
            held = self.pages[page] = self.empty[:]
        held[inside] = value


class _Sections:
    """Which section holds an RVA: ``pe_image.Image.section_at_rva``, answered by bisection.

    The image builds its first-match lookup over the section ranges once, so
    the walk costs calls plus sections, not their product.
    """

    def __init__(self, image: Image) -> None:
        self.image = image

    def at(self, rva: int) -> Section | None:
        return self.image.section_at_rva(rva)

    def offset(self, rva: int) -> int | None:
        """``pe_image.Image.offset_of_rva``, through the same lookup."""
        return self.image.offset_of_rva(rva)


def _data_address(image: Image, code: Code, at: int, ins: Instruction, rva_end: int) -> int | None:
    """The RVA an instruction takes the address of, when it names one the bytes state.

    x64: a RIP-relative memory operand. x86: an absolute ``[disp32]`` memory
    operand, a ``push imm32``, a ``mov r32, imm32``, or the immediate of a
    ``mov r/m32, imm32`` (``C7``), whose value is a virtual address inside the
    image; a ``C7`` store's destination is a global written, not a text
    referred to, and an x64 ``C7`` immediate is sign-extended and names none.
    Anything else: ``None``.
    """
    end = at + ins.length
    i = at
    operand16 = False
    while i < end and code[i] in _LEGACY_PREFIXES:
        operand16 |= code[i] == 0x66
        i += 1
    rex = 0
    if image.is64 and i < end and 0x40 <= code[i] <= 0x4F:
        rex = code[i]
        i += 1
    if i >= end:
        return None
    op = code[i]
    i += 1
    if op == 0xC7:
        if image.is64 or operand16 or end - i < 5:
            return None
        return _virtual(image, int.from_bytes(code[end - 4 : end], "little"))
    modrm_at = _modrm_at(code, i - 1, end)
    if modrm_at is None:
        moved = 0xB8 <= op <= 0xBF
        if image.is64:
            whole = moved and bool(rex & 8) and end - i == 8
        else:
            whole = (moved or op == 0x68) and not operand16 and end - i == 4
        return _virtual(image, int.from_bytes(code[i:end], "little")) if whole else None
    if modrm_at >= end:
        return None
    modrm = code[modrm_at]
    mod, rm = modrm >> 6, modrm & 7
    if mod == 0 and rm == 5 and modrm_at + 5 <= end:
        displacement = int.from_bytes(
            code[modrm_at + 1 : modrm_at + 5], "little", signed=image.is64
        )
        if image.is64:
            return rva_end + displacement
        return _virtual(image, displacement)
    return None


def _modrm_at(code: Code, i: int, end: int) -> int | None:
    """Where the ModRM byte stands of the instruction whose opcode is at ``i``, if it has one."""
    op = code[i]
    if op == 0x0F and i + 1 < end:
        second = code[i + 1]
        if 0x80 <= second <= 0x8F or second in _TWO_BYTE_PLAIN:
            return None
        return i + (3 if second in (0x38, 0x3A) else 2)
    return i + 1 if op in _ONE_BYTE_MODRM and op not in (0xC4, 0xC5, 0x62) else None


def _takes_address(code: Code, at: int, is64: bool) -> bool:
    """Whether the address ``_data_address`` reads is the value, and no memory operand's."""
    found = _operand_bytes(code, at, is64)
    return found is not None and (found[0] in (0x68, 0x8D, 0xC7) or 0xB8 <= found[0] <= 0xBF)


def _indexed_displacement(code: Code, at: int, ins: Instruction, is64: bool) -> int | None:
    """The 32-bit displacement of a memory operand with a base and an index (mod 10, a SIB
    byte whose index is a register); ``None`` for any other instruction."""
    end = at + ins.length
    i = at
    while i < end and code[i] in _LEGACY_PREFIXES:
        i += 1
    rex = 0
    if is64 and i < end and 0x40 <= code[i] <= 0x4F:
        rex = code[i]
        i += 1
    modrm_at = _modrm_at(code, i, end) if i < end else None
    if modrm_at is None or modrm_at + 6 > end:
        return None
    modrm, sib = code[modrm_at], code[modrm_at + 1]
    if modrm >> 6 != 2 or modrm & 7 != 4 or ((sib >> 3) & 7 == 4 and not rex & 2):
        return None
    return int.from_bytes(code[modrm_at + 2 : modrm_at + 6], "little", signed=True)


def _virtual(image: Image, value: int) -> int | None:
    rva = value - image.image_base
    return rva if 0 <= rva < image.size_of_image else None


class _Reader:
    """The decoder's walks over every function.

    Two walks. The first finds every function start: the stated ones and every
    direct call target the decoding reaches, whichever order the functions are
    read in. The second, with every start known, reads each function from its
    start and attributes what it reads: a path ends at another function's
    start, and an unconditional jump to one is that function's tail call (a
    callee), not more of the function the jump is in. Each walk decodes each
    instruction start at most once (a mark per code byte, ``_place``), so code two
    functions share is read for the first of them in the second walk's order:
    the functions of the exception directory, then the others, each by
    address.
    """

    def __init__(
        self,
        image: Image,
        wanted: set[int],
        hashed: Mapping[int, tuple[str, ...]] | None = None,
        entry: int | None = None,
        *,
        after_padding: bool = False,
        table: function_table.FunctionTable | None = None,
    ) -> None:
        self.image = image
        self.counts = CountReader(image)
        # Whether starts are looked for after padding once the stated ones are read.
        self.after_padding = after_padding
        # The file's own function table: what lies inside one of its functions
        # is no start of another, and its functions count their texts.
        self.table = table
        self.sections = _Sections(image)
        self.imports = image.imports_by_slot()
        self.wanted = wanted
        # The places of the hash resolution's values, with the names each reads.
        self.hashed = dict(hashed or {})
        # The straight-line run being read: its events, whether it holds a
        # hashed value, and the registers a load from a slot set in it.
        self.events: list[tuple[Any, ...]] = []
        self.holds_hash = False
        self.loaded: dict[int, int] = {}
        # The hashed values live in registers, and (x86) pushed or stored as
        # stack arguments, since the run began or the last call consumed them:
        # each ``(names, place)``.
        self.live: dict[int, tuple[tuple[str, ...], int]] = {}
        self.stacked: list[tuple[tuple[str, ...], int]] = []
        # The registers that hold an address taken in the run, for a store of
        # one to a frame slot.
        self.addressed: dict[int, int] = {}
        # The registers that hold a code address taken in the run, and (x86)
        # what each word pushed since the last call holds: a code address, or
        # ``None`` for anything else. A call's arguments are read from them.
        self.code_held: dict[int, int] = {}
        self.code_pushed: list[int | None] = []
        # The bytes pushed (less those popped) since the run began: an
        # ``[rsp+x]`` store's offset is read against the stack pointer the run
        # began with.
        self.pushed = 0
        self.graph = _Graph()
        self.queue: list[int] = []
        self.sorted_starts: list[int] = []
        self.known: set[int] = set()
        # The known starts a branch of another function leads to.
        self.branched_to: set[int] = set()
        # The blocks a branch leads to out of its function's bound, with the first such function.
        self.out_of_bound: dict[int, _Function] = {}
        self.ranges_of: dict[int, list[tuple[int, int]]] = {}
        # Each code section's bytes as a view of the file, never a copy; where
        # two sections start at one address the later one's bytes answer for
        # that address, as they always have, so only its view is taken.
        whole = memoryview(image.data)
        last = {section.rva: section for section in image.code_sections()}
        self.code: dict[int, memoryview] = {
            rva: whole[section.raw_offset : section.raw_offset + section.mapped_size]
            for rva, section in last.items()
        }
        # Where each code section's marks lie, whether two sections share some,
        # and the number each section's marks carry.
        self.placed: dict[int, int] = {}
        self.numbers: dict[int, int] = {}
        self.shared = self._place({rva: s.raw_offset for rva, s in last.items()}, entry)
        self.attributing = False
        # The places a branch either walk read leads to, as the marks place them.
        self.led_to = _Marks()
        # How many branches the second walk read lead to each place, up to 255.
        self.branches = _Marks()
        # Which instruction starts a walk has decoded, by their place in the marks.
        self.read = _Marks(self.shared)
        self.graph.sections = self.sections

    def _place(self, offsets: Mapping[int, int], entry: int | None) -> bool:
        """Give each code section its marks; whether two sections share some.

        A section has marks of its own while the sections so far, the one that
        holds the entry point first and the others by address, are together no
        larger than the file, as all are in a file whose sections lie side by
        side. The sections past that repeat bytes of the file, and share one set
        of marks by their place in it (``offsets``), so all of them together are
        read for at most the file's size once more.
        """
        held = None if entry is None else self.sections.at(entry)
        first = None if held is None else held.rva
        size = len(self.image.data)
        used = 0
        sharing = 0
        for rva in sorted(self.code, key=lambda rva: (rva != first, rva)):
            if not sharing and used + len(self.code[rva]) <= size:
                self.placed[rva], self.numbers[rva] = used, 1
                used += len(self.code[rva])
            else:
                sharing += 1
                self.placed[rva], self.numbers[rva] = size + offsets[rva], sharing
        return sharing > 1

    def _in_table(self, rva: int) -> int | None:
        """The start of the table's function around ``rva``, or ``None``."""
        if self.table is None:
            return None
        at = bisect_right(self.table.starts, rva) - 1
        return self.table.starts[at] if at >= 0 and rva < self.table.ends[at] else None

    def start_of(self, rva: int) -> int:
        """The start of the table's function around ``rva``; ``rva`` itself where none is."""
        held = self._in_table(rva)
        return rva if held is None else held

    def add(self, start: int, source: str) -> None:
        function = self.graph.functions.get(start)
        if function is None:
            function = _Function(start)
            self.graph.functions[start] = function
            self.known.add(start)
            self.queue.append(start)
        if source not in function.sources:
            function.sources.append(source)

    def run(self) -> _Graph:
        # The first walk: every start, its call targets added as they are reached.
        self._walk()
        # Only these end another function's reading: what is found from a start
        # that padding suggests is no surer than that start.
        firm = sorted(self.known)
        if self.after_padding:
            self._starts_after_padding()
        # What the first walk reads must not hang on which function it came to first.
        self._read_left_out()
        first = self.read
        # The second walk: every start known before any function is read.
        self.attributing = True
        padded = {s for s, f in self.graph.functions.items() if f.sources == [_AFTER_PADDING]}
        self.sorted_starts = firm
        # Padding alone suggests these, and a function branches to them: its code, no starts.
        dropped = sorted(padded & self.branched_to)
        for start in dropped:
            self.known.remove(start)
            del self.graph.functions[start]
        stated = sorted(self.ranges_of)
        others = sorted(self.known.difference(self.ranges_of))
        self.queue = [*stated, *others]
        for function in self.graph.functions.values():
            function.callees.clear()
        self._walk()
        # With every start known the branch may lie in no function's reach any more.
        for start in dropped:
            if not self._was_read(start):
                self.add(start, _AFTER_PADDING)
                self._read_queued(len(self.queue) - 1)
        self._read_left_out(first)
        self._read_lists()
        self._read_ends()
        return self.graph

    def _read_ends(self) -> None:
        """Read which functions never return (``tools.no_return``)."""
        names = (
            {}
            if self.table is None
            else dict(zip(self.table.starts, self.table.names, strict=True))
        )
        handled = self.image.handled_ranges
        routines = {
            start: Routine(
                start,
                function.callees,
                function.imports,
                tuple(self.ranges_of.get(start, ())),
                function.returns,
                function.undecoded or function.shared,
                any(begin in handled for begin, _end in self.ranges_of.get(start, ())),
                function.unnamed_calls > 0 or bool(function.slot_calls),
                function.data_refs,
                names.get(start, ""),
            )
            for start, function in self.graph.functions.items()
        }

        def jumps_to(code: Code, at: int, rva: int, ins: Instruction) -> str:
            if _through_slot(code, at, self.image.is64, jump=True) != ("memory", 0):
                return ""
            slot = self._slot_of(code, at, rva, ins)
            return self.imports[slot] if slot in self.imports else ""

        self.graph.never_return, self.graph.handling = never_return(
            self.image,
            routines,
            self._section,
            self._callee,
            jumps_to,
            own_table=self.table is not None,
            stored_to=self.graph.stored_to,
        )

    def _read_lists(self) -> None:
        """Read the lists of texts each function hands to a call, once every branch is known."""

        def pops(start: int) -> int:
            held = self.graph.functions.get(start)
            return held.pops if held is not None else 0

        # Linear in the code, but a file may hold any amount of it.
        room = LISTS_CODE_READ
        reader = ArgumentLists(
            self.image, self._is_led_to, self._section, self._called, pops, self._branches_to
        )
        for function in self.graph.functions.values():
            if function.takes_frame and function.data_refs and not function.shared:
                spans = [(begin, end) for begin, end in function.spans]
                size = sum(end - begin for begin, end in spans)
                if size <= room:
                    room -= size
                    function.lists = reader.of(function.start, spans, function.counted)
                else:
                    self.graph.lists_unread.append(size)
            function.spans = []

    def _is_led_to(self, rva: int) -> bool:
        """Whether a branch of the program leads to ``rva``."""
        found = self._section(rva)
        return found is not None and bool(self.led_to[self.placed[found[0]] + rva - found[0]])

    def _branches_to(self, rva: int) -> int:
        """How many branches of the program lead to ``rva``, a call being none."""
        found = self._section(rva)
        return 0 if found is None else self.branches[self.placed[found[0]] + rva - found[0]]

    def _called(self, rva: int, ins: Instruction) -> tuple[str, int | str] | None:
        """What the call at ``rva`` names, as a row does: an import, a function's start, a slot."""
        found = self._callee(rva, ins)
        if found is not None and found[0] == "function":
            target = self.start_of(int(found[1]))
            return ("function", target) if self._section(target) is not None else None
        if found is None and ins.target[0] == "mem":
            after = rva + ins.length if ins.rip_relative else -self.image.image_base
            return "slot", after + ins.target[1]
        return found

    def _read_left_out(self, first: _Marks | None = None) -> None:
        """Read each block out of its function's bound that no function has, for the first
        function that branches to it; with ``first``, only what that walk read, before all
        starts were known."""
        while self.out_of_bound:
            left, self.out_of_bound = self.out_of_bound, {}
            for block, function in left.items():
                if self._was_read(block) or not (first is None or self._was_read(block, first)):
                    continue
                queued = len(self.queue)
                self._descend(function, block)
                self._read_queued(queued)

    def _was_read(self, rva: int, marks: _Marks | None = None) -> bool:
        """Whether this walk, or the one of ``marks``, decoded an instruction at ``rva``."""
        found = self._section(rva)
        read = self.read if marks is None else marks
        return found is not None and bool(read[self.placed[found[0]] + rva - found[0]])

    def _walk(self) -> None:
        self.read = _Marks(self.shared)
        if not self.attributing:
            self.sorted_starts = sorted(self.known)
        self._read_queued(0)

    def _starts_after_padding(self) -> None:
        """Add the starts after padding in code the first walk did not reach, and walk on from each.

        Sections that share their marks are left out: which of them a mark is
        for is not what the search asks.
        """
        sections = {
            rva: code
            for rva, code in self.code.items()
            if self.placed[rva] + len(code) <= len(self.image.data)
        }
        search = PaddedStarts(
            self.image.is64,
            self.image.image_base,
            sum(map(len, sections.values())),
            lambda rva: self._section(rva) is not None,
        )
        for rva, code in sorted(sections.items(), key=lambda held: held[0]):
            place = self.placed[rva]

            def covered(at: int, place: int = place) -> bool:
                return bool(self.read[place + at])

            for start in search.of_section(code, rva, covered, self.known):
                queued = len(self.queue)
                self.add(start, _AFTER_PADDING)
                self._read_queued(queued)
        self.graph.padding_cut = search.cut

    def _read_queued(self, index: int) -> None:
        """Read the queued functions from ``index`` on, and those they add."""
        while index < len(self.queue):
            start = self.queue[index]
            index += 1
            function = self.graph.functions[start]
            function.counted = self._in_table(start) is not None
            self.counts.begin(function.counted)
            ranges = self.ranges_of.get(start)
            if ranges:
                for begin, end in ranges:
                    self._sweep(function, begin, end)
            else:
                self._descend(function)

    def _already_read(self, function: _Function, base: int, at: int) -> bool:
        """Whether this walk decoded the byte at ``at`` of the section at ``base`` before; marks it.

        A byte decoded for another section that shares its marks ends the
        function's path, and the function is marked.
        """
        place = self.placed[base] + at
        held = self.read[place]
        if not held:
            self.read[place] = self.numbers[base]
            return False
        function.shared |= self.attributing and held != self.numbers[base]
        return True

    def _section(self, rva: int) -> tuple[int, Code] | None:
        section = self.sections.at(rva)
        if section is None or not section.executable or section.rva not in self.code:
            return None
        return section.rva, self.code[section.rva]

    def _callee(self, rva: int, ins: Instruction) -> tuple[str, Any] | None:
        """What a call names: ``("import", name)``, ``("function", rva)``, or ``None``.

        As ``call_sites`` reads a callee (a slot the import table fills, or a
        jump thunk through one; a direct target), with the sections looked up
        by bisection.
        """
        kind, value = ins.target
        after = rva + ins.length
        if kind == "rel":
            target = after + value
            slot = self._thunk_slot(target)
            if slot is not None and slot in self.imports:
                return "import", self.imports[slot]
            return "function", target
        if kind == "mem":
            slot = after + value if ins.rip_relative else value - self.image.image_base
            if slot in self.imports:
                return "import", self.imports[slot]
        return None

    def _thunk_slot(self, target: int) -> int | None:
        offset = self.sections.offset(target)
        data = self.image.data
        if offset is None or offset + 6 > len(data) or data[offset : offset + 2] != b"\xff\x25":
            return None
        displacement = int.from_bytes(
            data[offset + 2 : offset + 6], "little", signed=self.image.is64
        )
        return (
            target + 6 + displacement if self.image.is64 else displacement - self.image.image_base
        )

    def _note(self, function: _Function, rva: int, ins: Instruction, code: Code, at: int) -> None:
        """What one decoded instruction says: its call, and in the second walk the rest."""
        if ins.target[0] in ("jump", "branch"):
            place = rva + ins.length + ins.target[1]
            found = self._section(place)
            if found is not None:
                mark = self.placed[found[0]] + place - found[0]
                self.led_to[mark] = 1
                if self.attributing:
                    self.branches[mark] = min(self.branches[mark] + 1, 255)
        if ins.kind == "call":
            callee = self._callee(rva, ins)
            if callee is not None and callee[0] == "function":
                target = self.start_of(int(callee[1]))
                if self._section(target) is not None:
                    if self.attributing:
                        function.callees.add(target)
                    else:
                        self.add(target, _CALL_TARGETS)
            elif callee is not None and self.attributing:
                function.imports.add(str(callee[1]))
                self._passed(function, rva, ("import", str(callee[1])))
            if self.attributing and callee is None:
                slot = self._through(code, at, rva, ins)
                if slot is not None:
                    function.slot_calls[slot] = function.slot_calls.get(slot, 0) + 1
                    self._passed(function, rva, ("slot", slot))
                else:
                    function.unnamed_calls += 1
            elif self.attributing and callee is not None and callee[0] == "function":
                if self._section(int(callee[1])) is None:
                    function.unnamed_calls += 1
        if not self.attributing:
            return
        if code[at] != 0xCC:
            function.size += ins.length
        function.returns |= ins.kind == "stop" and is_a_return(code, at, self.image.is64)
        if code[at] == 0xC2:
            function.pops = int.from_bytes(code[at + 1 : at + 3], "little")
        if function.spans and function.spans[-1][1] == rva:
            function.spans[-1][1] = rva + ins.length
        else:
            function.spans.append([rva, rva + ins.length])
        if not function.takes_frame:
            if 0x8D in code[at : at + 2]:
                taken_slot = _frame_ref(code, at)
                function.takes_frame = taken_slot is not None and taken_slot[1] == 0x8D
            elif not self.image.is64:
                function.takes_frame = bytes(code[at : at + 2]) in _STACK_POINTER_TAKEN
        if ins.kind == "stop" and _indirect_jump(code, at, self.image.is64):
            slot = self._through(code, at, rva, ins, jump=True)
            if slot is not None:
                function.slot_calls[slot] = function.slot_calls.get(slot, 0) + 1
            elif self._slot_of(code, at, rva, ins) not in self.imports or not _through_slot(
                code, at, self.image.is64, jump=True
            ):
                # Every indirect jump that goes through no named slot and no
                # import's slot is a call that names nothing: through a
                # register, a base and displacement, or an index.
                function.unnamed_calls += 1
        hashed: list[tuple[tuple[str, ...], int]] = []
        if self.wanted:
            for place in range(rva, rva + ins.length):
                if place in self.wanted:
                    self.graph.covered.setdefault(place, set()).add(function.start)
                    names = self.hashed.get(place)
                    if names is not None:
                        self.events.append(("hash", names, place))
                        self.holds_hash = True
                        hashed.append((names, place))
        taken = self._read_events(code, at, rva, ins, hashed)
        if taken is not None and taken != function.start and taken in self.known:
            function.taken.add(taken)
        if ins.kind != "call":
            data_target = _data_address(self.image, code, at, ins, rva + ins.length)
            self._may_store(code, at, rva, ins, data_target)
            if data_target is not None:
                function.data_refs.add(data_target)
                if data_target == 0 and _takes_address(code, at, self.image.is64):
                    function.takes_base = True
        indexed = _indexed_displacement(code, at, ins, self.image.is64)
        if indexed is not None and indexed > 0:
            section = self.sections.at(indexed)
            if section is not None and not section.executable:
                function.indexed.add(indexed)
        self.counts.reach(rva)
        self.counts.read(code, at, rva, ins, function.counts)
        if ins.kind == "stop":
            # Past a conditional branch not taken, registers and slots hold what they held.
            if ins.target[0] in ("jump", "branch") and ins.target[1] > 0:
                self.counts.branch(rva + ins.length + ins.target[1])
            self._end_run(counts=ins.target[0] != "branch")

    def _passed(self, function: _Function, rva: int, callee: tuple[str, Any]) -> None:
        """Record a call through an import or a slot that carries a code address as an argument.

        x64: the address taken into ``rcx``, ``rdx``, ``r8`` or ``r9`` in the
        straight-line run before the call (arguments 1 to 4). x86: a word
        pushed since the last call, the last pushed being argument 1. An
        argument placed any other way is not read, and the call is recorded
        with what was read, or not at all.
        """
        if self.image.is64:
            arguments = {
                number: self.code_held[register]
                for number, register in enumerate(_ARGUMENT_REGISTERS, start=1)
                if register in self.code_held
            }
        else:
            arguments = {
                number: value
                for number, value in enumerate(reversed(self.code_pushed), start=1)
                if value is not None
            }
        if arguments:
            function.passes.append((rva, callee, arguments))

    def _may_store(
        self, code: Code, at: int, rva: int, ins: Instruction, target: int | None
    ) -> None:
        """Keep the import whose slot an instruction stores to or takes the address of."""
        found = _operand_bytes(code, at, self.image.is64)
        if found is not None and found[0] == 0xC7:
            target = self._slot_of(code, at, rva, ins)
        elif found is not None and found[0] == 0xA3:
            width = 8 if self.image.is64 else 4
            address = int.from_bytes(code[found[2] : found[2] + width], "little")
            target = address - self.image.image_base
        if target in self.imports and not only_reads(code, at, self.image.is64):
            self.graph.stored_to.add(self.imports[target])

    def _slot_of(self, code: Code, at: int, rva: int, ins: Instruction) -> int | None:
        """The slot an instruction's memory operand names, by offset, or ``None``."""
        found = _memory_operand(code, at, self.image.is64)
        if found is None:
            return None
        displacement = found
        if self.image.is64:
            return rva + ins.length + displacement
        slot = (displacement & 0xFFFFFFFF) - self.image.image_base
        return slot if slot >= 0 else None

    def _through(
        self, code: Code, at: int, rva: int, ins: Instruction, *, jump: bool = False
    ) -> int | None:
        """The slot a call or jump goes through when the import table does not fill it:
        its memory operand, or the register a straight-line load from a slot set."""
        through = _through_slot(code, at, self.image.is64, jump=jump)
        if through is None:
            return None
        kind, value = through
        if kind == "register":
            return self.loaded.get(value)
        slot = self._slot_of(code, at, rva, ins)
        if slot is None or slot in self.imports:
            return None
        return slot

    def _read_events(
        self,
        code: Code,
        at: int,
        rva: int,
        ins: Instruction,
        hashed: Sequence[tuple[tuple[str, ...], int]] = (),
    ) -> int | None:
        """What one instruction adds to the straight-line run.

        A call, tied to the one function-name hash live in an argument (x64:
        ``rcx``, ``rdx``, ``r8``, ``r9``; x86: a pushed or ``[esp+x]`` stack
        argument) when exactly one is, and to nothing otherwise; an address
        taken, unless the instruction holds a hashed value; a store or an
        overwrite of the return register; the slot a register is loaded from;
        and where each hashed value is live.

        Returns the code address the instruction takes as a value (``lea``,
        or an x86 ``push``/``mov`` of an immediate in an executable section),
        or ``None``; the register it lands in (or, pushed, the word) holds it
        for the call's arguments.
        """
        is64 = self.image.is64
        if ins.kind == "call":
            self.code_held.clear()
            self.code_pushed.clear()
            arguments = (
                [self.live[r] for r in _ARGUMENT_REGISTERS if r in self.live] if is64 else []
            )
            if not is64:
                arguments = list(self.stacked)
            named = [held for held in arguments if held[0]]
            tied = named[0] if len(named) == 1 else None
            self.events.append(("call", tied))
            if not is64:
                # An x86 callee may pop its own arguments: the stack pointer
                # after the call is not one the run can read.
                self.events.append(("frame moved", 4))
            self.loaded.clear()
            self.live.clear()
            self.stacked.clear()
            # A call may overwrite every volatile register: an address one held
            # is no longer known to be there.
            self.addressed.clear()
            return None
        shape = _slot_shape(code, at, is64, ins.length)
        slot = None
        if shape is not None:
            absolute = shape[2]
            slot = (
                absolute - self.image.image_base
                if absolute is not None
                else self._slot_of(code, at, rva, ins)
            )
        moved = _register_copy(code, at, is64)
        carried = self.live.get(moved[1]) if moved is not None else None
        # A code address is carried only by a copy of the whole pointer: on x64
        # a 32-bit copy (``mov r8d, eax``) holds a cut one.
        carried_code = (
            self.code_held.get(moved[1])
            if moved is not None and (not is64 or _rex_w(code, at))
            else None
        )
        frame = self._frame_events(code, at, rva, ins, hashed)
        for register in ins.writes:
            self.loaded.pop(register, None)
            self.live.pop(register, None)
            self.addressed.pop(register, None)
            self.code_held.pop(register, None)
        if carried is not None and moved is not None:
            self.live[moved[0]] = carried
        if carried_code is not None and moved is not None:
            self.code_held[moved[0]] = carried_code
        taken: int | None = None
        if (
            shape is not None
            and shape[0] == "address"
            and slot is not None
            and self._section(slot) is not None
        ):
            taken = slot
            if shape[1] is not None:
                self.code_held[shape[1]] = slot
        # The words pushed since the last call are the call's arguments only
        # while nothing else moves the stack or writes into it: a push adds
        # one, a ``pop r32`` takes the last off, and any other stack move
        # (``add``/``sub esp``, ``pushad``, ``popad``, ``pop [mem]``, a ``lea``
        # into the stack pointer) or a store to ``[esp+x]`` leaves positions
        # that cannot be read, so the words are dropped and the call's
        # arguments are absent rather than misread.
        if ins.kind == "push":
            self.code_pushed.append(taken if shape is not None and shape[1] is None else None)
        elif not is64 and 0x58 <= code[at] <= 0x5F:
            if self.code_pushed:
                self.code_pushed.pop()
        elif ins.moves_stack or 4 in ins.writes or _stack_pointer_store(code, at):
            self.code_pushed.clear()
        for held in hashed:
            if ins.kind == "push" or (not is64 and _stack_store(code, at)):
                self.stacked.append(held)
            elif len(ins.writes) == 1:
                self.live[next(iter(ins.writes))] = held
        if shape is not None and slot is not None and 0 <= slot < self.image.size_of_image:
            kind, named_register = shape[0], shape[1]
            if kind == "store" and named_register == 0:
                self.events.append(("store", slot, rva))
            elif kind == "load" and named_register is not None:
                self.loaded[named_register] = slot
            elif kind == "address" and named_register is not None and not hashed:
                if self._section(slot) is None:
                    self.addressed[named_register] = slot
        self.events.extend(frame)
        self._move_frame(code, at, ins)
        if 0 in ins.writes:
            self.events.append(("overwrite",))
        return taken

    def _move_frame(self, code: Code, at: int, ins: Instruction) -> None:
        """Follow what one instruction does to the frame's base registers.

        A push or a pop of a whole word moves the stack pointer by that word,
        and later ``[rsp+x]`` offsets are read against the pointer the run began
        with. Any other write of the stack pointer, and any write of the frame
        pointer, moves the frame by an amount the run cannot read: it is marked
        (``frame moved``), and a table whose stores it falls between names
        nothing.
        """
        word = 8 if self.image.is64 else 4
        found = _operand_bytes(code, at, self.image.is64)
        if ins.kind == "push":
            if found is None:
                self.events.append(("frame moved", 4))
            else:
                self.pushed += word
        elif found is not None and 0x58 <= found[0] <= 0x5F:
            self.pushed -= word
            if (found[0] & 7) | ((found[1] & 1) << 3) == 5:
                self.events.append(("frame moved", 5))
        else:
            for base in (4, 5):
                if base in ins.writes or (base == 4 and ins.moves_stack):
                    self.events.append(("frame moved", base))

    def _frame_events(
        self,
        code: Code,
        at: int,
        rva: int,
        ins: Instruction,
        hashed: Sequence[tuple[tuple[str, ...], int]],
    ) -> list[tuple[Any, ...]]:
        """A store to a frame slot (``[rsp+x]``, ``[rbp+x]``, x86 ``esp``/``ebp``): its
        offset, and the hashed value or the address it stores there (an ``[rsp+x]``
        offset read against the stack pointer the run began with).

        Read with ``call_sites._frame_ref`` and ``call_sites._frame_store``; a
        store that carries no frame offset (a push, an absolute slot) is none.
        """
        is64 = self.image.is64
        if not is64 and at < len(code) and 0x40 <= code[at] <= 0x4F:
            return []
        stored = _frame_store(code, at)
        found = _operand_bytes(code, at, is64)
        if found is not None and found[0] == 0x8F:
            # A pop into the frame writes a whole word there, whatever width
            # ``_frame_store`` reads for it, at an address read after the pop
            # has moved the stack pointer.
            popped = _frame_ref(code, at)
            if popped is None or popped[2] & 7:
                return []
            word = 8 if is64 else 4
            base, displacement = popped[3], popped[4]
            moved = self.pushed - word if base == 4 else 0
            return [("frame store", base, displacement - moved)]
        if stored is None:
            return []
        # A store of a pointer's width or more, or of a width not read (or a
        # record's own hash or address), is where a table's records may lie:
        # one outside them means they are not a table. A narrower store (a
        # loop counter, a flag) is no record's.
        word = 8 if is64 else 4
        store = ("frame store", stored[0], stored[1] - (self.pushed if stored[0] == 4 else 0))
        wide = stored[2] is None or stored[2] >= word
        # A narrower store is still read where it lies: at a record's pointer's
        # place one stride outside the table, it says the table's phase is
        # not what its hashed values say (``_name_slots``).
        out: list[tuple[Any, ...]] = [store] if wide else [("frame narrow", *store[1:])]
        reference = _frame_ref(code, at)
        if reference is None:
            return out
        _rex, op, register, base, displacement = reference
        if base == 4:
            displacement -= self.pushed
        if op == 0x89:
            if register in self.live:
                names, place = self.live[register]
                out.append(("frame hash", base, displacement, names, place))
            elif register in self.addressed:
                out.append(("frame address", base, displacement, self.addressed[register], rva))
        elif op == 0xC7:
            if hashed:
                for names, place in hashed:
                    out.append(("frame hash", base, displacement, names, place))
            elif not is64 and ins.length >= 4:
                value = int.from_bytes(code[at + ins.length - 4 : at + ins.length], "little")
                slot = value - self.image.image_base
                if 0 <= slot < self.image.size_of_image and self._section(slot) is None:
                    out.append(("frame address", base, displacement, slot, rva))
        if not wide and any(event[0] in ("frame hash", "frame address") for event in out):
            # A record's own hash or address counts whatever its width.
            out = [store, *out[1:]]
        return out

    def _end_run(self, counts: bool = True) -> None:
        """End the straight-line run: kept when it holds a hashed value."""
        if counts:
            self.counts.end()
        else:
            self.counts.settle()
        if self.holds_hash:
            self.graph.runs.append(self.events)
        self.events = []
        self.holds_hash = False
        self.loaded.clear()
        self.live.clear()
        self.stacked.clear()
        self.addressed.clear()
        self.code_held.clear()
        self.code_pushed.clear()
        self.pushed = 0

    def _tail_call(self, function: _Function, target: int) -> bool:
        """An unconditional jump to another function's start, recorded as its callee."""
        target = self.start_of(target)
        if not self.attributing or target == function.start or target not in self.known:
            return False
        function.callees.add(target)
        return True

    def _sweep(self, function: _Function, begin: int, end: int) -> None:
        """Decode a stated range instruction after instruction, to its end or an unread byte."""
        found = self._section(begin)
        if found is None:
            return
        base, code = found
        at = begin - base
        self._end_run()
        while base + at < end and at < len(code):
            if self._already_read(function, base, at):
                self._end_run()
                return
            ins = decode(code, at, self.image.is64)
            if ins is None:
                function.undecoded |= self.attributing
                self._end_run()
                return
            self._note(function, base + at, ins, code, at)
            if ins.kind == "stop" and ins.target[0] == "jump":
                target = base + at + ins.length + ins.target[1]
                if not begin <= target < end:
                    self._tail_call(function, target)
            at += ins.length
        self._end_run()

    def _descend(self, function: _Function, block: int | None = None) -> None:
        """Decode from the start along every branch, within the function's own bound.

        With ``block``, from that block of the function, up to the start after it.
        """
        begin = function.start if block is None else block
        found = self._section(begin)
        if found is None:
            return
        base, code = found
        later = bisect_right(self.sorted_starts, begin)
        bound = min(
            self.sorted_starts[later] if later < len(self.sorted_starts) else base + len(code),
            base + len(code),
        )
        # The start before this one that was known when the walk began.
        before = self.sorted_starts[later - 1] if later else base
        pending = [begin]
        while pending:
            rva = pending.pop()
            if rva != function.start and rva in self.known:
                self.branched_to.add(rva)
            self._end_run()
            while base <= rva < base + len(code):
                if rva != function.start and rva in self.known:
                    break
                if not begin <= rva < bound:
                    if self.attributing or before <= rva < begin:
                        self.out_of_bound.setdefault(rva, function)
                    break
                at = rva - base
                if self._already_read(function, base, at):
                    break
                ins = decode(code, at, self.image.is64)
                if ins is None:
                    function.undecoded |= self.attributing
                    break
                self._note(function, rva, ins, code, at)
                after = rva + ins.length
                if ins.kind == "stop":
                    kind, value = ins.target
                    if kind == "branch":
                        pending.append(after + value)
                        rva = after
                        continue
                    elif kind == "jump":
                        if self._tail_call(function, after + value):
                            break
                        rva = after + value
                        continue
                    break
                rva = after
        self._end_run()


# -- the slots a hash resolution fills ----------------------------------------


def _operand_bytes(code: Code, at: int, is64: bool) -> tuple[int, int, int] | None:
    """``(opcode, rex, index after the opcode)`` with legacy prefixes and REX read off; ``None``
    for an operand-size or address-size prefix, which no pointer store or load carries."""
    i = at
    while i < len(code) and code[i] in _LEGACY_PREFIXES:
        if code[i] in (0x66, 0x67):
            return None
        i += 1
    rex = 0
    if is64 and i < len(code) and 0x40 <= code[i] <= 0x4F:
        rex = code[i]
        i += 1
    if i >= len(code):
        return None
    return code[i], rex, i + 1


# The registers the first four integer arguments travel in (x64): rcx, rdx, r8, r9.
_ARGUMENT_REGISTERS = (1, 2, 8, 9)


def _register_copy(code: Code, at: int, is64: bool) -> tuple[int, int] | None:
    """``(destination, source)`` of a register-to-register ``mov`` of 32 or 64 bits.

    ``call_sites._register_move`` reads the 64-bit form only; a hashed value is
    a 32-bit one and is moved as one (``mov edx, r12d``).
    """
    found = _operand_bytes(code, at, is64)
    if found is None:
        return None
    op, rex, after = found
    if op not in (0x89, 0x8B) or after >= len(code) or code[after] >> 6 != 3:
        return None
    modrm = code[after]
    reg = ((modrm >> 3) & 7) | (((rex >> 2) & 1) << 3)
    rm = (modrm & 7) | ((rex & 1) << 3)
    return (rm, reg) if op == 0x89 else (reg, rm)


def _rex_w(code: Code, at: int) -> bool:
    """Whether an x64 instruction carries REX.W (a 64-bit operand)."""
    found = _operand_bytes(code, at, True)
    return found is not None and bool(found[1] & 8)


def _stack_pointer_store(code: Code, at: int) -> bool:
    """Whether the instruction stores to ``[esp+x]``/``[rsp+x]``, by ``call_sites._frame_store``."""
    stored = _frame_store(code, at)
    return stored is not None and stored[0] == 4


def _stack_store(code: Code, at: int) -> bool:
    """Whether an x86 instruction stores an immediate to ``[esp+x]``."""
    found = _operand_bytes(code, at, False)
    if found is None:
        return False
    op, _rex, after = found
    if op != 0xC7 or after + 1 >= len(code):
        return False
    modrm = code[after]
    return modrm >> 6 in (0, 1, 2) and modrm & 7 == 4 and code[after + 1] & 7 == 4


def _indirect_jump(code: Code, at: int, is64: bool) -> bool:
    """Whether the instruction at ``at`` is an indirect jump, through any operand."""
    found = _operand_bytes(code, at, is64)
    if found is None:
        return False
    op, _rex, after = found
    return op == 0xFF and after < len(code) and (code[after] >> 3) & 7 in (4, 5)


def _memory_operand(code: Code, at: int, is64: bool) -> int | None:
    """The 32-bit displacement of a ModRM operand that is rip-relative (x64) or an absolute
    address (x86): mod 00, r/m 101."""
    found = _operand_bytes(code, at, is64)
    if found is None:
        return None
    _op, _rex, after = found
    if after + 5 > len(code):
        return None
    modrm = code[after]
    if modrm >> 6 != 0 or modrm & 7 != 5:
        return None
    return int.from_bytes(code[after + 1 : after + 5], "little", signed=is64)


def _through_slot(code: Code, at: int, is64: bool, *, jump: bool = False) -> tuple[str, int] | None:
    """What an indirect call (or, with ``jump``, an indirect jump) goes through: ``("memory",
    0)`` for a slot at a rip-relative or absolute address, ``("register", r)``; else ``None``."""
    found = _operand_bytes(code, at, is64)
    if found is None:
        return None
    op, rex, after = found
    if op != 0xFF or after >= len(code):
        return None
    modrm = code[after]
    if (modrm >> 3) & 7 != (4 if jump else 2):
        return None
    if modrm >> 6 == 3:
        return ("register", (modrm & 7) | ((rex & 1) << 3))
    if modrm >> 6 == 0 and modrm & 7 == 5:
        return ("memory", 0)
    return None


def _slot_shape(
    code: Code, at: int, is64: bool, length: int
) -> tuple[str, int | None, int | None] | None:
    """``(kind, register, absolute address)`` of an instruction that stores a register to a
    slot, loads one from a slot, or takes an address: ``store``, ``load`` or ``address``.

    The slot is a rip-relative or absolute memory operand, or the absolute
    address an x86 immediate or ``moffs`` carries (then given). Anything else
    is ``None``.
    """
    found = _operand_bytes(code, at, is64)
    if found is None:
        return None
    op, rex, after = found
    if op in (0xA1, 0xA3):
        width = 8 if is64 else 4
        if after + width > len(code):
            return None
        value = int.from_bytes(code[after : after + width], "little")
        return ("load" if op == 0xA1 else "store", 0, value)
    if not is64 and (op == 0x68 or 0xB8 <= op <= 0xBF):
        if after + 4 > len(code):
            return None
        target = (op & 7) if op != 0x68 else None
        return ("address", target, int.from_bytes(code[after : after + 4], "little"))
    if after >= len(code):
        return None
    modrm = code[after]
    reg = ((modrm >> 3) & 7) | (((rex >> 2) & 1) << 3)
    memory = modrm >> 6 == 0 and modrm & 7 == 5
    if op == 0x89 and memory:
        return ("store", reg, None)
    if op == 0x8B and memory:
        return ("load", reg, None)
    if op == 0x8D and memory:
        return ("address", reg, None)
    return None


def _name_slots(
    runs: Sequence[Sequence[tuple[Any, ...]]], called: set[int]
) -> tuple[dict[int, tuple[str, int]], dict[int, list[str]]]:
    """The slots the hash resolution fills, ``{slot: (name, where it is named)}``, and the
    ones two names fill, ``{slot: names}``.

    Read in each straight-line run that holds a hashed value, two ways:

    * **The call and its store.** A call is tied to a hashed value only when
      exactly one function-name hash is live in an argument at it, placed
      there in the same run (``_Reader._read_events``). After a tied call, a
      store of the return register to a slot, before the register is
      overwritten or another call is made, names that slot.
    * **A table of records.** With no tied call stored in the run, the records
      are read from frame offsets alone (``_frame_records``): each record's
      extent is the table's stride, the equal spacing between consecutive
      hashed values stored to the frame, and the addresses stored to the frame
      fall in the record their offset lies in, whatever order the stores were
      emitted in. A record names the one address in it some code calls or
      jumps through; one with none names nothing and lends nothing. A record
      holding two such addresses, records naming addresses at different
      offsets within them, fewer than two hashed values, spacings that
      differ, a store of a pointer's width (or a hashed value or an address)
      outside every record, records of different layouts,
      or a frame moved between the stores by an amount the run cannot read,
      mean the offsets do not lay out a table, and it names nothing. Stores
      with no frame offset (pushes, absolute slots) make no records.

    A hashed value whose readings give two names, and a slot two names fill,
    are ambiguous and name nothing.
    """
    filled: dict[int, dict[str, tuple[str, int]]] = {}
    ambiguous: dict[int, set[str]] = {}

    def fill(slot: int, names: Sequence[str], where: int) -> None:
        distinct = {name.lower(): name for name in names}
        if len(distinct) == 1:
            ((key, name),) = distinct.items()
            filled.setdefault(slot, {}).setdefault(key, (name, where))
        elif distinct:
            ambiguous.setdefault(slot, set()).update(distinct.values())

    for run in runs:
        stored = False
        for k, event in enumerate(run):
            if event[0] != "call" or event[1] is None:
                continue
            names = event[1][0]
            j = k + 1
            while j < len(run):
                later = run[j]
                if later[0] == "store":
                    fill(int(later[1]), names, int(later[2]))
                    stored = True
                    break
                if later[0] in ("overwrite", "call"):
                    break
                j += 1
        if stored or any(e[0] == "call" and e[1] is not None for e in run):
            continue
        for records, phases in _frame_records(run).values():
            # A record names the one address in it some code calls through. One
            # with none names nothing (a name resolved and never called) and
            # lends nothing: its bounds are the table's stride. One with two, or
            # records whose called addresses sit at different offsets within
            # them, mean the records are not what the offsets say, and the table
            # names nothing.
            chosen = [
                {(slot, where, within) for slot, where, within in inside if slot in called}
                for _names, inside in records
            ]
            if any(len({slot for slot, _w, _i in found}) > 1 for found in chosen):
                continue
            places = {within for found in chosen for _s, _w, within in found}
            if len(places) > 1:
                continue
            # A store of any width where a record's called pointer would sit one
            # stride before the first record or after the last: the records may
            # begin at the pointer, not at the hash, and the table names nothing.
            if places & phases:
                continue
            for (names, _inside), found in zip(records, chosen, strict=True):
                if found:
                    slot, where, _within = min(found)
                    fill(slot, names, where)
    named: dict[int, tuple[str, int]] = {}
    for slot, by_name in filled.items():
        if len(by_name) == 1 and slot not in ambiguous:
            named[slot] = next(iter(by_name.values()))
        else:
            ambiguous.setdefault(slot, set()).update(n for n, _w in by_name.values())
    return named, {slot: sorted(names) for slot, names in ambiguous.items()}


def _frame_records(
    run: Sequence[tuple[Any, ...]],
) -> dict[int, tuple[list[tuple[tuple[str, ...], list[tuple[int, int, int]]]], frozenset[int]]]:
    """Per frame base, each record of a run's table: its hashed value's names and the
    addresses stored inside it, ``(slot, where, offset within the record)``; and the
    offsets within a record, modulo the stride, at which a store narrower than a
    pointer lies outside every record.

    Read from frame offsets alone, in whatever order the stores were emitted.
    A record's extent is the table's stride, read from the equal spacing
    between consecutive hashed values, ``[h_k, h_k + stride)``, the last record
    included. A base names nothing when its hashed values are fewer than two
    (no stride to read), when their spacings differ, when any store to the
    base's frame of a pointer's width (or of a hashed value or an address) lies
    before the first record or past the last one's end, when an address lies on
    a hashed value's own offset, when the records
    do not all hold their addresses at the same offsets within them (a table's
    records share one layout), or when the frame moved by an amount the run
    cannot read between its stores (``_Reader._move_frame``).
    """
    hashes: dict[int, list[tuple[int, tuple[str, ...]]]] = {}
    addresses: dict[int, list[tuple[int, int, int]]] = {}
    stores: dict[int, list[int]] = {}
    offsets_stored: dict[int, list[int]] = {}
    narrow: dict[int, list[int]] = {}
    moved: dict[int, list[int]] = {}
    for k, event in enumerate(run):
        if event[0] == "frame hash":
            hashes.setdefault(event[1], []).append((int(event[2]), tuple(event[3])))
        elif event[0] == "frame address":
            addresses.setdefault(event[1], []).append((int(event[2]), int(event[3]), int(event[4])))
        elif event[0] == "frame store":
            offsets_stored.setdefault(event[1], []).append(int(event[2]))
            stores.setdefault(event[1], []).append(k)
        elif event[0] == "frame narrow":
            narrow.setdefault(event[1], []).append(int(event[2]))
        elif event[0] == "frame moved":
            moved.setdefault(event[1], []).append(k)
    out: dict[
        int, tuple[list[tuple[tuple[str, ...], list[tuple[int, int, int]]]], frozenset[int]]
    ] = {}
    for base, held in hashes.items():
        first_store, last_store = stores[base][0], stores[base][-1]
        if any(first_store < k < last_store for k in moved.get(base, ())):
            continue
        held.sort()
        offsets = [offset for offset, _names in held]
        spacings = {later - earlier for earlier, later in zip(offsets, offsets[1:], strict=False)}
        if len(spacings) != 1:
            continue
        (stride,) = spacings
        if stride <= 0:
            continue
        end = offsets[-1] + stride
        if any(not offsets[0] <= offset < end for offset in offsets_stored.get(base, ())):
            continue
        records: list[tuple[tuple[str, ...], list[tuple[int, int, int]]]] = [
            (names, []) for _offset, names in held
        ]
        fits = True
        for offset, slot, where in addresses.get(base, ()):
            k, within = divmod(offset - offsets[0], stride)
            if not 0 <= k < len(records) or within == 0:
                fits = False
                break
            records[k][1].append((slot, where, within))
        if not fits:
            continue
        layouts = {tuple(sorted(within for _s, _w, within in inside)) for _n, inside in records}
        if len(layouts) != 1 or len(set(next(iter(layouts)))) != len(next(iter(layouts))):
            continue
        phases = frozenset(
            (offset - offsets[0]) % stride
            for offset in narrow.get(base, ())
            if not offsets[0] <= offset < end
        )
        out[base] = (records, phases)
    return out


def _read_code(
    image: Image,
    seeds: Mapping[str, Iterable[int]],
    wanted: set[int],
    hashed: Mapping[int, tuple[str, ...]] | None = None,
    table: function_table.FunctionTable | None = None,
) -> _Graph:
    entry = next(iter(seeds.get(_ENTRY_POINT, ())), None)
    stated = image.exception_directory is not None or bool(image.function_starts)
    reader = _Reader(
        image,
        wanted,
        hashed,
        entry,
        after_padding=table is None and not stated,
        table=table,
    )
    for begin, end, owner in zip(
        image.function_starts, image.function_ends, image.function_owners, strict=False
    ):
        start = owner if owner is not None else begin
        reader.ranges_of.setdefault(start, []).append((begin, end))
    for start in sorted(reader.ranges_of):
        reader.add(start, _EXCEPTION_DIRECTORY)
    if table is not None:
        for start, end in zip(table.starts, table.ends, strict=True):
            reader.ranges_of.setdefault(start, [(start, end)])
            reader.add(start, _FUNCTION_TABLE)
    inside: set[int] = set()
    for source, starts in seeds.items():
        for start in sorted(set(starts)):
            if reader.start_of(start) != start:
                inside.add(start)
            elif reader._section(start) is not None:
                reader.add(start, source)
    reader.graph.starts_inside = len(inside)
    return reader.run()


# -- joining the run's answers ------------------------------------------------


@dataclass
class _Cell:
    """One artefact of one function, and the entries that state it."""

    kind: str  # "import", "slot", "name", "decoded", "plain", "table" or "rule"
    value: str
    sources: list[str] = field(default_factory=list)
    # For a call through a slot the hash resolution fills: the slot, and the
    # instruction that names it (the store, or the record's address).
    slot: int | None = None
    named_at: int | None = None
    # For a plain string: where it starts, its bytes where a count ends it, and
    # the header that leads to it; one for each address the function names it by.
    places: list[DataText] = field(default_factory=list)


class _Rows:
    """The artefacts per function start, distinct by value within a kind group."""

    def __init__(self) -> None:
        self.cells: dict[int, dict[tuple[str, str], _Cell]] = {}
        # The tables of texts each function refers to, as its row states them.
        self.tables: dict[int, list[TextArray]] = {}
        # The lists of texts each function hands to a call, each with whether its texts are
        # written, and the names of the slots the hash resolution fills.
        self.lists: dict[int, list[tuple[TextList, bool]]] = {}
        # How many more there are that may be something else.
        self.lists_unsure = 0
        self.slots: Mapping[int, tuple[str, int]] = {}

    def add(
        self,
        start: int,
        kind: str,
        value: str,
        source: str,
        slot: tuple[int, int] | None = None,
        text: DataText | None = None,
    ) -> None:
        group = _GROUP[kind]
        cells = self.cells.setdefault(start, {})
        cell = cells.get((group, value))
        called, named_at = slot if slot is not None else (None, None)
        if cell is None:
            cells[(group, value)] = _Cell(
                kind, value, [source], slot=called, named_at=named_at, places=[text] if text else []
            )
            return
        # One text is one artefact: recovered, else referred to, else in a table.
        if group == "text" and _KIND_ORDER[kind] < _KIND_ORDER[cell.kind]:
            cell.kind = kind
        if text is not None:
            cell.places.append(text)
        if source not in cell.sources:
            cell.sources.append(source)


# An import called and a name a hash resolves to are one artefact when they are
# one name; a plain and a decoded string are one when they are one text.
_GROUP = {
    "import": "api",
    "name": "api",
    "slot": "slot",
    "plain": "text",
    "decoded": "text",
    "table": "text",
    "rule": "rule",
}

# The field of a row that holds the rules matched in a function, where any
# rule came from a tool other than the shipped rule matcher (``rules_field``).
RULES_FIELD_NEUTRAL = "rules"


def rules_field(shipped: bool = True) -> str:
    """The field of a row that holds the rules matched in a function.

    The name rows have always used for it (the shipped rule matcher's) where
    every rule came from that matcher as the platform runs it, or none came;
    :data:`RULES_FIELD_NEUTRAL` where any came from another tool, so a row
    never names a matcher that did not run (``core.pack_steps.answer_field``).
    """
    from malspark.core.pack_steps import answer_field

    return answer_field("{}", RULES_KIND, RULES_FIELD_NEUTRAL, shipped=shipped)


def rule_cells(row: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The rule cells of an index row, under whichever name :func:`rules_field` gave them."""
    from malspark.core.pack_steps import read_answer_field

    held = read_answer_field(row, "{}", RULES_KIND, RULES_FIELD_NEUTRAL)
    return _cells_at({RULES_FIELD_NEUTRAL: held}, RULES_FIELD_NEUTRAL)


# A function start list from an answer that lists starts: ``(the source's
# name, the entry's id, the starts as offsets from the image base)``.
StartSource = tuple[str, str, Sequence[Any]]
# Rule hits from an answer of rule matches: ``(the tool that answered, the
# entry's id, [(rule, the addresses it matched at)])``.
RuleSource = tuple[str, str, Sequence[tuple[str, Sequence[Any]]]]
# Strings recovered with the place that produced each: ``(the tool that
# answered, the entry's id, rows)``, each row a mapping with ``string``,
# ``kind`` (``decoded`` for a string placed by its call site) and the offsets
# ``called_at_rva`` / ``function_rva`` (or the virtual addresses
# ``called_at`` / ``function``).
SiteSource = tuple[str, str, Sequence[Mapping[str, Any]]]


def _source(pair: tuple[str, Mapping[str, Any]] | None) -> tuple[str, Mapping[str, Any]]:
    if not pair:
        return "", {}
    entry_id, data = pair
    return str(entry_id or ""), data if isinstance(data, Mapping) else {}


def _places_wanted(
    rule_hits: Sequence[RuleSource],
    site_strings: Sequence[SiteSource],
    hashes: Mapping[str, Any],
    blobs: Mapping[str, Any],
    base: int,
) -> set[int]:
    wanted: set[int] = set()
    for _tool, _entry, rules in rule_hits:
        for _rule, addresses in rules:
            wanted.update(a for a in map(_hex, addresses or []) if a is not None)
    for _tool, _entry, rows in site_strings:
        for row in rows:
            if isinstance(row, Mapping):
                for place in _site_places(row, base):
                    wanted.add(place)
    for hit in hashes.get("hits") or []:
        for place in (hit.get("occurrences") or []) if isinstance(hit, Mapping) else []:
            rva = _hex(place.get("rva")) if isinstance(place, Mapping) else None
            if rva is not None:
                wanted.add(rva)
    for result in blobs.get("results") or []:
        for place in (result.get("references") or []) if isinstance(result, Mapping) else []:
            rva = _hex(place.get("at")) if isinstance(place, Mapping) else None
            if rva is not None:
                wanted.add(rva)
    return wanted


def _site_places(row: Mapping[str, Any], base: int) -> list[int]:
    """Where a recovered string is placed: a decoded string's call site, else its routine."""
    if str(row.get("kind") or "") == "decoded":
        keys = ("called_at_rva", "called_at")
    else:
        keys = ("function_rva", "function")
    value = _hex(row.get(keys[0]))
    if value is None:
        value = _hex(row.get(keys[1]))
        if value is not None and value >= base > 0:
            value -= base
        elif value is not None:
            return []
    return [value] if value is not None else []


class _Placer:
    """The function that holds a place: decoded instructions first, then the stated range."""

    def __init__(self, image: Image, graph: _Graph) -> None:
        self.image = image
        self.graph = graph

    def holders(self, rva: int) -> list[int]:
        covered = self.graph.covered.get(rva)
        if covered:
            return sorted(covered)
        owner = self.image.function_at(rva)
        if owner is not None and owner in self.graph.functions:
            return [owner]
        return []

    def stated(self, value: Any) -> list[int]:
        """A function an answer stated around a place, when the run knows it as one."""
        start = _hex(value)
        if start is not None and start in self.graph.functions:
            return [start]
        return []


@read_as_bytes
def index_image(
    image: Image,
    *,
    pe_info: tuple[str, Mapping[str, Any]] | None = None,
    function_starts: Sequence[StartSource] = (),
    rule_hits: Sequence[RuleSource] = (),
    site_strings: Sequence[SiteSource] = (),
    hashes: tuple[str, Mapping[str, Any]] | None = None,
    blobs: tuple[str, Mapping[str, Any]] | None = None,
    absent: Mapping[str, str] | None = None,
    addresses: Sequence[tuple[str, int]] = (),
    function_lists: str = FUNCTION_LISTS_ABSENT,
    ranges_into: dict[str, list[list[str]]] | None = None,
    rules_under: str = "",
    rule_sources: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The index of ``image`` joined with the run's answers, each given as ``(entry id, data)``.

    ``ranges_into``, when given, is filled with :func:`function_ranges`: a
    fact the caller keeps beside the answer, never in it. ``rules_under`` is
    the field each row holds its rules under (empty: :func:`rules_field`'s
    shipped name), and ``rule_sources`` names, by entry id, the tool each
    rule's entry is from; stated under ``rule_sources`` when given.

    The run's answers come in by what they are, never by the tool that gave
    them: ``function_starts`` from any answer that lists function starts,
    named by its source; ``rule_hits`` from any answer of rule matches with
    the addresses each matched at; ``site_strings`` from any answer of
    recovered strings with the place that produced each. A place one of them
    states that no function holds is counted under ``unplaced`` by the tool
    that answered it.

    ``absent`` is the ``no: <reason>`` of each source the caller could not
    join, by source; the answer and its head state each. ``addresses`` are
    the readings of one asked address, in the order they are tried, each
    ``(how it was read, offset from the image base)``: the first that is a
    function's start, or that an instruction decoded in a function or a
    function's stated range holds, answers, and the answer says which reading
    it was and whether the address is the start or inside. Its row is under
    ``function``, callers and callees included, with no artefacts when it
    holds none; with no reading answering, ``function`` is a ``no:`` sentence.
    """
    from malspark.reporting.code_constants import answer_standing

    _, info = _source(pe_info)
    hash_id, hash_data = _source(hashes)
    standing = answer_standing(hash_data)
    blob_id, blob_data = _source(blobs)
    base = image.image_base

    seeds: dict[str, list[int]] = {}
    names: dict[int, list[str]] = {}
    entry_points: set[int] = set()
    exports = [row for row in info.get("export_rows") or [] if isinstance(row, Mapping)]
    for row in exports:
        rva = _hex(row.get("rva"))
        if rva is None:
            continue
        seeds.setdefault(_EXPORTS, []).append(rva)
        if row.get("name"):
            names.setdefault(rva, []).append(str(row["name"]))
    entry = info.get("entry_point")
    if isinstance(entry, int) and entry > 0:
        seeds[_ENTRY_POINT] = [entry]
        entry_points = {entry}
    listed: list[str] = []
    for label, _entry, given in function_starts:
        starts = [s for s in map(_hex, given or []) if s is not None]
        if starts:
            key = LISTED_STARTS.format(label=label)
            seeds.setdefault(key, []).extend(starts)
            if key not in listed:
                listed.append(key)
    table, table_unread = function_table.table_of(image)
    if table is not None:
        image = _owned_ranges(image, table)

    wanted = _places_wanted(rule_hits, site_strings, hash_data, blob_data, base)
    wanted.update(offset for _, offset in addresses)
    graph = _read_code(image, seeds, wanted, _hashed_places(hash_data, standing), table)
    # The two sources only some files have are named where this one has them.
    order = (
        _EXCEPTION_DIRECTORY,
        *([_FUNCTION_TABLE] if table is not None else []),
        _EXPORTS,
        _ENTRY_POINT,
        *listed,
        _CALL_TARGETS,
        *(
            [_AFTER_PADDING]
            if any(_AFTER_PADDING in f.sources for f in graph.functions.values())
            else []
        ),
    )
    program = _program(image, graph, table)
    placer = _Placer(image, graph)
    rows = _Rows()
    unplaced: dict[str, int] = {}
    # The slots the hash resolution fills, and each call through one: an API
    # call of that name, sourced to the resolution's entry. A call through a
    # slot nothing names, or two names fill, stays a call that names nothing.
    called = {slot for f in graph.functions.values() for slot in f.slot_calls}
    filled, ambiguous = _name_slots(graph.runs, called) if hash_id else ({}, {})
    for start, function in graph.functions.items():
        for slot, count in sorted(function.slot_calls.items()):
            if slot in filled:
                name, named_at = filled[slot]
                rows.add(start, "slot", name, hash_id, (slot, named_at))
            else:
                function.unnamed_calls += count
    _relations(graph, filled)
    rows.slots = filled

    def place(where: list[int], kind: str, value: str, source: str, what: str) -> None:
        if not where:
            unplaced[what] = unplaced.get(what, 0) + 1
            return
        for start in where:
            rows.add(start, kind, value, source)

    for start, function in graph.functions.items():
        for name in sorted(function.imports):
            rows.add(start, "import", _short_import(name), SELF)
    unread = _place_texts(image, graph, rows)

    for hit in hash_data.get("hits") or []:
        if not isinstance(hit, Mapping):
            continue
        resolved = names_read(hit, standing)
        for occurrence in hit.get("occurrences") or []:
            if not isinstance(occurrence, Mapping) or not resolved:
                continue
            rva = _hex(occurrence.get("rva"))
            where = placer.stated(occurrence.get("function")) or (
                placer.holders(rva) if rva is not None else []
            )
            for name in resolved:
                place(where, "name", name, hash_id, "resolve_api_hashes")

    for result in blob_data.get("results") or []:
        if not isinstance(result, Mapping) or not result.get("text"):
            continue
        for reference in result.get("references") or []:
            if not isinstance(reference, Mapping):
                continue
            rva = _hex(reference.get("at"))
            where = placer.stated(reference.get("function")) or (
                placer.holders(rva) if rva is not None else []
            )
            place(where, "decoded", str(result["text"]), blob_id, "decode_string_blobs")

    for tool, entry_id, recovered in site_strings:
        for row in recovered:
            if not isinstance(row, Mapping) or not row.get("string"):
                continue
            where = [h for rva in _site_places(row, base) for h in placer.holders(rva)]
            place(where, "decoded", str(row["string"]), entry_id, tool)

    for tool, entry_id, rules in rule_hits:
        for rule, matched in rules:
            if not rule:
                continue
            for address in map(_hex, matched or []):
                if address is None:
                    continue
                where = placer.stated(hex(address)) or placer.holders(address)
                place(where, "rule", str(rule), entry_id, tool)

    field_name = rules_under or rules_field()
    data = _answer(
        image,
        graph,
        rows,
        names,
        unplaced,
        entry_points,
        order=order,
        rules_under=field_name,
        program=program,
    )
    if unread:
        data[TEXTS_UNREAD] = unread
    if rows.lists_unsure:
        data[LISTS_UNSURE] = rows.lists_unsure
    if unread_code := graph.lists_unread:
        data[LISTS_UNREAD] = {"functions": len(unread_code), "bytes": sum(unread_code)}
    data.update(program.fields(base, rows.cells))
    if rule_sources:
        data["rule_sources"] = dict(rule_sources)
    # Only the slots some code calls or jumps through are stated.
    data["resolved_slots"] = {
        hex(base + slot): name for slot, (name, _w) in sorted(filled.items()) if slot in called
    }
    data["ambiguous_slots"] = {
        hex(base + slot): names for slot, names in sorted(ambiguous.items()) if slot in called
    }
    if graph.never_return:
        data[NEVER_RETURN] = [hex(base + start) for start in sorted(graph.never_return)]
    if graph.handling:
        data[CALLERS_THAT_HANDLE] = [hex(base + start) for start in sorted(graph.handling)]
    called_imports = {name for f in graph.functions.values() for name in f.imports}
    ends = {n for n in called_imports if import_never_returns(n)} - graph.stored_to
    going_on = {_short_import(n) for n in called_imports - ends}
    if ending := {_short_import(n) for n in ends} - going_on:
        data[IMPORTS_NEVER_RETURN] = sorted(ending)
    # The callees of every function that is no row, so the call graph is whole.
    data["other_callees"] = {
        hex(base + start): [hex(base + c) for c in sorted(function.callees)]
        for start, function in sorted(graph.functions.items())
        if start not in rows.cells and function.callees
    }
    # The relations that are no call, whole: every thread start the code shows
    # and every function start taken as a value, rows or not.
    if graph.thread_starts:
        data["thread_starts"] = [
            {
                "starter": hex(base + starter),
                "started": hex(base + started),
                "through": name,
                "call": hex(base + site),
            }
            for starter, started, name, site in graph.thread_starts
        ]
    if graph.taken:
        data["addresses_taken"] = {
            hex(base + taker): [hex(base + t) for t in sorted(targets)]
            for taker, targets in sorted(graph.taken.items())
        }
    if ranges_into is not None:
        ranges_into.update(function_ranges(image, graph.functions))
    data["function_lists"] = function_lists
    data["absent"] = dict(absent or {})
    if table_unread:
        data["absent"][_FUNCTION_TABLE] = table_unread
    if graph.padding_cut:
        data["absent"][_AFTER_PADDING] = NOT_ALL_READ
    if addresses:
        data.update(
            _asked(
                image,
                graph,
                placer,
                rows,
                names,
                entry_points,
                addresses,
                order,
                field_name,
                program,
            )
        )
    return data


def _place_texts(image: Image, graph: _Graph, rows: _Rows) -> int:
    """Give each function the texts and tables its data references lead to; how many were not read.

    A table's texts are written in the row of every function that refers to
    it, until the tables written hold as many characters as the file has
    bytes; a table past that is stated with its entries and no texts. The lists
    a function hands to a call are written under a bound of the same size.
    """
    functions = graph.functions.values()
    read = DataTexts(
        image,
        ((f.counts, f.counted) for f in functions),
        (at for f in functions for at in f.data_refs),
        (at for f in functions if f.takes_base for at in f.indexed),
    )
    room = len(image.data)
    left_out = 0
    for function in functions:
        for target in sorted(function.data_refs):
            found = read.texts(target, function.counts, function.counted)
            for text in found:
                rows.add(function.start, "plain", text.text, SELF, text=text)
            table = None if found else read.table(target, function.counts, function.counted)
            if table is None:
                continue
            size = sum(map(len, table.texts)) + len(table.texts)
            if size > room:
                table = replace(table, texts=(), cut=0)
                left_out += 1
            else:
                room -= size
            rows.cells.setdefault(function.start, {})
            rows.tables.setdefault(function.start, []).append(table)
            for value in table.texts:
                rows.add(function.start, "table", value, SELF)
    room = len(image.data)
    found_lists: dict[int, list[TextList]] = {}
    for function in functions:
        if function.lists is not None:
            found_lists[function.start] = function.lists.lists(read)
            rows.lists_unsure += function.lists.unpassed + len(found_lists[function.start])
            function.lists = None
    for start, sure in certain(found_lists).items():
        rows.lists_unsure -= len(sure)
        for one in sure:
            size = written_size(one.before) + written_size(one.entries)
            kept = size <= room
            room -= size if kept else 0
            rows.lists.setdefault(start, []).append((one, kept))
    return read.unread + left_out


@dataclass(frozen=True)
class _Program:
    """What the file's own function table says of the functions, and the sizes read.

    Empty for a file whose functions the exception directory states and that
    has no such table: its answer holds none of it.
    """

    sizes: Mapping[int, int] = field(default_factory=dict)
    names: Mapping[int, str] = field(default_factory=dict)
    own: frozenset[int] = frozenset()
    named_by: str = ""
    # Functions of the table whose package the file states no owner for, and those packages.
    ownerless: int = 0
    ownerless_packages: tuple[str, ...] = ()
    # Starts another source states inside one of the table's functions.
    starts_inside: int = 0
    # Functions of the table that stand without the name it gives them.
    unread_names: int = 0

    def of_row(self, start: int) -> dict[str, Any]:
        """What a row of the function at ``start`` states beside its artefacts."""
        out: dict[str, Any] = {}
        if self.names.get(start):
            out["name"] = self.names[start]
        if start in self.own:
            out[OWN_CODE] = True
        if self.sizes.get(start):
            out["size"] = self.sizes[start]
        return out

    def fields(self, base: int, listed: Iterable[int]) -> dict[str, Any]:
        """The answer's own fields; ``listed`` are the functions that are rows."""
        if not self.named_by:
            return {}
        rows = set(listed)
        out: dict[str, Any] = {
            NAMED_BY: self.named_by,
            OWN_FUNCTIONS: {hex(base + s): self.sizes.get(s, 0) for s in sorted(self.own)},
            "function_names": {
                hex(base + s): name
                for s, name in sorted(self.names.items())
                if name and s not in rows
            },
        }
        if self.ownerless:
            out[OWNERLESS] = self.ownerless
            out[OWNERLESS_PACKAGES] = list(self.ownerless_packages)
        if self.starts_inside:
            out[STARTS_INSIDE] = self.starts_inside
        if self.unread_names:
            out[UNREAD_NAMES] = self.unread_names
        return out


def _program(image: Image, graph: _Graph, table: function_table.FunctionTable | None) -> _Program:
    """Whose each function of the table is, and how much of every function was read."""
    padded = any(_AFTER_PADDING in f.sources for f in graph.functions.values())
    if table is None and not padded:
        return _Program()
    sizes = {start: function.size for start, function in graph.functions.items()}
    if table is None:
        return _Program(sizes)
    modules = function_table.build_modules(image)
    own: set[int] = set()
    ownerless = 0
    # Many functions may share one name: whose it is, is read from it once.
    owners: dict[str, str] = {}
    for start, name in zip(table.starts, table.names, strict=True):
        owner = owners.get(name)
        if owner is None:
            owner = owners[name] = function_table.owner_of(name, modules)
        if owner == function_table.OWN:
            own.add(start)
        elif owner == function_table.NOT_STATED:
            ownerless += 1
    names, past = _kept_names(table, 2 * len(image.data))
    unowned = (name for name, owner in owners.items() if owner == function_table.NOT_STATED)
    return _Program(
        sizes,
        names,
        frozenset(own),
        function_table.NAMED_BY if modules is None else function_table.NAMED_BY_WITH_BUILD,
        ownerless,
        tuple(sorted({function_table.package_of(n) for n in unowned} - {""})),
        graph.starts_inside,
        table.unread + past,
    )


def _kept_names(table: function_table.FunctionTable, room: int) -> tuple[dict[int, str], int]:
    """Each function's name as the answer states it, and how many did not fit ``room``.

    Every function's name is counted in bytes, also one it shares with others: the
    answer writes it once for each.
    """
    kept: dict[int, str] = {}
    past = 0
    for start, name in zip(table.starts, table.names, strict=True):
        if len(name) > NAME_KEPT:
            name = f"{name[:NAME_KEPT]}… ({len(name)} characters)"
        size = len(name.encode())
        room -= size
        if room >= 0:
            kept[start] = name
        else:
            past += 1
            room += size
    return kept, past


def _owned_ranges(image: Image, table: function_table.FunctionTable) -> Image:
    """``image`` with each range of the exception directory given to the table's function around it.

    A linker may state several ranges for one function; the table says which
    function each is part of. A range outside the table keeps its owner.
    """
    owners: list[int | None] = []
    for begin, owner in zip(image.function_starts, image.function_owners, strict=False):
        at = bisect_right(table.starts, begin) - 1
        held = at >= 0 and begin < table.ends[at]
        owners.append(table.starts[at] if held else owner)
    return image if owners == image.function_owners else replace(image, function_owners=owners)


# The APIs that start a thread at a routine they are given, with the argument
# (counted from 1) that routine travels in, as each API's documentation states it.
THREAD_START_ARGUMENT: dict[str, int] = {
    "CreateThread": 3,
    "CreateRemoteThread": 4,
    "CreateRemoteThreadEx": 4,
    "_beginthreadex": 3,
    "_beginthread": 1,
    "SHCreateThread": 1,
}

# The thread-starting APIs whose thread runs in another process: the routine's
# address is one in that process, and the row says so.
REMOTE_THREAD_APIS = frozenset({"CreateRemoteThread", "CreateRemoteThreadEx"})


def _relations(graph: _Graph, filled: Mapping[int, tuple[str, int]]) -> None:
    """The thread starts and the addresses taken, once the slots' names are known.

    A thread start is a call of a thread-starting API (an import, or a slot the
    hash resolution fills) whose start-routine argument the code set to a code
    address. Any other function start an instruction takes as a value is an
    address taken. Neither is a call, and neither is a callee.
    """
    for start, function in graph.functions.items():
        started: set[int] = set()
        for site, (kind, value), arguments in function.passes:
            if kind == "import":
                name = _short_import(str(value))
            else:
                named = filled.get(int(value))
                name = named[0] if named else ""
            position = THREAD_START_ARGUMENT.get(name)
            target = arguments.get(position) if position is not None else None
            if target is not None:
                graph.thread_starts.append((start, target, name, site))
                started.add(target)
        taken = function.taken - started
        if taken:
            graph.taken[start] = taken
    graph.thread_starts.sort()


def function_ranges(image: Image, starts: Iterable[int]) -> dict[str, list[list[str]]]:
    """The exception directory's ranges that hold no other known function start.

    By the function each belongs to (a chained fragment under its owner), as
    offsets from the image base, end exclusive: where a place inside a
    function is that function (``analysis.evidence_roots``). ``starts`` are
    every function start the index knows (the exception directory, exports,
    the entry point, a listed source's starts, call targets); a range holding one other than its
    own function's is left out, since the table that states it does not
    agree with the code.
    """
    held = set(starts)
    known = sorted(held)
    out: dict[str, list[list[str]]] = {}
    for begin, end, owner in zip(
        image.function_starts, image.function_ends, image.function_owners, strict=False
    ):
        start = owner if owner is not None else begin
        inside = bisect_left(known, end) - bisect_left(known, begin)
        if begin <= start < end and start in held:
            inside -= 1
        if end > begin and inside <= 0:
            out.setdefault(hex(start), []).append([hex(begin), hex(end)])
    return out


def _asked(
    image: Image,
    graph: _Graph,
    placer: _Placer,
    rows: _Rows,
    names: Mapping[int, list[str]],
    entry_points: Iterable[int],
    addresses: Sequence[tuple[str, int]],
    order: Sequence[str] = (),
    rules_under: str = "",
    program: _Program | None = None,
) -> dict[str, Any]:
    """The function an asked address names, by the first reading that names one."""
    base = image.image_base
    for how, offset in addresses:
        if offset in graph.functions:
            start, where = offset, "the start of"
        else:
            holders = placer.holders(offset)
            if not holders:
                continue
            start, where = holders[0], "inside"
        row = _answer(
            image,
            graph,
            rows,
            names,
            {},
            entry_points,
            only=start,
            order=order,
            rules_under=rules_under,
            program=program,
        )["function"]
        asked = hex(base + offset) if how == _AS_VIRTUAL else hex(offset)
        said = f"{asked} read as {how}: {where} the function at {hex(base + start)}"
        return {"function": row, "address_read": said}
    tried = ", ".join(
        f"as {how} {hex(base + offset) if how == _AS_VIRTUAL else hex(offset)}"
        for how, offset in addresses
    )
    return {
        "function": (
            f"no: no function the run knows starts at or holds the address (read {tried}; "
            f"functions come from {', '.join(order or _SOURCE_ORDER)})"
        )
    }


def _answer(
    image: Image,
    graph: _Graph,
    rows: _Rows,
    names: Mapping[int, list[str]],
    unplaced: Mapping[str, int],
    entry_points: Iterable[int] = (),
    only: int | None = None,
    order: Sequence[str] = (),
    rules_under: str = "",
    program: _Program | None = None,
) -> dict[str, Any]:
    base = image.image_base
    rules_key = rules_under or rules_field()
    entries = set(entry_points)
    callers: dict[int, set[int]] = {}
    for start, function in graph.functions.items():
        for callee in function.callees:
            if callee != start:
                callers.setdefault(callee, set()).add(start)
    starts_of: dict[int, list[tuple[int, int, str, int]]] = {}
    started_by: dict[int, list[tuple[int, int, str, int]]] = {}
    for pair in graph.thread_starts:
        starts_of.setdefault(pair[0], []).append(pair)
        started_by.setdefault(pair[1], []).append(pair)
    taken_by: dict[int, set[int]] = {}
    for taker, targets in graph.taken.items():
        for target in targets:
            taken_by.setdefault(target, set()).add(taker)

    def va(rva: int) -> str:
        return hex(base + rva)

    def thread(other: int, name: str, site: int) -> dict[str, str]:
        return {"function": va(other), "through": name, "call": va(site)}

    def relations(start: int, row: dict[str, Any]) -> None:
        if starts_of.get(start):
            row["starts_threads"] = [thread(t, n, s) for _f, t, n, s in starts_of[start]]
        if started_by.get(start):
            row["started_as_thread_by"] = [thread(f, n, s) for f, _t, n, s in started_by[start]]
        if graph.taken.get(start):
            row["takes_address_of"] = [va(t) for t in sorted(graph.taken[start])]
        if taken_by.get(start):
            row["address_taken_by"] = [va(t) for t in sorted(taken_by[start])]

    def row_of(start: int, cells: Mapping[tuple[str, str], _Cell]) -> dict[str, Any]:
        held = graph.functions.get(start)
        reached = 0
        through = 0
        for callee in held.callees if held else ():
            theirs = len(rows.cells.get(callee, ())) if callee != start else 0
            if theirs:
                through += 1
                reached += theirs
        listed = sorted(cells.values(), key=lambda c: (_KIND_ORDER[c.kind], c.value))
        tables = [_table(t, base) for t in rows.tables.get(start, ())]
        handed = rows.lists.get(start, ())
        values = _Values([one for one, kept in handed if kept], base, rows.slots)
        lists = [_list(one, kept, values) for one, kept in handed]
        row: dict[str, Any] = {
            "function": va(start),
            "offset": hex(start),
            "direct": len(cells),
            "imports": [_cell(c, base) for c in listed if c.kind == "import"],
            "slot_calls": [_cell(c, base) for c in listed if c.kind == "slot"],
            "resolved": [_cell(c, base) for c in listed if c.kind == "name"],
            "decoded_strings": [_cell(c, base) for c in listed if c.kind == "decoded"],
            "plain_strings": [_cell(c, base) for c in listed if c.kind == "plain"],
            rules_key: [_cell(c, base) for c in listed if c.kind == "rule"],
            **({"text_tables": tables} if tables else {}),
            **({"text_lists": lists} if lists else {}),
            "callers": [va(c) for c in sorted(callers.get(start, ()))],
            "callees": [va(c) for c in sorted(held.callees if held else ())],
            "indirect": {"artefacts": reached, "through": through},
        }
        relations(start, row)
        if names.get(start):
            row["names"] = list(dict.fromkeys(names[start]))
        if start in entries:
            row["entry_point"] = True
        if program is not None:
            row.update(program.of_row(start))
        return row

    out = [] if only is not None else [row_of(start, c) for start, c in rows.cells.items()]
    out.sort(key=lambda r: (-int(r["direct"]), int(r["offset"], 16)))

    sources: dict[str, int] = {}
    for function in graph.functions.values():
        for source in function.sources:
            sources[source] = sources.get(source, 0) + 1
    if only is not None:
        return {"function": row_of(only, rows.cells.get(only, {}))}
    shared = sum(1 for f in graph.functions.values() if f.shared)
    return {
        "tool": TOOL,
        "image_base": hex(base),
        "functions_known": len(graph.functions),
        "function_sources": {s: sources[s] for s in (order or _SOURCE_ORDER) if s in sources},
        "function_lists": FUNCTION_LISTS_ABSENT,
        "undecoded_functions": sum(1 for f in graph.functions.values() if f.undecoded or f.shared),
        **({SHARED_BYTES: shared} if shared else {}),
        # Per function, by address: which the decoder stopped in, and how many
        # calls each makes that name nothing. The pack's lines do not print
        # them; they say where an absent call or string is not a fact.
        "undecoded": [va(s) for s, f in sorted(graph.functions.items()) if f.undecoded or f.shared],
        "calls_unnamed": {
            va(s): f.unnamed_calls for s, f in sorted(graph.functions.items()) if f.unnamed_calls
        },
        "unplaced": dict(sorted(unplaced.items())),
        "total": len(out),
        "rows": out,
    } | ({"imports_cut": image.imports_note} if image.imports_note else {})


# The sources when no answer listed function starts and the file has no table of its own.
_SOURCE_ORDER = (_EXCEPTION_DIRECTORY, _EXPORTS, _ENTRY_POINT, _CALL_TARGETS)
_KIND_ORDER = {"import": 0, "slot": 1, "name": 2, "decoded": 3, "plain": 4, "table": 5, "rule": 6}


def _cell(cell: _Cell, base: int = 0) -> dict[str, Any]:
    key = "rule" if cell.kind == "rule" else "text" if cell.kind in ("plain", "decoded") else "name"
    out: dict[str, Any] = {key: cell.value, "sources": list(cell.sources)}
    if cell.slot is not None and cell.named_at is not None:
        out["slot"] = hex(base + cell.slot)
        out["named_at"] = hex(base + cell.named_at)
    if cell.kind == "plain" and cell.places:
        first, *others = (_text_place(place, base) for place in cell.places)
        out.update(first)
        if others:
            out["also_at"] = others
    return out


def _text_place(place: DataText, base: int) -> dict[str, Any]:
    """Where a text starts, its bytes where they are counted, the header that leads to it."""
    out: dict[str, Any] = {"at": hex(base + place.at)}
    if place.length is not None:
        out["length"] = place.length
    if place.header is not None:
        out["header"] = hex(base + place.header)
    return out


def _entries_read(table: TextArray) -> str:
    """What ended the reading of a table whose number of entries is not stated."""
    return ENTRIES_READ_TO_PLACE if table.to_place else ENTRIES_READ


def _table(table: TextArray, base: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "at": hex(base + table.at),
        "entries": table.entries,
        **({} if table.stated else {"entries_read": _entries_read(table)}),
        **({} if table.beside is None else {"number_beside": table.beside}),
        "texts": list(table.texts),
        "sources": [SELF],
    }
    if table.cut:
        out["texts_shortened"] = table.cut
    return out


def _callee_of(
    callee: tuple[str, int | str] | None, base: int, slots: Mapping[int, tuple[str, int]]
) -> str:
    """What a call names, by its address or its import; empty for a slot that has no name."""
    if callee is None:
        return ""
    kind, value = callee
    if not isinstance(value, int):
        return _short_import(value)
    return hex(base + value) if kind != "slot" else slots[value][0] if value in slots else ""


class _Values:
    """Writes what the lists of one function hold; ``slots`` names the slots the hash
    resolution fills.

    A value no text went into, or one of several, has a number where the lists hold more than
    one or one twice: the same number is the same value, and where it comes from is
    written where it first stands.
    """

    def __init__(
        self, lists: Sequence[TextList], base: int, slots: Mapping[int, tuple[str, int]]
    ) -> None:
        self.base = base
        self.slots = slots
        self.shortened = 0
        # By the number of a value written, whether what it was made from was.
        self.written: dict[int | None, bool] = {}
        found: list[Made] = []
        for one in lists:
            for entries in (one.before, one.entries):
                self._gather(entries, found)
        times = Counter(one.key for one in found)
        # One of which nothing else is known has a number only where it stands again.
        keys = [one.key for one in found if times[one.key] > 1 or self._is_told(one)]
        numbered = dict.fromkeys(keys) if len(keys) > 1 else {}
        self.numbers = {key: number for number, key in enumerate(numbered, start=1)}

    def _gather(self, entries: Sequence[str | Made | None], found: list[Made]) -> None:
        for entry in entries[:TABLE_TEXTS_KEPT]:
            if isinstance(entry, Made):
                if self._is_numbered(entry):
                    found.append(entry)
                self._gather(entry.given, found)

    @staticmethod
    def _is_numbered(one: Made) -> bool:
        return one.chosen or not one

    def _is_told(self, one: Made) -> bool:
        by = _callee_of(one.by, self.base, self.slots)
        return bool(by or one.given or one.handed_in) or one.read_from is not None

    def entries(self, entries: Sequence[str | Made | None]) -> list[Any]:
        said: list[Any] = []
        for entry in entries[:TABLE_TEXTS_KEPT]:
            if isinstance(entry, Made):
                said.append(self._made(entry) or None)
            else:
                self.shortened += entry is not None and len(entry) > TABLE_TEXT_CHARS
                said.append(entry if entry is None else entry[:TABLE_TEXT_CHARS])
                if isinstance(entry, FileText):
                    said[-1] = {"text": said[-1], "section_writable": True}
        return said

    def _made(self, entry: Made) -> dict[str, Any]:
        number = self.numbers.get(entry.key) if self._is_numbered(entry) else None
        out: dict[str, Any] = {} if number is None else {"value": number}
        # One first written as deep as values are followed stood without what it was made from.
        if number in self.written and (self.written[number] or not entry.given):
            return out
        if by := _callee_of(entry.by, self.base, self.slots):
            out["made_by"] = by
        if entry.handed_in:
            out["handed_in"] = entry.handed_in
        if entry.read_from is not None and (held := self._made(entry.read_from)):
            out["read_from"] = held
        if entry.given:
            out["one_of" if entry.chosen else "made_from"] = self.entries(entry.given)
            if len(entry.given) > TABLE_TEXTS_KEPT:
                out["left_out"] = len(entry.given) - TABLE_TEXTS_KEPT
        if number is not None:
            self.written[number] = bool(entry.given)
        return out


def _list(one: TextList, kept: bool, values: _Values) -> dict[str, Any]:
    """A list a function hands to a call; ``values`` writes those of its function.

    ``kept``: whether its texts are written; else it is stated with its entries alone.
    """
    out: dict[str, Any] = {"at": hex(values.base + one.call)}
    if one.to_null:
        out["ends_at_null"] = True
    if one.callee is not None:
        kind, value = one.callee
        if kind == "slot" and isinstance(value, int):
            out["slot"] = hex(values.base + value)
        if callee := _callee_of(one.callee, values.base, values.slots):
            out["callee"] = callee
    values.shortened = 0
    out["before"] = values.entries(one.before) if kept else []
    if len(out["before"]) < len(one.before):
        out["before_left_out"] = len(one.before) - len(out["before"])
    out["entries"] = len(one.entries)
    out["items"] = values.entries(one.entries) if kept else []
    if len(out["items"]) < len(one.entries):
        out["items_left_out"] = len(one.entries) - len(out["items"])
    if values.shortened:
        out["texts_shortened"] = values.shortened
    out["sources"] = [SELF]
    return out


def names_read(hit: Mapping[str, Any], standing: HashStanding) -> tuple[str, ...]:
    """The function names a hash resolution's row reads, once each.

    A module's name is no function name, and one read under an algorithm whose
    matches chance explains by the answer's own figures
    (``code_constants.HashStanding.by_chance``) names nothing.
    """
    return tuple(
        dict.fromkeys(
            str(reading["name"])
            for reading in hit.get("readings") or []
            if isinstance(reading, Mapping)
            and reading.get("set") != "modules"
            and reading.get("name")
            and not standing.by_chance(hit.get("value"), reading.get("algorithm"))
        )
    )


def _hashed_places(hashes: Mapping[str, Any], standing: HashStanding) -> dict[int, tuple[str, ...]]:
    """Each place the hash resolution states a value at, with the function names it reads.

    A place that reads no name (:func:`names_read`) is kept with none, so a
    table's records stay counted as records.
    """
    places: dict[int, tuple[str, ...]] = {}
    for hit in hashes.get("hits") or []:
        if not isinstance(hit, Mapping):
            continue
        names = names_read(hit, standing)
        for occurrence in hit.get("occurrences") or []:
            rva = _hex(occurrence.get("rva")) if isinstance(occurrence, Mapping) else None
            if rva is not None:
                places[rva] = tuple(dict.fromkeys([*places.get(rva, ()), *names]))
    return places


def function_index(
    path: str | Path,
    *,
    pe_info: tuple[str, Mapping[str, Any]] | None = None,
    function_starts: Sequence[StartSource] = (),
    rule_hits: Sequence[RuleSource] = (),
    site_strings: Sequence[SiteSource] = (),
    hashes: tuple[str, Mapping[str, Any]] | None = None,
    blobs: tuple[str, Mapping[str, Any]] | None = None,
    absent: Mapping[str, str] | None = None,
    ranges_into: dict[str, list[list[str]]] | None = None,
    rules_under: str = "",
    rule_sources: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """The function index of the PE at ``path`` (see the module docstring).

    ``ranges_into``, ``rules_under`` and ``rule_sources`` are as
    :func:`index_image` says.
    """
    try:
        image = pe_image.load(path)
    except FileNotFoundError:
        return {"error": f"no such file: {path}", "tool": TOOL}
    except pe_image.NotAPortableExecutable as exc:
        return {"error": f"this tool reads Windows PE images only; {exc}", "tool": TOOL}
    return _not_decoded(image) or index_image(
        image,
        pe_info=pe_info,
        function_starts=function_starts,
        rule_hits=rule_hits,
        site_strings=site_strings,
        hashes=hashes,
        blobs=blobs,
        absent=absent,
        ranges_into=ranges_into,
        rules_under=rules_under,
        rule_sources=rule_sources,
    )


def rows_of(data: Mapping[str, Any]) -> Sequence[Mapping[str, Any]]:
    """The rows of an index answer, the readable ones only."""
    rows = data.get("rows")
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []


# -- the table, as the pack and the analysis server write it ----------------------

# Said wherever the index is named to a model: where the whole of it is.
SERVED_BY = "the analysis server's function_index tool serves it whole or by address"

# How the callees' artefacts are counted, said beside the count.
PER_CALLEE = "counted per callee"

# How a row names the calls it makes through slots the hash resolution fills.
SLOT_CALLS_SAID = "calls through slots the hash resolution fills"

# Said after a thread start or an address taken: neither is counted as a caller or a callee.
NOT_A_CALL = "(no call: not counted among the callers or callees)"

_ADDRESS = re.compile(r"0x[0-9a-f]{1,16}")


def sample_text(value: Any) -> str:
    """A value the sample wrote (a name from its tables), quoted with the pack's escaping."""
    from malspark.utils.written_forms import pack_escaped

    return f'"{pack_escaped(str(value or ""), ids=True)}"'


def one_line(value: Any) -> str:
    """A sentence or a count an answer states, as a line holds it: as it is where it is one
    line of plain characters, else quoted as :func:`sample_text` writes it."""
    from malspark.utils.written_forms import markers_written_out

    text = str(value)
    return text if text.isprintable() and markers_written_out(text) == text else sample_text(text)


def plain_name(value: Any) -> str:
    """A name or an address an answer states: as it is where it is a plain one-line name that
    writes no ledger id, else quoted as :func:`sample_text` writes it."""
    from malspark.utils.written_forms import ids_written_out

    text = str(value)
    return one_line(text) if ids_written_out(text) == text else sample_text(text)


# What the index says it does not cover: the sources it did not join, how many
# functions the decoder stopped in, the places no function holds, the cut of the
# import table, and per function the calls that name nothing. Read by the head
# of its table (:func:`head_text`) and, as the one definition, by the
# reading of an entry's state (``schemas.entry_reading``).
NOT_JOINED = "absent"
UNDECODED_FUNCTIONS = "undecoded_functions"
# How many of those stopped at bytes the file's section table names more than
# once; absent where none did.
SHARED_BYTES = "functions_in_shared_bytes"
UNPLACED = "unplaced"
IMPORTS_CUT = "imports_cut"
# How many counted texts and tables were not read, or not written, whole: past the
# bound of what overlapping ones may cost. Absent where every one was.
TEXTS_UNREAD = "texts_unread"
# How many lists of texts a call may be handed are not stated: their entries may be parts
# of larger ones, or the call may not be handed them. Absent where there is none.
LISTS_UNSURE = "text_lists_unsure"
# The functions, and the bytes of their code, that were not read for such lists.
LISTS_UNREAD = "text_lists_unread"
# What a table's cell, and the row's line, says where its number of entries is a
# reading: what ended it. Another number the code has beside the table's address
# is under ``number_beside``.
ENTRIES_READ = "up to the first entry that is no text"
ENTRIES_READ_TO_PLACE = "up to the next address the code refers to"


def reading_ended(table: Mapping[str, Any]) -> str:
    """What ended the reading of a table's cell; ``""`` where the file states its entries."""
    read = table.get("entries_read")
    if not read:
        return ""
    return ENTRIES_READ_TO_PLACE if read == ENTRIES_READ_TO_PLACE else ENTRIES_READ


CALLS_UNNAMED = "calls_unnamed"
# What the file's own function table says of the program's code: what named the
# functions, the program's own ones with their sizes, and how many functions
# have an owner the file does not state.
NAMED_BY = "named_by"
OWN_FUNCTIONS = "own_functions"
# The functions from which no call comes back (``tools.no_return``).
NEVER_RETURN = "functions_that_never_return"
IMPORTS_NEVER_RETURN = "imports_that_never_return"
# The callers of such a function whose exception handler may go on right behind the call.
CALLERS_THAT_HANDLE = "their_callers_with_a_handler"
OWNERLESS = "functions_without_owner"
# The packages of those functions: whose a function is follows from its package.
OWNERLESS_PACKAGES = "packages_without_owner"
# How many starts another source states inside a function of that table.
STARTS_INSIDE = "starts_inside_functions"
# How many functions of that table stand without the name it gives them.
UNREAD_NAMES = "functions_with_unread_names"
# A row's flag for a function of the program's own code, and how its line says it.
OWN_CODE = "own_code"
OWN_CODE_SAID = "own code"
# What a line writes before the name the table gives a function, and how much of it.
NAMED = "named"
_NAME_SHOWN = 120
# How much of a name the answer keeps; a longer one is stated with its length.
NAME_KEPT = 1000
_KEPT_LENGTH = re.compile(r"… \((\d+) characters\)$")
# Why no function of the image was read; such an answer has no rows at all.
NOT_READ = "not_read"
COVERAGE_FIELDS = (
    NOT_READ,
    NOT_JOINED,
    UNDECODED_FUNCTIONS,
    UNPLACED,
    IMPORTS_CUT,
    CALLS_UNNAMED,
)

MACHINE_NOT_READ = (
    "no: this index decodes x86 and x64 code only, and the image's machine is {machine:#06x}: "
    "its functions, the calls they make and what they hold were not read"
)


def _not_decoded(image: Image) -> dict[str, Any] | None:
    """The answer for an image whose code the decoder does not read, else ``None``.

    Read as x64, another processor's code gives functions that call nothing
    and hold nothing: that is no fact about them, so none is stated.
    """
    if image.decodes:
        return None
    return {
        "tool": TOOL,
        "image_base": hex(image.image_base),
        NOT_READ: MACHINE_NOT_READ.format(machine=image.machine),
    }


def head_text(data: Mapping[str, Any], rows: int) -> str:
    """What the index is: how many functions hold artefacts, where the functions come from."""
    if data.get(NOT_READ):
        return one_line(data[NOT_READ])
    known = _number(data, "functions_known")
    sources = ", ".join(
        f"{one_line(name)} {one_line(count)}"
        for name, count in mapped(data, "function_sources").items()
    )
    said = f"{rows} of the {known} functions the run knows hold artefacts of their own"
    said += f" (functions from {sources}; " if sources else " ("
    said += f"{one_line(data.get('function_lists') or FUNCTION_LISTS_ABSENT)})"
    for source, reason in mapped(data, NOT_JOINED).items():
        said += f"; {one_line(source)}: {one_line(reason)}"
    undecoded = _number(data, UNDECODED_FUNCTIONS)
    shared = _number(data, SHARED_BYTES)
    if shared:
        said += (
            f"; in {undecoded} functions the decoder stopped early, so their calls and strings "
            f"past that byte are absent: {shared} of them at bytes of the file another section "
            "names too, which were decoded for that section and are not decoded again; functions "
            "reached only through these unread copies are not known"
        )
    elif undecoded:
        said += (
            f"; in {undecoded} functions the decoder stopped at a byte it does not read, so "
            "their calls and strings past it are absent"
        )
    unplaced = mapped(data, UNPLACED)
    if unplaced:
        counted = ", ".join(f"{one_line(tool)} {one_line(n)}" for tool, n in unplaced.items())
        said += f"; places no function holds, not counted: {counted}"
    if texts_unread := _number(data, TEXTS_UNREAD):
        said += (
            f"; {texts_unread} texts or tables of texts whose length the file states were "
            "not read or not listed whole: together they are far larger than the file"
        )
    if lists_unsure := _number(data, LISTS_UNSURE):
        noun = "list of texts is" if lists_unsure == 1 else "lists of texts are"
        said += (
            f"; {lists_unsure} possible {noun} not stated, since the code does not show for "
            "certain that a call is handed such a list"
        )
    if unread_code := mapped(data, LISTS_UNREAD):
        count = _number(unread_code, "functions")
        noun = "function was" if count == 1 else "functions were"
        said += (
            f"; {count} {noun} not read for lists of texts handed to calls: their "
            f"{_number(unread_code, 'bytes')} bytes of code are past the bound of that reading"
        )
    if data.get(NAMED_BY):
        said += f"; {_own_code_said(data)}"
    if data.get(IMPORTS_CUT):
        said += f"; imports: {one_line(data[IMPORTS_CUT])}"
    if not rows:
        return said
    return (
        f"{said}; address = image base {one_line(data.get('image_base'))} + offset, as a "
        "disassembler takes it; ranked by distinct artefacts of their own, then by address:"
    )


def _own_code_said(data: Mapping[str, Any]) -> str:
    """How many functions the program's own code has, what named them, and what is not placed."""
    count = len(mapped(data, OWN_FUNCTIONS))
    noun = "function" if count == 1 else "functions"
    said = f"the program's own code has {count} {noun}, named by {plain_name(data[NAMED_BY])}"
    ownerless = _number(data, OWNERLESS)
    if ownerless:
        said += (
            f"; {ownerless} more are in packages whose owner the file does not state, "
            "or have no name, and are not counted as its own"
        )
    inside = _number(data, STARTS_INSIDE)
    if inside:
        starts, lie = ("start", "lies") if inside == 1 else ("starts", "lie")
        said += (
            f"; {inside} {starts} another source states {lie} inside one of the table's "
            "functions, and no function is counted there"
        )
    unread = _number(data, UNREAD_NAMES)
    if unread:
        noun, stand = ("function", "stands") if unread == 1 else ("functions", "stand")
        said += (
            f"; {unread} {noun} {stand} without the name the table gives, which cannot be read "
            "or is past the room for names"
        )
    return said


def _ids(cells: Any, entry_id: str) -> list[str]:
    """The entries that state ``cells``; a cell that names no source is this answer's own."""
    ids: list[str] = []
    for cell in cells or []:
        for source in listed(cell, "sources") or [SELF] if isinstance(cell, Mapping) else []:
            said = entry_id if source == SELF else one_line(source)
            if said and said not in ids:
                ids.append(said)
    return ids


def row_line(row: Mapping[str, Any], entry_id: str, labels: Mapping[str, str] | None = None) -> str:
    """``- 0x…: calls "A" (ev_…); refers to 2 decoded strings (ev_…); <rules>: r (ev_…); …``.

    Names the sample wrote (imports, resolved names, exports) are quoted with
    the pack's escaping, as every recovered string is, so they read as data;
    the strings a function refers to are counted, never shown. ``labels``
    names the entries the rules come from (:func:`row_parts`).
    """
    said = [f"export {sample_text(n)}" for n in listed(row, "names")]
    if row.get("name"):
        said.append(f"{NAMED} {sample_text(_short_name(str(row['name'])))}")
    if row.get(OWN_CODE):
        said.append(OWN_CODE_SAID)
    if row.get("entry_point"):
        said.append("entry point")
    stated = str(row.get("function") or "")
    where = stated if _ADDRESS.fullmatch(stated) else sample_text(stated)
    if said:
        where += f" ({', '.join(said)})"
    return f"- {where}: {row_parts(row, entry_id, labels)}"


def _short_name(name: str) -> str:
    """A function's name as a line shows it: a longer one cut, with its length."""
    if len(name) <= _NAME_SHOWN:
        return name
    # A name the answer did not keep whole states its length itself.
    cut = _KEPT_LENGTH.search(name) if len(name) > NAME_KEPT else None
    return f"{name[:_NAME_SHOWN]}… ({cut[1] if cut else len(name)} characters)"


# What a row calls rules whose entry ``labels`` does not name.
RULES_UNLABELLED = "rules"

# How a row's line says the size of tables whose number of entries is a reading.
TABLES_READ = "{n} {texts}, read {ended}"
# How it counts the lists of texts a function hands to calls.
LISTS_SAID = "{n} lists of texts to calls"


def _number(table: Mapping[str, Any], key: str) -> int:
    """The number a table's cell states under ``key``; none where it holds no number."""
    value = table.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def row_parts(
    row: Mapping[str, Any], entry_id: str, labels: Mapping[str, str] | None = None
) -> str:
    """What :func:`row_line` says a function holds, after its address.

    The rules matched in the function are said under the name of the entry
    they come from (``labels``: entry id to the name of the tool that
    answered), one group per name, in the order the row lists them.
    """
    parts: list[str] = []

    def named(key: str, verb: str, field: str) -> None:
        cells = _cells_at(row, key)
        if cells:
            names = ", ".join(sample_text(c.get(field)) for c in cells)
            parts.append(f"{verb} {names} ({', '.join(_ids(cells, entry_id))})")

    named("imports", "calls", "name")
    named("slot_calls", SLOT_CALLS_SAID, "name")
    named("resolved", "resolves", "name")
    texts = []
    for key, one, many in (
        ("decoded_strings", "decoded string", "decoded strings"),
        ("plain_strings", "plain string", "plain strings"),
    ):
        cells = _cells_at(row, key)
        if cells:
            noun = one if len(cells) == 1 else many
            texts.append(f"{len(cells)} {noun} ({', '.join(_ids(cells, entry_id))})")
    tables = _cells_at(row, "text_tables")
    if tables:
        by_end: dict[str, list[Mapping[str, Any]]] = {
            "": [],
            ENTRIES_READ: [],
            ENTRIES_READ_TO_PLACE: [],
        }
        for table in tables:
            by_end[reading_ended(table)].append(table)
        for ended, cells in by_end.items():
            if cells:
                noun = "table" if len(cells) == 1 else "tables"
                n = sum(_number(t, "entries") for t in cells)
                how = TABLES_READ if ended else "{n} {texts}"
                said = how.format(n=n, texts="text" if n == 1 else "texts", ended=ended)
                beside = [str(b) for t in cells if (b := _number(t, "number_beside"))]
                if beside:
                    said += f", the code has {', '.join(beside)} beside the address"
                texts.append(f"{len(cells)} {noun} of {said} ({', '.join(_ids(cells, entry_id))})")
    if texts:
        parts.append("refers to " + ", ".join(texts))
    lists = _cells_at(row, "text_lists")
    if lists:
        said = "1 list of texts to a call" if len(lists) == 1 else LISTS_SAID.format(n=len(lists))
        parts.append(f"hands {said} ({', '.join(_ids(lists, entry_id))})")
    named_by = dict(labels or {})
    grouped: dict[str, list[Mapping[str, Any]]] = {}
    for cell in rule_cells(row):
        cited = [str(source) for source in listed(cell, "sources")]
        label = next((named_by[s] for s in cited if s in named_by), RULES_UNLABELLED)
        grouped.setdefault(label, []).append(cell)
    for label, cells in grouped.items():
        rules = ", ".join(plain_name(c.get("rule") or "") for c in cells)
        parts.append(f"{label}: {rules} ({', '.join(_ids(cells, entry_id))})")
    callers, callees = len(listed(row, "callers")), len(listed(row, "callees"))
    parts.append(
        f"called by {callers}, calls {callees} {'function' if callees == 1 else 'functions'}"
    )
    parts.extend(relation_parts(row))
    indirect = mapped(row, "indirect")
    reached, through = _number(indirect, "artefacts"), _number(indirect, "through")
    if reached:
        parts.append(
            f"{through} {'callee holds' if through == 1 else 'callees hold'} {reached} "
            f"{'artefact' if reached == 1 else 'artefacts'} of their own, {PER_CALLEE}"
        )
    return "; ".join(parts)


def _threads_said(cells: Any, verb: str, remote_verb: str) -> str | None:
    """The thread starts of one direction, each with its own verb: a thread an API
    starts in another process (``REMOTE_THREAD_APIS``) is said as such."""
    said = [
        f"{remote_verb if str(c.get('through')) in REMOTE_THREAD_APIS else verb} "
        f"{plain_name(c.get('function'))} through {sample_text(c.get('through'))} "
        f"(call at {plain_name(c.get('call'))})"
        for c in cells
    ]
    return f"{', '.join(said)} {NOT_A_CALL}" if said else None


def relation_parts(row: Mapping[str, Any]) -> list[str]:
    """What a row says of the relations that are no call: thread starts and addresses taken.

    Nothing for a row that holds none, so a row built before these were read
    reads as it did.
    """
    parts = [
        said
        for said in (
            _threads_said(
                _cells_at(row, "started_as_thread_by"),
                "started as a thread by",
                "started as a thread in another process by",
            ),
            _threads_said(
                _cells_at(row, "starts_threads"),
                "starts a thread at",
                "starts a thread in another process at",
            ),
        )
        if said
    ]
    for key, verb in (
        ("address_taken_by", "its address is taken as a value by"),
        ("takes_address_of", "takes as a value the address of"),
    ):
        taken = [plain_name(a) for a in listed(row, key) if isinstance(a, str)]
        if taken:
            parts.append(f"{verb} {', '.join(taken)} {NOT_A_CALL}")
    return parts


# -- the analysis server's tool --------------------------------------------------

# What the served index says of rule matches, which it never runs a matcher for;
# the key it says it under is the kind of answer it lacks.
RULES_NOT_JOINED = (
    "no: this tool runs no rule matcher, which takes minutes; the triage pack's function_index "
    "entry joins the rule matches the pack recorded, where the run state says its output was kept"
)
RULES_KIND = "capability_rules"

# What the served index says of a source it ran that raised, or answered an error.
FAILED_HERE = "no: it failed here ({})"
ERROR_HERE = "no: it answered an error here ({})"
# What it says when this server's own emulated strings for the file could not be read.
FLOSS_UNREADABLE = "no: FLOSS's rows for this file could not be read ({})"

# What the served index says when this server's emulated strings tool has not run on the file.
FLOSS_NOT_REMEMBERED = "no: FLOSS has not run on this file in this server"

# Why the served index has no disassembler's function list.
SERVED_FUNCTION_LISTS = (
    "a disassembler's function list: no: the analysis server has no disassembler of its own"
)

# The name a cell of the served answer gives its own decoding.
THIS_ANSWER = "this answer"

# An address as the pack prints one: hexadecimal, with or without ``0x``, at most 64 bits.
_AS_VIRTUAL = "a virtual address"
_ADDRESS_TEXT = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,16})")


def address_readings(address: Any, base: int) -> list[tuple[str, int]] | str:
    """The readings of an asked address to try, in order, or a ``no:`` sentence.

    Hexadecimal, with or without ``0x``: the pack and the disassemblers print
    addresses in hex, so a bare number is hex, never decimal. A value at or
    above the image base is tried first as a virtual address (its offset is
    the value less the base), then as an offset; a value below it is an
    offset only.
    """
    if isinstance(address, int) and not isinstance(address, bool):
        value = address
    else:
        text = str(address).strip()
        match = _ADDRESS_TEXT.fullmatch(text)
        if match is None:
            shown = text if len(text) <= 40 else text[:39] + "…"
            return (
                f"no: {shown!r} is not an address (hexadecimal, with or without 0x, at most "
                "16 digits)"
            )
        value = int(match.group(1), 16)
    if value < 0:
        return f"no: {value} is not an address"
    readings: list[tuple[str, int]] = []
    if base > 0 and value >= base:
        readings.append((_AS_VIRTUAL, value - base))
    readings.append(("an offset from the image base", value))
    return readings


def served_index(path: str | Path, address: Any = None) -> dict[str, Any]:
    """The index of the PE at ``path`` from the file alone, as the analysis server serves it.

    Joined with the server's own answers for the file: ``pe_info`` for the
    exports and the entry point, ``resolve_api_hashes`` and
    ``decode_string_blobs`` run here in-process (they read only the bytes),
    and the rows this server's emulated strings tool answered for the file
    when it ran on it. Each source not joined is stated with its reason under
    ``absent``; no rule matcher is run here (``RULES_NOT_JOINED``). With no address, the whole
    table in the pack's row form; with one, read as ``address_readings`` says,
    that function's row with its callers and callees, the texts it refers to
    whole, and the reading that answered.
    """
    from malspark.tools import api_hashes, binary, emulated_strings, string_blobs

    try:
        image = pe_image.load(path)
    except FileNotFoundError:
        return {"error": f"no such file: {path}", "tool": TOOL}
    except pe_image.NotAPortableExecutable as exc:
        return {"error": f"this tool reads Windows PE images only; {exc}", "tool": TOOL}
    undecoded = _not_decoded(image)
    if undecoded is not None:
        part = "table" if address in (None, "") else "row"
        return undecoded | {part: undecoded[NOT_READ]}
    readings: list[tuple[str, int]] = []
    if address not in (None, ""):
        read = address_readings(address, image.image_base)
        if isinstance(read, str):
            return {"tool": TOOL, "row": read}
        readings = read
    answers: dict[str, Any] = {}
    absent: dict[str, str] = {}
    # This server's own emulated strings tool, remembered for the file, read
    # once: the decoder below compares with these same rows and the index
    # joins them, so the two never read the memory at different moments.
    emulated = emulated_strings.TOOL
    # Rows that could not be read are none, with the reason, handed to the
    # decoder as a partial comparison: the memory is read once either way.
    unread = ""
    try:
        recovered = emulated_strings.remembered_rows(str(path))
    except Exception as exc:  # noqa: BLE001 - stated under ``absent``, never lost
        recovered = []
        absent[emulated] = FLOSS_UNREADABLE.format(type(exc).__name__)
        unread = f"FLOSS's rows for this file could not be read ({type(exc).__name__})"
    for name, call in (
        (
            "pe_info",
            lambda: binary.pe_info(
                str(path), sections=False, imports=False, resources=False, overlay=False, pdb=False
            ),
        ),
        ("resolve_api_hashes", lambda: api_hashes.resolve_api_hashes(str(path))),
        (
            "decode_string_blobs",
            lambda: string_blobs.decode_string_blobs(
                str(path), recovered=recovered, recovered_partial=unread
            ),
        ),
    ):
        try:
            value = call()
        except Exception as exc:  # noqa: BLE001 - stated under ``absent``, never lost
            absent[name] = FAILED_HERE.format(f"{type(exc).__name__}: {exc}")
            continue
        if isinstance(value, dict) and not value.get("error"):
            answers[name] = (name, value)
        else:
            said = value.get("error") if isinstance(value, dict) else value
            if isinstance(said, dict):
                said = said.get("message") or said
            absent[name] = ERROR_HERE.format(said)
    # Its rows are cited by the tool's name, as no ledger entry exists here.
    sites: list[SiteSource] = []
    if recovered:
        answers[emulated] = (emulated, {"strings": recovered})
        sites.append((emulated, emulated, recovered))
    elif emulated not in absent:
        absent[emulated] = FLOSS_NOT_REMEMBERED
    absent[RULES_KIND] = RULES_NOT_JOINED
    data = index_image(
        image,
        pe_info=answers.get("pe_info"),
        site_strings=sites,
        hashes=answers.get("resolve_api_hashes"),
        blobs=answers.get("decode_string_blobs"),
        absent=absent,
        addresses=readings,
        function_lists=SERVED_FUNCTION_LISTS,
    )
    # Words and no list: a list beside ``total`` would read as a page of the rows it counts.
    data["joined"] = ", ".join(sorted(answers))
    rows = rows_of(data)
    out = {key: data[key] for key in _SERVED_KEYS}
    for key in (
        SHARED_BYTES,
        TEXTS_UNREAD,
        LISTS_UNSURE,
        IMPORTS_CUT,
        NAMED_BY,
        OWNERLESS,
        STARTS_INSIDE,
        UNREAD_NAMES,
    ):
        if data.get(key):
            out[key] = data[key]
    if not readings:
        table = [head_text(data, len(rows)), *(row_line(row, THIS_ANSWER) for row in rows)]
        if data.get(NAMED_BY):
            out[OWN_FUNCTIONS] = data[OWN_FUNCTIONS]
            # The names of the program's own code, its rows' too: this answer lists no rows.
            named = {row["function"]: row["name"] for row in rows if row.get(OWN_CODE)}
            named |= data["function_names"]
            out["function_names"] = {a: named[a] for a in data[OWN_FUNCTIONS] if a in named}
        return out | {"table": "\n".join(table)}
    asked = data.get("function")
    if isinstance(asked, Mapping):
        out["address_read"] = data.get("address_read", "")
        out["row"] = row_line(asked, THIS_ANSWER)
        out["callers"] = list(asked.get("callers") or [])
        out["callees"] = list(asked.get("callees") or [])
        for key in _RELATION_KEYS:
            if asked.get(key):
                out[key] = list(asked[key])
        for key in _TEXT_KEYS:
            if asked.get(key):
                out[key] = list(asked[key])
    else:
        out["row"] = str(asked)
    return out


# A row's relations that are no call, each present only where the code shows one.
_RELATION_KEYS = ("started_as_thread_by", "starts_threads", "address_taken_by", "takes_address_of")

# The texts a row refers to, which its line counts and an answer for its address gives whole.
_TEXT_KEYS = ("plain_strings", "decoded_strings", "text_tables", "text_lists")

_SERVED_KEYS = (
    "tool",
    "image_base",
    "functions_known",
    "function_sources",
    "function_lists",
    "absent",
    "joined",
    "undecoded_functions",
    "unplaced",
    "total",
)
