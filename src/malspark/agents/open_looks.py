"""What an analyst has seen and its answer does not say: one list, put to it once.

An analyst that ends its work has read code and sandbox reports it says nothing
of: a text of a function it opened, the command lines of a detonation, a call
into a function nobody read, a gap its own claim names. Each is lost in silence,
though the entry holds it. This module reads them off what the platform holds
already (the function index, the entries, the claims) and puts them to the
analyst as one question with lettered items. Kinds, in the order listed:

* **texts** of the program's functions the analyst opened that no claim of any
  analyst holds, one item for each function, its longest text first. Where the
  file's own table says which functions are the program's, those alone; else every
  function opened that no such table names. A text of fewer than
  :data:`LEAST_TEXT` characters or without a word in it, and one that names a
  source file (a compiler's or a library's own path), is none.
* **sandbox**: the command lines of the sample's processes that no claim holds,
  and the files they wrote, one item for each program with their number and
  :data:`EXAMPLES` of them. For an analyst that reads the sandbox.
* **functions** nobody opened around what the analyst read, as
  ``agents.callees_question`` finds, ranks and words them: one item, with its
  own order, reasons and bounds.
* **gaps** a claim or an open question of the analyst states ("not decompiled",
  "remains open") beside the address or the name of a function of the index that
  no listing of the job holds whole.

"Holds" is a comparison of characters (:class:`Said`): letter case, defanging,
escapes, quotes and path separators aside, and never a part of a longer word or
number. What a claim says in other words is not held, so the list is an offer
and says so: an item may be declined with a reason.

Each kind has a share of :data:`LOOKS_CHARS` of its own (the functions keep the
bounds of their question), so none crowds out another; what does not fit is
counted with where it stands. Every text of the sample is quoted with the pack's
escaping and cut to :data:`TEXT_CHARS`. Linear in the index, the entries and the
claims; a text is searched for in the claims only where its first characters
stand in them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from malspark.agents.own_code import Listed
from malspark.analysis.program_map import INDEX_KIND, ProgramMap, _hex, row_texts
from malspark.core.declared_reading import kind_of
from malspark.pipeline.claim_drops import _comparable, _refanged
from malspark.schemas.sandbox_document import LINEAGE_KEY
from malspark.schemas.sandbox_report import LINEAGE_SAMPLE, SAMPLE_TREE_KEY, STAGED_KEY
from malspark.utils.answer_fields import cells

TEXTS = "texts"
SANDBOX = "sandbox"
FUNCTIONS = "functions"
GAPS = "gaps"
KINDS = (TEXTS, SANDBOX, FUNCTIONS, GAPS)

# The room of the items, and each kind's share of it; the functions have their own.
LOOKS_CHARS = 1_500
SHARES: Mapping[str, int] = {TEXTS: 700, SANDBOX: 500, GAPS: 300}
# A text of the sample is quoted up to here.
TEXT_CHARS = 80
LEAST_TEXT = 6
EXAMPLES = 2
# How much of a longer text a claim has to write for the text to count as held.
HELD_CHARS = 40
# The start of a text that is looked up before the text is searched for.
_LOOKED_UP = 5

_WORD = re.compile(r"[^\W\d_]{3}")
# A path that ends in a source file's name: a compiler or a library wrote it, not the program.
_SOURCE_PATH = re.compile(
    r"[^\s\"'<>|]*[^\s\"'<>|/\\]\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inl|ipp|go|rs|s|asm|swift|m|mm|d|"
    r"nim|zig|pas|f90|kt|java|cs|vb)(?::\d+)?",
    re.IGNORECASE,
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_QUOTES = str.maketrans("/", "\\", "\"'`“”‘’")
_SPACES = re.compile(r"\s+")
_ESCAPED_QUOTE = re.compile(r"\\+(?=[\"'`])")
_BETWEEN_WORDS = re.compile(r"[\s,;()\[\]{}<>|]+")


def _folded(text: str) -> str:
    """``text`` as two are compared: refanged, without case, quotes and doubled separators."""
    plain = _ESCAPED_QUOTE.sub("", _refanged(text))
    return _SPACES.sub(" ", _comparable(plain).translate(_QUOTES)).strip()


def _words(folded: str) -> set[str]:
    """The words of a folded text, each without the marks a sentence puts round it."""
    return {word.strip(".:*") for word in _BETWEEN_WORDS.split(folded)} - {""}


class Said:
    """What the claims write, asked for one text at a time."""

    def __init__(self, texts: Iterable[str]) -> None:
        # The escapes a claim writes a line break or a tab with end a text as the break does.
        self._claims = [
            _folded(re.sub(r"\\{1,2}[nrt](?![a-z])", " ", str(text or ""))) for text in texts
        ]
        self._text = "\n".join(self._claims)

    @cached_property
    def _starts(self) -> frozenset[str]:
        text = self._text
        return frozenset(text[i : i + _LOOKED_UP] for i in range(len(text)))

    @cached_property
    def _written_by(self) -> dict[str, set[int]]:
        out: dict[str, set[int]] = {}
        for number, claim in enumerate(self._claims):
            for word in _words(claim):
                out.setdefault(word, set()).add(number)
        return out

    def holds_words(self, value: str) -> bool:
        """Whether one claim writes every telling word of ``value``, in whatever order."""
        words = [word for word in _words(_folded(value)) if _WORD.search(word)]
        by = [self._written_by.get(word, set()) for word in words]
        return bool(by) and bool(set.intersection(*by))

    def holds(self, value: str) -> bool:
        """Whether a claim writes ``value``, or the first :data:`HELD_CHARS` of a longer one."""
        parts = [_folded(part) for part in _CONTROL.split(value)]
        sought = max(parts, key=len, default="")
        whole = len(sought) <= HELD_CHARS
        sought = sought[:HELD_CHARS].strip()
        if not sought or sought[:_LOOKED_UP] not in self._starts:
            return False
        at = self._text.find(sought)
        while at >= 0:
            before = self._text[at - 1] if at else " "
            after = self._text[at + len(sought) : at + len(sought) + 1] or " "
            if not (sought[0].isalnum() and before.isalnum()) and not (
                whole and sought[-1].isalnum() and after.isalnum()
            ):
                return True
            at = self._text.find(sought, at + 1)
        return False


def said_by(claims: Iterable[Any], findings: Iterable[Any] = ()) -> list[str]:
    """The texts of claims and findings an answer states, as :class:`Said` reads them."""
    out: list[str] = []
    for claim in claims:
        for name in ("claim", "evidence_ref"):
            out.append(str(_of(claim, name) or ""))
    for finding in findings:
        for name in ("title", "detail"):
            out.append(str(_of(finding, name) or ""))
    return out


def _of(held: Any, name: str) -> Any:
    return held.get(name) if isinstance(held, Mapping) else getattr(held, name, None)


@dataclass(frozen=True)
class Look:
    """One item: what is open, where it stands, and the values a claim would hold.

    ``key`` is its identity from one question to the next. ``count`` is how many
    values it stands for, those of ``values`` first, which are the ones it quotes.
    """

    kind: str
    key: str
    values: tuple[str, ...] = ()
    count: int = 0
    where: str = ""
    address: int | None = None
    entries: tuple[str, ...] = ()


def telling(text: str) -> bool:
    """Whether a text of a function says something: long enough, with a word, no source path."""
    text = text.strip()
    return (
        len(text) >= LEAST_TEXT
        and _WORD.search(text) is not None
        and _SOURCE_PATH.fullmatch(text) is None
    )


def open_texts(index: ProgramMap, pack: Iterable[Any], listed: Listed, said: Said) -> list[Look]:
    """The texts of the opened functions no claim holds, the function with most of them first."""
    own = frozenset(index.own())
    opened = {at: ids for at, ids in {**listed.in_part, **listed.whole}.items() if at in own}
    held: dict[int, dict[str, None]] = {}
    for entry in pack if opened else ():
        # The rows themselves: a text whose place an index does not state is one as well.
        data = getattr(entry, "structured", None) if kind_of(entry) == INDEX_KIND else None
        for row in cells(data, "rows") if isinstance(data, Mapping) else ():
            at = _hex(row.get("function"))
            if at is None or at not in opened:
                continue
            for key, text, _cell in row_texts(row):
                if key != "text_tables" and telling(text):
                    held.setdefault(at, {})[text] = None
    out: list[Look] = []
    for at, texts in sorted(held.items()):
        ids = opened[at]
        left = sorted((t for t in texts if not said.holds(t)), key=lambda t: (-len(t), t))
        if left:
            out.append(
                Look(TEXTS, f"{TEXTS}:{at:#x}", tuple(left), len(left), hex(at), at, tuple(ids[:1]))
            )
    out.sort(key=lambda look: (-sum(map(len, look.values)), look.address))
    return out


_ARGUMENTS = re.compile(r'\s*(?:"[^"]*"|\S+)\s*(.*)', re.DOTALL)


_KERNEL_PATH = "\\??\\"


def _image(name: str) -> str:
    return re.split(r"[\\/]", name.strip().strip('"'))[-1].lower()


def _command_held(command: str, said: Said) -> bool:
    """Whether a claim writes the command line, or its arguments behind any spelling of the program."""
    found = _ARGUMENTS.match(command)
    arguments = found.group(1).strip() if found is not None else ""
    return (
        said.holds(command)
        or (len(arguments) >= LEAST_TEXT and said.holds(arguments))
        or said.holds_words(arguments)
    )


def _of_the_sample(row: Mapping[str, Any]) -> bool:
    return (
        row.get(SAMPLE_TREE_KEY) is True
        and row.get(STAGED_KEY) is not True
        and row.get(LINEAGE_KEY) in (None, "", LINEAGE_SAMPLE)
    )


def _of_detonation(data: Mapping[str, Any]) -> str:
    return str(data.get("detonation") or "")


def _own_processes(rows: Iterable[Mapping[str, Any]]) -> set[tuple[str, str]]:
    """The processes that run the program the sample's tree begins with, by task and id."""
    tree = [row for row in rows if row.get(SAMPLE_TREE_KEY) is True]
    known = {(str(row.get("task") or ""), str(row.get("pid"))) for row in tree}
    begun = {
        _image(str(row.get("name") or ""))
        for row in tree
        if (str(row.get("task") or ""), str(row.get("ppid"))) not in known
    }
    return {
        (str(row.get("task") or ""), str(row.get("pid")))
        for row in tree
        if _image(str(row.get("name") or "")) in begun
    }


def open_sandbox(pack: Iterable[Any], said: Said) -> list[Look]:
    """The command lines of the sample's processes no claim holds, one item for each program,
    and the files the sample's own program wrote, one item; the one with most of them first.

    A file another program of the tree wrote is mostly that program's own trace and is none.
    """
    views: list[tuple[str, str, str, dict[str, dict[str, None]], bool]] = []
    own: dict[str, set[tuple[str, str]]] = {}
    files: list[tuple[str, Mapping[str, Any]]] = []
    for entry in pack:
        kind = kind_of(entry)
        data = getattr(entry, "structured", None)
        if not isinstance(data, Mapping):
            continue
        entry_id = str(getattr(entry, "id", "") or "")
        if kind == "sandbox_dropped_files":
            files.append((entry_id, data))
        if kind != "sandbox_processes":
            continue
        rows = cells(data, "processes")
        own.setdefault(_of_detonation(data), set()).update(_own_processes(rows))
        by_program: dict[str, dict[str, None]] = {}
        arguments: set[str] = set()
        for row in rows:
            command = str(row.get("command_line") or "").strip()
            program = _image(str(row.get("name") or command))
            given = _folded(_ARGUMENTS.sub(r"\1", command, count=1))
            # A program's name alone states no more than that it ran, a path in the kernel's
            # own form is the system's start of a helper, and the arguments one program
            # hands on to another are one command.
            if not given or command.startswith(_KERNEL_PATH) or not _of_the_sample(row):
                continue
            held = by_program.setdefault(program, {})
            if given not in arguments:
                arguments.add(given)
                held[command] = None
        for program, lines in by_program.items():
            views.append((entry_id, program, "command line(s)", {program: lines}, True))
    for entry_id, data in files:
        wrote = own.get(_of_detonation(data), set())
        paths: dict[str, None] = {}
        for row in cells(data, "dropped"):
            path = str(row.get("path") or "").strip()
            pids = row.get("pids")
            task = str(row.get("task") or "")
            by = {(task, str(pid)) for pid in pids} if isinstance(pids, list) else set()
            if path and _of_the_sample(row) and by & wrote:
                paths[path] = None
        views.append(
            (entry_id, "files", "file(s) the sample's own program wrote", {"": paths}, False)
        )
    out: list[Look] = []
    for entry_id, name, what, grouped, commands in views:
        lines = next(iter(grouped.values()))
        left = [
            line
            for line in lines
            if not (
                _command_held(line, said)
                if commands
                else said.holds(line) or said.holds(_image(line))
            )
        ]
        if left:
            of = f" of {len(lines)}" if len(left) < len(lines) else ""
            out.append(
                Look(
                    SANDBOX,
                    f"{SANDBOX}:{entry_id}:{name}",
                    tuple(left),
                    len(left),
                    f"{len(left)}{of} {what}" + (f" of {name}" if commands else ""),
                    None,
                    (entry_id,),
                )
            )
    out.sort(key=lambda look: -look.count)
    return out
