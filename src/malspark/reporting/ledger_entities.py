"""The names a run's ledger holds, and what it states of each, for the agreement round.

A sentence of the report that denies something of an API, an export or a
decoded text names a thing the run's own answers state: the function index
lists which routine calls an API through which slot, and which names a routine
resolves or imports; the format answer lists the exports by address; the
index lists the texts a routine refers to (T-600). Read here, once per
ledger, by the answers' own keys, never by a tool's name:

* **The APIs**: each name a row of the function index (the last index read)
  calls through a slot or an import (``slot_calls``, ``imports``) or
  resolves (``resolved``), with the routines that call it and the entries
  naming it, and each name an answer lists among its ``imports``.
* **The exports**: each ``export_rows`` row an answer holds, by address, with
  the entries listing them.
* **The texts**: each decoded or plain string the index ties to a routine
  (``decoded_strings``, ``plain_strings``), with the routines, the entries it
  rests on and the keys it is listed under.
* **The calls**: each routine's callees as the index lists them, and each
  slot's API name (``slot_calls``, ``resolved_slots``), which a listing's line
  is read by.
* **The data**: each address a decoded row holds a text at, read by the
  places its tool declares for a decoded kind (``RELATION_KEYS``); and, given a
  routine's listing (:func:`hold_data`), each address a line of it names after a
  data label a source declares (``undeclared_tools.declared_labels``), with the
  routines the index lists it calling that the same line names (T-652).
* **The strings**: each text a declared row states at a file offset that the file's own
  section table places outside code (``evidence_roots.placed_texts``), by its offset from
  the image base, with each file's layout, which reads an address a sentence writes.

An answer's export rows and imports are read only where the answer is about the
sample: its call read no file the run produced, and the program or path it names,
if any, is the sample's. Another file's are none of the sample's.

Which sentence a fact is shown for is read in ``section_agreement``; what the
sentence says of it is the model's to answer. Linear in the ledger.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from malspark.agents.function_map import function_artefacts, one_spelling
from malspark.analysis.function_index_reads import (
    CALLS,
    STRINGS_COUNTED,
    IndexReads,
    index_reads,
    library_stem,
    name_key,
    number_key,
    plain_name,
    unlisted,
)

__all__ = [
    "RELATION_KEYS",
    "ApiCall",
    "ApiHeld",
    "ExportHeld",
    "DataRef",
    "RunNames",
    "TextHeld",
    "hold_data",
    "run_names",
]

# The keys the run's answers hold each relation under: the words that hold a
# sentence naming an export by its kind, or a quoted text, to the ledger are read off
# these, never off a list of verbs (``section_agreement.relation_of``), and decide
# nothing. A decoded text and a plain one are two relations: the index lists each
# under its own key.
RELATION_KEYS: dict[str, tuple[str, ...]] = {
    "called": ("slot_calls", "callees", "callers"),
    "resolved": ("resolved",),
    "imported": ("imports",),
    "exported": ("exports", "export_rows"),
    "decoded": ("decoded_strings", "text"),
    "plain": ("plain_strings", "text"),
}
# A name shorter than this is never read as one the run holds: a word of
# ordinary prose is as long.
NAME_FLOOR = 4
# The declared argument roles that name the file a call read: set, they must name
# the sample for its export rows to be the sample's (``agents.image_range``).
_SUBJECT_ROLES = ("path", "program")


def _hex(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    try:
        return int(str(value).strip(), 16)
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class ApiCall:
    """A routine the function index lists calling an API, through ``slot`` (none for an
    import), the entries naming the slot, and the index answer that lists the call (none
    where the index is one entry)."""

    routine: int
    slot: int | None
    named_by: tuple[str, ...] = ()
    entry: str = ""


@dataclass
class ApiHeld:
    """An API the run holds: the routines calling it, and the entries naming it resolved
    or imported."""

    name: str
    calls: list[ApiCall] = field(default_factory=list)
    resolved: dict[str, None] = field(default_factory=dict)
    imported: dict[str, None] = field(default_factory=dict)
    # The routines whose index row names it resolved.
    resolved_in: dict[int, None] = field(default_factory=dict)


@dataclass(frozen=True)
class ExportHeld:
    """The exports at one address, and the entries listing them."""

    names: tuple[str, ...]
    address: int
    entries: tuple[str, ...]


@dataclass
class TextHeld:
    """A string the function index ties to routines, and the entries it rests on."""

    text: str
    routines: dict[int, None] = field(default_factory=dict)
    sources: dict[str, None] = field(default_factory=dict)
    # The index keys it is listed under ("decoded_strings", "plain_strings"): a denial
    # of a relation it is not held under is no denial of what the ledger states.
    held_as: dict[str, None] = field(default_factory=dict)


@dataclass
class DataRef:
    """The data one routine's listing names: the data addresses its lines name after a
    declared data label, each with the routines the index lists it calling that a line
    naming it names, and the entries listing it."""

    routine: int
    # Each data address, with the routines a line naming it calls.
    addresses: dict[int, dict[int, None]] = field(default_factory=dict)
    listed_in: tuple[str, ...] = ()


@dataclass
class RunNames:
    """What the ledger holds by name: its APIs, exports and texts, the index's callees by
    routine and its slots by address, and the bases an address is spelled by."""

    apis: dict[str, ApiHeld] = field(default_factory=dict)
    # By the name as the export table writes it: "run" is no "Run" key.
    exports: dict[str, ExportHeld] = field(default_factory=dict)
    by_address: dict[int, ExportHeld] = field(default_factory=dict)
    texts: dict[str, TextHeld] = field(default_factory=dict)
    callees: dict[int, tuple[int, ...]] = field(default_factory=dict)
    slots: dict[int, str] = field(default_factory=dict)
    rows: frozenset[int] = frozenset()
    index_entry: str = ""
    # Whether the index was read whole: only then does a routine it lists no call
    # in call nothing it lists.
    index_whole: bool = False
    # Whether its rows were cut, so a routine it lists no row for may have one.
    index_cut: bool = False
    # The index answers of another form the rows come from
    # (``function_index_reads``), where the pack's own rows are not whole, and
    # the entries that list no routine; the entry that lists each routine.
    index_reads: IndexReads = field(default_factory=IndexReads)
    row_entry: dict[int, str] = field(default_factory=dict)
    # The routines a row counts strings of and writes none, and the routines read
    # that hold nothing of their own, each with the entry that says so.
    strings_counted: dict[int, str] = field(default_factory=dict)
    rows_bare: dict[int, str] = field(default_factory=dict)
    bases: tuple[int, ...] = ()
    # The libraries the sample's import lists name (``function_index_reads.library_stem``).
    libraries: frozenset[str] = frozenset()
    # Each number an import by ordinal has, with the imports and the exports of the run
    # that have it (:func:`_hold_numbers`).
    numbered: dict[str, dict[str, None]] = field(default_factory=dict)
    # The text keys the index ties to each routine, in the order it lists them.
    texts_of: dict[int, list[str]] = field(default_factory=dict)
    # Each address a decoded row holds a text at, with the entries holding it, and every
    # entry of a decoded kind read (T-652).
    decoded_at: dict[int, dict[str, None]] = field(default_factory=dict)
    decoded_entries: dict[str, None] = field(default_factory=dict)
    # Each routine whose listing names a data address (:func:`hold_data`), and the routines
    # naming each data address.
    refs_of: dict[int, DataRef] = field(default_factory=dict)
    data_at: dict[int, dict[int, None]] = field(default_factory=dict)
    # Each text a strings row states, by its file and its offset from that file's image base,
    # and each file's layout (``evidence_roots.placed_texts``).
    strings_at: dict[tuple[str, int], list[Any]] = field(default_factory=dict)
    layouts: dict[str, Any] = field(default_factory=dict)

    # Every routine the index lists called.
    called: frozenset[int] = frozenset()

    def routine_at(self, address: int) -> bool:
        """Whether ``address`` is a routine the index lists or lists called: no datum."""
        return address in self.rows or address in self.callees or address in self.called

    def decoded(self, address: int) -> bool:
        """Whether a decoded row holds a text at ``address`` in any of its spellings: as
        written, and less each image base the run read (a row may write an offset where a
        listing writes the virtual address)."""
        return any(
            spelled in self.decoded_at
            for spelled in (address, *(address - base for base in self.bases if address >= base))
        )

    def decoded_reconciled(self) -> bool:
        """Whether "no decoded row holds a text at" an address can be said: no decoded
        answer was read, or the one image base read spells a row's offset and a listing's
        virtual address alike. With no base, or two, a row's address and a listing's may be
        two spellings of one place, so nothing is said (T-652)."""
        return not self.decoded_entries or len(self.bases) == 1

    def api(self, name: str) -> ApiHeld | None:
        """The API the run holds under ``name`` (:meth:`api_key`), or ``None``."""
        return self.apis.get(self.api_key(name))

    def api_key(self, name: str) -> str:
        """The key of the API ``name`` writes, in any spelling an answer may hold it in,
        else ``""``. A number written without its library is the one import's that has it:
        where two of the run do, or an export does, it names none, and nothing is held of
        either import while an answer writes that number alone."""
        key = name_key(name, self.libraries)
        number = number_key(key)
        having = self.numbered.get(number, {})
        if len(having) > 1 and (key == number or number in self.apis):
            return ""
        if key == number and having:
            key = next(iter(having))
        return key if key in self.apis else ""

    def written(self, key: str) -> list[str]:
        """The spellings a listing's line may name the API of ``key`` in: its name; an
        import by ordinal by ``#`` too, and by the number alone where no other of the run
        has it."""
        name = self.apis[key].name
        number = number_key(key)
        if not number:
            return [name]
        alone = [name.rpartition("!")[2]] if self.api_key(number) == key else []
        said = dict.fromkeys([name, *alone])
        return [*said, *(each.replace("Ordinal_", "#") for each in said)]


def _api(names: RunNames, name: str) -> ApiHeld | None:
    plain = plain_name(name, names.libraries)
    if len(plain.rpartition("!")[2]) < NAME_FLOOR:
        return None
    return names.apis.setdefault(name_key(name, names.libraries), ApiHeld(name=plain))


def _hold_numbers(names: RunNames) -> None:
    """The number of each import by ordinal, with what has it (``RunNames.numbered``). What
    an answer holds of a number alone is the import's where one library's has it."""
    for key in names.apis:
        if number := number_key(key):
            names.numbered.setdefault(number, {})[key] = None
    for number, having in names.numbered.items():
        if number not in having or len(having) != 2:
            continue
        del having[number]
        alone, held = names.apis.pop(number), names.apis[next(iter(having))]
        listed = {call.routine for call in held.calls}
        held.calls.extend(call for call in alone.calls if call.routine not in listed)
        held.resolved.update(alone.resolved)
        held.imported.update(alone.imported)
        held.resolved_in.update(alone.resolved_in)
    for name in names.exports:
        if number := number_key(name):
            names.numbered.setdefault(number, {})[f"export {name}"] = None


def _sources(cell: Mapping[str, Any]) -> list[str]:
    found = cell.get("sources")
    return [str(s) for s in found if s] if isinstance(found, list) else []


def _index(names: RunNames, data: Mapping[str, Any], entry_id: str) -> None:
    """The function index's rows of one answer: each routine's calls, names, texts and callees."""
    spell = names.bases
    rows: set[int] = set()
    for row in data.get("rows") or []:
        if not isinstance(row, Mapping):
            continue
        start = _hex(row.get("function"))
        if start is None:
            continue
        routine = one_spelling(start, spell)
        rows.add(routine)
        callees = [one_spelling(a, spell) for a in map(_hex, row.get("callees") or []) if a]
        names.callees[routine] = tuple(dict.fromkeys(callees))
        for cell in row.get("slot_calls") or []:
            if not isinstance(cell, Mapping):
                continue
            held = _api(names, str(cell.get("name") or ""))
            slot = _hex(cell.get("slot"))
            if held is None:
                continue
            at = one_spelling(slot, spell) if slot is not None else None
            held.calls.append(ApiCall(routine, at, tuple(_sources(cell)), entry_id))
            held.resolved.update(dict.fromkeys([entry_id, *_sources(cell)]))
            if at is not None:
                names.slots.setdefault(at, held.name)
        for cell in row.get("imports") or []:
            held = _api(names, str(cell.get("name") or "")) if isinstance(cell, Mapping) else None
            if held is not None:
                held.calls.append(ApiCall(routine, None, tuple(_sources(cell)), entry_id))
                held.imported[entry_id] = None
        for cell in row.get("resolved") or []:
            held = _api(names, str(cell.get("name") or "")) if isinstance(cell, Mapping) else None
            if held is not None:
                held.resolved.update(dict.fromkeys([entry_id, *_sources(cell)]))
                held.resolved_in[routine] = None
        for key in ("decoded_strings", "plain_strings"):
            for cell in row.get(key) or []:
                text = str(cell.get("text") or "") if isinstance(cell, Mapping) else ""
                if len(text.strip()) < NAME_FLOOR:
                    continue
                found = names.texts.setdefault(text.strip().lower(), TextHeld(text=text.strip()))
                if routine not in found.routines:
                    names.texts_of.setdefault(routine, []).append(text.strip().lower())
                found.routines[routine] = None
                found.sources.update(dict.fromkeys(_sources(cell)))
                found.held_as[key] = None
    # Every slot the index names, called or not: what a listing's line is read by.
    resolved = data.get("resolved_slots")
    for address, name in resolved.items() if isinstance(resolved, Mapping) else ():
        at = _hex(address)
        if at is not None and name:
            names.slots.setdefault(one_spelling(at, spell), str(name))
    others = data.get("other_callees")
    if isinstance(others, Mapping):
        for address, called in others.items():
            start = _hex(address)
            if start is None or not isinstance(called, list):
                continue
            routine = one_spelling(start, spell)
            names.callees.setdefault(
                routine,
                tuple(dict.fromkeys(one_spelling(a, spell) for a in map(_hex, called) if a)),
            )
    names.rows = frozenset(rows)
    names.called = frozenset(a for row in names.callees.values() for a in row)
    names.index_entry = entry_id


def _names_listed(names: RunNames) -> set[tuple[Any, ...]]:
    """What the index rows read so far list, as ``function_index_reads.unlisted`` keeps it."""
    seen: set[tuple[Any, ...]] = {(routine,) for routine in names.rows}
    for key, held in names.apis.items():
        seen.update((call.routine, CALLS, key) for call in held.calls)
        seen.update((routine, "resolves", key) for routine in held.resolved_in)
    return seen


def _named_in(names: RunNames, routine: int, row: Mapping[str, Any], entry_id: str) -> None:
    """The calls and resolved names ``row`` lists in ``routine``, under the entry it is from."""
    for key in ("slot_calls", "imports"):
        for cell in row.get(key) or ():
            held = _api(names, str(cell.get("name") or ""))
            if held is None:
                continue
            slot = _hex(cell.get("slot"))
            at = one_spelling(slot, names.bases) if slot is not None else None
            held.calls.append(ApiCall(routine, at, tuple(_sources(cell)), entry_id))
            (held.imported if key == "imports" else held.resolved)[entry_id] = None
    for cell in row.get("resolved") or ():
        held = _api(names, str(cell.get("name") or ""))
        if held is not None:
            held.resolved.update(dict.fromkeys([entry_id, *_sources(cell)]))
            held.resolved_in[routine] = None


def _index_read_again(names: RunNames, reads: IndexReads, stated: int) -> None:
    """The routines the index answers of another form list, where the pack's rows are not whole.

    Every answer that lists a routine, or a name in one, that those before it do not is
    read, the pack's own rows first: a row of theirs writes more than a text line does.
    Each name is held under the entry that lists it. The index is whole where these
    answers are and list every routine the pack's rows do, and as many as it states
    (``stated``, 0 where it states no number).
    """
    names.index_reads = reads
    used = reads.used()
    if not used:
        return
    entry_id = names.index_entry
    # What the pack's own rows list stays theirs.
    names.row_entry = dict.fromkeys(names.callees, entry_id)
    seen = _names_listed(names)
    rows: set[int] = set()
    for read in used:
        for at, listed in read.rows.items():
            routine = one_spelling(at, names.bases)
            rows.add(routine)
            row = unlisted(routine, listed, seen, names.libraries)
            if row is None:
                continue
            names.row_entry.setdefault(routine, read.entry)
            if row.get(STRINGS_COUNTED):
                names.strings_counted.setdefault(routine, read.entry)
            _named_in(names, routine, row, read.entry)
    # A routine alone in its answer may be read of an index that is whole without it.
    for read in reads.read:
        for at in read.bare:
            names.rows_bare.setdefault(one_spelling(at, names.bases), read.entry)
    covered = names.rows <= rows and stated <= len(rows)
    names.rows |= rows
    names.index_entry = ", ".join(
        dict.fromkeys([*([entry_id] if entry_id else []), *(read.entry for read in used)])
    )
    names.index_whole = covered and reads.complete()
    names.index_cut = not names.index_whole


def _calls_listed_elsewhere(names: RunNames, reads: IndexReads) -> None:
    """The calls an index answer lists that the index the facts name does not.

    With them no fact says a call is listed nowhere that an answer lists. Nothing else
    of those answers is read: every other fact is the named index's.
    """
    named = names.index_entry.split(", ")
    others = [read for read in (*reads.read, *reads.listed) if read.entry not in named]
    if not others:
        return
    seen = _names_listed(names)
    for read in others:
        for at, listed in read.rows.items():
            routine = one_spelling(at, names.bases)
            row = unlisted(routine, listed, seen, names.libraries)
            if row is not None:
                calls = {key: row.get(key) for key in ("slot_calls", "imports")}
                _named_in(names, routine, calls, read.entry)


def _unset(value: Any) -> bool:
    """Whether an argument's value sets nothing: none, blank, empty quotes, or the
    literal text ``null``."""
    text = "" if value is None else str(value).strip()
    text = text.strip("\"'").strip()
    return not text or text.lower() == "null"


def _about_the_sample(entry: Any, sample: Callable[[], tuple[str, ...]]) -> bool:
    """Whether an answer is about the sample: its call read no file the run produced (the
    carved file's argument, ``function_callees._CARVED_ROLE``, is unset), and the program
    or path its declared arguments name, where one is set, is one of the sample's own
    names (``sample``, read once and only when asked)."""
    from malspark.agents.function_callees import _CARVED_ARGUMENT, _CARVED_ROLE
    from malspark.agents.image_range import same_program
    from malspark.core.declared_reading import kind_free_facts

    roles = getattr(kind_free_facts(entry), "arguments", None)
    args = getattr(entry, "args", None)
    if not isinstance(args, Mapping):
        return True
    roles = roles if isinstance(roles, Mapping) else {}
    if not _unset(args.get(str(roles.get(_CARVED_ROLE) or _CARVED_ARGUMENT))):
        return False
    for role in _SUBJECT_ROLES:
        value = args.get(str(roles.get(role) or "")) if roles.get(role) else None
        if _unset(value):
            continue
        if not any(same_program(str(value), name) for name in sample()):
            return False
    return True


def about_the_sample(pack: Callable[[], Iterable[Any]]) -> Callable[[Any], bool]:
    """Whether an answer is about the sample (:func:`_about_the_sample`), its own names read
    from the ``pack``'s answers once and only when an answer names a file."""
    held: list[tuple[str, ...]] = []

    def sample() -> tuple[str, ...]:
        if not held:
            from malspark.agents.image_range import _sample_names

            held.append(_sample_names(pack()))
        return held[0]

    return lambda entry: _about_the_sample(entry, sample)


def _libraries(entries: Iterable[Any], of_the_sample: Callable[[Any], bool]) -> frozenset[str]:
    """The libraries the import lists of the sample name."""
    found: set[str] = set()
    for entry in entries:
        data = getattr(entry, "structured", None)
        rows = data.get("imports") if isinstance(data, Mapping) else None
        if not isinstance(rows, list) or not getattr(entry, "ok", True):
            continue
        if of_the_sample(entry):
            found.update(library_stem(row.get("dll")) for row in rows if isinstance(row, Mapping))
    return frozenset(found - {""})


def _format_rows(names: RunNames, entry: Any, data: Mapping[str, Any]) -> None:
    """An answer's export rows and import names, read by their keys."""
    entry_id = str(getattr(entry, "id", "") or "")
    by_address: dict[int, list[str]] = {}
    for row in data.get("export_rows") or []:
        if not isinstance(row, Mapping):
            continue
        address = _hex(row.get("rva") or row.get("address"))
        name = str(row.get("name") or "").strip()
        if address is None or not name:
            continue
        by_address.setdefault(one_spelling(address, names.bases), []).append(name)
    for address, listed in by_address.items():
        held = names.by_address.get(address)
        merged = tuple(dict.fromkeys([*(held.names if held else ()), *listed]))
        entries = tuple(dict.fromkeys([*(held.entries if held else ()), entry_id]))
        export = ExportHeld(names=merged, address=address, entries=entries)
        names.by_address[address] = export
        for name in merged:
            names.exports[name] = export
    for row in data.get("imports") or []:
        name = str(row.get("function") or "") if isinstance(row, Mapping) else ""
        api = _api(names, f"{row.get('dll') or ''}!{name}") if name else None
        if api is not None:
            api.imported[entry_id] = None


def _decoded_rows(names: RunNames, entry: Any) -> None:
    """The addresses an answer of a decoded kind holds a text at, read by its tool's declared
    rows, places and ``text`` value; none where it declares none."""
    from malspark.core.declared_reading import facts_of
    from malspark.core.tool_declarations import select

    facts = facts_of(entry)
    data = getattr(entry, "structured", None)
    if facts is None or facts.kind not in RELATION_KEYS["decoded"] or not facts.rows:
        return
    if not isinstance(data, Mapping) or not facts.places or "text" not in facts.values:
        return
    entry_id = str(getattr(entry, "id", "") or "")
    names.decoded_entries[entry_id] = None
    for row in select(data, facts.rows):
        if not any(str(t or "").strip() for t in select(row, facts.values["text"])):
            continue
        for path in facts.places.values():
            for value in select(row, path):
                at = _hex(value)
                if at is not None:
                    names.decoded_at.setdefault(one_spelling(at, names.bases), {})[entry_id] = None


# A hex run as a listing writes an address, a label's prefix aside.
_LINE_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9A-Fa-f]{4,16})(?![0-9A-Za-z_])")


@lru_cache(maxsize=16)
def _data_label(prefixes: tuple[str, ...]) -> re.Pattern[str] | None:
    """A datum's label as a source declares it: one of ``prefixes``, then the address."""
    words = [re.escape(p) for p in prefixes if p]
    if not words:
        return None
    return re.compile(
        rf"(?<![0-9A-Za-z])(?:{'|'.join(words)})(?:0x)?([0-9A-Fa-f]{{4,16}})(?![0-9A-Za-z_])"
    )


def hold_data(
    names: RunNames,
    routine: int,
    code: str,
    listed_in: Sequence[str],
    prefixes: Sequence[str],
) -> None:
    """Each data address a line of ``code``, the listing of ``routine``, names after one of
    the declared data labels ``prefixes``, held for the routine, with the routines the index
    lists it calling that the same line names: what the ledger holds is that one line names
    both, never how the line uses the datum, which no argument list is parsed for. A
    routine's own address is no datum. One pass over the lines."""
    label = _data_label(tuple(prefixes))
    if label is None:
        return
    callees = set(names.callees.get(routine, ()))
    for line in code.splitlines():
        found = [one_spelling(int(m.group(1), 16), names.bases) for m in label.finditer(line)]
        found = [a for a in found if not names.routine_at(a)]
        if not found:
            continue
        ref = names.refs_of.setdefault(routine, DataRef(routine, listed_in=tuple(listed_in)))
        called = [
            at
            for match in _LINE_HEX.finditer(line)
            if (at := one_spelling(int(match.group(1), 16), names.bases)) in callees
        ]
        for address in found:
            ref.addresses.setdefault(address, {}).update(dict.fromkeys(called))
            names.data_at.setdefault(address, {})[routine] = None


def run_names(entries: Iterable[Any], bases: Sequence[int] = ()) -> RunNames:
    """What the ledger holds by name, read once: the function index's rows (the last index
    read whole), each answer's export rows and import names where the answer is about
    the sample (:func:`_about_the_sample`), and the strings rows placed in each file.
    ``bases`` are the image bases the run read, which an address is spelled by
    (``function_map.one_spelling``)."""
    from malspark.analysis.evidence_roots import placed_texts
    from malspark.pipeline.triage_pack import pack_entries

    entries = list(entries)
    # The sample's own file names by the pipeline's pack answers, read once.
    of_the_sample = about_the_sample(lambda: pack_entries(entries))
    names = RunNames(bases=tuple(bases), libraries=_libraries(entries, of_the_sample))

    names.layouts, placed = placed_texts(entries)
    for text in placed:
        names.strings_at.setdefault((text.file, text.rva), []).append(text)
    found = function_artefacts(entries)
    data = found.index_data
    if isinstance(data, Mapping):
        _index(names, data, str(found.index_entry or ""))
        names.index_cut = found.index_cut
        names.index_whole = not found.index_cut and isinstance(data.get("other_callees"), Mapping)
    reads = index_reads(entries, of_the_sample)
    if not isinstance(data, Mapping) or found.index_cut:
        stated = data.get("total") if isinstance(data, Mapping) else None
        _index_read_again(names, reads, stated if isinstance(stated, int) else 0)
    else:
        # The pack's own rows are what was read; an answer no routine can be read from, or
        # a line of one that cannot, is named beside them.
        names.index_reads = IndexReads(
            unread=reads.unread, odd=tuple(read.entry for read in reads.read if read.odd)
        )
    if any(read.stated > len(names.rows) or read.odd for read in (*reads.read, *reads.listed)):
        # Beside an answer that states more routines than were read, or holds a routine's
        # line that could not be, no index is whole.
        names.index_whole = False
    _calls_listed_elsewhere(names, reads)
    for entry in entries:
        if not getattr(entry, "ok", True):
            continue
        _decoded_rows(names, entry)
        data = getattr(entry, "structured", None)
        if not isinstance(data, Mapping) or ("export_rows" not in data and "imports" not in data):
            continue
        # Another file's exports and imports are none of the sample's.
        if of_the_sample(entry):
            _format_rows(names, entry, data)
    _hold_numbers(names)
    return names
