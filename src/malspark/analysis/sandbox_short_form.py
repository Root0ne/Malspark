"""The job's sandbox report in short form: what an agent is handed where the document is too long.

An agent that reads the whole sandbox report (``sandbox.full``) is handed the
neutral document as it stands while that is something to read. A document past
the room (:mod:`malspark.agents.sandbox_input` decides) is written here
instead, as one JSON object of the same shape:

* Its parts (the places ``schemas.sandbox_document`` declares, each channel
  and every block a sandbox published under a name of its own) are kept whole,
  in place, from the smallest up, while :data:`KEPT_SHARE` of the room lasts.
* A part that does not fit is replaced in place by one line that says so and
  described under :data:`SHORT_FORM_KEY`: how many rows it has and their ids,
  what can be counted of them in one reading, the rows unlike the others and
  then the first of those alike, how many rows are not shown, and the calls
  that return them.

What is counted knows no sandbox and no section: a field whose values repeat
is counted by value, a field of paths by directory and by how the names end, a
field of numbers by its smallest and largest. A row is unlike the others where
one of those values is held by few rows. The digests of a row are left out but
for its SHA-256 and named once; every shortened value says how much of it is
not shown. Text of a sample stays a JSON string, as in the whole document.

Linear in the document: every row is measured, read into the counts and
written at most once each, and a value too long for its place is walked to a
fixed depth.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from malspark.analysis.sandbox_sections import (
    ITEMS_TOOL,
    Sections,
    _compact_process_ids,
    names_processes,
    process_id_forms,
)
from malspark.core.safe_json import dumps
from malspark.schemas.sandbox_document import CONTAINERS, PROCESS_ID_KEYS, place_path

__all__ = ["SECTION_TOOL", "SHORT_FORM_KEY", "ShortForm", "compact", "short_form"]

# The tool that reads any part of the report by its place, a page at a time.
SECTION_TOOL = "sandbox_report_section"
# The key the shortened parts are described under, first in the document.
SHORT_FORM_KEY = "short_form"
# The share of the room the parts kept whole may take; the rest is for the
# parts that are not.
KEPT_SHARE = 2 / 3
# What the statement and the keys around the described parts may take.
_FRAME_CHARS = 1_500
# How many shortened parts are described one by one, largest first; the others
# are named together.
_PARTS_DESCRIBED = 16
_PARTS_NAMED = 60
# How many fields are counted, how many values of one, and how much of a value.
_FIELDS_COUNTED = 12
_VALUES_COUNTED = 10
_VALUE_CHARS = 120
# A field tells rows apart where it has no more different values than this.
_VALUES_TELLING = 24
# Rows of a group shown before the room is given to the groups in turn.
_FIRST_OF_A_GROUP = 3
# At least so many rows find room, a longer one shortened inside itself for it.
_ROWS_AT_LEAST = 8
# Below this a value is said by its size alone.
_LEAST_CHARS = 80
# A value is shortened inside itself down to this depth, and said by its size below.
_DEPTH = 6

# The words a digest's field is named by, but for the one a row keeps.
_DIGEST_FIELD = re.compile(
    r"(?:md[245]|sha[-_]?(?:1|224|384|512)|sha3[-_]?\d*|ssdeep|tlsh|sdhash|crc32|blake\w{1,4})",
    re.IGNORECASE,
)
_KEPT_DIGEST = "sha256"
_WRITTEN_IN = (
    (re.compile(r"[0-9]+"), "digits"),
    (re.compile(r"[0-9a-f]+"), "hexadecimal digits"),
    (re.compile(r"[a-z]+"), "letters"),
)
_LONG_ENDING = re.compile(r"[A-Za-z0-9]{5,64}")
_SHORT_ENDING = re.compile(r"[A-Za-z0-9_]{1,4}")
_SEPARATORS = re.compile(r"[\\/]+")


def compact(document: Any) -> str:
    """``document`` as an agent is handed it: JSON without whitespace, never raising."""
    return dumps(document, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class ShortForm:
    """The text an agent is handed, how long the whole document is, and the parts shortened."""

    text: str
    document_chars: int
    parts: tuple[dict[str, Any], ...] = ()


@dataclass
class _Leaf:
    """One part of the document: where it stands, its value, and the section that reads it."""

    path: tuple[str, ...]
    value: Any
    size: int
    section: str = ""
    # The rows the section reads of it and the number of items before them.
    rows: Sequence[Any] | None = None
    before: int = 0

    @property
    def name(self) -> str:
        return ".".join(self.path)


# -- the parts -----------------------------------------------------------

_PROCESSES = tuple(place_path("processes").split("."))


def _leaves(node: Mapping[str, Any], path: tuple[str, ...] = ()) -> Iterator[tuple[Any, Any]]:
    """Each part of the document and its place: the containers' own children, each channel."""
    for key, value in node.items():
        at = (*path, str(key))
        opened = at in CONTAINERS or at in (("channels",), ("extracted",))
        if opened and isinstance(value, Mapping):
            yield from _leaves(value, at)
        else:
            yield at, value


def _without_calls(row: Any) -> Any:
    if isinstance(row, Mapping) and isinstance(row.get("calls"), list) and row["calls"]:
        return {k: v for k, v in row.items() if k != "calls"}
    return row


def _read(report: Mapping[str, Any], sections: Sections) -> list[_Leaf]:
    """The document's parts, each with the section that reads its rows, measured once."""
    read: dict[str, tuple[str, Sequence[Any], int]] = {}
    nested: list[Any] = []
    for name, section in sections.sections.items():
        if section.no:
            continue
        for index, part in enumerate(section.parts):
            if part.process:
                nested.extend(part.rows)
                continue
            path = f"channels.{part.kind}" if name == "channels" else part.path
            read[path] = (name, part.rows, section.starts[index])
    leaves: list[_Leaf] = []
    for path, value in _leaves(report):
        section_name, rows, before = read.get(".".join(path), ("", None, 0))
        if path == _PROCESSES and nested and isinstance(value, list):
            # A process's calls are the api_calls section's rows, a part of their own.
            value = [_without_calls(row) for row in value]
            rows = value
        if rows is None and isinstance(value, list):
            rows = value
        size = len(compact(value)) + sum(len(key) for key in path[-1:]) + 4
        leaves.append(_Leaf(path, value, size, section_name, rows, before))
    if nested:
        size = len(compact(nested))
        leaves.append(_Leaf((*_PROCESSES, "calls"), None, size, "api_calls", nested))
    return leaves


# -- values --------------------------------------------------------------


def _cut_text(text: str, room: int) -> str:
    """The head of ``text`` whose JSON fits ``room``, saying how many characters are left out."""
    keep = max(0, min(len(text), room - 40))
    while True:
        said = f"{text[:keep]}… [{len(text) - keep:,} more characters]"
        if keep == 0 or len(compact(said)) <= room:
            return said
        keep //= 2


def _fitted(value: Any, room: int, depth: int = 0) -> Any:
    """``value`` within ``room`` characters of JSON, every cut said where it is made."""
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return value if len(compact(value)) <= room else _cut_text(value, room)
    size = len(compact(value))
    if size <= room:
        return value
    if not isinstance(value, Mapping | list | tuple):
        return _cut_text(str(value), room)
    if depth >= _DEPTH or room < _LEAST_CHARS:
        return f"[{len(value):,} entries, {size:,} characters, not shown]"
    left = room - 50
    if isinstance(value, Mapping):
        # Each value gets what the smaller ones leave, so a long one costs no short one.
        order = sorted(
            (len(compact(held)), index, str(key)) for index, (key, held) in enumerate(value.items())
        )
        held_by = {str(key): held for key, held in value.items()}
        shown: dict[str, Any] = {}
        for place, (_, _, key) in enumerate(order):
            share = left // (len(order) - place) - len(key) - 6
            if share < 12:
                # Too many keys for the room: the ones left are counted.
                if left < len(key) + 60:
                    break
                share = 12 if share < 0 else share
            written = _fitted(held_by[key], max(share, 12), depth + 1)
            cost = len(compact(written)) + len(key) + 6
            if cost > left:
                break
            shown[key] = written
            left -= cost
        out = {str(key): shown[str(key)] for key in value if str(key) in shown}
        if len(out) < len(held_by):
            out["…"] = f"{len(held_by) - len(out):,} more keys"
        return out
    listed: list[Any] = []
    for row in value:
        cost = len(compact(row)) + 1
        if cost > left:
            if left >= 2 * _LEAST_CHARS:
                listed.append(_fitted(row, left, depth + 1))
            break
        listed.append(row)
        left -= cost
    if len(listed) < len(value):
        listed.append(f"… [{len(value) - len(listed):,} more of {len(value):,}]")
    return listed


def _without_digests(row: Any, left_out: dict[str, None], depth: int = 0) -> Any:
    """``row`` without its digests but the SHA-256, or the first where it has none."""
    if not isinstance(row, Mapping):
        return row
    digests = [
        key
        for key, value in row.items()
        if isinstance(value, str) and value and _DIGEST_FIELD.fullmatch(str(key))
    ]
    if digests and not any(str(key).lower() == _KEPT_DIGEST and row[key] for key in row):
        digests = digests[1:]
    nested = depth == 0 and any(isinstance(value, Mapping) for value in row.values())
    if not digests and not nested:
        return row
    left_out.update((str(key), None) for key in digests)
    dropped = set(digests)
    return {
        key: _without_digests(value, left_out, depth + 1) if nested else value
        for key, value in row.items()
        if key not in dropped
    }


# -- what can be counted of rows -----------------------------------------


def _scalar(value: Any) -> Any:
    """What a field is counted by, or ``None``: a short text, a whole number, a few of them."""
    if isinstance(value, bool | int):
        return value
    if isinstance(value, str):
        return value if value and len(value) <= _VALUE_CHARS else None
    if isinstance(value, list) and 0 < len(value) <= 3:
        held = [_scalar(one) for one in value]
        if all(isinstance(one, str | int) for one in held):
            return ", ".join(str(one) for one in held)
    return None


def _parts_of_path(text: str) -> tuple[str, str]:
    """``(directory, name)`` of a path as written."""
    cut = max(text.rfind("\\"), text.rfind("/"))
    return text[:cut], text[cut + 1 :]


def _ending(name: str) -> tuple[int, str]:
    """``(length, ending)`` of a name's last suffix, length 0 for one short enough to be a type.

    ``(0, "")`` where the name has none to speak of.
    """
    head, dot, ending = name.rpartition(".")
    if not dot or not head:
        return 0, ""
    if _SHORT_ENDING.fullmatch(ending):
        return 0, ending.lower()
    if _LONG_ENDING.fullmatch(ending):
        return len(ending), ending.lower()
    return 0, ""


def _written_in(endings: Iterable[str]) -> str:
    """The narrowest set of characters every one of ``endings`` is written in."""
    held = list(endings)
    return next(
        (words for form, words in _WRITTEN_IN if all(form.fullmatch(one) for one in held)),
        "letters and digits",
    )


def _top(counts: Counter[Any]) -> dict[str, Any]:
    """The values held by the most rows, each with its rows, and how many others there are."""
    ranked = counts.most_common(_VALUES_COUNTED if len(counts) > _VALUES_COUNTED + 1 else None)
    out: dict[str, Any] = {str(value): rows for value, rows in ranked}
    if len(ranked) < len(counts):
        rest = sum(counts.values()) - sum(rows for _, rows in ranked)
        out["…"] = f"{len(counts) - len(ranked):,} other values in {rest:,} rows"
    return out


@dataclass
class _Field:
    """One field over all rows, as one pass reads it."""

    values: Counter[Any] = field(default_factory=Counter)
    held: int = 0
    paths: int = 0
    numbers: int = 0
    least: float = 0
    most: float = 0

    def add(self, value: Any) -> None:
        self.held += 1
        if isinstance(value, int | float) and not isinstance(value, bool):
            self.least = min(self.least, value) if self.numbers else value
            self.most = max(self.most, value) if self.numbers else value
            self.numbers += 1
        if isinstance(value, str) and ("\\" in value or "/" in value):
            self.paths += 1
        counted = _scalar(value)
        if counted is not None:
            self.values[counted] += 1

    @property
    def repeats(self) -> bool:
        """Whether its values are worth counting: held by two rows each or more on the whole."""
        rows = sum(self.values.values())
        return rows > 1 and len(self.values) * 2 <= rows


def _fields(row: Any) -> Mapping[str, Any]:
    return row if isinstance(row, Mapping) else {"value": row}


def _is_id(name: str) -> bool:
    return name in PROCESS_ID_KEYS or name.lower().endswith(("id", "ids"))


class _Counted:
    """What one reading of the rows says of them, and which rows are unlike the others."""

    def __init__(self, rows: Sequence[Any]) -> None:
        self.rows = rows
        self.fields: dict[str, _Field] = {}
        for row in rows:
            for key, value in _fields(row).items():
                name = str(key)
                if value in (None, "", [], {}) or _DIGEST_FIELD.fullmatch(name):
                    continue
                if name.lower() != _KEPT_DIGEST:
                    self.fields.setdefault(name, _Field()).add(value)
        self.said: dict[str, Any] = {}
        # Each field that tells rows apart, and the paths' roots and endings.
        self.telling: dict[str, Counter[Any]] = {}
        self.path_fields = [
            name for name, held in self.fields.items() if held.paths * 2 > held.held > 1
        ][:2]
        for name, held in self.fields.items():
            if len(self.said) >= _FIELDS_COUNTED:
                break
            if name in self.path_fields:
                self._paths(name)
                continue
            # A size, a time, an address: a number that is no id tells no row apart.
            measured = held.numbers * 2 > held.held and not _is_id(name)
            few = len(held.values) <= _VALUES_TELLING
            if held.repeats and (few or not measured):
                self.said[name] = _top(held.values)
                if few and not measured:
                    self.telling[name] = held.values
            elif measured and held.held > 1:
                self.said[name] = f"{held.least:,} to {held.most:,}"

    def _paths(self, name: str) -> None:
        """The field's paths by directory and by how the names end."""
        directories: Counter[str] = Counter()
        literal: Counter[str] = Counter()
        formed: dict[int, Counter[str]] = {}
        for row in self.rows:
            value = _fields(row).get(name)
            if not isinstance(value, str):
                continue
            directory, base = _parts_of_path(value)
            directories[directory] += 1
            length, ending = _ending(base)
            if length:
                formed.setdefault(length, Counter())[ending] += 1
            elif ending:
                literal[f".{ending}"] += 1
        said: dict[str, Any] = {"different_directories": len(directories)}
        if len(directories) * 2 <= sum(directories.values()) or len(directories) <= _VALUES_COUNTED:
            said["directories"] = {
                key if len(key) <= _VALUE_CHARS else _cut_text(key, _VALUE_CHARS): rows
                for key, rows in _top(directories).items()
            }
        endings: list[str] = []
        for length, held in sorted(formed.items(), key=lambda one: -sum(one[1].values())):
            if len(held) <= 3:
                literal.update({f".{ending}": rows for ending, rows in held.items()})
                continue
            endings.append(
                f"{sum(held.values()):,} names end in a dot and {length} {_written_in(held)}, "
                f"{len(held):,} different ones"
            )
        if literal:
            said["names_ending_in"] = _top(literal)
        if endings:
            said["names_ending_by_form"] = endings[:_VALUES_COUNTED]
        self.said[name] = said
        roots: Counter[str] = Counter()
        forms: Counter[str] = Counter()
        for row in self.rows:
            value = _fields(row).get(name)
            if isinstance(value, str):
                root, form = self._root_and_form(value)
                roots[root] += 1
                forms[form] += 1
        if len(roots) <= _VALUES_TELLING:
            self.telling[f"{name}/root"] = roots
        if len(forms) <= _VALUES_TELLING:
            self.telling[f"{name}/form"] = forms

    @staticmethod
    def _root_and_form(value: str) -> tuple[str, str]:
        directory, base = _parts_of_path(value)
        length, ending = _ending(base)
        root = _SEPARATORS.split(directory[:_VALUE_CHARS], maxsplit=2)[:2]
        return "/".join(root).lower(), str(length) if length else ending

    def groups(self) -> list[list[int]]:
        """The rows in groups alike in every telling field, the ones few rows are like first."""
        held: dict[tuple[Any, ...], list[int]] = {}
        rarity: dict[tuple[Any, ...], int] = {}
        for index, row in enumerate(self.rows):
            fields = _fields(row)
            key: list[Any] = []
            fewest = len(self.rows)
            read: dict[str, tuple[str, str]] = {}
            for name, counts in self.telling.items():
                path, slash, which = name.rpartition("/")
                if slash and path in self.path_fields:
                    text = fields.get(path)
                    if not isinstance(text, str):
                        key.append(None)
                        continue
                    if path not in read:
                        read[path] = self._root_and_form(text)
                    value: Any = read[path][which == "form"]
                else:
                    value = _scalar(fields.get(name))
                key.append(value)
                if value is not None:
                    fewest = min(fewest, counts.get(value, len(self.rows)))
            mark = tuple(key)
            held.setdefault(mark, []).append(index)
            rarity[mark] = min(rarity.get(mark, fewest), fewest)
        order = sorted(held, key=lambda mark: (rarity[mark], len(held[mark]), held[mark][0]))
        return [held[mark] for mark in order]


# -- one shortened part --------------------------------------------------


def _ids_said(leaf: _Leaf, sections: Sections) -> str:
    section = sections.sections[leaf.section]
    if leaf.section == "processes":
        forms = process_id_forms(_compact_process_ids(section.ids))
        more = f" and {len(forms) - 12:,} more runs" if len(forms) > 12 else ""
        return ", ".join(forms[:12]) + more
    count = len(leaf.rows or ())
    first, last = leaf.before + 1, leaf.before + count
    if first == last:
        return f"{section.prefix}:{first}"
    return f"{section.prefix}:{first} to {section.prefix}:{last}"


def _calls_said(leaf: _Leaf, sections: Sections) -> str:
    """The calls that return the part's rows whole, as an agent writes them."""
    said: list[str] = []
    if leaf.section:
        section = sections.sections[leaf.section]
        example = (
            section.ids[0] if leaf.section == "processes" else f"{section.prefix}:{leaf.before + 1}"
        )
        filters = f'contains="<text>" or ids="{example} …"'
        if names_processes(leaf.section):
            filters += " or pid=<pid>"
        said.append(f'{ITEMS_TOOL}(section="{leaf.section}", {filters})')
    if leaf.path != (*_PROCESSES, "calls"):
        name = leaf.name
        quoted = compact(name) if len(name) <= 2 * _VALUE_CHARS else '"<the part\'s name>"'
        said.append(f"{SECTION_TOOL}(section={quoted}, offset=0, limit=100)")
    return "; ".join(said)


def _row_id(leaf: _Leaf, sections: Sections, index: int) -> dict[str, Any]:
    if not leaf.section:
        return {"offset": index}
    section = sections.sections[leaf.section]
    if leaf.section == "processes":
        parent = sections._parent.get(index)
        return {"item": section.ids[index], **({"parent": parent} if parent else {})}
    return {"item": f"{section.prefix}:{leaf.before + index + 1}"}


def _shown_rows(
    leaf: _Leaf, sections: Sections, counted: _Counted, room: int
) -> tuple[list[dict[str, Any]], dict[str, None]]:
    """The rows given: every group's first in turn, the unlike before the many alike."""
    rows = leaf.rows or ()
    groups = counted.groups()
    order = [index for group in groups for index in group[:_FIRST_OF_A_GROUP]]
    order += [index for group in groups for index in group[_FIRST_OF_A_GROUP:]]
    # One long row never takes the place of the others.
    widest = room // max(1, min(len(rows), _ROWS_AT_LEAST))
    shown: list[dict[str, Any]] = []
    left_out: dict[str, None] = {}
    misses = 0
    for index in order:
        named = _row_id(leaf, sections, index)
        frame = len(compact(named)) + 10
        row = _fitted(_without_digests(rows[index], left_out), widest - frame)
        one = {**named, "row": row}
        cost = len(compact(one)) + 1
        if cost > room:
            # A smaller row may still fit; a few are tried, not all.
            misses += 1
            if misses > 8:
                break
            continue
        shown.append(one)
        room -= cost
    return shown, left_out


def _described(leaf: _Leaf, sections: Sections, room: int) -> dict[str, Any]:
    """One shortened part: its size, its counts, the rows shown and the calls for the rest."""
    said: dict[str, Any] = {"part": _fitted(leaf.name, 2 * _VALUE_CHARS)}
    if leaf.section:
        said["section"] = leaf.section
    rows = leaf.rows
    if rows is None:
        said["characters"] = leaf.size
        said["read"] = _calls_said(leaf, sections)
        said["value"] = _fitted(leaf.value, room - len(compact(said)) - 20)
        return said
    said["rows"] = len(rows)
    said["characters"] = leaf.size
    if leaf.section:
        said["items"] = _ids_said(leaf, sections)
    said["read"] = _calls_said(leaf, sections)
    counted = _Counted(rows)
    if counted.said and len(rows) > 1:
        said["counted"] = _fitted(counted.said, max(room // 3, 2 * _LEAST_CHARS))
    left = room - len(compact(said)) - 160
    shown, left_out = _shown_rows(leaf, sections, counted, left)
    said["rows_not_shown"] = len(rows) - len(shown)
    if left_out:
        said["digests_left_out"] = list(left_out)
    said["rows_shown"] = shown
    return said


# -- the document --------------------------------------------------------

_STATEMENT = (
    "The job's sandbox report is {whole:,} characters long, and this is its short form. "
    "Every part of it stands whole below except those listed here. Of each of these, `counted` "
    "says what its rows hold, `rows_shown` gives rows unlike the others first and then the first "
    "of those alike, and `rows_not_shown` counts the rest. `read` names the calls that return "
    "any row whole; a claim about a row that is not shown is made from such a call."
)
_REPLACED = "[not whole here: see `{key}`]"


def _kept(leaves: list[_Leaf], room: int) -> set[int]:
    """The parts kept whole, by position: the smallest up while their share of the room lasts."""
    left = room * KEPT_SHARE
    kept: set[int] = set()
    for index in sorted(range(len(leaves)), key=lambda one: (leaves[one].size, one)):
        left -= leaves[index].size
        if left < 0:
            break
        kept.add(index)
    return kept


def _skeleton(
    node: Mapping[str, Any],
    cut: Mapping[tuple[str, ...], str],
    named: frozenset[tuple[str, ...]],
    path: tuple[str, ...] = (),
) -> dict[str, Any]:
    """The document with each cut part replaced in place by the line that says so.

    A part that is named with many others (not in ``named``) is left out of its place.
    """
    out: dict[str, Any] = {}
    for key, value in node.items():
        at = (*path, str(key))
        if at in cut:
            if at in named:
                out[str(key)] = cut[at]
        elif isinstance(value, Mapping) and any(one[: len(at)] == at for one in named):
            out[str(key)] = _skeleton(value, cut, named, at)
        elif isinstance(value, Mapping) and at in _OPENED:
            out[str(key)] = _skeleton(value, cut, named, at)
        elif at == _PROCESSES and (*_PROCESSES, "calls") in cut and isinstance(value, list):
            out[str(key)] = [_without_calls(row) for row in value]
        else:
            out[str(key)] = value
    return out


_OPENED = frozenset({*(path for path in CONTAINERS if path), ("channels",), ("extracted",)})


def short_form(
    report: Mapping[str, Any], normalised_by: Sequence[str] | None, room: int
) -> ShortForm:
    """``report`` within ``room`` characters: the small parts whole, the others described."""
    whole = len(compact(report))
    sections = Sections(report, normalised_by)
    leaves = _read(report, sections)
    kept = _kept(leaves, room)
    cut = sorted(
        (leaf for index, leaf in enumerate(leaves) if index not in kept), key=lambda leaf: leaf.size
    )
    described, others = cut[-_PARTS_DESCRIBED:], cut[:-_PARTS_DESCRIBED]
    key = SHORT_FORM_KEY
    while key in report:
        key = f"platform_{key}"
    replaced = _REPLACED.format(key=key)
    body = _skeleton(
        report,
        {leaf.path: replaced for leaf in cut},
        frozenset(leaf.path for leaf in described),
    )
    base = len(compact(body)) + _FRAME_CHARS
    over = 0
    text = ""
    for _ in range(3):
        left = max(0, room - base - over)
        parts: list[dict[str, Any]] = []
        head: dict[str, Any] = {"statement": _STATEMENT.format(whole=whole)}
        if others:
            head["also_not_shown"] = {
                "parts": len(others),
                "characters": sum(leaf.size for leaf in others),
                "names": _fitted([leaf.name for leaf in others[-_PARTS_NAMED:]], left // 6),
                "read": f'{SECTION_TOOL}(section="<name>", offset=0, limit=100)',
            }
            left -= len(compact(head["also_not_shown"]))
        for place, leaf in enumerate(described):
            one = _described(leaf, sections, max(0, left // (len(described) - place)))
            left -= len(compact(one)) + 1
            parts.append(one)
        # The largest part first: it is what the reader is missing most of.
        head["parts"] = parts[::-1]
        text = compact({key: head, **body})
        if len(text) <= room:
            break
        over += len(text) - room
    listed: list[dict[str, Any]] = []
    for one in parts[::-1]:
        listed.append({"part": one["part"], "characters": one["characters"]})
        if "rows" in one:
            listed[-1].update(rows=one["rows"], rows_shown=len(one["rows_shown"]))
    if others:
        rest = sum(leaf.size for leaf in others)
        listed.append({"part": f"{len(others):,} other parts", "characters": rest})
    return ShortForm(text=text, document_chars=whole, parts=tuple(listed))
