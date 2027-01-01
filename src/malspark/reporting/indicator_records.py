"""The host values a sandbox signature's indicators state, each with the process it names.

A signature's ledger entry lists the indicators its report states, each in the
neutral form with the process that acted resolved to the report's own row
(``providers.sandbox_tools.SignatureIndicators``). Some reports hold a file, a
key or a value nowhere else, so an indicator that names a process and states a
host value is a record of that value: which process it is of is asked as of any
other record (``stix_renderer._host_records``). It says no more than that. An
indicator is as often of a file opened or a key queried as of one written, so
a record read here is never the statement that its process wrote the value;
what the words beside a file or a registry path say was done with it is kept
apart (``IndicatorRecord.file_acts``, ``registry_acts``).

What a value is, is read from its form alone (:func:`host_value_in`), never
from the sandbox's words beside it or the name of its field: a value that is
no host value by its form is left alone.
"""

from __future__ import annotations

import json
import re
from operator import itemgetter
from typing import TYPE_CHECKING, Any, Literal

from malspark.core.logger import logger
from malspark.reporting.file_acts import file_act
from malspark.reporting.models import IndicatorRecord
from malspark.reporting.recorded_events import registry_act
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY
from malspark.schemas.signature_indicators import (
    CHARS_LEFT_OUT,
    DESCRIPTION,
    EVENT,
    PROCESS,
    VALUES,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterable, Iterator, Mapping

    from malspark.providers.detonation import DetonationRecord
    from malspark.schemas.evidence import LedgerEntry

# What one record is known by: its kind and value, its process's two ids and its task.
RecordKey = tuple[str, str, str, str, str]
HostValueKind = Literal["path", "registry", "registry_value", "mutex", "hash"]

# The most records a report keeps of the indicators no answer lists. One takes
# about 150 characters of the stored report, so together they take about 3 MB of
# it, and every reading of the report walks them; without a bound a detonation of
# two hundred thousand indicators would take ten times that.
UNLISTED_RECORDS_KEPT = 20_000

# What a sandbox writes between a registry value's path and the data beside it.
_DATA_MARK = " = "
# The Win32 and NT namespace of the analysed machine before a drive.
_DRIVE_NAMESPACE_RE = re.compile(r"(?:\\\\[.?]\\|\\\?\?\\)(?=[A-Za-z]:[\\/])")
# What no one path holds: a character Windows takes in no name, a second
# drive, or a switch after a space. A text with one is a command line.
_NOT_ONE_PATH_RE = re.compile(r'["<>|?*\x00-\x1f]|(?<!^[A-Za-z]):[\\/]|\s/')


def host_value_in(text: str, *, cut: bool = False) -> tuple[HostValueKind, str] | None:
    """The host value ``text`` is by its form, with its kind, or ``None`` for none.

    A registry path, with or without the data written after it: with data it
    is a value's, and without it nothing in the form tells a key from a value.
    A path from a drive, a share or a POSIX root that names a file or a
    folder. A name under a namespace mutexes are kept in. A whole digest.
    ``cut`` says the text is only the head of the one the report holds: it is
    then no whole value, but for a registry path whose data was cut. Linear.
    """
    from malspark.reporting.dedupe import hive_names
    from malspark.reporting.ledger_projection import (
        FORM_LOCAL,
        FORM_SHARE,
        FORM_VOLUME,
        path_or_host_form,
    )
    from malspark.reporting.renderers.stix_renderer import _is_a_whole_digest, path_names_a_file
    from malspark.reporting.stated_host_values import host_kinds

    value = text.strip()
    names, under = hive_names(value)
    if names:
        path, data, _written = text.lstrip().partition(_DATA_MARK)
        if (cut and not data) or not under.strip("\\/"):
            return None
        path = path.rstrip()
        # A key's own unnamed value is written with nothing after the separator.
        named = bool(data) and not path.endswith("\\")
        return ("registry_value" if named else "registry"), path.rstrip("\\")
    if cut or not value:
        return None
    if _is_a_whole_digest(value):
        return "hash", value
    if value.lower().startswith(host_kinds()["mutex"].namespaces):
        return "mutex", value
    value = _DRIVE_NAMESPACE_RE.sub("", value, count=1)
    form = path_or_host_form(value).form
    rooted = form in (FORM_VOLUME, FORM_SHARE) or (form == FORM_LOCAL and value.startswith("/"))
    if rooted and path_names_a_file(value) and _NOT_ONE_PATH_RE.search(value) is None:
        return "path", value
    return None


def _records_in(indicator: Mapping[str, Any]) -> Iterator[IndicatorRecord]:
    """The records one indicator is: a host value each, of the process it says acted."""
    from malspark.schemas.sandbox_document import pid_of

    process = indicator.get(PROCESS)
    values = indicator.get(VALUES)
    if not isinstance(process, dict) or not isinstance(values, dict):
        return
    number = pid_of(process.get("id"))
    if not number:
        return
    left_out = indicator.get(CHARS_LEFT_OUT)
    cut = left_out if isinstance(left_out, dict) else {}
    act = file_act(indicator.get(DESCRIPTION), indicator.get(EVENT))
    done = registry_act(indicator.get(DESCRIPTION), indicator.get(EVENT))
    side = process.get(SAMPLE_TREE_KEY)
    for name, text in values.items():
        if not isinstance(text, str):
            continue
        found = host_value_in(text, cut=f"{VALUES}.{name}" in cut)
        if found is not None:
            acted = [act] if act and found[0] == "path" else []
            yield IndicatorRecord(
                kind=found[0],
                value=found[1],
                process_id=number,
                guest_pid=pid_of(process.get("guest_pid")) or "",
                task=str(indicator.get("task") or ""),
                file_acts=acted,
                registry_acts=[done] if done and found[0].startswith("registry") else [],
                sample_process_tree=side if acted and isinstance(side, bool) else None,
            )


def indicator_records(
    ledger: list[LedgerEntry],
    reports: Iterable[DetonationRecord] = (),
    written: Callable[[], Collection[tuple[str, str]]] = frozenset,
) -> tuple[list[IndicatorRecord], int]:
    """Every record the indicators of the run's signatures are, once each, in their order,
    and how many indicators no answer lists and no record here is of.

    Read wherever an answer lists indicators (``RECORD_PARTS_OF_KIND``), then
    from the whole report of each detonation of ``reports``, since an answer
    lists only those its room holds: one no answer lists is marked so
    (``IndicatorRecord.unlisted``). Each is marked with the detonations it was
    observed in. Of a detonation whose report is not among ``reports``, or
    cannot be read, the answers are all that is read, and what they leave out
    is counted. So is what is past :data:`UNLISTED_RECORDS_KEPT`, which is left
    out so that no value is refused for it (:func:`_past_the_bound`);
    ``written`` gives what the values the sandbox's own records of writes hold
    are looked up under. Linear.
    """
    from malspark.core.builtin_declarations import RECORD_PARTS_OF_KIND
    from malspark.providers.sandbox_tools import indicators_view
    from malspark.reporting.ledger_projection import (
        FIRST_DETONATION,
        _payloads,
        _record_parts,
        observed_mark,
        stated_marks,
    )
    from malspark.reporting.models import ObservedIn
    from malspark.schemas.process_identity import held_at_path

    held: dict[RecordKey, IndicatorRecord] = {}
    marks: dict[RecordKey, list[ObservedIn]] = {}
    # On which side of the sample's tree each record's process was stated to be.
    sides: dict[RecordKey, set[Any]] = {}

    def _hold(
        indicator: Mapping[str, Any], mark: ObservedIn, *, unlisted: bool = False
    ) -> list[RecordKey]:
        keys: list[RecordKey] = []
        for one in _records_in(indicator):
            key = (one.kind, one.value, one.process_id, one.guest_pid, one.task)
            keys.append(key)
            sides.setdefault(key, set()).add(indicator[PROCESS].get(SAMPLE_TREE_KEY))
            one.unlisted = unlisted
            first = held.setdefault(key, one)
            first.file_acts += [a for a in one.file_acts if a not in first.file_acts]
            first.registry_acts += [a for a in one.registry_acts if a not in first.registry_acts]
            if first.sample_process_tree is None:
                first.sample_process_tree = one.sample_process_tree
            marks.setdefault(key, []).append(mark)
        return keys

    for entry, data in _payloads(ledger, *RECORD_PARTS_OF_KIND, detonations=True):
        mark = observed_mark(entry)
        for path in _record_parts(entry):
            for indicator in held_at_path(data, path):
                if isinstance(indicator, dict):
                    _hold(indicator, mark)
    read: set[str] = set()
    # Each indicator of a whole report: how often it is stated, and its records.
    whole: list[tuple[int, list[RecordKey]]] = []
    for detonation in reports:
        launch = detonation.arguments if detonation.name != FIRST_DETONATION else None
        mark = ObservedIn(detonation=detonation.name, launched_with=launch)
        try:
            rows = indicators_view(detonation.report, detonation.normalised_by)
        except Exception as exc:  # noqa: BLE001 — the answers are still read
            logger.warning(
                "The indicators of detonation %s could not be read from its report (%s).",
                detonation.name,
                type(exc).__name__,
            )
            continue
        read.add(detonation.name)
        for indicator in rows:
            whole.append((_times(indicator), _hold(indicator, mark, unlisted=True)))
    past = _past_the_bound(held, sides, written)
    unread = _unread(ledger, read) + sum(
        times for times, keys in whole if any(key in past and held[key].unlisted for key in keys)
    )
    for key, one in held.items():
        one.observed_in = stated_marks(marks[key])
    return [one for key, one in held.items() if key not in past], unread


def _past_the_bound(
    held: Mapping[RecordKey, IndicatorRecord],
    sides: Mapping[RecordKey, set[Any]],
    written: Callable[[], Collection[tuple[str, str]]],
) -> set[RecordKey]:
    """The records left out so that at most :data:`UNLISTED_RECORDS_KEPT` unlisted ones stay.

    A value is refused only where every record of it is of a process outside
    the sample's tree, and none is refused for a record that was left out. So
    the records that are looked up under one name (a path's file name and a
    value's key are names of it too) stay together or are all left out, the
    listed ones too; one of a process of the tree refuses nothing, so a listed
    one stays, and one under each name of a recorded write (``written``), whose
    refusal it lifts. Where every record under a name is of processes outside
    the tree, a part of them answers as all do: each stands for itself, and the
    listed ones stay. First come the names a listed indicator or a recorded
    write holds, then what a process outside the tree touched, then the rest,
    each in the records' order. Linear but for the sort.
    """
    if sum(one.unlisted for one in held.values()) <= UNLISTED_RECORDS_KEPT:
        return set()
    from malspark.reporting.renderers.stix_renderer import _indicator_keys

    joined: dict[tuple[str, str], tuple[str, str]] = {}

    def _name(key: tuple[str, str]) -> tuple[str, str]:
        while (above := joined.setdefault(key, key)) != key:
            joined[key] = key = joined[above]
        return key

    of_writes = frozenset(written())
    # The first record of the tree's under each name of a recorded write.
    lifting: dict[tuple[str, str], RecordKey] = {}
    first: dict[RecordKey, tuple[str, str]] = {}
    for key, one in held.items():
        first[key], *others = names = _indicator_keys(one.kind, one.value)
        for other in others:
            joined[_name(other)] = _name(first[key])
        if sides[key] == {True}:
            for name in of_writes.intersection(names):
                lifting.setdefault(name, key)
    together: dict[tuple[str, str], list[RecordKey]] = {}
    for key, name in first.items():
        together.setdefault(_name(name), []).append(key)
    recorded = {_name(name) for name in of_writes if name in joined}

    # What stays or is left out as one, with its rank.
    units: list[tuple[int, list[RecordKey]]] = []
    for name, keys in together.items():
        if all(sides[key] == {False} for key in keys):
            units += [(1, [key]) for key in keys]
        elif name in recorded or not all(held[key].unlisted for key in keys):
            units.append((0, keys))
        else:
            units.append((1 if any(False in sides[key] for key in keys) else 2, keys))
    lifts = [key for key in dict.fromkeys(lifting.values()) if held[key].unlisted]
    stay = set(lifts[:UNLISTED_RECORDS_KEPT])
    past: set[RecordKey] = set()
    room = UNLISTED_RECORDS_KEPT - len(stay)
    for _rank, keys in sorted(units, key=itemgetter(0)):
        more = [key for key in keys if held[key].unlisted and key not in stay]
        if len(more) <= room:
            room -= len(more)
        else:
            past.update(more)
            past.update(k for k in keys if not held[k].unlisted and sides[k] != {True})
    return past


def _times(indicator: Mapping[str, Any]) -> int:
    """How often the report states an indicator an answer or a view lists once."""
    from malspark.providers.sandbox_tools import INDICATOR_TIMES

    times = indicator.get(INDICATOR_TIMES, 1)
    return times if type(times) is int else 1


def _listed_by_name(data: Mapping[str, Any], path: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Each indicator an answer lists at ``path``, with its signature's name."""
    yield from ((name, one) for _list, name, one in _listed_apart(data, path))


def _listed_apart(data: Mapping[str, Any], path: str) -> Iterator[tuple[int, str, dict[str, Any]]]:
    """Each indicator an answer lists at ``path``, with the place of the list that holds it and
    its signature's name: two items of one name may list the same indicators.

    The signatures answer writes the name on the indicator, an item on itself:
    what is given of an indicator holds none, so one both list is the same.
    """
    from malspark.providers.sandbox_tools import (
        INDICATOR_SIGNATURE,
        _signature_name,
        _written_name,
    )
    from malspark.schemas.process_identity import held_at_path

    holders, of_items, last = path.rpartition(".*.")
    if not of_items:
        for one in held_at_path(data, path):
            if isinstance(one, dict) and INDICATOR_SIGNATURE in one:
                said = {k: v for k, v in one.items() if k != INDICATOR_SIGNATURE}
                yield 0, str(one[INDICATOR_SIGNATURE]), said
        return
    for place, item in enumerate(held_at_path(data, holders)):
        fields = item.get("fields") if isinstance(item, dict) else None
        if isinstance(fields, dict):
            name = _written_name(_signature_name(fields))
            for one in held_at_path(item, last):
                if isinstance(one, dict):
                    yield place, name, one


def _unread(ledger: list[LedgerEntry], read: Collection[str]) -> int:
    """How many indicators the signatures' answers count and no answer lists, of the
    detonations whose whole report was not ``read``. Linear."""
    from malspark.analysis.detonation_reads import later_detonation_name
    from malspark.core.builtin_declarations import RECORD_PARTS_OF_KIND
    from malspark.reporting.ledger_projection import FIRST_DETONATION, _payloads, _record_parts

    stated: dict[tuple[str, str], int] = {}
    listed: dict[tuple[str, str], dict[str, int]] = {}
    for entry, data in _payloads(ledger, *RECORD_PARTS_OF_KIND, detonations=True):
        detonation = later_detonation_name(entry) or FIRST_DETONATION
        if detonation in read:
            continue
        counts = data.get("indicators_stated")
        for name, count in counts.items() if isinstance(counts, dict) else ():
            if type(count) is int:
                stated[detonation, str(name)] = count
        for path in _record_parts(entry):
            for name, one in _listed_by_name(data, path):
                said = json.dumps(one, sort_keys=True, default=str)
                listed.setdefault((detonation, name), {})[said] = _times(one)
    return sum(max(0, count - sum(listed.get(key, {}).values())) for key, count in stated.items())
