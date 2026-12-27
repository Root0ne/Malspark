"""The host values a sandbox signature's indicators state, each with the process it names.

A signature's ledger entry lists the indicators its report states, each in the
neutral form with the process that acted resolved to the report's own row
(``providers.sandbox_tools.SignatureIndicators``). Some reports hold a file, a
key or a value nowhere else, so an indicator that names a process and states a
host value is a record of that value: which process it is of is asked as of any
other record (``stix_renderer._host_records``). It says no more than that. An
indicator is as often of a file opened or a key queried as of one written, so
a record read here is never the statement that its process wrote the value;
what the words beside a file say was done with it is kept apart
(``IndicatorRecord.file_acts``).

What a value is, is read from its form alone (:func:`host_value_in`), never
from the sandbox's words beside it or the name of its field: a value that is
no host value by its form is left alone.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Literal

from malspark.reporting.file_acts import file_act
from malspark.reporting.models import IndicatorRecord
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY
from malspark.schemas.signature_indicators import (
    CHARS_LEFT_OUT,
    DESCRIPTION,
    EVENT,
    PROCESS,
    VALUES,
)

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from malspark.schemas.evidence import LedgerEntry

HostValueKind = Literal["path", "registry", "registry_value", "mutex", "hash"]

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
                sample_process_tree=side if acted and isinstance(side, bool) else None,
            )


def indicator_records(ledger: list[LedgerEntry]) -> list[IndicatorRecord]:
    """Every record the indicators the run's entries list are, once each, in their order.

    Read wherever an answer lists indicators (``RECORD_PARTS_OF_KIND``), each
    marked with the detonations whose reads list it. What an answer left out is
    not read, and the answer itself says how much that is. Linear.
    """
    from malspark.core.builtin_declarations import RECORD_PARTS_OF_KIND
    from malspark.reporting.ledger_projection import (
        _payloads,
        _record_parts,
        observed_mark,
        stated_marks,
    )
    from malspark.schemas.process_identity import held_at_path

    held: dict[tuple[str, ...], IndicatorRecord] = {}
    marks: dict[tuple[str, ...], list[Any]] = {}
    for entry, data in _payloads(ledger, *RECORD_PARTS_OF_KIND, detonations=True):
        mark = observed_mark(entry)
        for path in _record_parts(entry):
            for indicator in held_at_path(data, path):
                if not isinstance(indicator, dict):
                    continue
                for one in _records_in(indicator):
                    key: tuple[str, ...] = (
                        one.kind,
                        one.value,
                        one.process_id,
                        one.guest_pid,
                        one.task,
                    )
                    first = held.setdefault(key, one)
                    first.file_acts += [a for a in one.file_acts if a not in first.file_acts]
                    if first.sample_process_tree is None:
                        first.sample_process_tree = one.sample_process_tree
                    marks.setdefault(key, []).append(mark)
    for key, one in held.items():
        one.observed_in = stated_marks(marks[key])
    return list(held.values())
