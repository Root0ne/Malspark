"""Whether a run recorded the event an element of a drafted rule matches.

A behaviour or traffic rule fires on an event: a file written, a registry value
set or key made, a task made, a process started, a name asked, a connection
made. What the run's records say of the element decides what becomes of it, one
test for every kind of rule (:meth:`RunEvents.standing`):

* an event of the sample's own processes selects it;
* a record of another act only (a key opened, a file renamed), or of another
  process only, leaves it out, with the reason;
* a value the run's records name and state no act of is kept and said to be so;
* a value only a text or read code holds is kept and said to be not seen in a
  run, where a run of the file was recorded; without one the draft says that;
* a value nothing the run holds names is left out, with the reason.

The rows read are the report's own, whichever sandbox wrote them. A file is
judged by ``file_acts``, which holds the reasons of its own. Linear in the
records for one element.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator
from typing import Any, Literal, NamedTuple
from urllib.parse import urlsplit

from malspark.reporting.file_acts import (
    FileRecord,
    file_record,
    left_out_of_file_events,
    recorded_file_event,
    written_by_another,
)

RegistryAct = Literal["set", "created", "deleted", "opened", "read"]
# What a log of registry events records of a key or a value: every act but looking at it.
_LOGGED_ACTS = frozenset({"set", "created", "deleted"})
_WORD_RE = re.compile(r"[a-z]+")
_REGISTRY_WORDS = frozenset({"key", "value", "registry", "subkey"})
_NOT_DONE = frozenset({"not", "no", "never", "failed", "fails", "denied", "attempt", "attempts",
                       "attempted", "tries", "tried", "without", "cannot"})  # fmt: skip
_SAID_ACTS: tuple[tuple[RegistryAct, frozenset[str]], ...] = (
    ("deleted", frozenset({"delete", "deleted", "deletes", "remove", "removed", "removes"})),
    ("set", frozenset({"set", "sets", "write", "writes", "written", "wrote", "modified",
                       "modifies", "changed", "changes"})),
    ("created", frozenset({"create", "created", "creates", "add", "added", "adds"})),
    ("opened", frozenset({"open", "opened", "opens"})),
    ("read", frozenset({"queried", "query", "queries", "enumerated", "enumerates", "read",
                        "reads"})),
)  # fmt: skip

# Why an element is in no rule, as a draft counts it.
KEY_ONLY_LOOKED_AT = "recorded only as opened or read by the sample"
ANOTHER_PROCESS_S = "recorded only of a process outside the sample's process tree"
NOTHING_HOLDS_IT = "held by no record, text or code the run names"
# What a draft says beside an element it keeps without an event of a run.
NOT_SEEN = "not seen in a run"
NAMED_ONLY = "named in a run's records, which state no such event"
NO_RUN = "no run of the file was recorded"

Basis = Literal["event", "named", "text"]
WITHOUT_EVENT: dict[Basis, str] = {"text": NOT_SEEN, "named": NAMED_ONLY}


class Standing(NamedTuple):
    """What the record makes of one element: why it is left out, else what it rests on."""

    left_out: str = ""
    basis: Basis = "event"


def registry_act(*said: Any) -> RegistryAct | None:
    """What a sandbox's words say was done with a registry key or value, or ``None``.

    Read as ``file_acts.file_act`` reads a file's: whole words beside the value,
    which speak of the registry and of one act that was done.
    """
    words: set[str] = set()
    for text in said:
        if isinstance(text, str):
            words.update(_WORD_RE.findall(text.lower()))
    if not words & _REGISTRY_WORDS or words & _NOT_DONE:
        return None
    acts = [act for act, names in _SAID_ACTS if words & names]
    return acts[0] if len(acts) == 1 else None


# The name a command gives the scheduled task it makes: the task tool's own
# switch, or a script's parameter, with the word that says the task is made.
_MAKES_A_TASK_RE = re.compile(r"\bschtasks(?:\.exe)?\b|\bregister-scheduledtask\b")
_TASK_NAME_RE = re.compile(r"(?:/tn|-taskname)[\s:]+(?:\"([^\"]*)\"|'([^']*)'|([^\s\"']+))")
_TASK_FOLDER = "\\system32\\tasks"


def _folded(text: Any) -> str:
    return str(text or "").strip().replace("/", "\\").lower()


def _tasks_made(command: str) -> list[str]:
    """The name of the scheduled task a folded command line makes, if it makes one."""
    text = command.replace("\\create", "/create").replace("\\tn", "/tn")
    tool = _MAKES_A_TASK_RE.search(text)
    if tool is None or (tool.group().startswith("sch") and "/create" not in text[tool.end() :]):
        return []
    found = _TASK_NAME_RE.search(text, tool.end())
    return [next(name for name in found.groups() if name is not None).strip("\\ ")] if found else []


def _walk(nodes: Iterable[Any]) -> Iterator[Any]:
    """Every process of a listing, whatever its depth."""
    stack = list(nodes)
    while stack:
        node = stack.pop()
        yield node
        stack.extend(getattr(node, "children", None) or ())


class RunEvents:
    """What the run's records say happened, read once for every element of the drafts."""

    def __init__(self, report: Any) -> None:
        from malspark.reporting.renderers.stix_renderer import one_reading

        dynamic = getattr(report, "dynamic", None)
        self._report = report
        self.files: FileRecord = file_record(report)
        self._entries = {e.id: e for e in getattr(report, "evidence_index", None) or ()}
        trees = [
            getattr(dynamic, "process_tree", None) or [],
            *(getattr(dynamic, "detonation_trees", None) or {}).values(),
        ]
        nodes = [node for tree in trees for node in _walk(tree)]
        # Every started process, by its image and by the command it was started with.
        self._images = [
            _folded(text) for node in nodes for text in (node.name, *_first_word(node.command_line))
        ]
        self._commands = [_folded(node.command_line) for node in nodes if node.command_line]
        with one_reading(report):  # whose each record is, is asked of one process listing
            self._registry = list(self._registry_acts(dynamic))
        self._data = [
            _folded(row.new_value)
            for row in getattr(dynamic, "registry_mods", None) or ()
            if row.new_value and row.operation in ("create", "modify")
        ]
        self._tasks = {name for command in self._commands for name in _tasks_made(command)}
        self._network = getattr(report, "network", None)
        # Whether any record of a run of the file reached the report.
        self.ran = bool(
            nodes
            or self._registry
            or getattr(dynamic, "file_operations", None)
            or getattr(dynamic, "sandbox_signatures", None)
            or getattr(dynamic, "indicator_records", None)
            or any(self._reads_a_run(entry) for entry in self._entries.values())
            or any(
                row.observed_in or row.source == "sandbox"
                for row in getattr(report, "consolidated_iocs", None) or ()
            )
        )

    def _registry_acts(self, dynamic: Any) -> Iterator[tuple[str, bool, bool]]:
        """Each recorded path without its hive, whether a log records the act, and whether
        every process named for it is a listed one outside the sample's tree."""
        from malspark.reporting.dedupe import registry_record
        from malspark.reporting.detection_signatures import hiveless_key
        from malspark.reporting.renderers.stix_renderer import is_another_process_s

        def _row(path: str, logged: bool, record: Any) -> tuple[str, bool, bool]:
            other = is_another_process_s(self._report, record)
            return "\\" + _folded(hiveless_key(path, value_suffix=False)), logged, other

        for row in getattr(dynamic, "registry_mods", None) or ():
            path = registry_record(row.key, row.value_name)[2]
            yield _row(path, row.operation != "query", row)
        for mech in getattr(self._report, "persistence", None) or ():
            # A value the sandbox's calls wrote, which the mechanism was read from.
            if mech.kind == "registry_run" and mech.pids:
                yield _row(registry_record(mech.target, mech.value_name)[2], True, mech)
        for record in getattr(dynamic, "indicator_records", None) or ():
            for act in record.registry_acts:
                yield _row(record.value, act in _LOGGED_ACTS, record)

    def _reads_a_run(self, entry: Any) -> bool:
        from malspark.analysis.detonation_reads import own_detonation_read

        return bool(entry.observed_in or own_detonation_read(entry))

    def _held(self, refs: Iterable[str], source: str, recorded: bool) -> Standing:
        """What a value no event is recorded of rests on: the entries behind it, else its source.

        A value with neither is held by nothing. The table publishes some values
        on their own syntax or for the URL they are the host of, with no entry
        of their own: their source says where they were read. ``recorded`` is
        whether the value's row names a detonation it was observed in.
        """
        refs = list(refs)
        behind = [self._entries[ref] for ref in refs if ref in self._entries]
        if (
            recorded
            or any(self._reads_a_run(entry) for entry in behind)
            or (not behind and source in ("sandbox", "extracted"))
        ):
            return Standing(basis="named")
        return Standing(basis="text") if refs or source else Standing(NOTHING_HOLDS_IT)

    def standing(
        self,
        kind: str,
        element: str,
        *,
        value: str = "",
        refs: Iterable[str] = (),
        source: str = "",
        recorded: bool = False,
    ) -> Standing:
        """What the record makes of ``element``, as a rule over ``kind`` matches it.

        ``value`` is the whole value the element was cut from; ``refs``,
        ``source`` and ``recorded`` are its row's, which say where a value of no
        event stands.
        """
        wanted = _folded(element)
        if kind in ("path", "folder", "ads", "named_pipe"):
            if kind == "path":
                why = left_out_of_file_events(self._report, self.files, value, element)
                if why:
                    return Standing(why)
                if written_by_another(self.files, value, element):
                    return Standing(ANOTHER_PROCESS_S)
            seen = recorded_file_event(
                self.files, value or element, element, inside=kind == "folder"
            )
        elif kind in ("registry", "registry_value"):
            seen, only_looked, only_another = self._registry_seen(wanted)
            if only_looked:
                return Standing(KEY_ONLY_LOOKED_AT)
            if only_another:
                return Standing(ANOTHER_PROCESS_S)
        elif kind == "scheduled_task":
            seen = wanted.strip("\\") in self._tasks or recorded_file_event(
                self.files, _TASK_FOLDER + element, _TASK_FOLDER + element
            )
        elif kind == "image":
            seen = any(("\\" + image).endswith(wanted) for image in self._images)
        elif kind == "command":
            seen = any(wanted in command for command in self._commands)
        elif kind == "data":
            seen = any(wanted in data for data in self._data)
        else:
            whose = self._traffic(kind, element)
            if whose is False:
                return Standing(ANOTHER_PROCESS_S)
            seen = bool(whose)
        return Standing() if seen else self._held(refs, source, recorded)

    def _registry_seen(self, wanted: str) -> tuple[bool, bool, bool]:
        """Whether a log would record the path, and whether only a look or another process did."""
        under = wanted.rstrip("\\") + "\\"
        on_it = [
            (logged, other)
            for path, logged, other in self._registry
            if path.endswith(wanted) or under in path
        ]
        if any(logged and not other for logged, other in on_it):
            return True, False, False
        looked = any(not other for _logged, other in on_it)
        return False, looked, bool(on_it) and not looked

    def _traffic(self, kind: str, element: str) -> bool | None:
        """Whether a run recorded the traffic a rule over ``element`` matches.

        ``False`` where every record of it is of another process, ``None``
        without one.
        """
        network = self._network
        sides: list[bool | None] = []

        def _rows(name: str, of: Any) -> None:
            for row in getattr(network, name, None) or ():
                if row.source == "sandbox" and of(row):
                    sides.append(row.sample_process_tree)

        text = element.strip().lower()
        if kind == "domain":
            _rows("domains", lambda row: _under(row.fqdn, text))
            _rows("urls", lambda row: _under(_host(row.url), text))
        elif kind == "ip":
            _rows("ips", lambda row: row.address.strip().lower() == text)
            _rows("urls", lambda row: _host(row.url) == text)
        elif kind == "host":
            _rows("urls", lambda row: _host(row.url) == text)
            _rows("domains", lambda row: row.fqdn.strip(". ").lower() == text)
        elif kind == "url":
            _rows("urls", lambda row: row.url.strip().lower() == text)
        elif kind == "user_agent":
            _rows("urls", lambda row: str(row.user_agent or "").strip().lower() == text)
        if not sides:
            return None
        return any(side is not False for side in sides)


def _first_word(command: str) -> list[str]:
    """The program a command line starts, quoted or not."""
    found = re.match(r'\s*(?:"([^"]+)"|(\S+))', command or "")
    return [found.group(1) or found.group(2)] if found else []


def _host(url: str) -> str:
    try:
        return (urlsplit(str(url)).hostname or "").lower()
    except ValueError:
        return ""


def _under(name: str, wanted: str) -> bool:
    held = str(name or "").strip(". ").lower()
    return held == wanted.strip(".") or held.endswith("." + wanted.strip("."))


def not_seen_words(without_event: Collection[Basis], values: int, ran: bool) -> str:
    """What the report says of a draft's values no event of a run is recorded of, or ``""``."""
    if not without_event:
        return ""
    if not ran:
        return NO_RUN
    parts = []
    for basis, words in WITHOUT_EVENT.items():
        count = sum(1 for one in without_event if one == basis)
        if count:
            whole = "its one value" if values == 1 else f"{count} of its {values} values"
            parts.append(f"{whole} {words}")
    return "; ".join(parts)
