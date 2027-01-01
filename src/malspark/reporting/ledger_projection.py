"""The evidence ledger, projected back into the report's typed blocks.

``MalwareReport.static``, ``.dynamic``, ``.network`` and ``.persistence`` are
shapes several layers still read — the import-capability layer wants
``static.imports``, the DGA scorer wants ``network.domains``, the Sigma
generator wants persistence entries. Those layers used to be fed by extractors
that re-parsed the sample and the sandbox report inside the report builder,
which is exactly the arrangement that made a report say things no agent had
observed.

So the blocks stay and their source changes: they are filled from what the
tools returned, and from nothing else. An analyst's table is the analyst's: it
is printed in Appendix A as that analyst's list and never becomes a row of a
block the report prints as measured or observed, so nothing a model listed
changes what the platform counts or matches. The network block reads which
values the analysts listed, to say so beside each row. A tool that was never
called leaves its block empty, and every layer downstream of an empty block
degrades to silence rather than inventing a substitute.

Nothing here parses a file or a report. It reads ``LedgerEntry.structured`` and,
for the network block, ``AgentISR.artifacts``, and the one thing it computes
itself is the sample's own hashes — the routing minimum a report needs even
when no agent thought to ask for them.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from functools import partial
from itertools import islice
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from malspark.analysis.detonation_reads import later_detonation_name, own_detonation_read
from malspark.analysis.directed_text import KIND as DIRECTED_TEXT_KIND
from malspark.analysis.sandbox_sections import NETWORK_KINDS, SECTION_FIELDS
from malspark.analysis.technique_ids import (
    api_capability_hits,
    sigma_technique_ids,
    technique_ids_in,
)
from malspark.core.logger import logger
from malspark.core.tool_declarations import first, select
from malspark.reporting import tool_kinds
from malspark.reporting.code_constants import hash_standings
from malspark.reporting.dedupe import (
    REGISTRY_KINDS,
    distinct_signatures,
    hive_spellings,
    indicator_fingerprint,
    process_identity,
    signature_identity,
)
from malspark.reporting.models import (
    DirectedText,
    DynamicBehavior,
    ExportRow,
    FileHashes,
    FlowPartView,
    FlowProcess,
    FlowReading,
    ImportRow,
    MakerSource,
    NamedBeside,
    NetworkDomain,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    ObservedIn,
    PersistenceMechanism,
    PESection,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
    SandboxSignature,
    SignatureInfo,
    StaticAnalysis,
    StringIOC,
    TrafficMakers,
    UnplacedTraffic,
)
from malspark.reporting.recorded_events import arranges_a_task, may_arrange
from malspark.schemas.evidence import build_entry, format_entry_id, read_text
from malspark.schemas.sandbox_document import LINEAGE_KEY, joined_url, pid_of, signature_pids
from malspark.schemas.sandbox_report import (
    ACTED_ON_KEY,
    ACTED_ON_MORE_KEY,
    COMMAND_LINE_KEY,
    FLOW_PROCESS_KEY,
    LINEAGE_LAUNCHER,
    LINEAGE_LAUNCHER_UNSETTLED,
    LINEAGE_SAMPLE,
    MEMORY_DUMP,
    PROCESS_TASK_KEY,
    PROCESS_UNLISTED_KEY,
    SAMPLE_TREE_KEY,
    STAGED_KEY,
    STORED_TRAFFIC_PROCESS_FIELD,
    TRAFFIC_FLOWS_KEY,
    TRAFFIC_FLOWS_LEFT_OUT_KEY,
    TRAFFIC_FLOWS_UNSETTLED_KEY,
    TRAFFIC_PROCESS_KEY,
    dumped_from_memory,
    flow_row_read,
    process_sides,
    reading_of_run,
    request_user_agent,
    section_id,
    sides_by_lineage,
)
from malspark.tools.strings import URL_MAY_END_EARLIER

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence

    from malspark.providers.detonation import DetonationRecord
    from malspark.schemas.evidence import LedgerEntry
    from malspark.schemas.isr_models import AgentISR

# The identity kinds: what the file is and its hashes, and its signature. A
# hash the sample was actually hashed for beats one a format tool reported in
# passing.
_IDENTITY_KINDS = ("identity", "signing")

# The lists of a sandbox network view whose rows are flows: each names the
# address it reached and what the sandbox says of the process that made it.
FLOW_ROWS = ("tcp", "udp")


def _process_id_field(held: Mapping[str, Any], number: str) -> str:
    """The field ``held`` states its process's id ``number`` under, as the report writes it.

    The first of the fields the readers declare (``declared_process_id_fields``)
    that holds the id; the one a stored row named its process by where none does.
    """
    from malspark.schemas.sandbox_report import declared_process_id_fields

    if pid_of(held.get(STORED_TRAFFIC_PROCESS_FIELD)) == number:
        return STORED_TRAFFIC_PROCESS_FIELD
    for name in declared_process_id_fields():
        if pid_of(held.get(name)) == number:
            return name
    return STORED_TRAFFIC_PROCESS_FIELD


def _process_named(
    image: str, field: str, number: str, detonation: str = "", task: str = ""
) -> str:
    """One process as the network block names it: ``<image> (<field> N)``, or ``<field> N``.

    ``detonation`` is the one the id is of, given where the run read the
    network view of more than one: two detonations number their own processes.
    ``task`` is given where two tasks of one detonation hold the number.
    """
    said = f"{field} {number}" + (f" of task {task}" if task else "")
    said += f" in detonation {detonation}" if detonation else ""
    return f"{image} ({said})" if image else said


class Viewed(NamedTuple):
    """The detonation a network view is of, and the one a sentence says its ids are of."""

    detonation: str = ""
    # ``""`` where a sentence names none (:func:`_process_named`).
    said: str = ""


_ONE_VIEW = Viewed()


class NamedProcess(str):
    """A process in the words one row names it by, with what tells it from another.

    ``key`` is its detonation, task, field and number (:class:`_Processes`),
    the words alone where the row states no number. ``image`` is the row's
    name of it, ``said`` the detonation as the words name it and ``beside``
    what the words say after it.
    """

    key: tuple[str, ...]
    image: str
    said: str
    beside: str

    @classmethod
    def of(
        cls, row: Mapping[str, Any], number: str, viewed: Viewed, beside: str = ""
    ) -> NamedProcess:
        """The process ``row`` names by the id ``number``, by its image where that is none."""
        image = str(row.get(FLOW_PROCESS_KEY) or "").strip()
        field = _process_id_field(row, number) if number else ""
        words = _process_named(image, field, number, viewed.said) if number else image
        named = cls(words + beside)
        task = row.get(PROCESS_TASK_KEY)
        of_task = str(task).strip() if isinstance(task, str | int) else ""
        named.key = (viewed.detonation, of_task, field, number) if number else (str(named),)
        named.image, named.said, named.beside = image, viewed.said, beside
        return named


class _Held(NamedTuple):
    """What the rows of one process say of it (:class:`NamedProcess`), its images together."""

    images: tuple[str, ...] = ()
    said: str = ""
    beside: str = ""


class _Processes:
    """The processes the rows of one value name, each once, in the order first named.

    One number under one field, in one task of one detonation, is one process,
    however its rows spell its image and where a row gives none. It is named by
    each program its rows give (:func:`_programs_named`): one that starts another
    program in its place keeps its number.
    """

    __slots__ = ("_held",)

    def __init__(self) -> None:
        self._held: dict[tuple[str, ...], _Held] = {}

    def __len__(self) -> int:
        return len(self._held)

    def add(self, named: NamedProcess) -> None:
        images = (named.image,) if named.image else ()
        self._merge(named.key, _Held(images, named.said, named.beside))

    def take(self, other: _Processes, limit: int | None = None) -> None:
        """Add another list's processes, its first ``limit`` where one is given."""
        for key, held in islice(other._held.items(), limit):
            self._merge(key, held)

    def _merge(self, key: tuple[str, ...], more: _Held) -> None:
        held = self._held.get(key)
        if held is None:
            self._held[key] = more
            return
        images = held.images
        for image in more.images:
            images = _with_image(images, image)
        beside = max(held.beside, more.beside, key=len)
        self._held[key] = _Held(images, held.said or more.said, beside)

    def keys(self, limit: int | None = None) -> tuple[tuple[str, ...], ...]:
        """What tells each process from another, of the first ``limit`` where one is given."""
        return tuple(islice(self._held, limit))

    def words(self) -> dict[tuple[str, ...], str]:
        """Each process by its key as :func:`_process_named` writes it; two that read alike, one
        number in two tasks, are said with their task."""
        words = {key: _held_words(key, held) for key, held in self._held.items()}
        times = Counter(words.values())
        return {
            key: _held_words(key, self._held[key], task=True) if times[said] > 1 else said
            for key, said in words.items()
        }

    def names(self) -> list[str]:
        """The words of :meth:`words`."""
        return list(self.words().values())


def _held_words(key: tuple[str, ...], held: _Held, *, task: bool = False) -> str:
    """The words for one process of :class:`_Processes`, with its task where ``task``."""
    if len(key) == 1:
        return key[0]
    _detonation, of_task, field, number = key
    image = _programs_named(held.images)
    named = _process_named(image, field, number, held.said, of_task if task else "")
    return named + held.beside


def traffic_maker(row: Any, viewed: Viewed = _ONE_VIEW) -> bool | tuple[str, NamedProcess] | None:
    """What a sandbox's traffic record says of the process that made it.

    ``True`` for a process of the sample's tree; ``(kind, process)`` for a
    named process of another lineage (``TrafficMakers``: ``launcher``,
    ``outside``, ``unlisted``), the process as :func:`_process_named` writes it
    (``viewed`` gives its detonation); ``None`` where the record names no process
    or names one whose lineage it does not state. A flow's or an HTTP
    request's row states these on itself, a DNS request's under its
    ``extra``; the process by the one key every reader writes it under
    (``TRAFFIC_PROCESS_KEY``).
    """
    if not isinstance(row, dict):
        return None
    held = row
    extra = row.get("extra")
    if TRAFFIC_PROCESS_KEY not in row and SAMPLE_TREE_KEY not in row and isinstance(extra, dict):
        held = extra
    held = flow_row_read(held)
    if held.get(SAMPLE_TREE_KEY) is True:
        return True
    procid = pid_of(held.get(TRAFFIC_PROCESS_KEY))
    if not procid:
        return None
    if held.get(LINEAGE_KEY) == LINEAGE_LAUNCHER:
        return ("launcher", NamedProcess.of(held, procid, viewed))
    if held.get(SAMPLE_TREE_KEY) is False:
        return ("outside", NamedProcess.of(held, procid, viewed, _acted_on_words(held)))
    if held.get(PROCESS_UNLISTED_KEY) is True:
        return ("unlisted", NamedProcess.of(held, procid, viewed))
    return None


def processes_left_open(row: Any, viewed: Viewed = _ONE_VIEW) -> list[NamedProcess]:
    """The processes a traffic record names without saying whose they are.

    What :func:`traffic_maker` answers ``None`` for while the record names a process: read
    for the words beside the open state, never for the state.
    """
    flows = row.get(TRAFFIC_FLOWS_KEY) if isinstance(row, dict) else None
    named: list[NamedProcess] = []
    for facts in flows if isinstance(flows, list) else [row]:
        if not isinstance(facts, dict) or traffic_maker(facts) is not None:
            continue
        extra = facts.get("extra")
        held = facts if TRAFFIC_PROCESS_KEY in facts or not isinstance(extra, dict) else extra
        held = flow_row_read(held)
        if pid_of(held.get(TRAFFIC_PROCESS_KEY)):
            named.append(_flow_process_named(held, viewed))
    return named


def records_made_by(rows: Iterable[Any]) -> NetworkURL:
    """A request row whose process facts are those ``rows`` state, read as a URL's records are.

    The publish rule's reading of the records of one request's traffic
    (:class:`_MakerTally`): the sample's when any record is the tree's,
    another lineage's only when every record names a process. For a value the
    network block keys no row for (a request's path, a user agent), read off
    the records that hold it.
    """
    tally = _MakerTally()
    for row in rows:
        for answer in traffic_makers(row):
            tally.add(answer)
    held = NetworkURL(url="", source="sandbox")
    tally.state(held)
    return held


def request_address(row: Any) -> str:
    """The address a request record's host is, as its URL row's host is read; ``""`` for a name.

    The URL the block makes of the record (``_http_url``), else its host: a
    request to an address takes that address's row in the publish rule
    (``stix_renderer.url_address``).
    """
    from malspark.reporting.renderers.stix_renderer import url_address

    host = _first_str(row, "host", "hostname")
    url = _http_url(row, host)
    if url:
        return url_address(url)
    return url_address(f"http://{host}/") if host else ""


def traffic_makers(
    row: Any, viewed: Viewed = _ONE_VIEW
) -> list[bool | tuple[str, NamedProcess] | None]:
    """Each answer a traffic record gives (:func:`traffic_maker`).

    A request riding on a flow id several flows share answers once per flow
    it carries (``TRAFFIC_FLOWS_KEY``), so it is the sample's when any of them
    is and another lineage's only when all name one; where the launcher's
    reading met flows left out of it that it may have read otherwise
    (``TRAFFIC_FLOWS_UNSETTLED_KEY``), it also answers as naming no process.
    Any other record answers once.
    """
    flows = row.get(TRAFFIC_FLOWS_KEY) if isinstance(row, dict) else None
    if isinstance(flows, list):
        answers = [traffic_maker(facts, viewed) for facts in flows if isinstance(facts, dict)] or [
            None
        ]
        if row.get(TRAFFIC_FLOWS_UNSETTLED_KEY) is True:
            answers.append(None)
        return answers
    return [traffic_maker(row, viewed)]


def _names_a_process(row: Any) -> bool:
    """Whether a traffic record names the process that made it, under any key a reader writes."""
    if not isinstance(row, dict):
        return False
    extra, flows = row.get("extra"), row.get(TRAFFIC_FLOWS_KEY)
    places = [row, extra, *(flows if isinstance(flows, list) else [])]
    return any(
        bool(pid_of(place.get(TRAFFIC_PROCESS_KEY)))
        or bool(pid_of(place.get(STORED_TRAFFIC_PROCESS_FIELD)))
        or bool(str(place.get(FLOW_PROCESS_KEY) or "").strip())
        or isinstance(place.get(SAMPLE_TREE_KEY), bool)
        for place in places
        if isinstance(place, dict)
    )


class RowsByMaker(NamedTuple):
    """How many rows of a network view name a process, and whose each is (:func:`rows_by_maker`)."""

    rows: int
    tree: int
    outside: int
    unlisted: int

    @property
    def named(self) -> int:
        return self.tree + self.outside + self.unlisted


def rows_by_maker(entry: LedgerEntry) -> RowsByMaker | None:
    """The rows of one network view by the process they name, by the lineage they state.

    Each row answers as the publish rule reads it (:func:`traffic_makers`): the
    sample's tree where any flow it carries is, a process the report does not
    list where one of them is, another lineage's otherwise. ``None`` where that
    cannot be told: the answer is a part of the view (a page, a shortened or
    truncated answer, rows the reader did not read), or a row names a process
    and not whose it is.
    """
    from malspark.schemas.sandbox_document import NETWORK_KINDS

    data = entry.structured
    if (
        not isinstance(data, dict)
        or getattr(entry, "truncated", False)
        or data.get("read_in_part")
        or _view_paged(entry, data)
    ):
        return None
    rows = tree = outside = unlisted = 0
    for kind in NETWORK_KINDS:
        held = data.get(kind)
        for row in held if isinstance(held, list) else ():
            rows += 1
            if not _names_a_process(row):
                continue
            answers = traffic_makers(row)
            if True in answers:
                tree += 1
            elif _flows_left_out(row) or None in answers:
                return None
            elif any(isinstance(answer, tuple) and answer[0] == "unlisted" for answer in answers):
                unlisted += 1
            else:
                outside += 1
    return RowsByMaker(rows, tree, outside, unlisted)


# What stands after the name of a process the sandbox records the sample's tree acting on.
ACTED_ON_BY_THE_SAMPLE = ", which the sandbox records a process of the sample's tree acting on: "


def _acted_on_words(row: Mapping[str, Any]) -> str:
    """The sandbox's record of the sample's processes acting on the one a row names, as the words
    after its name (``ACTED_ON_KEY``); ``""`` where the row states none."""
    said: list[str] = []
    acting = row.get(ACTED_ON_KEY)
    # The acting processes are of the row's own report, so their ids stand under its field.
    field = _process_id_field(row, pid_of(row.get(TRAFFIC_PROCESS_KEY)))
    for one in acting if isinstance(acting, list) else []:
        procid = pid_of(one.get(TRAFFIC_PROCESS_KEY)) if isinstance(one, dict) else ""
        if not procid:
            continue
        image = str(one.get("process") or "").strip()
        signature = str(one.get("signature") or "").strip()
        said.append(
            _process_named(image, field, procid)
            + (f' under its signature "{signature}"' if signature else "")
        )
    if not said:
        return ""
    more = " and further processes of the tree" if row.get(ACTED_ON_MORE_KEY) else ""
    return ACTED_ON_BY_THE_SAMPLE + " and ".join(said) + more


def _flow_process_named(row: Mapping[str, Any], viewed: Viewed) -> NamedProcess:
    """A flow's process as an address's reason names it: :func:`_process_named`, or its image alone.

    The id is read under the one key every reader writes it under
    (``TRAFFIC_PROCESS_KEY``), else under the field a row stored before that
    key named it by (``STORED_TRAFFIC_PROCESS_FIELD``); an id that is not
    stated is never printed.
    """
    procid = pid_of(row.get(TRAFFIC_PROCESS_KEY)) or pid_of(row.get(STORED_TRAFFIC_PROCESS_FIELD))
    return NamedProcess.of(row, procid, viewed, _acted_on_words(row))


def _flows_left_out(row: Any) -> bool:
    """Whether a request carries part of its flow id's flows (``TRAFFIC_FLOWS_LEFT_OUT_KEY``)."""
    return isinstance(row, dict) and bool(row.get(TRAFFIC_FLOWS_LEFT_OUT_KEY))


def _states_a_process(row: Any) -> bool:
    """Whether a DNS request's record itself names the process that made it."""
    if not isinstance(row, dict):
        return False
    extra = row.get("extra")
    held: dict[str, Any] = extra if isinstance(extra, dict) else {}
    return any(
        key in place for place in (row, held) for key in (TRAFFIC_PROCESS_KEY, SAMPLE_TREE_KEY)
    )


# How many processes of each kind a name takes from the flows to one address
# it resolved to (the address's own row names every one): a hostile report's
# many names resolving to one address many processes reached cost names plus
# flows, never their product.
_ADDRESS_MAKERS_NAMED = 16


class _MakerTally:
    """What the records of one value's traffic say of the processes that made it.

    Each process its records name is held once (:class:`_Processes`); a value's
    attribution is read off the whole (:meth:`state`). A record a part of a
    view holds that names a process of another lineage is added as an
    unplaced process (:meth:`add_unplaced`): the part cannot show that no
    other record is the sample's.
    """

    __slots__ = ("beside", "named", "more", "sample", "unplaced", "unstated", "views")

    def __init__(self) -> None:
        self.sample = False
        # A record that names no process, or one whose lineage it does not state.
        self.unstated = False
        self.named: dict[str, _Processes] = {}
        # The processes records of parts of a view name, and those parts' detonations.
        self.unplaced = _Processes()
        self.views: list[str] = []
        # Processes of the addresses' flows left unnamed here (``_ADDRESS_MAKERS_NAMED``).
        self.more = False
        # Processes named by records that leave the state open (:func:`processes_left_open`).
        self.beside = _Processes()

    def add(self, answer: bool | tuple[str, NamedProcess] | None) -> None:
        if answer is True:
            self.sample = True
        elif isinstance(answer, tuple):
            self.named.setdefault(answer[0], _Processes()).add(answer[1])
        else:
            self.unstated = True

    def add_unplaced(self, named: NamedProcess, view: str) -> None:
        """A part of a view's record naming ``named``, a process of another lineage, in ``view``."""
        self.unplaced.add(named)
        if view not in self.views:
            self.views.append(view)

    def take(self, other: _MakerTally, limit: int | None = None, *, in_part: bool = False) -> None:
        """Add another tally's facts, and its names, up to ``limit`` per kind where one is given.

        ``in_part``: the other tally is read as a page's, which can only show
        that a record is the sample's; its records of another lineage, placed
        or not, count as naming no process.
        """
        self.sample |= other.sample
        self.beside.take(other.beside, limit)
        self.more |= limit is not None and len(other.beside) > limit
        if in_part:
            self.unstated |= other.unstated or bool(other.named) or bool(other.unplaced)
            held = [*other.named.values(), other.unplaced]
            left = limit
            for processes in held:
                self.beside.take(processes, left)
                left = None if left is None else max(0, left - len(processes))
            self.more |= limit is not None and sum(map(len, held)) > limit
            return
        self.unstated |= other.unstated
        for kind, processes in other.named.items():
            self.named.setdefault(kind, _Processes()).take(processes, limit)
            self.more |= limit is not None and len(processes) > limit
        self.unplaced.take(other.unplaced, limit)
        self.more |= limit is not None and len(other.unplaced) > limit
        for view in other.views:
            if view not in self.views:
                self.views.append(view)
        self.more |= other.more

    def named_by_kind(self) -> dict[str, list[str]]:
        """The processes of each kind (``TrafficMakers``)."""
        return {kind: processes.names() for kind, processes in self.named.items()}

    def state(self, row: NetworkDomain | NetworkURL) -> None:
        """The value's attribution: the sample's when any record came from its tree.

        A record that names no process leaves the value as it is decided
        without one, and so does a value with no record at all. Where every
        record names a process and none is the sample's: unplaced
        (``UnplacedTraffic``) where some of them stand only in parts of a
        view, so the value is unattributed; another lineage's otherwise.
        """
        if self.sample:
            row.sample_process_tree = True
            return
        if self.unstated:
            return
        if self.unplaced:
            placed = TrafficMakers.model_validate(self.named_by_kind()) if self.named else None
            row.unplaced = UnplacedTraffic(
                processes=self.unplaced.names(),
                views=list(self.views),
                placed=placed,
                more=self.more,
            )
            return
        if not self.named:
            return
        row.sample_process_tree = False
        row.made_by = TrafficMakers.model_validate({**self.named_by_kind(), "more": self.more})

    def left_beside(self) -> NamedBeside | None:
        """The processes the records name where :meth:`state` leaves the value open."""
        if self.sample or not self.unstated:
            return None
        held = _Processes()
        for processes in (*self.named.values(), self.unplaced, self.beside):
            held.take(processes)
        return NamedBeside(processes=held.names(), more=self.more) if held else None


def _maker_sources(
    whole: _MakerTally, own: list[_MakerTally | None], flows: list[tuple[str, _MakerTally]]
) -> list[MakerSource]:
    """Each kind of record a name's tally counted, with the processes it names (``MakerSource``).

    ``whole`` is the name's tally, whose words for a process every source
    takes, so one sentence writes one process one way; ``own`` is the name's
    requests' tally and its lookups' tally, in that order; ``flows`` each
    address it resolved to with its flows' tally, in the name's order. Read
    only where the name's attribution is another lineage's, so every counted
    record names a process. Addresses whose flows name the same processes, not
    the same words, are one source; each address gives a name at most
    ``_ADDRESS_MAKERS_NAMED`` processes of a kind, as the whole tally takes
    them.
    """
    words = {kind: processes.words() for kind, processes in whole.named.items()}

    def _source(source: str, makers: Mapping[str, tuple[Any, ...]], more: bool) -> MakerSource:
        named = {kind: [words[kind][key] for key in keys] for kind, keys in makers.items()}
        return MakerSource.model_validate({"source": source, **named, "more": more})

    out: list[MakerSource] = []
    for source, held in zip(("requests", "lookups"), own, strict=True):
        if held is not None and held.named:
            makers = {kind: processes.keys() for kind, processes in held.named.items()}
            out.append(_source(source, makers, held.more))
    by_makers: dict[tuple[Any, ...], MakerSource] = {}
    for address, held in flows:
        if not held.named:
            continue
        makers = {kind: held.named[kind].keys(_ADDRESS_MAKERS_NAMED) for kind in held.named}
        more = held.more or any(len(names) > _ADDRESS_MAKERS_NAMED for names in held.named.values())
        shape = (frozenset((kind, frozenset(keys)) for kind, keys in makers.items()), more)
        known = by_makers.get(shape)
        if known is None:
            known = _source("flows", makers, more)
            by_makers[shape] = known
            out.append(known)
        if address not in known.addresses:
            known.addresses.append(address)
    return out


_STRING_KINDS = {
    "url",
    "ip",
    "registry",
    "path",
    "mutex",
    "domain",
    "email",
    "command",
    "secret",
    "crypto_wallet",
    "other",
}


def _payloads(
    ledger: list[LedgerEntry],
    *kinds: str,
    reader: str | None = None,
    detonations: bool = False,
) -> list[tuple[LedgerEntry, dict[str, Any]]]:
    """Every successful call of a tool of ``kinds`` whose answer was a JSON object.

    A tool's kind is its declaration's, by the source the entry recorded, from
    any server that declares it (``reporting.tool_kinds``); ``reader`` narrows
    to the tools whose answer is that named shape. An entry with no recorded
    source is read as the built-in tool of its name. A read of a further
    detonation (:func:`later_detonation`) is left out, unless
    ``detonations``: a block that marks each row with the detonation it was
    observed in (:func:`observed_mark`) reads it.
    """
    out: list[tuple[LedgerEntry, dict[str, Any]]] = []
    for entry in ledger or []:
        if not entry.ok:
            continue
        facts = tool_kinds.facts_of(entry)
        if facts is None or facts.kind not in kinds:
            continue
        if reader is not None and facts.reader != reader:
            continue
        data = entry.structured
        if isinstance(data, dict) and not data.get("error"):
            if later_detonation(entry) and not detonations:
                # A further detonation's read is not the job's own detonation:
                # its observations are drawn apart, under the launch they were
                # made with (``ledger_report._OneDetonation``), and reach a
                # block only marked with it.
                continue
            out.append((entry, data))
    return out


def later_detonation(entry: Any) -> bool:
    """Whether a ledger entry is the platform's read of a further detonation.

    :func:`later_detonation_name`'s answer is a detonation's name.
    """
    return bool(later_detonation_name(entry))


# The job's own detonation, as a row observed in it is marked.
FIRST_DETONATION = "d1"


def observed_mark(entry: Any) -> ObservedIn:
    """The detonation a sandbox read is of, with its launch: the job's own unless a later one."""
    name = later_detonation_name(entry)
    if name:
        data = entry.structured
        return ObservedIn(detonation=name, launched_with=str(data.get("launched_with") or ""))
    return ObservedIn(detonation=FIRST_DETONATION)


def _ordinal(mark: ObservedIn) -> int:
    digits = mark.detonation[1:]
    return int(digits) if digits.isdigit() else 0


def stated_marks(marks: Iterable[ObservedIn]) -> list[ObservedIn]:
    """``marks`` once each, in detonation order, where a later detonation is among them, or ``[]``.

    A row only the job's own detonation observed states no mark, so a run
    with one detonation projects as it always did.
    """
    held: dict[str, ObservedIn] = {}
    for mark in marks:
        held.setdefault(mark.detonation, mark)
    if not any(name != FIRST_DETONATION for name in held):
        return []
    return sorted(held.values(), key=_ordinal)


def marks_of(row: Any) -> list[ObservedIn]:
    """The detonations a row states it was observed in; the job's own where it states none."""
    stated = getattr(row, "observed_in", None)
    if stated is None and isinstance(row, Mapping):
        stated = row.get("observed_in")
    out: list[ObservedIn] = []
    for mark in stated or ():
        if isinstance(mark, ObservedIn):
            out.append(mark)
        elif isinstance(mark, Mapping) and mark.get("detonation"):
            out.append(ObservedIn.model_validate(dict(mark)))
    return out or [ObservedIn(detonation=FIRST_DETONATION)]


def _distinct_marked(signatures: list[SandboxSignature]) -> list[SandboxSignature]:
    """``signatures`` once each (``distinct_signatures``), each naming every detonation of it."""
    kept = distinct_signatures(signatures)
    if not any(signature.observed_in for signature in signatures):
        return kept
    marks: dict[tuple[Any, ...], list[ObservedIn]] = {}
    given: dict[tuple[Any, ...], dict[str, list[str]]] = {}
    for signature in signatures:
        identity = signature_identity(signature)
        observed = marks_of(signature)
        marks.setdefault(identity, []).extend(observed)
        for mark in observed:
            given.setdefault(identity, {}).setdefault(mark.detonation, signature.evidence_ids)
    for signature in kept:
        identity = signature_identity(signature)
        signature.observed_in = stated_marks(marks[identity])
        signature.evidence_ids = list(
            dict.fromkeys(one for ids in given[identity].values() for one in ids)
        )
    return kept


def _rows_of(artifact: Any) -> list[list[str]]:
    rows = getattr(artifact, "rows", None) or []
    return [[str(cell) for cell in row] for row in rows if isinstance(row, list | tuple)]


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------


# The digests an identity tool names a file by, those of its likeness included.
_DIGEST_NAMES = frozenset({"md5", "sha1", "sha256", "sha512", "imphash", "ssdeep", "tlsh"})


def sample_digests(ledger: list[LedgerEntry], sha256: Any = "") -> frozenset[str]:
    """Every digest of the sample the identity tools' answers hold, lower case.

    ``sha256`` is the routed one: an answer that states another is of another
    file (one unpacked from the sample), whose digests are not the sample's.
    """
    routed = str(sha256 or "").strip().lower()
    found: set[str] = set()
    for _entry, data in _payloads(ledger, *_IDENTITY_KINDS):
        nested = data.get("hashes")
        held = {
            str(key).lower(): value.strip().lower()
            for facts in (nested if isinstance(nested, dict) else {}, data)
            for key, value in facts.items()
            if str(key).lower() in _DIGEST_NAMES and isinstance(value, str) and value.strip()
        }
        if not routed or held.get("sha256", routed) == routed:
            found.update(held.values())
    return frozenset(found)


def identity_from_ledger(
    ledger: list[LedgerEntry],
    *,
    sample_path: str | None,
    file_name: str | None,
    file_hash: str | None,
    file_type: str,
    platform: str,
) -> SampleIdentity:
    """The sample's identity, from the identity tools where they ran.

    Where they did not, the routing minimum stands in: the format and platform
    the pipeline routed on, the hashes computed here, and the file's own name
    and size. A report with no identity block is not an option — every consumer
    keys on the sha256 — so this is the one place the builder still reads the
    file itself.
    """
    facts: dict[str, Any] = {}
    read_from: dict[str, str] = {}
    for entry, data in _payloads(ledger, *_IDENTITY_KINDS):
        for key, value in data.items():
            if value not in (None, "", [], {}) and key not in facts:
                facts[key] = value
                read_from[key] = str(entry.id)

    computed = _hashes_of(sample_path)
    hashes = FileHashes(
        sha256=str(facts.get("sha256") or computed.get("sha256") or file_hash or ""),
        md5=str(facts.get("md5") or computed.get("md5") or ""),
        sha1=str(facts.get("sha1") or computed.get("sha1") or ""),
        imphash=_opt(facts.get("imphash")),
        ssdeep=_opt(facts.get("ssdeep")),
        tlsh=_opt(facts.get("tlsh")),
    )

    size = int(facts.get("size") or computed.get("size") or 0)
    header, header_from = _header_facts(ledger)
    named = {name: read_from[name] for name in _IDENTITY_FACTS if name in read_from}
    return SampleIdentity(
        hashes=hashes,
        file_name=file_name or (Path(sample_path).name if sample_path else None),
        file_size_bytes=size,
        file_type=str(facts.get("file_type") or file_type or "unknown"),
        platform=str(facts.get("platform") or platform or "unknown"),  # type: ignore[arg-type]
        mime_type=_opt(facts.get("mime")),
        magic_bytes=str(facts.get("magic_hex") or computed.get("magic_hex") or ""),
        signing=_signing_from_ledger(ledger),
        facts_from={**named, **header_from},
        **header,
    )


# The facts an identity tool's answer gives the report, under the answer's own names.
_IDENTITY_FACTS = (
    *("sha256", "md5", "sha1", "imphash", "ssdeep", "tlsh"),
    *("size", "file_type", "mime", "magic_hex"),
)


def identity_digests(ledger: list[LedgerEntry]) -> list[tuple[str, frozenset[str]]]:
    """``(entry id, digests)`` of each identity tool's answer, the digests in lower case."""
    return [
        (
            str(entry.id),
            frozenset(
                str(data[name]).strip().lower()
                for name in FileHashes.model_fields
                if data.get(name)
            ),
        )
        for entry, data in _payloads(ledger, *_IDENTITY_KINDS)
    ]


# The PE ``Machine`` values a reader recognises, by the name they go by.
PE_MACHINES: dict[int, str] = {
    0x14C: "x86",
    0x8664: "x86-64",
    0x1C0: "ARM",
    0x1C4: "ARM Thumb-2",
    0xAA64: "ARM64",
    0x200: "IA-64",
}


def pe_architecture(machine: int) -> str:
    """The architecture a PE ``Machine`` value names, or the value itself."""
    return PE_MACHINES.get(machine, f"machine 0x{machine:x}")


def _header_facts(ledger: list[LedgerEntry]) -> tuple[dict[str, Any], dict[str, str]]:
    """What the format tool read out of the header, as ``SampleIdentity`` fields, and the
    entry each was read from.

    Only what the tool stated: an architecture the machine field names (and
    the raw value when this table does not know it), whether the image is a
    library, the export directory's own name, the version resource's internal
    name, and the header's timestamp. Nothing is inferred from the file name.
    """
    out: dict[str, Any] = {}
    read_from: dict[str, str] = {}
    for entry, data in _payloads(ledger, "format_info", reader="pe_header"):
        machine = data.get("machine")
        if isinstance(machine, int) and machine and not isinstance(machine, bool):
            out.setdefault("architecture", pe_architecture(machine))
        if isinstance(data.get("is_dll"), bool):
            out.setdefault("is_dll", data["is_dll"])
        if data.get("export_name"):
            out.setdefault("export_name", str(data["export_name"]))
        version = data.get("version_info")
        if isinstance(version, dict):
            name = _opt(version.get("InternalName")) or _opt(version.get("OriginalFilename"))
            if name:
                out.setdefault("internal_name", name)
        stamp = data.get("timestamp")
        if isinstance(stamp, int) and stamp > 0 and not isinstance(stamp, bool):
            out.setdefault("compile_timestamp", datetime.fromtimestamp(stamp, tz=UTC))
        for name in out:
            read_from.setdefault(name, str(entry.id))
    for entry, data in _payloads(ledger, "format_info"):
        bits, endian = data.get("bitness"), data.get("endianness")
        if bits and endian and "architecture" not in out:
            out["architecture"] = f"{bits}-bit, {endian}-endian"
            read_from["architecture"] = str(entry.id)
    return out, read_from


# The room a signing check's reason takes: one line of a table cell.
_REASON_CHARS = 200


def _signing_from_ledger(ledger: list[LedgerEntry]) -> SignatureInfo:
    """The signature facts as the pack's ``signing_info`` entry states them.

    Signed means any of the three signature kinds the tool looks for is
    present; the subject and issuer are Authenticode's, or an APK's signer
    when that is the one present. ``signature_valid`` is set only when the
    tool reports a chain verdict (``authenticode.valid``); the extractor
    does not verify chains today, so it stays ``None`` rather than reading
    "present" as "valid". The entry id travels with the facts. An answer in
    which no signature block was read (a format without a signing scheme, a
    header that could not be walked) says neither "signed" nor "unsigned" and
    is passed over; the reason it gives is kept where no other entry answers.
    """
    unread = ""
    for entry, data in _payloads(ledger, "signing"):
        auth = _dict_of(data.get("authenticode"))
        apk = _dict_of(data.get("apk"))
        macho = _dict_of(data.get("macho"))
        if all(block.get("present") is None for block in (auth, apk, macho)):
            reasons = (str(block.get("reason") or "") for block in (auth, apk, macho))
            said = " ".join(next((reason for reason in reasons if reason), "").split())
            unread = unread or said[:_REASON_CHARS]
            continue
        valid = auth.get("valid")
        return SignatureInfo(
            is_signed=bool(auth.get("present") or apk.get("present") or macho.get("present")),
            signer_subject=_opt(auth.get("subject")) or _opt(apk.get("subject")),
            signer_issuer=_opt(auth.get("issuer")) or _opt(apk.get("issuer")),
            signer_thumbprint=_opt(auth.get("thumbprint")) or _opt(apk.get("thumbprint")),
            signer_not_before=_opt(auth.get("not_before")),
            signer_not_after=_opt(auth.get("not_after")),
            signature_valid=valid if isinstance(valid, bool) else None,
            evidence_id=entry.id,
        )
    return SignatureInfo(not_checked=unread or None)


def _dict_of(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _hashes_of(sample_path: str | None) -> dict[str, Any]:
    """The three cryptographic hashes, the size and the magic bytes of a file.

    Never raises: a sample the report cannot open is a report with fewer facts,
    not a failed build.
    """
    if not sample_path:
        return {}
    try:
        blob = Path(sample_path).read_bytes()
    except OSError as exc:
        logger.warning("ledger projection: could not read %s (%s).", sample_path, exc)
        return {}
    return {
        # Sample fingerprints — VirusTotal, MalwareBazaar and MISP all index by
        # them — never signatures.
        "md5": hashlib.md5(  # nosemgrep: insecure-hash-algorithm-md5
            blob, usedforsecurity=False
        ).hexdigest(),
        # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        "sha1": hashlib.sha1(blob, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size": len(blob),
        "magic_hex": blob[:16].hex(),
    }


# The flag a format answer states a damaged import directory by. No
# declaration names such a signal, so the answer's own word is read.
IMPORT_TABLE_DAMAGED_KEY = "import_table_damaged"
# The key a format answer names under what it could not read of the imports.
IMPORTS_UNREAD_KEY = "imports_unread"


def _import_read_partial(entry: LedgerEntry, data: dict[str, Any]) -> str:
    """Why one answer's import tables may hold part of the binary's imports; ``""`` when whole.

    A shortened answer (``LedgerEntry.truncated``: the guardrail cut it or
    dropped rows of its lists); an answer the shared completeness reading
    reads as holding part of its rows (``answer_completeness.read_answer``:
    a ``truncated`` flag, a next page, a count above the rows); one that
    reads the import directory as damaged; and a read that does not cover the
    late-bound imports: its answer carries no ``delay_imports`` list and its
    tool does not declare ``reads_delay_imports``.
    """
    from malspark.schemas.answer_completeness import read_answer

    if getattr(entry, "truncated", False):
        return f"{entry.id}: the answer was shortened"
    args = entry.args if isinstance(entry.args, dict) else None
    if read_answer(data, args=args).capped:
        return f"{entry.id}: the answer says it holds part of its rows"
    if data.get(IMPORT_TABLE_DAMAGED_KEY):
        return f"{entry.id}: the import directory reads as damaged"
    facts = tool_kinds.facts_of(entry)
    if "delay_imports" not in data and not (facts is not None and facts.reads_delay_imports):
        return f"{entry.id}: this tool does not read the delay-load table"
    return ""


def whole_import_reads(ledger: list[LedgerEntry]) -> list[tuple[str, list[tuple[str, str]]]]:
    """Each format reading that read the sample's import tables whole: its entry, and each
    row's module and function. One that names what it could not read of them is none."""
    from malspark.analysis.evidence_roots import files_read

    file_of = files_read(ledger)
    return [
        (
            entry.id,
            [
                (str(row.get("dll") or ""), str(row.get("function") or ""))
                for key in ("imports", "delay_imports")
                for row in data.get(key) or []
                if isinstance(row, dict)
            ],
        )
        for entry, data in _payloads(ledger, "format_info")
        if "imports" in data
        and not data.get(IMPORTS_UNREAD_KEY)
        and file_of(entry) == ""
        and not _import_read_partial(entry, data)
    ]


def _opt(value: Any) -> str | None:
    text = str(value or "").strip()
    return text or None


# ---------------------------------------------------------------------------
# Static
# ---------------------------------------------------------------------------


def static_from_ledger(ledger: list[LedgerEntry]) -> StaticAnalysis | None:
    """``StaticAnalysis`` from the format, string, capa and knowledge tools.

    ``None`` when nothing static was gathered, which is the honest answer for a
    run whose analyst never opened the binary — and the signal the layers
    reading this block use to stay quiet.
    """
    static = StaticAnalysis()
    seen = False
    # One note per answer that read the sample's import tables: ``""`` for a
    # whole read.
    import_reads: list[str] = []
    # Which file each call read (``evidence_roots.files_read``): ``""`` for
    # the sample. The import tables are the sample's: a carved payload's or an
    # unpacked child's read is that file's, and joins neither the sample's
    # list nor its completeness.
    from malspark.analysis.evidence_roots import files_read

    file_of = files_read(ledger)
    # The first entry that gives each row of a table, by the table and the row's key.
    given: dict[str, dict[Any, str]] = {}

    def _gives(table: str, key: Any, entry: LedgerEntry) -> None:
        given.setdefault(table, {}).setdefault(key, str(entry.id))

    for format_entry, data in _payloads(ledger, "format_info"):
        seen = True
        for row in data.get("sections") or []:
            if not isinstance(row, dict):
                continue
            static.sections.append(
                PESection(
                    name=str(row.get("name") or ""),
                    virtual_address=_hex(row.get("virtual_address")),
                    virtual_size=_int(row.get("virtual_size")),
                    raw_size=_int(row.get("raw_size")),
                    raw_offset=_int(row.get("raw_offset")),
                    entropy=float(row.get("entropy") or 0.0),
                    characteristics=str(row.get("characteristics") or ""),
                )
            )
            _gives("sections", _section_key(static.sections[-1]), format_entry)
        of_sample = file_of(format_entry) == ""
        for key, table in (("imports", static.imports), ("delay_imports", static.delay_imports)):
            for row in (data.get(key) or []) if of_sample else []:
                if not isinstance(row, dict):
                    continue
                table.append(
                    ImportRow(
                        dll=str(row.get("dll") or ""), function=str(row.get("function") or "")
                    )
                )
                _gives(key, _import_key(table[-1]), format_entry)
        if of_sample and ("imports" in data or "delay_imports" in data):
            import_reads.append(_import_read_partial(format_entry, data))
        for name in data.get("exports") or []:
            static.exports.append(str(name))
            _gives("exports", str(name), format_entry)
        for row in data.get("export_rows") or []:
            if isinstance(row, dict):
                ordinal = row.get("ordinal")
                static.export_rows.append(
                    ExportRow(
                        name=str(row.get("name") or ""),
                        ordinal=ordinal if isinstance(ordinal, int) else None,
                        rva=_opt(row.get("rva")),
                    )
                )
        # An APK's declared permissions: what its author asked the platform
        # for, in a list of their own (they used to be written as exports).
        # A permission list androguard could not read is a ``no: <reason>``
        # string, which lists no permission.
        permissions = data.get("permissions")
        if isinstance(permissions, list):
            for name in permissions:
                static.permissions.append(str(name))
                _gives("permissions", str(name), format_entry)
        if data.get("pdb_path"):
            static.pdb_path = str(data["pdb_path"])
            given["pdb_path"] = {"": str(format_entry.id)}
        if isinstance(data.get("packer_signatures"), list):
            static.packer_checked = True
        rows = [row for row in data.get("packer_signatures") or [] if row]
        packers = [
            str(row.get("name") or row) if isinstance(row, dict) else str(row) for row in rows
        ]
        if packers and not static.packer_hint:
            static.packer_hint = packers[0]
            _gives("packer", "", format_entry)
            # What ``pe_info`` states: the packer's name and the sections that
            # carry it. No confidence — the tool states none, and the flat 0.50
            # this used to write printed under "Measured" as if it had.
            static.packer_matches = [
                {
                    "name": name,
                    "kind": "packer",
                    "method": "section_name",
                    "evidence": [str(s) for s in (row.get("sections") or [])]
                    if isinstance(row, dict)
                    else [],
                }
                for name, row in zip(packers, rows, strict=True)
            ]

    for sweep, data in _payloads(ledger, "file_iocs", "text_iocs"):
        seen = True
        for row in data.get("iocs") or []:
            if not isinstance(row, dict):
                continue
            static.interesting_strings.append(
                StringIOC(
                    value=str(row.get("value") or ""),
                    kind=_string_kind(row.get("kind")),  # type: ignore[arg-type]
                    notes=_opt(row.get("notes")),
                    entry=str(sweep.id) or None,
                )
            )

    # A capability-rule tool (capa, or any tool declaring ``capability_rules``)
    # reaches the report as a tool call like everything else
    # (``providers.static.capa_yara.ledger_entries``); this is what keeps its
    # technique hits in front of the layers that read ``static``, rather than
    # folding the bundle into the builder by hand. Its rows, rule, namespace
    # and technique ids sit where its declaration says, and each hit carries
    # the corroboration name the tool declares (``ToolFacts.source``).
    for entry, data in _payloads(ledger, *_TECHNIQUE_HIT_KINDS):
        facts = tool_kinds.facts_of(entry)
        if facts is None:
            continue
        hit_source = tool_kinds.hit_source(entry, facts)
        for row in select(data, facts.rows):
            if not isinstance(row, dict):
                continue
            seen = True
            namespace = _row_text(row, facts.values.get("namespace", ""))
            rule = _row_text(row, facts.values.get("rule", ""))
            for tid in tool_kinds.row_technique_ids(row, facts):
                hit: dict[str, Any] = {
                    "technique_id": tid,
                    "name": rule,
                    # No confidence: a rule matched, which is a
                    # presence and not a probability.
                    "matched_apis": [namespace] if namespace else [],
                    "source": hit_source,
                }
                static.api_technique_hits.append(_with_kind(hit, entry, facts))

    # An analyst's table of imports or IOCs is not read here. The import table
    # and the string table are what the tools returned, printed as measured,
    # and the import count, the capability profile and the rule matches are
    # read from them: one live run's analyst listed names it had resolved from
    # hashes under ``KERNEL32.dll``, and the report counted them as imports.
    # The analyst's table stays in Appendix A as its own list.

    # The capability profile is what the knowledge table said about the names
    # it was asked about (``tools.knowledge.api_capability``): a category per
    # API and the technique rules that list it. Counted here and cited by the
    # entry's id. Which rules fired is ``api_capability_hits``' answer, the
    # same one corroboration reads. Read after the import table is, because a
    # name is counted as an import only when the import table holds it: a name
    # the run resolved at runtime from a stored value is counted apart
    # (``_names_resolved_at_runtime``) and every rule row says which it matched.
    resolved_keys = {_canonical(name) for name in _names_resolved_at_runtime(ledger, static)}
    imported_keys = {_canonical(row.function) for row in static.imports if row.function}
    not_held_keys = _names_read_not_held(ledger, static)
    not_listed = _not_in_the_import_table(ledger, static)
    for entry, data in _payloads(ledger, "api_catalogue"):
        rows = [row for row in data.get("capabilities") or [] if isinstance(row, dict)]
        # The names the caller said it resolved, and the ones the ledger's own
        # resolutions name; an import-table name is an import either way.
        said = {_canonical(n) for n in (data.get("resolved_at_runtime_from_hashes") or [])}
        runtime = (said | resolved_keys) - imported_keys
        # A name read only under values their answers do not hold, which the
        # import table lacks and the caller asked about as a plain name, is no
        # import and was not resolved: counted in no profile, and a rule
        # is read on the names it matched without it (``_without_names``).
        neither = not_held_keys - said
        # Any other name a table read whole does not list is counted apart, and
        # a rule that matched it says so.
        asked = [str(row.get("api") or "") for row in rows]
        unlisted = {_canonical(name) for name in asked if not_listed(name)} - runtime - neither
        imported_rows = False
        resolved_rows = False
        unlisted_rows = False
        for row in rows:
            name = str(row.get("api") or "")
            if _canonical(name) in neither:
                continue
            if _canonical(name) in runtime:
                profile = "api_capabilities_resolved"
                resolved_rows = True
            elif _canonical(name) in unlisted:
                profile = "api_capabilities_unlisted"
                unlisted_rows = True
            else:
                profile = "api_capabilities"
                imported_rows = True
            category = str(row.get("category") or "").strip()
            if category:
                row_counts: dict[str, int] = getattr(static, profile)
                row_counts[category] = row_counts.get(category, 0) + 1
                named = static.api_capability_names.setdefault(profile, {})
                named.setdefault(category, []).append(name)
        for category, rate in (data.get("behaviour_rates") or {}).items():
            share = (rate or {}).get("seen_on_benign_percent") if isinstance(rate, dict) else None
            if isinstance(share, int | float) and not isinstance(share, bool):
                static.api_capability_rates[str(category)] = float(share)
        corpus = (data.get("corpora") or {}).get("benign")
        if isinstance(corpus, str) and corpus and not static.api_capability_corpus:
            static.api_capability_corpus = corpus
        for hit in api_capability_hits(_without_names(data, neither)):
            matched = [str(a) for a in hit.get("matched_apis") or []]
            matched_at_runtime = [a for a in matched if _canonical(a) in runtime]
            row_hit = {**hit, "source": tool_kinds.declared_name(entry), "evidence_id": entry.id}
            if matched_at_runtime:
                row_hit["resolved_apis"] = matched_at_runtime
            else:
                row_hit.pop("resolved_apis", None)
            if matched_unlisted := [a for a in matched if _canonical(a) in unlisted]:
                row_hit["unlisted_apis"] = matched_unlisted
            static.api_technique_hits.append(_with_kind(row_hit, entry, tool_kinds.facts_of(entry)))
        if rows:
            seen = True
            if imported_rows:
                static.api_capabilities_evidence_ids.append(entry.id)
            if resolved_rows:
                static.api_capabilities_resolved_evidence_ids.append(entry.id)
            if unlisted_rows:
                static.api_capabilities_unlisted_evidence_ids.append(entry.id)

    if not seen:
        return None
    # One binary read twice — the triage pack's pe_info and the analyst's own —
    # is one section table, one import table and one export list. Merging each
    # call's rows printed every section and export twice.
    static.sections = _once(static.sections, _section_key)
    static.imports = _once(static.imports, _import_key)
    static.delay_imports = _once(static.delay_imports, _import_key)
    static.rows_from = {table: list(dict.fromkeys(by.values())) for table, by in given.items()}
    # One whole read holds every row any other read holds; with none, each
    # read says why it may hold part of them.
    static.imports_read = bool(import_reads)
    if import_reads and all(import_reads):
        static.imports_partial = import_reads
    static.exports = list(dict.fromkeys(static.exports))
    static.permissions = list(dict.fromkeys(static.permissions))
    static.export_rows = _once(static.export_rows, lambda row: (row.name, row.ordinal, row.rva))
    # capa run twice over one file fires the same rules twice.
    static.api_technique_hits = _once(
        static.api_technique_hits,
        lambda hit: (
            hit.get("technique_id"),
            hit.get("name"),
            hit.get("rule"),
            hit.get("source"),
            tuple(hit.get("matched_apis") or ()),
        ),
    )
    return static


def directed_text_from_ledger(ledger: list[LedgerEntry]) -> list[DirectedText]:
    """The phrase groups the pack's directed-text pass stated, each with its ledger id."""
    out: list[DirectedText] = []
    for entry, data in _payloads(ledger, DIRECTED_TEXT_KIND):
        for row in data.get("groups") or []:
            if isinstance(row, dict) and row.get("phrase"):
                out.append(_directed_text_row(row, entry.id))
    return out


def _directed_place(where: Any) -> str:
    """Where a group first stands, in a few words, from the fields the answer holds escaped."""
    if not isinstance(where, dict):
        return ""
    entry = f" [{where['entry']}]" if where.get("entry") else ""
    if where.get("offset"):
        said = [f"{where['length']} bytes" if where.get("length") else ""]
        said += [str(where[key]) for key in ("encoding", "region") if where.get(key)]
        within = ", ".join(part for part in said if part)
        return f"{where.get('source')}{entry} {where['offset']}" + (
            f" ({within})" if within else ""
        )
    place = f" {where['place']}" if where.get("place") else ""
    return f"{where.get('source')}{entry}{place}"


def _held_phrase(held: Any) -> str:
    """A held phrase as the report prints it: whole, or its prefix, length and digest."""
    if isinstance(held, dict):
        return (
            f"{held.get('prefix')}… ({held.get('characters')} characters, "
            f"sha256 {held.get('sha256')})"
        )
    return str(held or "")


def _directed_text_row(row: dict[str, Any], evidence_id: str) -> DirectedText:
    """One directed-text group as the report holds it."""
    count = row.get("count")
    return DirectedText(
        family=str(row.get("family") or ""),
        text=_held_phrase(row.get("phrase")),
        count=count if isinstance(count, int) else 1,
        where=_directed_place(row.get("first")),
        disguises=[str(d) for d in row.get("disguises") or []],
        inside_template=_int(row.get("inside_template")),
        evidence_id=evidence_id,
    )


def _canonical(name: str) -> str:
    """A function name compared the way an import table and a resolver both spell it."""
    from malspark.analysis.api_capability_db import canonical_name

    return canonical_name(str(name or ""))


def _names_resolved_at_runtime(ledger: list[LedgerEntry], static: StaticAnalysis) -> set[str]:
    """The function names the run resolved from stored values and the import table lacks.

    Read from every ``resolve_api_hashes`` answer in the ledger: each reading
    of a value from the export-name set is a function name the program can
    look up at runtime by that value, where its answer's own figures hold the
    value under the reading's algorithm (``code_constants.hash_standings``, the
    platform's one held test; each algorithm keeps its own names). A name the
    import table also holds is an import, and stays one. With no import table
    recorded, every such name is counted as resolved, which is what the ledger
    says of it.
    """
    imported = {_canonical(row.function) for row in static.imports if row.function}
    return {
        name
        for name, held in _resolver_readings(ledger)
        if held and _canonical(name) not in imported
    }


def names_the_run_resolved(ledger: list[LedgerEntry]) -> frozenset[str]:
    """The function names the run resolved from a stored value or gave a slot the code calls
    through (``slot_names.slot_names``), compared canonically."""
    from malspark.analysis.slot_names import slot_names

    slots = (held[0].rpartition("!")[2] for held in slot_names(ledger).values() if held)
    read = (name for name, held in _resolver_readings(ledger) if held)
    return frozenset(_canonical(name) for name in (*read, *slots))


def _not_in_the_import_table(
    ledger: list[LedgerEntry], static: StaticAnalysis
) -> Callable[[str], bool]:
    """Whether the sample's import table does not list a function name.

    Asked of every read that held the import tables whole, and never answered
    yes where none did. A table with no row lists no name; a name some table
    may hold (its ``A`` or ``W`` form, an export of a module imported by
    ordinal: ``ImportTable.may_hold``), or that a partial read lists, is listed.
    """
    from malspark.agents.import_names import table_of_rows

    tables = [table_of_rows(rows, entry_id) for entry_id, rows in whole_import_reads(ledger)]
    listed = {
        _canonical(row.function) for row in (*static.imports, *static.delay_imports) if row.function
    }

    def not_listed(name: str) -> bool:
        return (
            bool(tables)
            and _canonical(name) not in listed
            and not any(table.may_hold(name) for table in tables)
        )

    return not_listed


def _names_read_not_held(ledger: list[LedgerEntry], static: StaticAnalysis) -> set[str]:
    """The names, compared canonically, a resolution read only under values not held.

    Read as :func:`_names_resolved_at_runtime` reads them: a name some
    reading holds is resolved, and one the import table or the delay-import
    table holds is an import; the rest were read only where their answer's own
    figures do not hold the value under the reading's algorithm.
    """
    imported = {
        _canonical(row.function) for row in (*static.imports, *static.delay_imports) if row.function
    }
    held: set[str] = set()
    not_held: set[str] = set()
    for name, holds in _resolver_readings(ledger):
        (held if holds else not_held).add(_canonical(name))
    return not_held - held - imported


def _without_names(data: Mapping[str, Any], names: set[str]) -> Mapping[str, Any]:
    """A catalogue answer without ``names``: neither as a row nor in a rule's matched list.

    A rule is then read on the names that stand, so its own floor decides
    whether it still fires. With no name to leave out the answer is returned
    as it is.
    """
    if not names:
        return data
    rows: list[Any] = []
    for row in data.get("capabilities") or []:
        if not isinstance(row, Mapping):
            rows.append(row)
            continue
        if _canonical(str(row.get("api") or "")) in names:
            continue
        rules: list[Any] = []
        for rule in row.get("techniques") or []:
            if isinstance(rule, Mapping):
                matched = [a for a in rule.get("matched") or [] if _canonical(str(a)) not in names]
                rule = {**rule, "matched": matched}
            rules.append(rule)
        rows.append({**row, "techniques": rules})
    return {**data, "capabilities": rows}


def _resolver_readings(ledger: list[LedgerEntry]) -> Iterator[tuple[str, bool]]:
    """Each function name a resolution read from the export-name set, and whether it holds.

    From every answer of the API hash resolution kind that has a standing; a
    reading holds where its answer's own figures hold the value under the
    reading's algorithm, a value asked by hand only where no scan left it at
    chance (``code_constants.hash_standings``). None holds under a value whose
    hit states that it stands at no place in the file (``occurrences`` empty,
    in an answer that left no place out): nothing stored is resolved by it.
    """
    standing_of = hash_standings(ledger)
    for entry, data in _payloads(ledger, "api_hash_resolution"):
        standing = standing_of(entry)
        if standing is None:
            continue
        for hit in data.get("hits") or []:
            if not isinstance(hit, dict):
                continue
            stored = hit.get("occurrences") != [] or bool(data.get("occurrences_cut"))
            for reading in hit.get("readings") or []:
                if not isinstance(reading, dict):
                    continue
                if str(reading.get("set") or "exports") != "exports":
                    continue
                name = str(reading.get("name") or "").strip()
                if name:
                    held = standing.reads(hit.get("value"), reading.get("algorithm"))
                    yield name, stored and held


def _not_held(
    rows: list[dict[str, Any]], held: dict[str, dict[str, Any]], entry: LedgerEntry
) -> list[dict[str, Any]]:
    """``rows`` without those an earlier entry already gave (``held``), which then holds these too.

    A row is its whole content, compared as canonical JSON: a row that differs
    in any field (a size, a hash) is another row. Each row kept notes the
    detonation it was observed in (that of ``entry``) and the entry, and a row given
    again by a read of another detonation notes that one too (:func:`_state_row_marks`).
    """
    mark = observed_mark(entry)
    kept: list[dict[str, Any]] = []
    given: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = json.dumps(row, sort_keys=True, default=str)
        holder = held.get(key)
        if holder is None:
            # A row this answer lists twice is its own, and stays twice.
            given.setdefault(key, row)
            kept.append(row)
            holder = row
        holder.setdefault(_ROW_MARKS, []).append(mark)
        holder.setdefault(_ROW_GIVEN_BY, {}).setdefault(mark.detonation, str(entry.id))
    for key, row in given.items():
        held.setdefault(key, row)
    return kept


# Where a dict row of ``file_operations`` holds its marks, and the first entry of each
# detonation that gave it, while the block is read.
_ROW_MARKS = "__observed__"
_ROW_GIVEN_BY = "__given_by__"


def _state_row_marks(rows: list[dict[str, Any]]) -> None:
    """Each dict row's marks as its ``observed_in``, where a later detonation is among them,
    and the entries that gave it as its ``evidence_ids``."""
    for row in rows:
        row["evidence_ids"] = list(dict(row.pop(_ROW_GIVEN_BY, None) or {}).values())
        marks = stated_marks(row.pop(_ROW_MARKS, None) or ())
        if marks:
            row["observed_in"] = [mark.model_dump() for mark in marks]


def _cut_total(value: Any, listed: int) -> int:
    """The count of pids a row says it was cut from, or 0 where it lists them all."""
    total = value if isinstance(value, int) and not isinstance(value, bool) else 0
    return total if total > listed else 0


def _pids_of(value: Any) -> list[str]:
    """The pids a sandbox tool's row names, as text, once each; ``[]`` for anything else."""
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for one in value:
        text = "" if one is None or isinstance(one, bool) else str(one).strip()
        if text and text not in out:
            out.append(text)
    return out


def _section_key(section: PESection) -> tuple[Any, ...]:
    return section.name, section.virtual_address, section.raw_offset


def _import_key(row: ImportRow) -> tuple[str, str]:
    return row.dll, row.function


def _once[T](rows: list[T], key: Any) -> list[T]:
    """``rows`` with each key kept at its first occurrence, in order."""
    seen: set[Any] = set()
    out: list[T] = []
    for row in rows:
        marker = key(row)
        if marker in seen:
            continue
        seen.add(marker)
        out.append(row)
    return out


def _string_kind(value: Any) -> str:
    kind = str(value or "").strip().lower()
    return kind if kind in _STRING_KINDS else "other"


def _hex(value: Any) -> str:
    try:
        return hex(int(value))
    except (TypeError, ValueError, OverflowError):
        return str(value or "")


def _optional_int(value: Any) -> int | None:
    """A whole number as written, or ``None`` where there is none: unknown is not 0."""
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0


# The kinds whose answers are rules that matched the sample and name the
# technique each one implements (``CONSUMER_KINDS``).
_TECHNIQUE_HIT_KINDS = tuple(tool_kinds.consumer_kinds_in_order("ledger_projection.technique_hits"))


def _with_kind(hit: dict[str, Any], entry: Any, facts: Any) -> dict[str, Any]:
    """A technique hit with the kind of the tool that recorded it (``kind``).

    What the report reads a hit's tool by; a hit from an entry read by its
    name is written as it always was, without one.
    """
    if facts is not None and not tool_kinds.read_by_name(entry):
        hit["kind"] = facts.kind
    return hit


def _row_text(row: dict[str, Any], path: str) -> str:
    """The first value a declared in-row path names, as text; ``""`` where none is declared."""
    found = first(row, path) if path else None
    return str(found or "")


# ---------------------------------------------------------------------------
# Dynamic
# ---------------------------------------------------------------------------


def _called_api_categories(
    ledger: list[LedgerEntry], called: list[dict[str, Any]]
) -> dict[str, int]:
    """The categories of the APIs the sandbox recorded called, one count per name.

    A name's category is what an API catalogue answer of the run (declared
    kind ``api_catalogue``, from any server) said of it, compared by the
    A/W-folded key; the first answer naming a category for a name gives it.
    A called name no answer covers is not counted. An answer of kind
    ``called_api_catalogue`` (the pack's ask about the sandbox's own API
    reading) names called APIs by what it is, so its names are wanted too.
    Linear in the rows.
    """
    from malspark.core.pack_steps import CALLED_API_CATALOGUE

    wanted = {_canonical(str(row.get("api") or "")) for row in called if row.get("api")}
    for _entry, data in _payloads(ledger, CALLED_API_CATALOGUE):
        wanted.update(
            _canonical(str(row.get("api") or ""))
            for row in data.get("capabilities") or []
            if isinstance(row, dict)
        )
    wanted.discard("")
    if not wanted:
        return {}
    category_of: dict[str, str] = {}
    for _entry, data in _payloads(ledger, CALLED_API_CATALOGUE, "api_catalogue"):
        for row in data.get("capabilities") or []:
            if not isinstance(row, dict):
                continue
            key = _canonical(str(row.get("api") or ""))
            category = str(row.get("category") or "").strip()
            if key in wanted and category and key not in category_of:
                category_of[key] = category
    counts: dict[str, int] = {}
    for category in category_of.values():
        counts[category] = counts.get(category, 0) + 1
    return counts


# The section each list field of a sandbox report belongs to, for the views that
# name a missing part by its field. A network kind is a part of its own.
_SECTION_OF_FIELD: dict[str, str] = {
    path: section
    for section, paths in SECTION_FIELDS.items()
    if section != "network"
    for path in paths
}
# The parts in the order they are listed, whatever order a ledger holds them in.
_PART_ORDER: dict[str, int] = {
    name: place
    for place, name in enumerate(
        [*("dropped_files" if s == "dropped" else s for s in SECTION_FIELDS), *NETWORK_KINDS]
    )
}
# The parts a sandbox view gives by answering at all; the network view names its kinds itself.
_GIVEN_BY_VIEW: dict[str, tuple[str, ...]] = {
    "sandbox_processes": ("processes",),
    "sandbox_network": ("network",),
    "sandbox_signatures": ("signatures",),
    "sandbox_dropped_files": ("dropped_files",),
    "sandbox_registry": ("registry",),
    "sandbox_api_calls": ("api_calls", "apistats"),
    "sandbox_mutexes": ("mutexes",),
    "sandbox_services": ("services",),
}


def _part_name(name: Any) -> str:
    """A part of a sandbox report as a report's ``unavailable`` list names it.

    The platform's section id (``schemas.sandbox_report.section_id``), a
    network kind by its own word (``dns``) and the dropped files by their
    list's (``dropped_files``).
    """
    word = section_id(name)
    word = _SECTION_OF_FIELD.get(word, word.removeprefix("network."))
    return "dropped_files" if word == "dropped" else word


def _parts_of_the_detonation(ledger: list[LedgerEntry]) -> tuple[list[str], list[str]]:
    """The parts the job's own detonation has no report of, and those it gave.

    Not given: the parts a sandbox view answered ``absent``, and the ``no:``
    rows of the pack's section index. Given, empty or not: the index's other
    rows, and the part of a view that answered without naming it absent. A
    part given anywhere is not missing. One that any of them read in part
    (``read_in_part``) is not given, and not missing where a view that read it
    so has rows. Each in the order of the sections, then of the network kinds.
    """
    missing: set[str] = set()
    given: set[str] = set()
    in_part: set[str] = set()
    # Those of ``in_part`` whose view has rows.
    listed: set[str] = set()
    for _entry, data in _payloads(ledger, "sandbox_sections"):
        sections = data.get("sections")
        for name, row in sections.items() if isinstance(sections, dict) else ():
            if isinstance(row, dict):
                read = in_part if row.get("read_in_part") else given
                (missing if row.get("no") else read).add(_part_name(name))
    for kind, parts in _GIVEN_BY_VIEW.items():
        for _entry, data in _payloads(ledger, kind):
            absent, partial = (
                {_part_name(n) for n in named} if isinstance(named, list) else set()
                for named in (data.get("absent"), data.get("read_in_part"))
            )
            missing |= absent
            in_part |= partial
            if kind == "sandbox_network":
                given.update(k for k in NETWORK_KINDS if isinstance(data.get(k), list))
            if kind == "sandbox_network" or not absent:
                given.update(p for p in parts if p not in absent)
            if data.get("total"):
                listed |= partial
    given -= in_part

    def ordered(names: set[str]) -> list[str]:
        return sorted(names, key=lambda n: (_PART_ORDER.get(n, len(_PART_ORDER)), n))

    return ordered(missing - given - listed), ordered(given)


def dynamic_from_ledger(
    ledger: list[LedgerEntry], reports: Iterable[DetonationRecord] = ()
) -> DynamicBehavior | None:
    """``DynamicBehavior`` from the sandbox tools the dynamic analyst called.

    ``reports`` holds the detonations whose whole report is at hand: who touched
    a host value is read from them, not only from the rows an answer had room
    for (``indicator_records``).
    """
    from malspark.reporting.indicator_records import indicator_records

    dynamic = DynamicBehavior()
    seen = False

    # Every call reads the same sandbox task: the pack's call and an analyst's
    # answer the same processes and signatures, and each is one row. Each
    # detonation's processes are read apart, the job's own as the process
    # tree and each further one's as its own tree (``detonation_trees``), and
    # each takes the guest pids its own detonation's answers state. Every
    # further detonation the ledger reads has a tree, one with nothing in it
    # where its process view lists no process, so no record of it is placed
    # in another detonation's tree.
    listed: dict[str, list[ProcessNode]] = {
        name: [] for name in (later_detonation_name(e) for e in ledger if e.ok) if name
    }
    for entry, data in _payloads(ledger, "sandbox_processes", detonations=True):
        nodes = _process_nodes(data)
        if not later_detonation_name(entry):
            for node in nodes:
                node.evidence_ids = [str(entry.id)]
        if nodes:
            seen = True
            listed.setdefault(later_detonation_name(entry), []).extend(nodes)
    for name in ("", *sorted(key for key in listed if key)):
        # A report of several tasks gives each task's processes ids of the task's own.
        processes = _once(listed.get(name, []), lambda node: (process_identity(node), node.task))
        _with_guest_pids(processes, [e for e in ledger if later_detonation_name(e) == name])
        if name:
            dynamic.detonation_trees[name] = _as_tree(processes)
        else:
            dynamic.process_tree = _as_tree(processes)

    for entry, data in _payloads(ledger, "sandbox_signatures", detonations=True):
        later = [observed_mark(entry)] if later_detonation(entry) else []
        for row in data.get("signatures") or []:
            if not isinstance(row, dict):
                continue
            seen = True
            dynamic.sandbox_signatures.append(
                SandboxSignature(
                    name=str(row.get("name") or ""),
                    description=str(row.get("description") or ""),
                    severity=_optional_int(row.get("severity")),
                    # The ids the sandbox tags the signature with, under the
                    # key the tool writes them (``sandbox_signatures``).
                    technique_ids=technique_ids_in(row.get("technique_ids")),
                    # The processes the hit was seen in, under the key the
                    # tool writes them; each a whole number, or not read.
                    pids=(pids := signature_pids({"pids": row.get("pids")})),
                    # Where the answer listed the first of them only, their
                    # count is kept beside them (``SandboxSignature.pids_total``).
                    pids_total=_cut_total(row.get("pids_total"), len(pids)),
                    # Whose processes the hit is of, where the row says it.
                    sample_process_tree=(
                        side if isinstance(side := row.get(SAMPLE_TREE_KEY), bool) else None
                    ),
                    # The further detonation it was observed in, where it was.
                    observed_in=list(later),
                    evidence_ids=[str(entry.id)],
                )
            )

    dynamic.sandbox_signatures = _distinct_marked(dynamic.sandbox_signatures)

    for entry, data in _payloads(ledger, "sandbox_registry"):
        reader = _reads_all(data)
        for row in data.get("registry") or []:
            if not isinstance(row, dict):
                continue
            key = str(row.get("key") or "")
            if not key:
                continue
            seen = True
            operation = _registry_operation(row.get("operation"))
            dynamic.registry_mods.append(
                RegistryMod(
                    hive=_hive_of(key),  # type: ignore[arg-type]
                    key=key,
                    operation=operation,  # type: ignore[arg-type]
                    # The value a write named, where the sandbox's call did.
                    value_name=_opt(row.get("value_name")),
                    new_value=_opt(row.get("value")),
                    pids=_pids_of(row.get("pids")) or (reader if operation == "query" else []),
                    evidence_ids=[str(entry.id)],
                )
            )

    for entry, data in _payloads(ledger, "sandbox_api_calls"):
        for row in data.get("apis") or []:
            if not isinstance(row, dict):
                continue
            seen = True
            dynamic.notable_apis.append(
                {
                    "api": str(row.get("api") or ""),
                    "count": _int(row.get("count")),
                    "process": ", ".join(str(p) for p in row.get("processes") or []),
                    "arguments": str(row.get("first_args") or ""),
                    "evidence_ids": [str(entry.id)],
                }
            )

    dynamic.api_capabilities = _called_api_categories(ledger, dynamic.notable_apis)
    seen = seen or bool(dynamic.api_capabilities)

    # The same task read by the pack and by an analyst lists the same mutexes
    # and dropped files: a row an earlier entry already gave is that row, and
    # is kept once. Rows one answer lists twice are its own, and stay.
    held_rows: dict[str, dict[str, Any]] = {}
    for mutex_entry, data in _payloads(ledger, "sandbox_mutexes", detonations=True):
        names = [str(name) for name in data.get("mutexes") or [] if name]
        if names:
            seen = True
            # The processes whose calls named each mutex, where the answer
            # names them: the row keeps them, as a dropped file's does.
            recorded = data.get("pids")
            by_name: dict[str, Any] = recorded if isinstance(recorded, dict) else {}
            mutexes: list[dict[str, Any]] = []
            for n in names:
                mutex: dict[str, Any] = {"operation": "mutex", "name": n}
                made_by = _pids_of(by_name.get(n))
                if made_by:
                    mutex["pids"] = made_by
                mutexes.append(mutex)
            dynamic.file_operations.extend(_not_held(mutexes, held_rows, mutex_entry))

    # A dumped memory region is no write, and its row says so. The files a
    # further detonation saw written are rows marked with it; the
    # archive's members a generated launcher unpacked are listed apart in the
    # answer (``platform_files``) and are never read here.
    for dropped_entry, data in _payloads(ledger, "sandbox_dropped_files", detonations=True):
        dropped: list[dict[str, Any]] = [
            {"operation": MEMORY_DUMP if dumped_from_memory(row, data) else "write", **row}
            for row in data.get("dropped") or []
            if isinstance(row, dict)
        ]
        if dropped:
            seen = True
            dynamic.file_operations.extend(_not_held(dropped, held_rows, dropped_entry))
    _state_row_marks(dynamic.file_operations)
    dynamic.listed_writes = _listed_writes(ledger)
    dynamic.indicator_records, dynamic.indicators_unread = indicator_records(
        ledger, reports, partial(_values_written, dynamic)
    )

    # A sandbox that cannot fill a section says so in the report's own
    # ``unavailable`` list, and that disclaimer is the difference between "the
    # sample did nothing" and "this sandbox does not watch for it".
    for _entry, data in _payloads(ledger, "sandbox_report_section"):
        if str(data.get("section") or "") != "unavailable":
            continue
        rows = data.get("rows")
        if isinstance(rows, list) and rows:
            seen = True
            dynamic.unavailable = [str(row) for row in rows]
    # What the ledger holds of it whether or not anybody asked for that list.
    # It is no observation, so it alone makes no dynamic block.
    stated = {_part_name(name) for name in dynamic.unavailable}
    missing, dynamic.given = _parts_of_the_detonation(ledger)
    dynamic.unavailable.extend(n for n in missing if n not in stated)
    dynamic.persistence_open = persistence_left_open(ledger)

    # An analyst's table of processes is not the process tree: the tree is
    # what the sandbox recorded, and the analyst's list stays in Appendix A.
    return dynamic if seen else None


def _values_written(dynamic: DynamicBehavior) -> set[tuple[str, str]]:
    """What the host values are looked up under that a record of a write in ``dynamic`` holds."""
    from malspark.reporting.renderers.stix_renderer import _sandbox_host_index

    return set(_sandbox_host_index(SimpleNamespace(dynamic=dynamic)))


def _listed_writes(ledger: list[LedgerEntry]) -> list[str]:
    """The paths a sandbox's lists of written files hold in the answers the ledger holds, once each.

    Read from the items of the files section and from a section answered as
    the report holds it, by the names a report gives such a list
    (``sandbox_sections.WRITE_LISTS``).
    """
    from malspark.analysis.sandbox_sections import WRITE_LISTS

    rows: list[Any] = []

    def _under(value: Any, depth: int = 0) -> None:
        for name, held in value.items() if isinstance(value, Mapping) else ():
            if name in WRITE_LISTS and isinstance(held, list):
                rows.extend(held)
            elif depth < 2:
                _under(held, depth + 1)

    for _entry, data in _payloads(ledger, "sandbox_items", detonations=True):
        for item in data.get("items") or []:
            if isinstance(item, Mapping) and item.get("kind") in WRITE_LISTS:
                fields = item.get("fields")
                rows.append(fields.get("value") if isinstance(fields, Mapping) else None)
    for _entry, data in _payloads(ledger, "sandbox_report_section", detonations=True):
        # A part read by its place is the list its last key names.
        name = str(data.get("section") or "").rpartition(".")[2]
        _under({name: data.get("rows"), "value": data.get("value")})
    return list(dict.fromkeys(row for row in rows if isinstance(row, str) and row.strip()))


# The registry hives a key path can name, and the label the typed model uses.
_HIVES: tuple[tuple[str, str], ...] = (
    ("hklm", "HKLM"),
    ("hkey_local_machine", "HKLM"),
    ("hkcu", "HKCU"),
    ("hkey_current_user", "HKCU"),
    ("hkcr", "HKCR"),
    ("hkey_classes_root", "HKCR"),
    ("hku", "HKU"),
    ("hkey_users", "HKU"),
    ("hkcc", "HKCC"),
    ("hkey_current_config", "HKCC"),
    ("\\registry\\machine", "HKLM"),
    ("\\registry\\user", "HKU"),
)

_REGISTRY_OPERATIONS = {"create", "modify", "delete", "query"}
# The registry operations that leave something in place to run again.
_PERSISTING_OPERATIONS = frozenset({"create", "modify"})


def _hive_of(key: str) -> str:
    """The hive a registry path names, or ``UNKNOWN`` when it names none."""
    lowered = key.strip().lower()
    for prefix, hive in _HIVES:
        if lowered.startswith(prefix):
            return hive
    return "UNKNOWN"


def _registry_operation(value: Any) -> str:
    """One of the four operations the typed model knows; anything else is a query."""
    operation = str(value or "").strip().lower()
    return operation if operation in _REGISTRY_OPERATIONS else "query"


def _reads_all(data: dict[str, Any]) -> list[str]:
    """The process a registry answer says is behind every row that only reads; ``[]``: none.

    Such an answer names it beside its rows and on none of them
    (``sandbox_tools.sandbox_registry_ops``).
    """
    read_by = data.get("read_by")
    if not isinstance(read_by, dict) or list(read_by.values()) != [data.get("rows_read_only")]:
        return []
    return _pids_of(list(read_by))


def _stated_in_tree(row: Mapping[str, Any]) -> bool | None:
    """Whether a process row states its process is in the sample's tree; ``None``: not said.

    A row stored before it stated so says it by its launch lineage
    (:func:`_sides_of_rows` reads the rows of its answer beside it). Its
    ``marked`` with no such lineage was the sandbox's own flag, which is no
    lineage: not read.
    """
    stated = row.get(SAMPLE_TREE_KEY)
    if isinstance(stated, bool):
        return stated
    return {LINEAGE_SAMPLE: True, LINEAGE_LAUNCHER: False}.get(str(row.get(LINEAGE_KEY) or ""))


def _sides_of_rows(rows: list[dict[str, Any]]) -> list[bool | None]:
    """What each process row of one answer states of its side (:func:`_stated_in_tree`).

    In an answer stored before its rows stated one, a launched run's rows are
    read by their launch lineage together (``sandbox_report.sides_by_lineage``).
    """
    if any(isinstance(row.get(SAMPLE_TREE_KEY), bool) for row in rows):
        return [_stated_in_tree(row) for row in rows]
    return sides_by_lineage(rows, [str(row.get(LINEAGE_KEY) or "") for row in rows])


def _process_nodes(data: dict[str, Any]) -> list[ProcessNode]:
    """The processes one process view's answer lists, as the report's nodes."""
    rows = [row for row in data.get("processes") or [] if isinstance(row, dict)]
    return [
        ProcessNode(
            pid=_int(row.get("pid")),
            ppid=_int(row.get("ppid")),
            name=str(row.get("name") or ""),
            command_line=str(row.get("command_line") or ""),
            sample_process_tree=side,
            task=str(row.get("task") or ""),
            staged_by_sandbox=row.get(STAGED_KEY) is True,
        )
        for row, side in zip(rows, _sides_of_rows(rows), strict=True)
    ]


def _with_guest_pids(nodes: list[ProcessNode], ledger: list[LedgerEntry]) -> None:
    """Each process's guest pid, where an answer of the run states one for it.

    A process listing's row or a signature's indicator (the parts its kind
    declares a record, ``RECORD_PARTS_OF_KIND``) states the guest's pid beside
    the report's own id; one process identity reads them
    (``schemas.process_identity``). A process no answer states one for keeps
    none.
    """
    from malspark.schemas.process_identity import ProcessIdentities, ProcessKey

    identities = ProcessIdentities()
    for entry in ledger:
        if entry.ok and isinstance(entry.structured, dict):
            identities.read_answer(
                entry.structured,
                _record_parts(entry),
                listing=tool_kinds.kind_of(entry) == "sandbox_processes",
            )
    for node in nodes:
        node.guest_pid = identities.guest_of(ProcessKey(node.task, str(node.pid))) or ""


def _as_tree(nodes: list[ProcessNode]) -> list[ProcessNode]:
    """The flat process list nested by parent, roots first.

    The tool answers a list because a list is what the sandbox recorded; the
    report shows a tree because "what spawned what" is the question a reader
    asks of it. A process whose parent is not in the list is a root — the
    sandbox did not watch the parent, and hiding the child under nothing would
    lose it.
    """
    # A pid is reused once its process exits, so the parent of a process is
    # the latest process of that pid listed before it (a sandbox lists them in
    # the order they started), else the first one listed after it, never itself.
    # A row with no pid (read as 0) is never a parent, and a row whose parent
    # is its own pid is a root: neither names a process that spawned it.
    # A report of several tasks gives each task's processes ids of the task's
    # own: a parent is of the child's own task.
    positions: dict[tuple[str, int], list[int]] = {}
    for index, node in enumerate(nodes):
        if node.pid > 0:
            positions.setdefault((node.task, node.pid), []).append(index)
    parent_of: list[int | None] = []
    for index, node in enumerate(nodes):
        held = (
            positions.get((node.task, node.ppid))
            if node.ppid > 0 and node.ppid != node.pid
            else None
        )
        if not held:
            parent_of.append(None)
            continue
        at = bisect.bisect_left(held, index)
        parent_of.append(held[at - 1] if at else held[0])
    # A loop of parents (A is B's parent and B is A's) would leave its members
    # under each other and out of every root: the member listed first is made a
    # root. One pass over the parent links, each row walked once.
    state = [0] * len(nodes)  # 0 not walked, 1 on the walk in hand, 2 done
    for start in range(len(nodes)):
        path: list[int] = []
        walk: int | None = start
        while walk is not None and state[walk] == 0:
            state[walk] = 1
            path.append(walk)
            walk = parent_of[walk]
        if walk is not None and state[walk] == 1:
            loop = path[path.index(walk) :]
            first = min(loop)
            logger.warning(
                "The process list holds a parent loop; process %s is shown as a root.",
                nodes[first].pid,
            )
            parent_of[first] = None
        for held_index in path:
            state[held_index] = 2
    roots: list[ProcessNode] = []
    for index, node in enumerate(nodes):
        parent = parent_of[index]
        if parent is None:
            roots.append(node)
        else:
            nodes[parent].children.append(node)
    return roots


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------


_DomainSource = Literal["sandbox", "analyst", "strings"]
# Which source a value's row stands on when more than one recorded it: where the
# platform saw it. A value the sample reached outranks a value a tool read out
# of the file, which outranks a value only an analyst listed — a listing is not
# a sighting, so it never lifts a row a tool recorded, and a row it created
# takes the tool's source as soon as a tool records the value too.
_DOMAIN_SOURCE_RANK: dict[str, int] = {"analyst": 0, "strings": 1, "sandbox": 2}


def network_from_ledger(
    ledger: list[LedgerEntry],
    isrs: dict[str, AgentISR] | None = None,
    sandbox_report: dict[str, Any] | None = None,
    recovered: Iterable[str] = (),
    sightings: dict[str, list[tuple[str, str]]] | None = None,
    *,
    normalised_by: Sequence[str] | None = None,
) -> NetworkIOCs | None:
    """``NetworkIOCs`` from the sandbox network tool, the IOC tools and the recovered values.

    ``recovered`` is each domain, address and URL a recovering tool decoded
    (``stix_renderer.recovered_network_values``): a row of the string
    sweep's source each, whether or not a model named it.

    ``sightings`` is, for each value an analyst listed, the tool answers of
    the run that hold it (:func:`tool_sightings`). A row only an artifact
    created and some answer's text holds takes the string sweep's standing
    (``strings``), whichever tool printed the text: text inside an answer — a
    signature's description, a command line, the sample's strings a sandbox
    re-serves — is no observation of the sample. The one exception is a part
    of an answer its kind declares a structured record
    (``core.builtin_declarations.RECORD_PARTS_OF_KIND``, a sandbox
    signature's indicators): a value an answer holds only there keeps the
    standing it has where no answer holds it, and the reason that refuses it
    still names the entry. Only a structured network record (a flow, a DNS
    query, an HTTP request, a capture conversation) makes a sandbox row. A
    row no answer holds stays ``analyst``.

    The capture (``pcap_summary``) is a sandbox view like the flow table: its
    conversations' addresses and its TLS names are sandbox rows. It says
    nothing about which process made a conversation, so it states no
    attribution, and a name only its TLS list recorded is marked
    ``capture_only``.

    ``sandbox_report`` is the job's whole report. When it holds an observation
    the sandbox rows are read from it, every row, rather than from the views a
    model paged through: which process made a flow is a fact about the whole
    report, and an address a paged view never showed is still an address the
    sample's guest reached. Without it the ledger's views are read, and a page
    of a view states no attribution but the sample's own.

    ``normalised_by`` is the reader of the job's report, as the job's record
    holds it (the container's ``sandbox_normalised``): the job's report is
    read with it, and a request row of the job's detonation states its user
    agent where that reader declares (``sandbox_report.request_user_agent``).
    A further detonation's rows are read by the generic name.

    Domains are scored by the same assessor the DGA layer reads
    (``extractors.network_extractor``), so ``is_suspicious``, ``dga_score`` and
    the homograph verdict mean here exactly what they meant when a sandbox
    extractor filled this block.
    """
    from malspark.extractors.network_extractor import (
        _assess_domain,
        _is_emittable_domain,
        address_as_a_host,
        address_is_publishable,
        without_port,
    )

    network = NetworkIOCs()
    domains: dict[str, NetworkDomain] = {}
    ips: dict[str, NetworkIP] = {}
    urls: dict[str, NetworkURL] = {}
    # The detonation the sandbox view being read is of, while one is read, and
    # every detonation each value was observed in (``observed_mark``).
    marking: list[ObservedIn | None] = [None]
    observed: dict[tuple[str, str], list[ObservedIn]] = {}

    def _add(kind: str, value: str, source: _DomainSource = "strings") -> None:
        address = address_as_a_host(value) if kind == "domain" else ""
        if address:
            # A host field holding an address names that address, not a domain.
            kind, value = "ip", address
        elif kind == "domain":
            value = without_port(value)
        _put(kind, value, source)
        mark = marking[0]
        if mark is None or not (value or "").strip():
            return
        text = value.strip()
        if kind == "domain":
            key = text.lower().rstrip(".")
            held = key in domains
        elif kind == "ip":
            key = address_key(text)
            held = key in ips
        elif kind == "url":
            key = _fold_url_host(text)
            held = key in urls
        else:
            return
        if held:
            observed.setdefault((kind, key), []).append(mark)

    def _put(kind: str, value: str, source: _DomainSource = "strings") -> None:
        value = (value or "").strip()
        if not value:
            return
        if kind == "domain":
            # What somebody watched is never dropped here. The reserved and
            # private-use names a sandbox resolved are exactly the lateral
            # movement an analyst reads a case for, and dropping them at the
            # projection erased them from the report as well as from the
            # export, with nothing recorded — while the URL carrying the same
            # host survived and was refused at the export with a row. The
            # export still refuses to publish one, and says so.
            #
            # A name only the string sweep produced is the one exception, and
            # it is unchanged: a run of bytes that happens to end in ``.local``
            # is not an observation of anything.
            if source == "strings" and not _is_emittable_domain(value):
                return
            value = value.lower().strip().rstrip(".")
            if not value:
                return
            known = domains.get(value)
            if known is not None:
                # The same name from a second source: the row stands on the
                # stronger one.
                if _DOMAIN_SOURCE_RANK[source] > _DOMAIN_SOURCE_RANK[known.source or "strings"]:
                    known.source = source
                return
            verdict = _assess_domain(value)
            domain = NetworkDomain(
                fqdn=value,
                is_suspicious=verdict.suspicious,
                reason=verdict.reason,
                dga_score=verdict.dga_score,
                is_punycode=verdict.is_punycode,
                homograph_target=verdict.homograph_target,
                source=source,
            )
            domains[value] = domain
            network.domains.append(domain)
        elif kind == "ip":
            value = address_key(value)
            known_ip = ips.get(value)
            if known_ip is not None:
                # The same address from a second source, read the way a
                # domain's and a URL's are: the stronger origin wins.
                if _DOMAIN_SOURCE_RANK[source] > _DOMAIN_SOURCE_RANK[known_ip.source or "strings"]:
                    known_ip.source = source
                return
            # A run of digits only the string sweep produced, in a class nothing
            # could act on, is not an address anybody saw and is left out. An
            # address somebody watched is kept whatever its class, the way a
            # watched reserved name is: the export refuses to publish it and
            # the table says so, rather than the address vanishing.
            if source == "strings" and not address_is_publishable(value, source):
                return
            if not _parses_as_an_address(value):
                return
            created_ip = NetworkIP(address=value, source=source)
            ips[value] = created_ip
            network.ips.append(created_ip)
        elif kind == "url":
            # Case-fold the host so one endpoint reached twice under two
            # spellings is one URL, not two.
            value = _fold_url_host(value)
            known_url = urls.get(value)
            if known_url is not None:
                # The same endpoint from a second source, read the way a
                # domain's is: the row stands on the stronger one.
                if _DOMAIN_SOURCE_RANK[source] > _DOMAIN_SOURCE_RANK[known_url.source or "strings"]:
                    known_url.source = source
                return
            created = NetworkURL(url=value, source=source)
            urls[value] = created
            network.urls.append(created)

    # What the sandbox's own records say about each address it saw: whether a
    # flow to it came from the sample's process tree, from another process, or
    # from a process the report does not name.
    attributed: dict[str, list[bool | None]] = {}
    # Which processes outside the tree the report says made flows to each address.
    outside: dict[str, _Processes] = {}
    # The hosts naming the launcher whose attribution is not established, per
    # address, and whether each flow to it is one of theirs.
    unsettled: dict[str, _Processes] = {}
    only_unsettled: dict[str, list[bool]] = {}
    # And the network owner and the country the host rows state for each address.
    host_facts: dict[str, dict[str, Any]] = {}
    # What each record of a name's, a URL's and an address's traffic says of
    # the process that made it (:func:`traffic_maker`).
    makers: dict[tuple[str, str], list[bool | tuple[str, NamedProcess] | None]] = {}
    tallies: dict[tuple[str, str], _MakerTally] = {}

    # A name's own records by the kind of record they are (``requests``,
    # ``lookups``), each tallied apart too: the sentence names every kind of
    # record with the processes it names (``MakerSource``).
    source_tallies: dict[tuple[str, str], _MakerTally] = {}

    def _made(
        kind: str,
        key: str,
        answer: bool | tuple[str, NamedProcess] | None,
        whole: bool,
        source: str = "",
    ) -> None:
        # A page of a view can only show that a record is the sample's: one
        # naming another lineage places its process neither in the tree nor
        # outside it, as the sample's may be on another page. An address's
        # own reading counts such a record as naming none.
        unplaced = not whole and isinstance(answer, tuple)
        makers.setdefault((kind, key), []).append(None if unplaced else answer)
        if not whole and answer is not True and viewing.detonation in whole_read:
            # A part never overrides the whole view of its own detonation: the
            # whole view's reading of who made the traffic decides, and the
            # part adds only a record of the sample's tree.
            return
        for tally in (
            tallies.setdefault((kind, key), _MakerTally()),
            *([source_tallies.setdefault((source, key), _MakerTally())] if source else []),
        ):
            if unplaced and isinstance(answer, tuple):
                tally.add_unplaced(answer[1], viewing.said)
            else:
                tally.add(answer)

    def _left_open(kind: str, key: str, row: Any, whole: bool) -> None:
        # What a record names and leaves open, for the words beside an open state.
        if (
            key
            and (whole or viewing.detonation not in whole_read)
            and (named := processes_left_open(row, viewing))
        ):
            beside = tallies.setdefault((kind, key), _MakerTally()).beside
            for process in named:
                beside.add(process)

    # The names a DNS or HTTP view named, and the names only the capture's TLS
    # list recorded: a TLS name says nothing about which process made the
    # connection, so a name the capture alone holds is stated as such.
    resolved: set[str] = set()
    tls_names: set[str] = set()

    from malspark.schemas.sandbox_document import (
        ADDRESS_TYPES,
        ENTRY_READER_KEY,
        DnsAnswers,
        dns_row_name,
    )

    # The addresses each name already holds, so a value is added once, and
    # each address as an answer first recorded it, which a name's sentence
    # prints.
    held_ips: dict[str, set[str]] = {}
    spelled: dict[str, str] = {}
    # The job's own detonation's views, then each further detonation's: a
    # value a further one observed is marked with it, and with every other
    # detonation that observed it too.
    reading = reading_of_run(normalised_by)
    read = _views_read(ledger, sandbox_report, normalised_by)
    # What the flow rows to each address name, as the rule reads them: the
    # words of its sentence (``NetworkIP.flow_reading``), never its decision.
    flow_tally = _FlowTally(read, _blanked_views(ledger))
    # The detonations whose whole view the rule read; and, for the view in
    # hand, its detonation and the name a part of it is said under (its
    # detonation where the run read a further one's view and the platform's
    # reading gives it, as ``_FlowTally`` names a part).
    whole_read = {view.mark.detonation for view in read if view.whole}
    later_read = any(view.mark.detonation != FIRST_DETONATION for view in read)
    viewing = Viewed()
    for index, (data, whole, mark, view_entry) in enumerate(read):
        # A further detonation's own reader, which the platform's read of it
        # states; none in a run stored without it.
        read_by = (
            reading_of_run(data.get(ENTRY_READER_KEY))
            if view_entry is not None and later_detonation(view_entry)
            else reading
        )
        marking[0] = mark
        said_as = later_read and (
            view_entry is None
            or mark.detonation != FIRST_DETONATION
            or own_detonation_read(view_entry)
        )
        viewing = Viewed(mark.detonation, mark.detonation if said_as else "")
        # Each DNS question reads the answers for its own name, and a request's
        # unnamed answers, within the request's own size. A ``domains`` row is
        # no DNS question: it reads its own answers, as dev read it, whatever
        # link it carries.
        answers_of = DnsAnswers(data.get("dns"))
        for key in ("dns", "domains"):
            for row in data.get(key) or []:
                # A DNS row's name as every reader reads it; a ``domains``
                # row may be the bare name.
                name = row if isinstance(row, str) else dns_row_name(row)
                _add("domain", name, "sandbox")
                resolved.add(value_key("domain", name))
                # A DNS request rides on the guest resolver's flow, never the
                # asking program's: only a process the record itself names is
                # its maker, and a record naming none says nothing of the name.
                if key == "dns" and name and _states_a_process(row):
                    made = traffic_maker(row, viewing)
                    _made("domain", value_key("domain", name), made, whole, "lookups")
                    _left_open("domain", value_key("domain", name), row, whole)
                # The addresses the answer gave for it, as the record states them.
                known_name = domains.get(value_key("domain", name)) if name else None
                if known_name is None:
                    continue
                name_ips = held_ips.setdefault(
                    value_key("domain", name), set(known_name.resolved_ips)
                )
                if key == "dns":
                    answers = answers_of.of(row)
                else:
                    own = row.get("answers") if isinstance(row, dict) else None
                    answers = own if isinstance(own, list) else []
                for answer in answers:
                    # Only an address record names an address; a TXT or MX
                    # value that reads as one is no resolution.
                    kind = answer.get("type") if isinstance(answer, dict) else None
                    if kind and str(kind).strip().lower() not in ADDRESS_TYPES:
                        continue
                    recorded = _first_str(answer, "data", "ip", "address")
                    address = address_key(recorded)
                    spelled.setdefault(address, recorded)
                    if _parses_as_an_address(address) and address not in name_ips:
                        name_ips.add(address)
                        known_name.resolved_ips.append(address)
                withheld = answers_of.withheld(row) if key == "dns" else 0
                if withheld:
                    # Several views of one report cut the same request alike:
                    # the most any of them withheld, never their sum.
                    known_name.resolved_ips_partial = True
                    known_name.resolved_ips_withheld = max(
                        known_name.resolved_ips_withheld, withheld
                    )
        if answers_of.cut:
            logger.warning(
                "network block: a DNS request's questions share more answers than the "
                "request holds; later names were given fewer resolved addresses."
            )
        # An address the sample really reached, labelled as one: the default
        # source is ``strings``, so every observed address was recorded as
        # though a string sweep had produced it, which is the weakest claim
        # there is and the one the publish rule holds back.
        for row in data.get("hosts") or []:
            address = address_key(_first_str(row, "ip", "address", "host"))
            _add("ip", address, "sandbox")
            if isinstance(row, dict) and address:
                host_facts.setdefault(address, {}).update(
                    {k: row[k] for k in ("asn", "country_name") if row.get(k)}
                )
        for key in FLOW_ROWS:
            for row in data.get(key) or []:
                address = address_key(_first_str(row, "dst", "ip", "address"))
                _add("ip", address, "sandbox")
                if isinstance(row, dict) and address:
                    row = flow_row_read(row)
                    _made("ip", address, traffic_maker(row, viewing), whole)
                    _left_open("ip", address, row, whole)
                    flow_tally.add(index, address, row)
                    stated = row.get(SAMPLE_TREE_KEY)
                    # A page of a view cannot say that no flow to an address
                    # came from the tree: the one that did may be on another.
                    attributed.setdefault(address, []).append(
                        stated if whole or stated is True else None
                    )
                    image = str(row.get(FLOW_PROCESS_KEY) or "").strip()
                    if stated is False and image:
                        named = _flow_process_named(row, viewing)
                        outside.setdefault(address, _Processes()).add(named)
                    host = row.get(LINEAGE_KEY) == LINEAGE_LAUNCHER_UNSETTLED and bool(image)
                    # A page of a view cannot say no flow to the address is another's.
                    only_unsettled.setdefault(address, []).append(host and whole)
                    if host:
                        named = _flow_process_named(row, viewing)
                        unsettled.setdefault(address, _Processes()).add(named)
        for row in data.get("http") or []:
            host = _first_str(row, "host", "hostname")
            _add("domain", host, "sandbox")
            resolved.add(value_key("domain", host))
            # A request the sample made, and labelled as one: the default
            # source is ``strings``, so an observed URL used to be recorded as
            # though it had been read out of the file's bytes.
            url = _http_url(row, host)
            _add("url", url, "sandbox")
            asked_of = address_as_a_host(host)
            for made in traffic_makers(row, viewing):
                if asked_of and made is True:
                    # A request of the sample's tree reached the address it names.
                    attributed.setdefault(asked_of, []).append(True)
                if host:
                    _made("domain", value_key("domain", host), made, whole, "requests")
                if url:
                    _made("url", _fold_url_host(url), made, whole)
            _left_open("domain", value_key("domain", host) if host else "", row, whole)
            _left_open("url", _fold_url_host(url) if url else "", row, whole)
            if _flows_left_out(row):
                # The request names part of its flow id's processes.
                for part in (("domain", value_key("domain", host)), ("url", _fold_url_host(url))):
                    if part[1]:
                        tallies.setdefault(part, _MakerTally()).more = True
                if host:
                    asked = ("requests", value_key("domain", host))
                    source_tallies.setdefault(asked, _MakerTally()).more = True
            # The method and the user agent of one request record, never two
            # records' facts joined: the first record of the URL that names a
            # method gives both (its agent, or none where it states none);
            # until one does, the first record that states an agent gives it.
            method = _first_str(row, "method").upper() if isinstance(row, dict) else ""
            agent = request_user_agent(row, read_by) if isinstance(row, dict) else ""
            known_url = urls.get(_fold_url_host(url)) if url else None
            if known_url is not None and not known_url.method:
                if method:
                    known_url.method = method
                    known_url.user_agent = agent or None
                elif agent and not known_url.user_agent:
                    known_url.user_agent = agent

    _name_the_entries(ledger, urls, reading)

    # The job's own capture is of its own detonation.
    marking[0] = ObservedIn(detonation=FIRST_DETONATION)
    # The addresses a conversation of the capture is with, which the rule's
    # sentence on an address no flow row reaches states beside it.
    conversations = _capture_conversation_addresses(ledger)
    for address in conversations:
        _add("ip", address, "sandbox")
    captured = set(conversations)
    for _entry, data in _payloads(ledger, "pcap"):
        sni = data.get("sni")
        for name in sni if isinstance(sni, dict | list) else []:
            _add("domain", str(name), "sandbox")
            tls_names.add(value_key("domain", str(name)))
    marking[0] = None

    for _entry, data in _payloads(ledger, "file_iocs", "text_iocs"):
        for row in data.get("iocs") or []:
            # A row of this block carries no note, so a URL that may end earlier
            # is its shorter reading here.
            if isinstance(row, dict) and row.get("notes") != URL_MAY_END_EARLIER:
                _add(str(row.get("kind") or ""), str(row.get("value") or ""), "strings")

    # What a recovering tool decoded out of the file — FLOSS, the static
    # decoder — read from the file's bytes like the sweep's rows, and so of
    # the sweep's source: the publish rule's emulation gate decides each one.
    for text in recovered:
        for kind, value in cell_network_values(text, None):
            _add(kind, value, "strings")

    kept: dict[tuple[str, str], list[str]] = {}
    for artifact in (
        a for isr in (isrs or {}).values() for a in getattr(isr, "artifacts", None) or []
    ):
        source = str(getattr(artifact, "source", "") or "").strip()
        by = f"an artifact of the {source} analyst" if source else "an analyst artifact"
        asked_for = _kind_of(artifact) in _KEEPING_KINDS
        for kind, value in kept_network_values(artifact):
            if not asked_for and not (sightings or {}).get(value_key(kind, value)):
                continue
            _add(kind, value, "analyst")
            kept_key = (kind, value.strip().lower().rstrip("."))
            if by not in kept.setdefault(kept_key, []):
                kept[kept_key].append(by)

    rows: list[NetworkIP | NetworkDomain | NetworkURL] = [
        *network.ips,
        *network.domains,
        *network.urls,
    ]
    # The successful entries (the ones a sighting reads) by the id and tool a
    # sighting names, and each one's text outside its record parts, read once
    # per entry: two entries may share an id (a run without a container
    # numbers its own), and each is read for itself.
    of_sighting: dict[tuple[str, str], list[LedgerEntry]] = {}
    for entry in ledger or []:
        if entry.ok:
            of_sighting.setdefault((entry.id, entry.tool), []).append(entry)
    texts_outside: dict[int, str] = {}
    for row in rows:
        sighted = (sightings or {}).get(_listed_key(row)) or []
        if row.source == "analyst" and any(
            (eid, tool) not in of_sighting
            or any(_held_outside_records(e, row, texts_outside) for e in of_sighting[(eid, tool)])
            for eid, tool in sighted
        ):
            # Text inside a tool's answer — any tool's, a sandbox's included —
            # is a string the tool printed, not an observation of the sample:
            # only a structured network record (above) makes a sandbox row.
            row.source = "strings"
    for domain in network.domains:
        key = value_key("domain", domain.fqdn)
        domain.capture_only = (
            domain.source == "sandbox" and key in tls_names and key not in resolved
        )

    _state_sandbox_facts(network, attributed, host_facts, outside)
    for domain in network.domains:
        if domain.source == "sandbox":
            # A name's own HTTP records, the DNS records that name their own
            # process, and the flows to every address it resolved to. A name
            # the report gives part of its addresses (``resolved_ips_partial``)
            # reads those flows as a page's: a flow to an address withheld may
            # be the sample's.
            tally = _MakerTally()
            key = value_key("domain", domain.fqdn)
            own = tallies.get(("domain", key))
            if own is not None:
                tally.take(own)
            counted: list[tuple[str, _MakerTally]] = []
            for address in domain.resolved_ips:
                flows = tallies.get(("ip", address_key(address)))
                if flows is not None:
                    tally.take(flows, _ADDRESS_MAKERS_NAMED, in_part=domain.resolved_ips_partial)
                    counted.append((spelled.get(address_key(address), address), flows))
            tally.state(domain)
            if (left := tally.left_beside()) is not None:
                network.named_beside[domain.fqdn] = left
            if domain.made_by is not None:
                domain.made_by.sources = _maker_sources(
                    tally,
                    [source_tallies.get((kind, key)) for kind in ("requests", "lookups")],
                    counted,
                )
    for request in network.urls:
        if request.source == "sandbox":
            url_tally = tallies.get(("url", _fold_url_host(request.url)), _MakerTally())
            url_tally.state(request)
            if (left := url_tally.left_beside()) is not None:
                network.named_beside[request.url] = left
    for ip in network.ips:
        answers = makers.get(("ip", ip.address), [])
        if (
            ip.sample_process_tree is None
            and answers
            and all(isinstance(a, tuple) and a[0] == "unlisted" for a in answers)
        ):
            unlisted = _Processes()
            for answer in answers:
                if isinstance(answer, tuple):
                    unlisted.add(answer[1])
            ip.unlisted_processes = unlisted.names()
        if (
            ip.sample_process_tree is None
            and unsettled.get(ip.address)
            and all(only_unsettled.get(ip.address) or [False])
        ):
            # Only where every flow to it names such a host, as for the
            # processes the task does not list.
            ip.launcher_unsettled_processes = unsettled[ip.address].names()
        ip.flow_reading = flow_tally.reading(ip.address, captured=ip.address in captured)
    _state_who_kept(network, kept, isrs)
    for ip in network.ips:
        ip.observed_in = stated_marks(observed.get(("ip", ip.address), ()))
    for domain in network.domains:
        domain.observed_in = stated_marks(observed.get(("domain", domain.fqdn), ()))
    for request in network.urls:
        request.observed_in = stated_marks(observed.get(("url", request.url), ()))
    return network if (network.domains or network.ips or network.urls) else None


def _name_the_entries(
    ledger: list[LedgerEntry], urls: Mapping[str, NetworkURL], reading: Any
) -> None:
    """Write on each observed request of ``urls`` the entries that list it as its row states it.

    The first network view of each detonation with a request record of the URL, the
    method and the user agent the row prints. Read from the ledger's views also where
    the block was read from the job's whole report, which is no entry; a request only
    that report holds names none. ``reading`` is the reader of the job's report.
    """
    from malspark.schemas.sandbox_document import ENTRY_READER_KEY

    given: dict[str, dict[str, str]] = {}
    for entry, data in _payloads(ledger, "sandbox_network", detonations=True):
        read_by = reading_of_run(data.get(ENTRY_READER_KEY)) if later_detonation(entry) else reading
        for row in data.get("http") or []:
            url = _http_url(row, _first_str(row, "host", "hostname"))
            key = _fold_url_host(url) if url else ""
            held = urls.get(key)
            if held is None or not isinstance(row, dict):
                continue
            stated = (_first_str(row, "method").upper(), request_user_agent(row, read_by) or "")
            if stated == (held.method or "", held.user_agent or ""):
                given.setdefault(key, {}).setdefault(observed_mark(entry).detonation, entry.id)
    for key, entries in given.items():
        urls[key].evidence_ids = [*entries.values()]


def _capture_conversation_addresses(ledger: list[LedgerEntry]) -> list[str]:
    """The address of each conversation of the job's capture, in the order the capture holds them.

    Read from the capture of the job's own detonation (:func:`_payloads`); a
    conversation whose host only sent to the sandbox is left out, since the
    sandbox did not contact it.
    """
    addresses: list[str] = []
    for _entry, data in _payloads(ledger, "pcap"):
        for row in data.get("conversations") or []:
            if isinstance(row, dict) and row.get("inbound_only"):
                continue
            address = address_key(_first_str(row, "dst", "ip", "address"))
            if address:
                addresses.append(address)
    return addresses


def _record_parts(entry: LedgerEntry) -> tuple[str, ...]:
    """The paths of an entry's answer its kind declares a record (dotted, ``*`` a list)."""
    from malspark.core.builtin_declarations import RECORD_PARTS_OF_KIND

    if not entry.ok or not isinstance(entry.structured, dict):
        return ()
    return RECORD_PARTS_OF_KIND.get(tool_kinds.kind_of(entry), ())


def without_record_parts(value: Any, paths: Iterable[str]) -> Any:
    """``value`` without what the dotted ``paths`` name: ``*`` is each element of a list.

    A copy of the containers on a path, never of what they hold beside it;
    linear in the parts the paths walk through.
    """
    split = [path.split(".") for path in paths if path]

    def strip(node: Any, rests: list[list[str]]) -> Any:
        if not rests:
            return node
        if isinstance(node, list):
            inner = [rest[1:] for rest in rests if rest[0] == "*"]
            return [strip(item, inner) for item in node] if inner else node
        if not isinstance(node, dict):
            return node
        out: dict[str, Any] = {}
        for key, held in node.items():
            # ``*`` names a list's elements, never a key of that name.
            here = [rest for rest in rests if rest[0] == key and key != "*"]
            if any(len(rest) == 1 for rest in here):
                continue
            out[key] = strip(held, [rest[1:] for rest in here])
        return out

    return strip(value, split)


def _held_outside_records(
    entry: LedgerEntry, row: NetworkIP | NetworkDomain | NetworkURL, outside: dict[int, str]
) -> bool:
    """Whether ``entry``'s answer holds the row's value outside the parts that are its record.

    An answer with no record part is text throughout. ``outside`` holds each
    entry's text outside its record parts, keyed by the entry itself.
    """
    from malspark.agents._indicator_denylists import whole_value_in

    parts = _record_parts(entry)
    if not parts:
        return True
    if id(entry) not in outside:
        rest = without_record_parts(entry.structured, parts)
        outside[id(entry)] = " ".join(_said_in(rest)).lower()
    if isinstance(row, NetworkIP):
        kind, value = "ip", row.address
    elif isinstance(row, NetworkDomain):
        kind, value = "domain", row.fqdn
    else:
        kind, value = "url", row.url
    return whole_value_in(searched_spelling(kind, value).lower(), outside[id(entry)])


def _listed_key(row: NetworkIP | NetworkDomain | NetworkURL) -> str:
    """A network row's value as :func:`tool_sightings` keys it."""
    if isinstance(row, NetworkIP):
        return value_key("ip", row.address)
    if isinstance(row, NetworkDomain):
        return value_key("domain", row.fqdn)
    return value_key("url", row.url)


def value_key(kind: str, value: Any) -> str:
    """One spelling of a value for every lookup: the key the table merges its rows by.

    ``indicator_fingerprint`` decides what two writers of one value share, so
    a lookup answers for exactly the values that share a row: a value whose
    case is part of it (a mutex, a user agent, a POSIX path, a URL's path and
    its user part) keeps its case here as there. A path and a registry key are
    written with backslashes, one separator for a run of them. An address is
    read by ``address_key``, the form the network rows are written in.
    """
    text = str(value or "").strip()
    if kind == "ip":
        canonical = address_key(text.strip("[]"))
        if _parses_as_an_address(canonical):
            return canonical
    key = indicator_fingerprint(kind, text)[1]
    if kind == "path" or kind in REGISTRY_KINDS:
        return key.replace("/", "\\")
    return key


def _strings_in(value: Any) -> Iterator[str]:
    """Every string a structured answer holds, its keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings_in(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings_in(item)
    elif value is not None and not isinstance(value, bool):
        yield str(value)


def _said_in(value: Any) -> Iterator[str]:
    """:func:`_strings_in`, each string that is a JSON document itself followed by its own
    strings read decoded (``written_forms.json_strings``)."""
    from malspark.agents._indicator_denylists import runs_read_alike
    from malspark.utils.written_forms import json_strings

    for held in _strings_in(value):
        yield held
        yield from map(runs_read_alike, json_strings(held))


def answers_kept_apart(
    ledger: Iterable[LedgerEntry], corpus: Any
) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """The answers the byte budget left out of the ledger, as the run's own copy holds them.

    Two values: the text of each successful entry that no longer holds its answer
    (``schemas.evidence.holds_its_answer``), by its id, read from ``corpus``; and the
    ``(entry id, tool)`` of each one the copy holds nothing of, which no search can read.
    """
    from malspark.agents.run_evidence_corpus import read_of_entry
    from malspark.schemas.evidence import holds_its_answer

    held: dict[str, str] = {}
    unread: list[tuple[str, str]] = []
    for entry in ledger:
        if not entry.ok or not entry.truncated or holds_its_answer(entry):
            continue
        text = read_of_entry(corpus, entry.id) if corpus is not None else ""
        if text:
            held[entry.id] = text
        else:
            unread.append((entry.id, entry.tool))
    return held, unread


def tool_sightings(
    ledger: list[LedgerEntry],
    values: Iterable[tuple[str, str]],
    kept_apart: Mapping[str, str] | None = None,
) -> tuple[dict[str, list[tuple[str, str]]], dict[str, list[tuple[str, str]]]]:
    """For each ``(kind, value)``, keyed by :func:`value_key`: the entries whose answer holds it.

    Two maps: the sightings, and the entries set apart because their call's
    arguments hold the value whole — such an answer may hold it only because
    the call passed it. The second is kept so the report names the answers it
    set apart where the search found the value in none.

    Every successful entry is read — its structured answer's strings and its
    text, and the text ``kept_apart`` holds of it (:func:`answers_kept_apart`)
    — and a value is found only as a value of its own
    (``whole_value_in``), so a longer token that happens to contain it does
    not count. An entry whose call arguments hold the value is not a sighting
    of it: a lookup's answer repeats the question it was asked. A value no
    answer holds maps to an empty list: the search read the answers it
    reads and found the value in none, which is all the report says of it.
    """
    from malspark.agents._indicator_denylists import whole_value_in

    texts = [
        (
            entry.id,
            entry.tool,
            " ".join(
                [
                    *_said_in(entry.structured),
                    *_said_in(read_text(entry)),
                    *_said_in((kept_apart or {}).get(entry.id, "")),
                ]
            ).lower(),
            " ".join(_said_in(entry.args)).lower(),
        )
        for entry in ledger or []
        if entry.ok
    ]
    # Each value is searched for as it is spelled (``searched_spelling``) and
    # keyed by ``value_key``: two spellings of one key (``/tmp/x``,
    # ``\\tmp\\x``) hold what either is seen in.
    spellings: dict[str, list[str]] = {}
    for kind, value in values:
        key = value_key(kind, value)
        for searched in searched_spellings(kind, value):
            if key and searched not in spellings.setdefault(key, []):
                spellings[key].append(searched)
    seen: dict[str, list[tuple[str, str]]] = {}
    queried: dict[str, list[tuple[str, str]]] = {}
    holders = _every_holder(
        [spelled for searched_as in spellings.values() for spelled in searched_as],
        [text for _eid, _tool, text, _asked in texts],
    )
    for key, searched_as in spellings.items():
        at = sorted({i for spelled in searched_as for i in holders.get(spelled.lower(), ())})
        holding = [
            (
                texts[i][0],
                texts[i][1],
                any(whole_value_in(spelled, texts[i][3]) for spelled in searched_as),
            )
            for i in at
        ]
        seen[key] = [(eid, tool) for eid, tool, was_asked in holding if not was_asked]
        queried[key] = [(eid, tool) for eid, tool, was_asked in holding if was_asked]
    return seen, queried


def _every_holder(literals: Iterable[str], haystacks: list[str]) -> dict[str, list[int]]:
    """``{literal: [index, ...]}``: each haystack that holds the literal as a value of its own.

    The answer of asking ``whole_value_in`` of every literal against every
    haystack, read without that product: ``first_holders`` reads the haystacks
    once for all the literals and finds each literal's first holder, and the
    search for a literal goes on after the holder it found, so a literal costs
    the haystacks it is held in, not every haystack.
    """
    from malspark.agents._indicator_denylists import first_holders

    found: dict[str, list[int]] = {}
    resume: dict[str, int] = {}
    for literal in dict.fromkeys(str(held or "").lower() for held in literals):
        if literal:
            resume[literal] = 0
            found[literal] = []
    while resume:
        by_offset: dict[int, list[str]] = {}
        for literal, offset in resume.items():
            by_offset.setdefault(offset, []).append(literal)
        resume = {}
        for offset, group in by_offset.items():
            for literal, index in first_holders(group, haystacks[offset:]).items():
                found[literal].append(offset + index)
                resume[literal] = offset + index + 1
    return found


def searched_spelling(kind: str, value: Any) -> str:
    """How a value is searched for in a tool's text: lower-cased as written, a trailing dot off.

    The text is the tool's own, so a path is searched with its own separators
    (``value_key`` writes one separator for indexing, which no text holds);
    an address is searched in its canonical form. It is also the key a report
    stored before ``value_key`` normalised URLs and paths keyed its sightings by.
    """
    if kind == "ip":
        return value_key(kind, value)
    return str(value or "").strip().lower().rstrip(".")


def searched_spellings(kind: str, value: Any) -> list[str]:
    """Each spelling a value is searched for: a registry key under every name of its hive."""
    said = searched_spelling(kind, value)
    if not said:
        return []
    return [one.lower() for one in hive_spellings(said)] if kind in REGISTRY_KINDS else [said]


def sighting_keys(kind: str, value: Any) -> list[str]:
    """The keys a value's sightings may be held under: ``value_key``, then the stored spellings.

    A stored report may hold a key in one case where ``value_key`` now keeps
    the case the value was written in.
    """
    key = value_key(kind, value)
    return list(dict.fromkeys(k for k in (key, key.lower(), searched_spelling(kind, value)) if k))


# The artifact kinds that list a network value as an indicator: the analyst's
# structured list of what it holds to be infrastructure. Nothing else lists —
# a table of contacted hosts is a transcription of what the sandbox saw, and one
# live run's analysts wrote exactly such observations down while calling them
# noise. These kinds are the ones asked for. Any other is read by its words
# (:func:`_keeps_values`), which do not say whose a value is, so of its table a
# value is taken only where an answer of the run holds it
# (:func:`network_from_ledger`). A listing is stated beside the row and never
# publishes it (``_state_who_kept``).
_KEEPING_KINDS = frozenset(
    {
        "endpoints",
        "endpoint",
        "network",
        "iocs",
        "ioc",
        "indicators",
        "c2",
        "network_iocs",
        "c2_endpoints",
    }
)
# The words of any other kind that say its table lists indicators, those of a
# note a file carries, and those that say it copies traffic the run observed or
# that its values are no indicators, which win over every other word: such a
# table is never read as a listing.
_INDICATOR_WORDS = frozenset(
    {
        "ioc",
        "iocs",
        "indicator",
        "indicators",
        "c2",
        "endpoint",
        "endpoints",
        "contact",
        "contacts",
        "address",
        "addresses",
        "url",
        "urls",
        "domain",
        "domains",
    }
)
_NOTE_WORDS = frozenset({"note", "notes"})
_TRANSCRIPT_WORDS = frozenset(
    """
    observed seen traffic flow flows contacted connected requested queried resolved captured dns
    sandbox pcap
    """.split()
)
# The words that say a table's values are not indicators, not known to be, or somebody else's.
_DENYING_WORDS = frozenset(
    """
    not no non never without benign legitimate legit clean good safe trusted harmless false negative
    expected other decoy decoys ruled excluded exclude exclusions ignored ignore filtered rejected
    discarded dismissed removed skipped unrelated irrelevant unconfirmed unverified allowlist
    allowlisted whitelist whitelisted allowed noise related similar previous reference references
    sinkhole sinkholes sinkholed
    """.split()
)
# The kinds where an untyped cell is read as an address, a name or a URL: a
# list of endpoints is nothing but those. An IOC list holds file names, hashes
# and mutexes beside them, so its rows are read only where typed.
_BARE_VALUE_KINDS = frozenset({"endpoints", "endpoint", "c2", "c2_endpoints"})
# The words a row names its value's type by, network and otherwise.
_TYPE_ALIASES = {
    "ip": "ip",
    "ipv4": "ip",
    "ipv6": "ip",
    "address": "ip",
    "ip_address": "ip",
    "ip address": "ip",
    "addr": "ip",
    "domain": "domain",
    "host": "domain",
    "hostname": "domain",
    "fqdn": "domain",
    "domain name": "domain",
    "url": "url",
    "uri": "url",
}
_OTHER_TYPES = frozenset(
    {
        "file",
        "filename",
        "file_name",
        "file name",
        "path",
        "file_path",
        "filepath",
        "mutex",
        "registry",
        "registry_key",
        "key",
        "hash",
        "md5",
        "sha1",
        "sha256",
        "process",
        "command",
        "string",
        "email",
        "other",
    }
)
# A name whose last label is a file's extension is a file, not a host,
# including the extensions that are also top-level domains.
FILE_LABELS = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "js",
        "jse",
        "hta",
        "wsf",
        "dat",
        "bin",
        "txt",
        "log",
        "tmp",
        "ini",
        "cfg",
        "conf",
        "json",
        "xml",
        "lnk",
        "scr",
        "ocx",
        "drv",
        "msi",
        "jar",
        "zip",
        "rar",
        "7z",
        "gz",
        "tar",
        "iso",
        "img",
        "cab",
        "py",
        "pyc",
        "sh",
        "so",
        "pl",
        "rs",
        "md",
        "ps",
        "mov",
        "app",
        "apk",
        "dmg",
        "pkg",
        "deb",
        "rpm",
        "elf",
        "doc",
        "docx",
        "docm",
        "xls",
        "xlsx",
        "xlsm",
        "ppt",
        "pptx",
        "pdf",
        "rtf",
        "html",
        "htm",
        "php",
        "asp",
        "aspx",
        "db",
        "sqlite",
        "png",
        "jpg",
        "gif",
        "mp4",
        "mp3",
        "bak",
        "vbe",
        "cpl",
    }
)
_HOST_PORT_RE = re.compile(r"^\[?([0-9a-fA-F:.]+?)\]?:(\d{1,5})$")


def _kind_of(artifact: Any) -> str:
    return artifact_kind(getattr(artifact, "kind", ""))


def artifact_kind(kind: Any) -> str:
    """An artifact's kind as one spelling: lower case, spaces and hyphens as underscores."""
    return re.sub(r"[\s-]+", "_", str(kind or "").strip().lower())


def _kind_words(kind: str) -> frozenset[str]:
    return frozenset(artifact_kind(kind).split("_"))


def _keeps_values(kind: str) -> bool:
    """Whether a table of ``kind`` lists network values as indicators.

    A kind that is asked for (:data:`_KEEPING_KINDS`), or one whose words say
    it lists indicators or what a note says, unless they say that it copies
    observed traffic or that its values are none.
    """
    if kind in _KEEPING_KINDS:
        return True
    words = _kind_words(kind)
    return bool(words & (_INDICATOR_WORDS | _NOTE_WORDS)) and not words & (
        _TRANSCRIPT_WORDS | _DENYING_WORDS
    )


# The artifact kinds whose typed rows list IOCs of any kind, and the non-network
# kinds read from them; a network value in them is ``kept_network_values``'.
_IOC_LIST_KINDS = frozenset({"iocs", "ioc", "indicators"})
_LISTED_IOC_KINDS = frozenset({"mutex", "path", "registry"})
# The persistence kinds whose target is an indicator, as the IOC table types it.
_LISTED_PERSISTENCE_KINDS = {
    "registry_run": "registry",
    "scheduled_task": "scheduled_task",
    "service": "service",
    "systemd_service": "service",
}


# The headings an analyst's listing names its type, its value and its payload
# under, each list in the order a heading is preferred: a persistence table
# headed "Kind | Target | Value" holds the target under "Target" and what was
# written under "Value".
_LISTED_TYPE_HEADINGS = (
    "type",
    "kind",
    "mechanism",
    "category",
    "method",
    "ioc type",
    "indicator type",
    "field",
    "label",
)
_LISTED_VALUE_HEADINGS = (
    "target",
    "location",
    "key",
    "registry key",
    "path",
    "file",
    "service",
    "task",
    "name",
    "indicator",
    "ioc",
    "value",
)
_LISTED_PAYLOAD_HEADINGS = (
    "payload",
    "command",
    "command line",
    "commandline",
    "binary",
    "image",
    "executable",
    "program",
    "data",
)


def listed_columns(columns: Iterable[Any] | None) -> tuple[int, int, int | None] | None:
    """``(type, value, payload)`` columns a listing's headings name, or ``None``.

    ``None`` when the headings do not name both a type and a value column, and
    the row is read by position (type, value, payload), as a listing with no
    headings is. Named, the payload is the column a payload heading names, or
    a second ``value`` column; otherwise the first cell past the headings,
    which only a row longer than its headings holds.
    """
    headings = [str(h or "").strip().lower() for h in columns or []]

    def _first(names: tuple[str, ...], taken: tuple[int, ...] = ()) -> int | None:
        for name in names:
            for index, heading in enumerate(headings):
                if heading == name and index not in taken:
                    return index
        return None

    typed = _first(_LISTED_TYPE_HEADINGS)
    if typed is None:
        return None
    valued = _first(_LISTED_VALUE_HEADINGS, (typed,))
    if valued is None:
        return None
    payload = _first(_LISTED_PAYLOAD_HEADINGS, (typed, valued))
    if payload is None:
        payload = _first(("value",), (typed, valued))
    if payload is None:
        # No heading names one: the first cell past the headings, which a row
        # longer than them (a merged artifact's payload) holds.
        payload = len(headings)
    return typed, valued, payload


def listed_cells(cells: list[str], columns: tuple[int, int, int | None] | None) -> list[str]:
    """``[type, value, payload]`` of one listed row, read by its headings where they name them.

    By position — the row's own cells — when the headings name no columns or
    the row is too short for them.
    """
    if columns is None:
        return cells
    typed, valued, payload = columns
    if max(typed, valued) >= len(cells):
        return cells
    return [
        cells[typed],
        cells[valued],
        cells[payload] if payload is not None and payload < len(cells) else "",
    ]


def listed_non_network_values(
    kind: Any, rows: Iterable[Any], columns: Iterable[Any] | None = None
) -> list[tuple[str, str, str]]:
    """``(IOC kind, value, payload)`` for each non-network value an analyst's table lists.

    An IOC list's row typed as a mutex, a path or a registry key, and a
    persistence table's Run key, scheduled task or service target. Read the
    same way from an artifact at build time and from its Appendix A section
    of a stored report, so both answer alike. Each row is read by the
    ``columns`` its headings name (:func:`listed_columns`), by position when
    they name none.
    """
    kind = artifact_kind(kind)
    named = listed_columns(columns)
    out: list[tuple[str, str, str]] = []
    for row in rows:
        cells = [str(cell).strip() for cell in row] if isinstance(row, list | tuple) else []
        cells = listed_cells(cells, named)
        if len(cells) < 2 or not cells[1]:
            continue
        if kind in _IOC_LIST_KINDS:
            ioc = _string_kind(cells[0])
            if ioc in _LISTED_IOC_KINDS:
                out.append((ioc, cells[1], ""))
        elif kind == "persistence":
            ioc = _LISTED_PERSISTENCE_KINDS.get(cells[0].lower(), "")
            if ioc:
                out.append((ioc, cells[1], cells[2] if len(cells) > 2 else ""))
    return out


def listing_kind(kind: Any) -> str:
    """``persistence``, ``values`` (a table whose values reach the IOC table), or ``""``."""
    kind = artifact_kind(kind)
    if kind == "persistence":
        return "persistence"
    return "values" if _keeps_values(kind) or kind in _IOC_LIST_KINDS else ""


def analyst_listed_values(isrs: dict[str, AgentISR] | None) -> list[tuple[str, str]]:
    """Every ``(kind, value)`` an analyst's artifact lists, network or not, for the sightings."""
    values: list[tuple[str, str]] = []
    for isr in (isrs or {}).values():
        for artifact in getattr(isr, "artifacts", None) or []:
            values.extend(kept_network_values(artifact))
            values.extend(
                (kind, value)
                for kind, value, _payload in listed_non_network_values(
                    getattr(artifact, "kind", ""),
                    _rows_of(artifact),
                    getattr(artifact, "columns", None),
                )
            )
    return list(dict.fromkeys(values))


# The headings that name a table's type column and its value column.
_TYPE_HEADINGS = frozenset({"type", "kind", "category", "ioc type", "indicator type"})
_VALUE_HEADINGS = frozenset(
    {"value", "indicator", "ioc", "observable", "address", "host", "domain", "url", "endpoint"}
)
_PORT_SUFFIX_RE = re.compile(r"[:/]\s*port$")
# The most words a type cell holds; a longer cell is a note.
_TYPE_CELL_WORDS = 3


def _of_kind(found: list[tuple[str, str]], hint: str) -> list[tuple[str, str]]:
    """``found`` when it holds a value of the row's type, else nothing.

    A URL row's value may be a bare name, which the model typed as the host.
    """
    wanted = ("url", "domain") if hint == "url" else (hint,)
    return found if any(kind in wanted for kind, _value in found) else []


def _type_word(cell: str) -> str | None:
    """The type a cell names, normalised, or ``None`` when it names none.

    Lower-cased, a ``:port`` or ``/port`` suffix taken off and the last word
    read, so "C2 domain" is ``domain``, "IP Address" is ``address`` and
    "ip:port" is ``ip``.
    """
    text = _PORT_SUFFIX_RE.sub("", str(cell or "").strip().lower()).strip()
    if not text:
        return None
    if text in _TYPE_ALIASES or text in _OTHER_TYPES:
        return text
    words = text.split()
    if len(words) > _TYPE_CELL_WORDS:
        # A sentence that happens to end in a type word is a note, not a type:
        # "C2 of the dropped file" types nothing.
        return None
    last = words[-1]
    return last if last in _TYPE_ALIASES or last in _OTHER_TYPES else None


def _heading_columns(artifact: Any) -> tuple[int, int] | None:
    """The type column and the value column a table's headings name, when they name both."""
    headings = [str(h or "").strip().lower() for h in getattr(artifact, "columns", None) or []]
    typed = next((i for i, h in enumerate(headings) if h in _TYPE_HEADINGS), None)
    valued = next((i for i, h in enumerate(headings) if h in _VALUE_HEADINGS), None)
    if typed is None or valued is None or typed == valued:
        return None
    return typed, valued


def kept_network_values(artifact: Any) -> list[tuple[str, str]]:
    """The addresses, names and URLs an analyst's artifact keeps, each as ``(kind, value)``.

    Only an artifact of a keeping kind keeps anything: ``endpoints``,
    ``network``, ``iocs``, ``c2`` and their plain spellings, and a kind whose
    words say the same (:func:`_keeps_values`), read only where a row types
    its value. A table of notes labels its rows in words of its own, which type
    nothing: a cell of one that is a whole URL is read, and a typed row only
    where the kind says besides that it lists indicators. A row has at most one
    type cell: the column a heading names ``type``, or else the first cell that
    names a type ("C2 domain", "IP Address", "ip:port" included). A type
    applies to one value cell only — the heading's value column, or the cell
    after the type cell (before it when the type is the last cell) — and a name
    typed as a domain, host or URL is the model's statement, kept whatever its
    TLD. A row whose type cell names a non-network type (a file, a path, a
    hash) keeps nothing. Every other cell, and every cell of an untyped row, is
    read untyped, and only in an endpoints or C2 list: an address is kept, a
    name only when it could be a host and does not end in a file's extension.
    """
    kind = _kind_of(artifact)
    if not _keeps_values(kind):
        return []
    words = _kind_words(kind)
    return _network_values_in(
        artifact,
        kind in _BARE_VALUE_KINDS,
        typed=kind in _KEEPING_KINDS or bool(words & _INDICATOR_WORDS),
        whole_urls=kind not in _KEEPING_KINDS and bool(words & _NOTE_WORDS),
    )


def typed_rows_not_kept(kind: Any, rows: list[list[str]], columns: list[str]) -> int:
    """How many rows of an analyst's table type a network value the words of its kind keep unread.

    ``0`` for a table whose kind lists indicators: its typed rows are read
    (:func:`kept_network_values`).
    """
    tables = [SimpleNamespace(kind=kind, rows=[row], columns=columns) for row in rows]
    return sum(
        bool(_network_values_in(table, False)) and not kept_network_values(table)
        for table in tables
    )


def _network_values_in(
    artifact: Any, bare: bool, *, typed: bool = True, whole_urls: bool = False
) -> list[tuple[str, str]]:
    """The network values a table's rows hold, by :func:`kept_network_values`'s rules.

    ``typed`` reads the value a row types, ``bare`` the untyped cells too, and
    ``whole_urls`` those of them that are a URL with its scheme.
    """
    rows = _rows_of(artifact)
    single = getattr(artifact, "value", None)
    if not rows and single and bare:
        rows = [[str(single)]]
    headed = _heading_columns(artifact)
    out: list[tuple[str, str]] = []

    def _keep(found: list[tuple[str, str]]) -> None:
        for item in found:
            if item not in out:
                out.append(item)

    for row in rows:
        type_at: int | None
        value_at: int | None
        if headed is not None and max(headed) < len(row):
            type_at, value_at = headed
            word = _type_word(row[type_at])
        else:
            type_at = next((i for i, cell in enumerate(row) if _type_word(cell)), None)
            word = _type_word(row[type_at]) if type_at is not None else None
            if type_at is None:
                value_at = None
            elif type_at + 1 < len(row):
                value_at = type_at + 1
            else:
                value_at = type_at - 1 if type_at > 0 else None
        if word in _OTHER_TYPES:
            continue
        hint = _TYPE_ALIASES.get(word) if word and typed else None
        if hint is not None and value_at is not None:
            found = _of_kind(cell_network_values(row[value_at], hint), hint)
            if not found and headed is None and type_at and value_at == type_at + 1:
                # Value first, a note after the type ("relay.top", "domain",
                # "C2"): the cell after the type is no value of it, so the
                # value is the one before.
                value_at = type_at - 1
                found = _of_kind(cell_network_values(row[value_at], hint), hint)
            _keep(found)
        if whole_urls and hint is None:
            for cell in row:
                if "://" in cell:
                    _keep(cell_network_values(cell, None))
        if not bare:
            continue
        for index, cell in enumerate(row):
            if index in (type_at, value_at) and hint is not None:
                continue
            if index == type_at:
                continue
            _keep(cell_network_values(cell, None))
    return out


def cell_network_values(cell: str, hint: str | None) -> list[tuple[str, str]]:
    """What one cell holds: a URL and its host, an address, or a name; nothing otherwise."""
    from malspark.extractors.network_extractor import (
        host_is_public,
        host_rides_a_url,
        url_host,
    )

    text = str(cell or "").strip().strip("'\"`")
    if not text or " " in text:
        return []
    if "://" in text:
        host = url_host(text)
        out = [("url", text)]
        as_address = _address_of(host) if host else ""
        if as_address:
            out.append(("ip", as_address))
        elif host and host_rides_a_url(host):
            # A well-known host is kept only as itself, never through a URL on
            # it, and so is a tenant's name on shared hosting.
            out.append(("domain", host))
        return out
    as_address = _address_of(text)
    if as_address:
        return [("ip", as_address)]
    name = text.lower().rstrip(".")
    if ":" in name:
        name = name.rsplit(":", 1)[0] if name.rsplit(":", 1)[1].isdigit() else name
    if hint in ("domain", "url"):
        # Typed by the row itself: the model's own statement, kept as written —
        # a private-use name, and a name under a TLD that is also a file extension
        # (.zip, .mov, .app), included. The export's own rule answers the rest.
        return [("domain", name)] if "." in name else []
    # Untyped, in an endpoints or C2 list: a name is a host only when it could
    # be one and does not end in a file's extension.
    if "." not in name or not host_is_public(name):
        return []
    if name.rsplit(".", 1)[-1] in FILE_LABELS:
        return []
    return [("domain", name)]


# The forms :func:`path_or_host_form` reads a value written without a scheme as.
# A name on the analysed machine: a name in its device namespace, a file on one
# of its volumes, a path it resolves itself, a registry path.
FORM_DEVICE = "device"
FORM_VOLUME = "volume"
FORM_LOCAL = "local"
FORM_REGISTRY = "registry"
# A network path whose host is written after ``\\`` (or ``UNC\`` after a
# namespace prefix), one written after ``//``, and a URL written with backslashes.
FORM_SHARE = "share"
FORM_SLASHES = "slashes"
FORM_URL = "url"
# A host whose every backslash escapes a dot, and anything else.
FORM_ESCAPED = "escaped"
FORM_OTHER = "other"
# The forms that name no host: nothing in them is asked whether a host answers.
NO_HOST_FORMS = frozenset({FORM_DEVICE, FORM_VOLUME, FORM_LOCAL, FORM_REGISTRY})

# ``\\.\``, ``\\?\``, ``\??\`` and their slash spellings: the Win32 and NT
# namespace of the analysed machine, which names no host.
_NAMESPACE_RE = re.compile(r"^(?:\\\\[.?]\\|\\\?\?\\|//[.?]/)")
_NAMESPACE_SHARE_RE = re.compile(r"UNC[\\/]([^\\/]+)", re.IGNORECASE)
_DRIVE_RE = re.compile(r"[A-Za-z]:(?:[\\/]|$)")
# A scheme of two characters or more (one is a drive) and two separators, a
# backslash among them.
_BACKSLASH_URL_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]+):([\\/]{2})")
_URL_AUTHORITY_RE = re.compile(r"[^\\/?#]*")
_SHARE_RE = re.compile(r"^(\\\\|//)([^\\/]+)")
# The WebClient's spelling of a share's port and of TLS after its host.
_WEBDAV_SUFFIX_RE = re.compile(r"@(?:SSL)?(?:@?\d+)?$", re.IGNORECASE)
# A host followed by ``:port``: a bracketed address, or a host holding no other colon.
_HOST_WITH_PORT_RE = re.compile(r"^(\[[^\]]*\]|[^:\[\]]+):\d{1,5}$")
_ESCAPED_DOTS_RE = re.compile(r"(?:[^\\/]|\\\.)+")
_ROOTED_RE = re.compile(r"^[\\/](?![\\/])")
_ENVIRONMENT_RE = re.compile(r"^%[^%\\/]+%(?:[\\/]|$)")
_RELATIVE_RE = re.compile(r"^(?:~|\.{1,2})[\\/]")
_HIVE_RE = re.compile(r"^(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)(?:[\\/]|$)", re.IGNORECASE)


class PathOrHostForm(NamedTuple):
    """What a value written without a scheme is (:func:`path_or_host_form`).

    ``host`` is the host a network form names, as written, with no port or
    WebDAV suffix, and ``at`` the start and end of its place in the value
    (for a URL, of the authority); ``""`` and ``(-1, -1)`` where it names none.
    """

    form: str
    host: str = ""
    at: tuple[int, int] = (-1, -1)


def path_or_host_form(text: str) -> PathOrHostForm:
    """The form of a value written without a scheme, read from its separators alone.

    Asked in this order: a namespace prefix (``\\\\.\\``, ``\\\\?\\``,
    ``\\??\\`` or ``//./``, ``//?/``) names the analysed machine, so what
    follows it is a device name, a file on a local volume (a drive) or the
    long-path spelling of a share (``UNC\\host\\``); a URL written with
    backslashes (``http:\\\\host\\a``) names the host its forward slashes
    would; ``\\\\host\\`` is a share, its WebDAV ``@SSL`` or ``@port`` and a
    ``:port`` off the host, and ``//host/`` a network path or a scheme-relative URL, the host
    true of both; a host whose every backslash escapes a dot is a host; a
    drive, a single root, an ``%VARIABLE%``, ``~``, ``.`` or ``..`` start a
    path the machine resolves, and a hive name a registry path. Anything else,
    and any value holding ``://``, is ``other``. Nothing here names a device,
    a pipe or a tool. The value is read as given; the caller trims it.
    """
    if "://" in text:
        return PathOrHostForm(FORM_OTHER)
    namespace = _NAMESPACE_RE.match(text)
    if namespace:
        rest = text[namespace.end() :]
        share = _NAMESPACE_SHARE_RE.match(rest)
        if share:
            return _share_form(text, namespace.end() + share.start(1), share.group(1))
        return PathOrHostForm(FORM_VOLUME if _DRIVE_RE.match(rest) else FORM_DEVICE)
    url = _BACKSLASH_URL_RE.match(text)
    if url and "\\" in url.group(2):
        from malspark.extractors.network_extractor import url_host

        start = url.end()
        authority = _URL_AUTHORITY_RE.match(text, start)
        end = authority.end() if authority else start
        return PathOrHostForm(FORM_URL, url_host(text.replace("\\", "/")), (start, end))
    share = _SHARE_RE.match(text)
    if share:
        found = _share_form(text, share.start(2), share.group(2))
        return found if share.group(1) == "\\\\" else found._replace(form=FORM_SLASHES)
    if "\\." in text and _ESCAPED_DOTS_RE.fullmatch(text):
        return PathOrHostForm(FORM_ESCAPED)
    if _DRIVE_RE.match(text):
        return PathOrHostForm(FORM_VOLUME)
    if _HIVE_RE.match(text):
        return PathOrHostForm(FORM_REGISTRY)
    if _ROOTED_RE.match(text) or _ENVIRONMENT_RE.match(text) or _RELATIVE_RE.match(text):
        return PathOrHostForm(FORM_LOCAL)
    return PathOrHostForm(FORM_OTHER)


def _share_form(text: str, start: int, segment: str) -> PathOrHostForm:
    """A share whose host segment starts at ``start``, its WebDAV suffix and port off the host."""
    host = _WEBDAV_SUFFIX_RE.sub("", segment)
    port = _HOST_WITH_PORT_RE.match(host)
    if port:
        host = port.group(1)
    return PathOrHostForm(FORM_SHARE, host, (start, start + len(host)))


def _address_of(text: str) -> str:
    """``text`` as a canonical address, with a port or brackets taken off, or ``""``."""
    candidate = text.strip()
    match = _HOST_PORT_RE.match(candidate)
    if match and (candidate.startswith("[") or candidate.count(":") == 1):
        candidate = match.group(1)
    candidate = candidate.strip("[]")
    return address_key(candidate) if _parses_as_an_address(candidate) else ""


def _state_sandbox_facts(
    network: NetworkIOCs,
    attributed: dict[str, list[bool | None]],
    host_facts: dict[str, dict[str, Any]],
    outside: dict[str, _Processes] | None = None,
) -> None:
    """Each address's process attribution, resolver fact and AS, as the sandbox recorded them.

    Attributed to the sample's tree when any flow to it came from the tree; to
    another process when every flow the report attributes did, and then the
    processes the report names for those flows are stated; unattributed when
    the report attributes none. A fact the report does not state stays
    ``None``.
    """
    from malspark.extractors.network_extractor import is_public_resolver

    for ip in network.ips:
        answers = attributed.get(ip.address, [])
        if any(answer is True for answer in answers):
            ip.sample_process_tree = True
        elif answers and all(answer is False for answer in answers):
            ip.sample_process_tree = False
            named = (outside or {}).get(ip.address)
            ip.outside_processes = named.names() if named is not None else []
        ip.public_resolver = is_public_resolver(ip.address)
        facts = host_facts.get(ip.address, {})
        if facts.get("asn") and not ip.asn:
            ip.asn = str(facts["asn"])
        if facts.get("country_name") and not ip.geo:
            ip.geo = str(facts["country_name"])


def _state_who_kept(
    network: NetworkIOCs,
    kept: dict[tuple[str, str], list[str]],
    isrs: dict[str, AgentISR] | None,
) -> None:
    """Which analyst listed each address and name as an indicator, and which only mentioned it.

    Listed is an analyst's artifact of endpoints, network values or IOCs: the
    structured place an analyst puts what it holds to be infrastructure. A
    claim holding the value in its text only mentions it. Both are stated in
    the publish rule's reason and neither publishes anything: a model's list
    never overrides what the sandbox says about a value, and one live run's
    artifact published every address the guest reached, a public resolver
    included. The judge sees every claim and keeps what it keeps in its own
    indicators.
    """
    from malspark.agents._indicator_denylists import whole_value_in

    claims = [
        (str(agent), f"{getattr(c, 'claim', '')} {getattr(c, 'evidence_ref', '')}".lower())
        for agent, isr in (isrs or {}).items()
        for c in getattr(isr, "claims", None) or []
    ]

    def _mentions(value: str) -> list[str]:
        key = value.strip().lower().rstrip(".")
        return list(
            dict.fromkeys(
                f"a claim by the {agent} analyst"
                for agent, text in claims
                if whole_value_in(key, text)
            )
        )

    for ip in network.ips:
        ip.kept_by = list(kept.get(("ip", ip.address.lower()), []))
        ip.mentioned_by = _mentions(ip.address)
    for domain in network.domains:
        domain.kept_by = list(kept.get(("domain", domain.fqdn.lower().rstrip(".")), []))
        domain.mentioned_by = _mentions(domain.fqdn)


def _parses_as_an_address(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return False
    return True


def address_key(value: Any) -> str:
    """An address as one spelling: an IP in its compressed lower-case form, anything else stripped.

    A sandbox may write an IPv6 address in capitals and a model in lower case;
    both are one address, and every lookup keyed on an address uses this form.
    """
    import ipaddress

    text = str(value or "").strip()
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        return text


class _ViewRead(NamedTuple):
    """One sandbox network view the projection reads: its answer, whether it is whole, its mark.

    ``entry`` is the ledger entry the view is the answer of, ``None`` for the
    job's whole report.
    """

    data: dict[str, Any]
    whole: bool
    mark: ObservedIn
    entry: LedgerEntry | None


def _views_read(
    ledger: list[LedgerEntry],
    sandbox_report: dict[str, Any] | None,
    normalised_by: Sequence[str] | None,
) -> list[_ViewRead]:
    """The sandbox network views to project, each with whether it is whole, then the later ones.

    The job's report read whole when it holds an observation; otherwise every
    ``sandbox_network`` answer in the ledger, a paged one marked as a page.
    Only an answer the platform's own sandbox tools or triage pack wrote (its
    recorded declaration source) may carry the platform's DNS request links;
    any other answer, a server's whatever its name, has them removed
    (``schemas.sandbox_document.without_dns_links``), so its rows read their
    own answers. Then each further detonation's views, marked with it.
    """
    first = ObservedIn(detonation=FIRST_DETONATION)
    views: list[_ViewRead] = []
    if isinstance(sandbox_report, dict) and sandbox_report:
        from malspark.providers.sandbox_tools import network_view

        # Read with the run's reader, as an agent's call of the view is.
        view = network_view(sandbox_report, normalised_by)
        if isinstance(view, dict) and not view.get("error"):
            views.append(_ViewRead(view, True, first, None))
    if not views:
        reads = _payloads(ledger, "sandbox_network")
        for (data, whole), (entry, _data) in zip(_ledger_views(reads), reads, strict=True):
            views.append(_ViewRead(data, whole, first, entry))
    later = [
        (e, d)
        for e, d in _payloads(ledger, "sandbox_network", detonations=True)
        if later_detonation(e)
    ]
    for (data, whole), (entry, _data) in zip(_ledger_views(later), later, strict=True):
        views.append(_ViewRead(data, whole, observed_mark(entry), entry))
    return views


def _spelling(image: str) -> str:
    """An image name with what does not tell two programs apart folded away."""
    return image.replace("/", "\\").casefold()


# How many programs of one process are named, and how many spellings of its
# image are kept to count them by: a report may give one number any number of names.
_PROGRAMS_NAMED = 3
_SPELLINGS_KEPT = 16


def _with_image(images: tuple[str, ...], image: str) -> tuple[str, ...]:
    """``images`` with ``image`` where it is a new spelling, one past the kept ones at most.

    That one says the rows may give further programs (:func:`_programs_named`).
    """
    if len(images) > _SPELLINGS_KEPT or _spelling(image) in map(_spelling, images):
        return images
    return (*images, image)


def _programs_named(images: Sequence[str]) -> str:
    """The programs ``images`` name, in their order: ``a or b``; ``""`` for none.

    Two spellings are one program where they differ in letter case alone, or
    where one is the bare file name of the other's path: named by the first
    path, the fuller spelling, else as first written. Past
    ``_PROGRAMS_NAMED`` the others are counted, as a least count where not
    every spelling was kept (:func:`_with_image`).
    """
    spelled: dict[str, str] = {}
    paths: dict[str, str] = {}
    for image in images:
        folded = _spelling(image)
        spelled.setdefault(folded, image)
        if "\\" in folded:
            paths.setdefault(folded.rpartition("\\")[2], folded)
    programs = list(dict.fromkeys(paths.get(folded, folded) for folded in spelled))
    said = [spelled[program] for program in programs[:_PROGRAMS_NAMED]]
    if more := len(programs) - len(said):
        said.append(f"{'at least ' if len(images) > _SPELLINGS_KEPT else ''}{more} more")
    return " or ".join(said)


class _FlowTally:
    """What the flow rows to each address name, as the publish rule reads them (``FlowReading``).

    Each row is read as the projection reads it: its answer
    (:func:`traffic_maker`), which a page demotes to naming none, and the
    lists the projection names a row's process in by its image (outside the
    tree, a script host naming the launcher). A
    process is keyed by its detonation, task and numbers (by its image only
    where it holds no number and the rule placed it under a kind or its row
    marks it outside the tree, whatever the view), its image taken from the
    rows that give one, so a flow read again in another view or a page is one
    process, and one a kind holds is never also said as placed under none.
    Where its rows give more than one image, it is named by each program they give
    (:func:`_programs_named`), as the lists name it. Its count is
    the most rows any one view holds of it; where its rows were read in more
    than one part view of its detonation and in no whole one, that is no count
    of its flows, and it is marked so. Each number is read under the fields
    the readers declare (``declared_process_id_fields``) and the one key every
    reader writes it under (``TRAFFIC_PROCESS_KEY``), the latter only where no
    declared field holds its value.

    A view is read as a part only where no whole, uncut read of the view
    stands for its detonation; an answer of the network view whose structure
    is no object (``blanked``) is such a part.
    """

    def __init__(self, views: list[_ViewRead], blanked: Sequence[LedgerEntry] = ()) -> None:
        from malspark.analysis.detonation_reads import own_detonation_read
        from malspark.schemas.entry_reading import CUT_AS_TEXT, WHOLE, entry_reading
        from malspark.schemas.sandbox_report import declared_process_id_fields

        self.fields = declared_process_id_fields()
        self.views = views
        later = any(view.mark.detonation != FIRST_DETONATION for view in views)
        # Whether the platform's own reading gives each view's detonation: a
        # further one's read, the job's whole report, or the platform's read
        # of the job's own detonation.
        self.named = [
            view.entry is None
            or view.mark.detonation != FIRST_DETONATION
            or own_detonation_read(view.entry)
            for view in views
        ]
        states_of: list[tuple[tuple[str, ...], bool]] = []
        for view in views:
            states: tuple[str, ...] = ()
            unknown = False
            if view.entry is not None:
                read = entry_reading(view.entry)
                states, unknown = read.states, read.paging_unknown
            states_of.append((states, unknown))
        # Whether each view is a whole, uncut read: its count is a count.
        self.exact = [
            view.whole
            and not unknown
            and not (set(states) - {WHOLE, CUT_AS_TEXT})
            and CUT_AS_TEXT not in states
            for view, (states, unknown) in zip(views, states_of, strict=True)
        ]
        stood = {
            view.mark.detonation for view, exact in zip(views, self.exact, strict=True) if exact
        }
        self.parts: list[FlowPartView] = []
        for view, named, exact, (states, unknown) in zip(
            views, self.named, self.exact, states_of, strict=True
        ):
            if exact or view.mark.detonation in stood:
                continue
            beside = set(states) - {WHOLE, CUT_AS_TEXT}
            # Cut as text alone: the answer's rows were all parsed, and the
            # rule read them as a part's.
            cut = (
                CUT_AS_TEXT in states
                and not beside
                and not unknown
                and not (view.entry is not None and _view_paged(view.entry, view.data))
            )
            part = FlowPartView(detonation=view.mark.detonation if later and named else "", cut=cut)
            if part not in self.parts:
                self.parts.append(part)
        for entry in blanked:
            mark = observed_mark(entry)
            if mark.detonation in stood:
                continue
            named = mark.detonation != FIRST_DETONATION or own_detonation_read(entry)
            part = FlowPartView(detonation=mark.detonation if later and named else "")
            if part not in self.parts:
                self.parts.append(part)
        # How many detonations' network views the rule read, whole or as a part.
        self.read = len(
            {view.mark.detonation for view in views}
            | {observed_mark(entry).detonation for entry in blanked}
        )
        # address -> process key -> [kind, {view: rows}, named, [images]]
        self.keys: dict[str, dict[tuple[Any, ...], list[Any]]] = {}
        # The addresses a flow row the rule placed in the sample's tree goes to.
        self.tree: set[str] = set()

    def add(self, index: int, address: str, row: dict[str, Any]) -> None:
        """One flow row to ``address`` of the view ``index``."""
        row = flow_row_read(row)
        view = self.views[index]
        answer = traffic_maker(row)
        if answer is True:
            self.tree.add(address)
            return
        if not view.whole and isinstance(answer, tuple):
            answer = None
        # A flow's row states its process on itself (:func:`traffic_maker`).
        held = row
        listed = str(row.get(FLOW_PROCESS_KEY) or "").strip()
        kind = answer[0] if isinstance(answer, tuple) else ""
        if not kind and row.get(SAMPLE_TREE_KEY) is False and view.whole:
            kind = "outside"
        elif not kind and listed and row.get(LINEAGE_KEY) == LINEAGE_LAUNCHER_UNSETTLED:
            kind = "launcher_unsettled"
        ids: list[tuple[str, str]] = []
        for name in self.fields:
            number = pid_of(held.get(name))
            if number and (name, number) not in ids:
                ids.append((name, number))
        platform = pid_of(held.get(TRAFFIC_PROCESS_KEY))
        if platform and platform not in {number for _name, number in ids}:
            ids.append((TRAFFIC_PROCESS_KEY, platform))
        given = held.get(FLOW_PROCESS_KEY)
        image = given.strip() if isinstance(given, str) else ""
        task = held.get(PROCESS_TASK_KEY)
        key = (
            view.mark.detonation,
            str(task).strip() if isinstance(task, str | int) else "",
            tuple(ids),
            image if not ids and (kind or row.get(SAMPLE_TREE_KEY) is False) else "",
        )
        held_key = self.keys.setdefault(address, {}).setdefault(key, ["", {}, False, ()])
        if kind and not held_key[0]:
            held_key[0] = kind
        held_key[1][index] = held_key[1].get(index, 0) + 1
        held_key[2] = held_key[2] or self.named[index]
        if image:
            held_key[3] = _with_image(held_key[3], image)

    def reading(self, address: str, *, captured: bool = False) -> FlowReading:
        """The rule's reading of the flow rows to ``address``; empty where none was read.

        A reading of no flow row records how many detonations' views the rule
        read (``views_read``) and, from ``captured``, whether a conversation of
        the job's capture is with the address (``capture_conversation``).
        """
        processes: list[FlowProcess] = []
        unnamed = 0
        unnamed_counted = True
        for (detonation, task, ids, _image), (kind, rows, named, images) in self.keys.get(
            address, {}
        ).items():
            flows = max(rows.values())
            # Rows read in more than one part view and in no whole one: the
            # pages may hold one flow twice or two flows once each.
            counted = len(rows) == 1 or any(self.exact[index] for index in rows)
            if not kind and not ids:
                unnamed += flows
                unnamed_counted = unnamed_counted and counted
                continue
            processes.append(
                FlowProcess(
                    ids=list(ids),
                    image=_programs_named(images),
                    task=task,
                    detonation=detonation if named else "",
                    kind=kind,
                    flows=flows,
                    counted=counted,
                )
            )
        empty = not processes and not unnamed
        return FlowReading(
            processes=processes,
            unnamed=unnamed,
            unnamed_counted=unnamed_counted,
            part_views=list(self.parts),
            views_read=self.read if empty else None,
            capture_conversation=empty and captured,
        )


def _blanked_views(ledger: list[LedgerEntry]) -> list[LedgerEntry]:
    """Each successful network-view answer whose structure is no object: a view read as a part."""
    return [
        entry
        for entry in ledger or []
        if entry.ok
        and not isinstance(entry.structured, dict)
        and (facts := tool_kinds.facts_of(entry)) is not None
        and facts.kind == "sandbox_network"
    ]


def _flow_tally(ledger: list[LedgerEntry]) -> _FlowTally:
    """Every flow row of ``ledger``'s network views, read as the projection reads it.

    The views the projection reads without the job's whole report
    (:func:`_views_read`), each flow row read as :class:`_FlowTally` reads it.
    """
    views = _views_read(ledger, None, None)
    tally = _FlowTally(views, _blanked_views(ledger))
    for index, view in enumerate(views):
        for key in FLOW_ROWS:
            for row in view.data.get(key) or []:
                address = address_key(_first_str(row, "dst", "ip", "address"))
                if isinstance(row, dict) and address:
                    tally.add(index, address, row)
    return tally


# Each list of a stored address row with the kind its processes are read
# under (``FlowProcess.kind``).
_FLOW_LISTS = {
    "outside_processes": ("outside",),
    "unlisted_processes": ("unlisted",),
    "launcher_unsettled_processes": ("launcher_unsettled",),
    "marked_only_processes": ("disputed",),
    "file_only_processes": ("disputed",),
}


def _reading_agrees(row: Mapping[str, Any], reading: FlowReading, tree: bool) -> bool:
    """Whether a reading of the job's entries decides a stored address row as it is stored.

    A flow row the rule placed in the sample's tree is read exactly where the
    row is the tree's (``tree``); the row's verdict of outside the tree is read
    as a process outside it; each list the row holds is read as a process of
    its kind; and a disputed process read is in the row's disputed lists.
    """
    if tree != (row.get("sample_process_tree") is True):
        return False
    kinds = {process.kind for process in reading.processes}
    if row.get("sample_process_tree") is False and "outside" not in kinds:
        return False
    for field, (kind,) in _FLOW_LISTS.items():
        if row.get(field) and kind not in kinds:
            return False
    disputed = row.get("marked_only_processes") or row.get("file_only_processes")
    return "disputed" not in kinds or bool(disputed)


def lacks_flow_readings(document: Any) -> bool:
    """Whether a stored report document holds an address row with no ``flow_reading``."""
    network = document.get("network") if isinstance(document, Mapping) else None
    ips = network.get("ips") if isinstance(network, Mapping) else None
    return isinstance(ips, list) and any(
        isinstance(row, Mapping) and row.get("flow_reading") is None for row in ips
    )


def with_flow_readings(document: Any, ledger: list[LedgerEntry] | None) -> Any:
    """A stored report document whose address rows carry what the rule read in the job's flows.

    Only the words of the rule's sentence are taken from the job's stored
    network entries (``ledger``), as the pack's capture line takes them
    (:func:`address_flow_facts`), the capture's conversations read from the
    same entries as the build reads them (:func:`_capture_conversation_addresses`);
    every decision stays the stored row's. A row takes the reading of its
    address only where the reading agrees with the row's stored decision
    (:func:`_reading_agrees`): where the two disagree, the row keeps no
    reading and says the decision alone. A row that already carries its
    reading keeps it. Where ``ledger`` holds no whole, uncut network view of
    the job's own detonation (a capture alone, a page, a view whose structure
    is no object), or ``document`` no address row, the document is returned as
    it is, and each row reads as stored: a reading never taken.
    """
    if not ledger or not lacks_flow_readings(document):
        return document
    network = document["network"]
    ips = network["ips"]
    tally = _flow_tally(ledger)
    if not any(
        exact and view.mark.detonation == FIRST_DETONATION
        for view, exact in zip(tally.views, tally.exact, strict=True)
    ):
        return document
    captured = set(_capture_conversation_addresses(ledger))
    rows = []
    for row in ips:
        if isinstance(row, Mapping) and row.get("flow_reading") is None:
            address = address_key(row.get("address"))
            reading = tally.reading(address, captured=address in captured)
            if _reading_agrees(row, reading, address in tally.tree):
                row = {**row, "flow_reading": reading.model_dump(mode="json")}
        rows.append(row)
    return {**document, "network": {**network, "ips": rows}}


def with_process_sides(document: Any) -> Any:
    """A stored report document whose process trees state each process's side.

    A report stored before a process row stated it (``SAMPLE_TREE_KEY``) says
    nothing of any process in its JSON, while its renderers place each one by
    the lineage rule. Here each such tree, the job's own and each further
    detonation's, takes that rule's answer (:func:`_sides_stated`): ``True`` in
    the sample's process tree, ``False`` outside it, and nothing where the
    listing does not settle it. The marks of a detonation the platform launched
    are read first, as a loaded report reads them. A tree in which some process
    states its side is left as it is, and so is one that cannot be read, which
    costs the other trees nothing. The document itself is never changed, and is
    returned where nothing is added.
    """
    dynamic = document.get("dynamic") if isinstance(document, Mapping) else None
    if not isinstance(dynamic, Mapping):
        return document
    from malspark.reporting.models import _launch_marks_read

    identity = document.get("identity")
    identity = identity if isinstance(identity, Mapping) else {}
    hashes = identity.get("hashes")
    sha256 = hashes.get("sha256") if isinstance(hashes, Mapping) else None
    submitted = str(identity.get("file_name") or ""), str(sha256 or "")

    def _stated(nodes: Any, held: dict[str, Any], *at: str) -> Any:
        """One tree with its sides, ``held`` being the report's detonations with it alone."""
        try:
            read = _launch_marks_read({**document, "dynamic": held})["dynamic"]
            for key in at:
                read = read[key]
            return _sides_stated(nodes, read, *submitted)
        except Exception as exc:  # noqa: BLE001 — a malformed tree is served as stored
            logger.warning(
                "a stored process tree could not be read; it is served as stored (%s)",
                type(exc).__name__,
            )
            return nodes

    changed: dict[str, Any] = {}
    tree = dynamic.get("process_tree")
    stated = _stated(tree, {"process_tree": tree}, "process_tree")
    if stated is not tree:
        changed["process_tree"] = stated
    further = dynamic.get("detonation_trees")
    if isinstance(further, Mapping):
        trees = {
            name: _stated(nodes, {"detonation_trees": {name: nodes}}, "detonation_trees", str(name))
            for name, nodes in further.items()
        }
        if any(trees[name] is not nodes for name, nodes in further.items()):
            changed["detonation_trees"] = trees
    return {**document, "dynamic": {**dynamic, **changed}} if changed else document


def _sides_stated(stored: Any, read: Any, file_name: str, sha256: str) -> Any:
    """One detonation's stored process tree, each process stating the side the rule gives it.

    ``read`` is ``stored`` with the platform's launch marks read, and is the
    answer where those state a side: a process they leave unsaid stays so. The
    rule is ``sandbox_report.process_sides``, over each task's processes on
    their own, since a pid is the task's. ``stored`` itself where one of its
    processes states a side already, or where the rule settles none.
    """
    if not isinstance(stored, list) or not isinstance(read, list):
        return stored
    for tree in (stored, read):
        pending: list[Any] = list(tree)
        while pending:
            node = pending.pop()
            if isinstance(node, Mapping):
                if node.get(SAMPLE_TREE_KEY) is not None:
                    return tree
                pending.extend(node.get("children") or [])
    sides = process_sides([root for root in read if isinstance(root, Mapping)], file_name, sha256)
    if not sides:
        return stored
    out: list[Any] = []
    # (a list of read nodes, the list their copies are written to)
    levels: list[tuple[list[Any], list[Any]]] = [(read, out)]
    while levels:
        held, into = levels.pop()
        for node in held:
            if isinstance(node, Mapping):
                side = sides.get(id(node))
                node = {**node} if side is None else {**node, SAMPLE_TREE_KEY: side}
                if isinstance(node.get("children"), list):
                    children: list[Any] = []
                    levels.append((node["children"], children))
                    node["children"] = children
            into.append(node)
    return out


def _ledger_views(
    reads: list[tuple[LedgerEntry, dict[str, Any]]],
) -> list[tuple[dict[str, Any], bool]]:
    """Each ``sandbox_network`` answer of ``reads``, with whether it is a whole view."""
    from malspark.agents.prompt_fragments import SANDBOX_FAMILY
    from malspark.pipeline.triage_pack import PACK_SOURCE
    from malspark.schemas.sandbox_document import without_dns_links

    platform_sources = {SANDBOX_FAMILY, PACK_SOURCE}
    views: list[tuple[dict[str, Any], bool]] = []
    for entry, data in reads:
        if getattr(entry, "source", None) not in platform_sources and isinstance(
            data.get("dns"), list
        ):
            data = {**data, "dns": without_dns_links(data["dns"])}
        # A shortened or truncated answer is a part of the view, like a page.
        views.append(
            (data, not _view_paged(entry, data) and not getattr(entry, "truncated", False))
        )
    return views


def _view_paged(entry: LedgerEntry, data: dict[str, Any]) -> bool:
    """Whether a network view's answer shows it holds part of the view: a page or a shortened one.

    Read from the answer itself, as every entry is read (``schemas.entry_reading``):
    its own paging markers (a flag, a next field, a count bound to a list it
    does not reach, a page number, a start past the first row), the platform's
    shortening, or a paging the answer cannot settle (only the call's
    ``offset`` places it after the first row). Beside them, read as numbers
    whatever their spelling (``"2"``, ``-1``): a call's ``offset`` that is not
    zero; the tool's own top-level mark that the answer was shortened or
    truncated (a ``shortened`` or ``truncated`` key that is set and is not the
    platform shortener's map); and a ``<name>_total`` count that names no list
    of the answer. A call's row limit alone makes no page: an answer that
    holds every row is the whole view, whatever the call asked for. Where a
    list of the answer is exactly as long as a bounding argument of the call
    (``output_shortening.bounding_arguments``, in any spelling) and no marker
    says more, the answer cannot show whether rows were left out, and it is
    read as a page.
    """
    from malspark.agents.output_shortening import bounding_arguments, our_key_in
    from malspark.schemas.entry_reading import ONE_PAGE, SHORTENED, entry_reading

    reading = entry_reading(entry)
    if reading.paging_unknown or {ONE_PAGE, SHORTENED} & set(reading.states):
        return True
    args = entry.args if isinstance(entry.args, dict) else {}
    if _as_number(args.get("offset")):
        return True
    ours = our_key_in(data)
    for key, value in data.items():
        if key in ("shortened", "truncated") and key != ours and value:
            return True
        if (
            isinstance(key, str)
            and key.endswith("_total")
            and not isinstance(data.get(key.removesuffix("_total")), list)
        ):
            return True
    bounds = {
        value
        for name in bounding_arguments([name for name in args if isinstance(name, str)])
        if (value := _as_number(args.get(name))) > 0
    }
    return any(isinstance(rows, list) and len(rows) in bounds for rows in data.values())


def shown_in_part(entry: LedgerEntry | None, cut: bool) -> str:
    """In words, that an entry shows a part of its answer: one the platform ``cut``, or one page
    of its rows or one that cannot be told from it (:func:`_view_paged`), with how many of how
    many rows where the answer says so. ``""`` for an entry kept whole."""
    from malspark.schemas.answer_completeness import rows_shown
    from malspark.schemas.evidence import parse_structured

    said = "is kept in part" if cut else ""
    if entry is None:
        return said
    held = entry.structured if entry.structured is not None else parse_structured(entry.output)
    data = held if isinstance(held, dict) else {}
    if not _view_paged(entry, data):
        return said
    shown, total = rows_shown(data, entry.args)
    return f"shows {shown:,} of {total:,} rows" if total else said or "may be kept in part"


def _as_number(value: Any) -> int:
    """A call argument read as a whole number whatever its spelling; ``0`` for none.

    ``3``, ``"3"`` and ``3.0`` are three; a flag, text that is no number and
    an empty value are none.
    """
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError, OverflowError):
        return 0


def network_from_sandbox_report(
    report: dict[str, Any] | None, normalised_by: Sequence[str] | None
) -> NetworkIOCs | None:
    """The network block a sandbox report yields when read through its own tool.

    For a caller holding a raw sandbox report and no ledger — a provider test,
    a mapping check. It asks the same tool an analyst would, with the reader
    ``normalised_by`` names, and gets the same block back, so what a probe
    sees and what the report prints cannot disagree.
    """
    from malspark.providers.sandbox_tools import network_view

    if not report:
        return None
    answer = network_view(report, normalised_by)
    entry = build_entry(
        entry_id=format_entry_id(1),
        seq=1,
        agent="layer0",
        tool="sandbox_network",
        args={},
        server=None,
        output=json.dumps(answer),
        source="sandbox",
    )
    return network_from_ledger([entry], normalised_by=normalised_by)


# What the capture line says of a conversation's remote address beside it
# (:func:`address_flow_facts`): a flow of the sample's process tree reached it,
# or no flow row of the sandbox's network view holds it, and so which process
# made it is not recorded (left unsaid where any row of the view names the
# address and a process with it). Any other address takes the publish rule's
# sentence (``stix_renderer.address_flow_reason``).
SAMPLE_TREE_FLOW = "the sandbox attributes a flow to it to the sample's process tree"
NO_FLOW_ROW_HOLDS = "no flow row of the sandbox's network view holds it"
NO_FLOW_ROW = f"{NO_FLOW_ROW_HOLDS}, so the record does not say which process made this traffic"
# Said once on a line that says it of any address.
NO_FLOW_NOTE = "a missing flow row does not mean there was no contact"
# What follows those words for an address only another task's flows reached,
# where the capture is one task's.
OTHER_TASK_FLOW = "; that flow is of another task than the capture"


def address_flow_facts(
    ledger: list[LedgerEntry], *, normalised_by: Sequence[str] | None, task: str = ""
) -> Callable[[Any], tuple[str, str]] | None:
    """``address -> (first, whole)``: what the sandbox's flow rows say of the process behind it.

    Read from the record only: the ``sandbox_network`` answers of ``ledger``
    projected as the report's network block is (:func:`network_from_ledger`),
    with the run's reader ``normalised_by``. An address is looked up in the
    flow rows of those answers (:data:`FLOW_ROWS`): one a flow row holds is
    said as the publish rule says its row
    (``stix_renderer.address_flow_words``: the sentence without any list of
    processes, and the whole sentence), or
    :data:`SAMPLE_TREE_FLOW`; one no flow row holds is :data:`NO_FLOW_ROW`
    (first without what follows from it, :data:`NO_FLOW_ROW_HOLDS`),
    whatever a DNS answer or a host list holds. The words are the publish
    rule's, which reads every task's rows. ``task`` is the task the capture is
    of, where its provider said: it adds :data:`OTHER_TASK_FLOW` to the words
    of an address that only rows naming another task hold, and changes no
    other word. A value that does not parse as an address is said nothing of.
    ``None``, and so no words for any address, where the ledger holds no such
    answer or any answer read is not the whole view (a page, an answer that
    fills its bound, or a shortened one): no words are derived from part of a
    view.
    """
    from malspark.reporting.renderers.stix_renderer import address_flow_words
    from malspark.schemas.sandbox_document import NETWORK_KINDS

    reads = _payloads(ledger, "sandbox_network")
    views = _ledger_views(reads)
    if not views or not all(is_whole for _data, is_whole in views):
        return None

    flows = [
        (address_key(_first_str(row, "dst", "ip", "address")), row)
        for data, _whole in views
        for key in FLOW_ROWS
        for row in data.get(key) or []
    ]
    flowed = {key for key, _row in flows}
    elsewhere: set[str] = set()
    if task:
        # A row that names no task may be the capture's own.
        elsewhere = flowed - {
            key
            for key, row in flows
            if not isinstance(row, dict) or row.get(PROCESS_TASK_KEY) in (None, "", task)
        }
    # The addresses any row of the view names with a process beside them.
    made = {
        address_key(address)
        for data, _whole in views
        for kind in NETWORK_KINDS
        for row in data.get(kind) or []
        if _names_a_process(row)
        for address in (
            *(row.get(key) for key in ("dst", "ip", "address", "src")),
            request_address(row),
        )
        if address
    }
    network = network_from_ledger([entry for entry, _data in reads], normalised_by=normalised_by)
    rows = {ip.address: ip for ip in (network.ips if network else []) if ip.source == "sandbox"}

    def _fact(address: Any) -> tuple[str, str]:
        key = address_key(address)
        if not _parses_as_an_address(key):
            return "", ""
        row = rows.get(key) if key in flowed else None
        if row is None:
            return NO_FLOW_ROW_HOLDS, NO_FLOW_ROW_HOLDS if key in made else NO_FLOW_ROW
        if row.sample_process_tree is True:
            first, whole = SAMPLE_TREE_FLOW, SAMPLE_TREE_FLOW
        else:
            first, whole = address_flow_words(row)
        if key not in elsewhere:
            return first, whole
        # A form that says nothing stays empty: there is no flow for "that" to name.
        return first and first + OTHER_TASK_FLOW, whole and whole + OTHER_TASK_FLOW

    return _fact


def _fold_url_host(url: str) -> str:
    """A URL with its host lowercased and its path left exactly as it is."""
    if "://" not in url:
        return url
    scheme, _, rest = url.partition("://")
    host, slash, path = rest.partition("/")
    return f"{scheme.lower()}://{host.lower()}{slash}{path}"


def _http_url(row: Any, host: str) -> str:
    """The full URL of an HTTP row, which sandboxes split into host and path.

    Joined by the one joiner (``sandbox_document.joined_url``): the scheme
    the row states, ``http`` where it states none.
    """
    target = _first_str(row, "url", "uri", "path")
    if not target:
        return ""
    if "://" in target:
        return target
    return joined_url(target, host, row if isinstance(row, dict) else {}, default="http")


def _first_str(row: Any, *keys: str) -> str:
    if isinstance(row, str):
        return row
    if not isinstance(row, dict):
        return ""
    for key in keys:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


# Registry paths that mean "run this again", and the mechanism each one is. Each
# is matched at its components' boundaries (a trailing separator allowed), and
# to the component that arranges a run: a write under
# ``Services\SharedAccess\Parameters\FirewallPolicy`` or a Winlogon value
# that logs a user on configures the machine, it registers nothing to start. A
# service is its own key (created), the image or DLL it runs, or its
# ``Parameters`` key; a write of only ``Start``, ``Type`` or ``Security`` under
# a service configures one that exists, and a new service is caught by its key.
# Winlogon is its key (a write that names no value) or a value it starts a
# program from.
_CONTROL_SET = r"\\(?:currentcontrolset|controlset\d+)"
_AUTOSTART_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern), kind)
    for pattern, kind in (
        (
            r"\\currentversion\\(?:run|runonce|runonceex|runservices|runservicesonce)(?:\\|$)",
            "registry_run",
        ),
        (r"\\currentversion\\windows\\load\\?$", "registry_run"),
        (r"\\image file execution options(?:\\|$)", "image_hijack"),
        (r"\\windows nt\\currentversion\\windows\\appinit_dlls\\?$", "appinit_dll"),
        (
            r"\\windows nt\\currentversion\\winlogon(?:\\?$"
            r"|\\(?:userinit|shell|taskman|appsetup|vmapplet|ginadll|system)\\?$"
            r"|\\notify(?:\\|$))",
            "winlogon_helper",
        ),
        (
            _CONTROL_SET + r"\\services\\[^\\]+"
            r"(?:\\(?:imagepath|servicedll|parameters|parameters\\servicedll|failurecommand))?"
            r"\\?$",
            "service",
        ),
    )
)


def _autostart_kind(key: str) -> str | None:
    """The persistence mechanism a registry path names, or None when it names none.

    Separators a key is written with at its end are not part of it.
    """
    lowered = key.strip().lower().rstrip("\\").rstrip()
    for pattern, kind in _AUTOSTART_PATTERNS:
        if pattern.search(lowered):
            return kind
    return None


def persistence_from_ledger(ledger: list[LedgerEntry]) -> list[PersistenceMechanism]:
    """Persistence the sandbox tools recorded, plus the Sigma rules that fired.

    Nothing here re-scans a sandbox report for autostart paths: a Run key the
    registry tool returned, a service the sandbox says was created, a command
    that creates a scheduled task or gives one what to run, and a Sigma rule
    that fired on the sandbox events are each evidence in their own right. A
    service only started, a command that only names the task tool, and an
    answer that does not say which of its services were created arrange
    nothing the record shows; what may have is told apart
    (:func:`persistence_left_open`). An analyst's table of persistence is not:
    the report prints these rows as observed and the IOC table, the
    corroboration corpus and the detection rules read them, so a model's list
    stays in Appendix A as its own and changes nothing the platform counts or
    matches.
    """
    out: list[PersistenceMechanism] = []
    seen: dict[tuple[str, str, str], PersistenceMechanism] = {}
    # The named values of each key: a record that names none adds nothing beside them.
    named: set[tuple[str, str]] = set()

    def _add(
        kind: str,
        target: str,
        payload: str,
        technique: str | None,
        ref: str,
        value_name: str | None = None,
        pids: Sequence[str] = (),
    ) -> None:
        target = (target or "").strip()
        if not target:
            return
        # One mechanism for each value under a key: what a value starts is its own.
        place = (kind, target.lower())
        key = (*place, (value_name or "").lower())
        held = seen.get(key)
        if held is not None:
            # The first record's row stands; a further record of the same
            # value adds the processes it names.
            held.pids.extend(pid for pid in pids if pid not in held.pids)
            return
        if value_name:
            named.add(place)
            bare = seen.get((*place, ""))
            if bare is not None and not bare.payload and bare.technique_id is None:
                # The key's own creation, which this value now stands for.
                del seen[(*place, "")]
                out[:] = [one for one in out if one is not bare]
        elif place in named and not payload:
            return
        seen[key] = PersistenceMechanism(
            kind=kind,  # type: ignore[arg-type]
            target=target,
            payload=payload,
            technique_id=technique,
            evidence_ref=ref,
            value_name=value_name,
            pids=list(pids),
        )
        out.append(seen[key])

    # An autostart key an agent read through a sandbox registry tool is
    # persistence where the sample created or wrote it: a read, a delete, or a
    # write the call reports as failed (bare access) arranges nothing to run.
    for entry, data in _payloads(ledger, "sandbox_registry"):
        for row in data.get("registry") or []:
            if not isinstance(row, dict):
                continue
            key = str(row.get("key") or "")
            autostart = _autostart_kind(key)
            if autostart is None or row.get("operation") not in _PERSISTING_OPERATIONS:
                continue
            _add(
                autostart,
                key,
                str(row.get("value") or ""),
                None,
                entry.id,
                value_name=_opt(row.get("value_name")),
                pids=_pids_of(row.get("pids")),
            )

    for entry, data in _payloads(ledger, "sandbox_services"):
        for name in names_listed(data.get("created_services")):
            _add("service", str(name), "", "T1543.003", entry.id)
        for command in names_listed(data.get("tasks")):
            if arranges_a_task(command):
                _add("scheduled_task", str(command), "", "T1053.005", entry.id)

    # A Sigma rule that fired is a detection-rule match first. It is a
    # persistence row only when it names an autostart technique and the event
    # it matched names the key: the rule's title is what the rule is called,
    # never a registry target, and one live report filed "LOLBIN Execution From
    # Abnormal Drive" — a rule with no technique at all — as a Run key.
    for entry, data in _payloads(ledger, "event_rules"):
        for row in data.get("matches") or []:
            if not isinstance(row, dict):
                continue
            technique = next(
                (t for t in sigma_technique_ids(row) if t.startswith(_AUTOSTART_TECHNIQUE)), None
            )
            if technique is None:
                continue
            key = _matched_registry_key(row)
            if not key:
                continue
            _add(
                _autostart_kind(key) or _SIGMA_AUTOSTART_KINDS.get(technique, "other"),
                key,
                _matched_registry_value(row),
                technique,
                entry.id,
                pids=_matched_pids(row),
            )

    return out


def names_listed(value: Any) -> list[Any]:
    """The entries of a part of an answer that lists names: a text is one, not its letters, and
    anything else that is no list holds none."""
    rows = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    return [row for row in rows if row not in (None, "")]


def persistence_left_open(ledger: Iterable[LedgerEntry]) -> bool:
    """Whether the sandbox's answers list something that may have arranged persistence and that
    :func:`persistence_from_ledger` makes no row of: the report then does not say that none was
    observed.

    Read from each entry's whole answer, of every detonation: a service said neither created nor
    only started, as in an answer that does not say which were created; one a further detonation
    says was created; a command that may arrange a service, a task or a Run key's value
    (``recorded_events.may_arrange``), listed or of a process not said to be outside the
    sample's tree; an autostart key a further detonation wrote, or whose operation is not read;
    a signature that speaks of persistence and is not said to be of a process outside the tree;
    an event rule that names a technique of it where the record gives no row, since a match names
    an event and seldom what the event arranged; and services and commands of which the ledger
    holds no whole answer.
    """
    ledger = list(ledger or ())
    ruled = False
    commands: set[str] = set()
    made: set[str] = set()  # The commands that are rows.
    # Per detonation, whether an answer of the ledger holds its services and commands whole.
    whole: dict[str, bool] = {}
    for entry in ledger:
        facts = tool_kinds.facts_of(entry) if entry.ok else None
        kind, data = facts.kind if facts is not None else "", entry.structured
        if kind == "event_rules" and isinstance(data, dict):
            rows = data.get("matches")
            ruled = ruled or any(map(_names_persistence, rows if isinstance(rows, list) else ()))
        if kind == "sandbox_processes" and isinstance(data, dict):
            rows = data.get("processes")
            commands.update(
                str(row.get(COMMAND_LINE_KEY) or "")
                for row in (rows if isinstance(rows, list) else ())
                if isinstance(row, dict) and row.get(SAMPLE_TREE_KEY) is not False
            )
        name = later_detonation_name(entry)
        if kind in _LEFT_OPEN_BY and isinstance(data, dict):
            place, leaves_open = _LEFT_OPEN_BY[kind]
            rows = data.get(place)
            if any(
                leaves_open(row, bool(name)) for row in (rows if isinstance(rows, list) else ())
            ):
                return True
        if kind != "sandbox_services" or (isinstance(data, dict) and data.get("error")):
            continue
        if not isinstance(data, dict):
            whole.setdefault(name, False)
            continue
        part = entry.truncated or bool(data.get("read_in_part")) or _view_paged(entry, data)
        whole[name] = whole.get(name, False) or not part
        listed, created, started, run, tasks = (
            {str(row) for row in names_listed(data.get(key))}
            for key in ("services", "created_services", "started_services", "commands", "tasks")
        )
        if (name and created) or listed - created - started:
            return True
        commands |= run | tasks
        if not name:
            made.update(filter(arranges_a_task, tasks))
    if ruled and not persistence_from_ledger(ledger):
        return True
    return not all(whole.values()) or any(map(may_arrange, commands - made))


# How a sandbox's signature says that something was set to start again, and the techniques, with
# their tactic, by which a signature or an event rule names it alone.
_STARTS_AGAIN_RE = re.compile(
    r"(?<![a-z])(?:persist(?:ence|s)(?![a-z])|autorun|auto-?start)", re.IGNORECASE
)
_STARTS_AGAIN_TECHNIQUES = frozenset({"T1547", "T1543", "T1053", "T1546", "T1037", "TA0003"})


def _autostart_left_open(row: Any, later: bool) -> bool:
    """Whether a registry row is of an autostart key and no row of the report says what was
    done: a further detonation's write, or an operation that is neither read nor write."""
    if not isinstance(row, dict) or _autostart_kind(str(row.get("key") or "")) is None:
        return False
    operation = str(row.get("operation") or "")
    if operation in _PERSISTING_OPERATIONS:
        return later
    return operation.strip().lower() not in ("query", "delete")


def _names_persistence(row: Any) -> bool:
    """Whether an event rule that fired names such a technique."""
    named = sigma_technique_ids(row) if isinstance(row, dict) else ()
    return any(one.split(".")[0] in _STARTS_AGAIN_TECHNIQUES for one in named)


def _speaks_of_persistence(row: Any, _later: bool = False) -> bool:
    """Whether a signature that fired says so, not marked as of a process outside the tree."""
    if not isinstance(row, dict) or row.get(SAMPLE_TREE_KEY) is False:
        return False
    ids = row.get("technique_ids")
    named = {str(one).split(".")[0].upper() for one in (ids if isinstance(ids, list) else ())}
    said = f"{row.get('name') or ''}\n{row.get('description') or ''}"
    return bool(named & _STARTS_AGAIN_TECHNIQUES or _STARTS_AGAIN_RE.search(said))


# The answers whose rows leave it open one by one: the part that lists them, and what a row of it
# has to be, told whether its detonation is a further one.
_LEFT_OPEN_BY: dict[str, tuple[str, Callable[[Any, bool], bool]]] = {
    "sandbox_registry": ("registry", _autostart_left_open),
    "sandbox_signatures": ("signatures", _speaks_of_persistence),
}


# The ATT&CK technique a Sigma rule has to name to be read as persistence, and
# the kind each of its sub-techniques is when the key itself does not say.
_AUTOSTART_TECHNIQUE = "T1547"
_SIGMA_AUTOSTART_KINDS: dict[str, str] = {
    "T1547.001": "registry_run",
    "T1547.002": "lsa_provider",
    "T1547.004": "winlogon_helper",
    "T1547.005": "lsa_provider",
    "T1547.006": "driver",
}

# The fields a Sigma registry event names its key and its value in.
_SIGMA_KEY_FIELDS = ("TargetObject", "ObjectName", "RegistryKey", "Key")
_SIGMA_VALUE_FIELDS = ("Details", "RegistryValueData", "NewValue")


def _matched_fields(row: dict[str, Any]) -> dict[str, Any]:
    fields = row.get("matched_fields")
    return fields if isinstance(fields, dict) else {}


def _matched_registry_key(row: dict[str, Any]) -> str:
    """The registry key the event a Sigma rule matched names, or ``""``."""
    fields = _matched_fields(row)
    for name in _SIGMA_KEY_FIELDS:
        value = fields.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _matched_pids(row: dict[str, Any]) -> list[str]:
    """The process the event a Sigma rule matched names as its writer, by id; ``[]`` for none."""
    pid = pid_of(_matched_fields(row).get("ProcessId"))
    return [pid] if pid else []


def _matched_registry_value(row: dict[str, Any]) -> str:
    fields = _matched_fields(row)
    for name in _SIGMA_VALUE_FIELDS:
        value = fields.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""
