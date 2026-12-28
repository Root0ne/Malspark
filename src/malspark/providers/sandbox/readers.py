"""The sandbox report readers, registered by id: how a payload becomes a ``SandboxReport``.

A reader declares an ``id``, ``sniff(payload) -> bool`` and
``read(payload) -> SandboxReport``, and what its reports can fill
(``reading``). The CAPE, Cuckoo, Triage and mock readers and the generic
JSONPath mapping (``sandbox.rest.mapping``) are registered here; an operator
registers another one at run time (:func:`register_report_reader`) or by an
installed package's entry point in the ``malspark.sandbox_report_readers``
group, and the upload route, the upload provider and the REST provider read
through it as they read through a built-in one.

The report formats (``core.report_formats``) are the declarations the readers
are found through: a declared format names its reader by id, and a registered
reader no declaration names is a format of its own, recognised by its own
``sniff`` (:func:`sandbox_formats`). Nothing outside a reader branches on a
format's name.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar

from malspark.core.logger import logger
from malspark.core.report_formats import (
    BUILTIN_REPORT_FORMATS,
    UNREAD_FORMAT,
    ReportFormat,
    SignatureScale,
    effective_formats,
    format_named,
)
from malspark.schemas.sandbox_document import (
    CALLS_NOT_COUNTED_KEY,
    CHANNELS_READ_IN_PART_KEY,
    FIXTURE_KEY,
    SYNTHETIC_KEY,
)
from malspark.schemas.sandbox_report import (
    CAPE_RENAMES,
    TASK_SIGNATURES_CHANNEL,
    TRIAGE_TRAFFIC_PROCESS_FIELDS,
)
from malspark.schemas.signature_indicators import NEUTRAL_FIELDS, IndicatorFields

if TYPE_CHECKING:
    from malspark.schemas.sandbox_report import Reading, SandboxReport

# The entry-point group an installed package registers a reader under: each
# entry names a ``ReportReader`` subclass or instance.
ENTRY_POINT_GROUP = "malspark.sandbox_report_readers"


class ReportReader(ABC):
    """One way a sandbox's report payload is read into the neutral form."""

    # The id a report format, ``sandbox.rest.report.format`` and a report's
    # ``source_format`` name the reader by.
    id: ClassVar[str] = ""
    # Whether the reader keeps its source's own arrangement
    # (``schemas.sandbox_document``): the document of its report is the source,
    # each block where the source put it.
    keeps_source_arrangement: ClassVar[bool] = False
    # The source's words for blocks the document names otherwise, and the
    # document's word for each (``schemas.sandbox_document.PLACES``), applied
    # where the reader keeps its source's arrangement (:meth:`keep_source`).
    renames: ClassVar[dict[str, str]] = {}
    # Whether the reader recognises a payload on its own: a reader that reads
    # only what it is told to read (a mapping, a fixture) is never sniffed.
    sniffs: ClassVar[bool] = True
    # Whether an operator may name the reader as the reader of a sandbox's
    # reports (``sandbox.rest.report.format``): not a reader of the platform's
    # own fixtures.
    choosable: ClassVar[bool] = True
    # The name published text gives the sandbox whose reports this reader
    # reads, where no format declaration names one.
    display_name: ClassVar[str] = ""
    # Whether the reader reads a report through a JSONPath mapping (``mapping``
    # in its context): a format declaring a mapping names such a reader.
    reads_mapping: ClassVar[bool] = False
    # The platform marks (``schemas.sandbox_document.PLATFORM_MARKS``) the
    # reader sets itself on what it reads. Only a reader of the platform's own
    # stand-ins and fixtures sets one, and the mapping reader, which lays every
    # block of the sandbox's under a channel; a mark any other reader's report holds
    # came from the sandbox's document and is taken out at intake
    # (``app.MalsparkApp``). Honoured for the built-in readers alone
    # (:func:`earned_marks`): a plug-in that declares marks earns none.
    platform_marks: ClassVar[frozenset[str]] = frozenset()
    # The fields a flow's or a request's row names the process that made it
    # under, by the id the report's process list gives it, as the reader's
    # source states it: the reader writes it under the one key the launcher's
    # reading and the publish rule read
    # (``schemas.sandbox_report.TRAFFIC_PROCESS_KEY``). Empty where the source
    # names no such field; a mapped format declares its own through the
    # mapping's ``field_names`` (``<channel>.platform_process``).
    traffic_process_fields: ClassVar[tuple[str, ...]] = ()
    # Where a signature row of the reader's source states its indicators
    # (``schemas.signature_indicators.IndicatorFields``), which the signature's
    # ledger entry carries; ``None`` where the source states none.
    signature_indicators: ClassVar[IndicatorFields | None] = None

    def builtin_format(self) -> ReportFormat | None:
        """The shipped format declaration under this reader's id, if any."""
        return format_named(self.id)

    def sniff(self, payload: Any) -> bool:
        """Whether ``payload`` is a report this reader reads.

        The shipped declaration of the same id decides where there is one; a
        reader with none recognises nothing unless it says otherwise.
        """
        fmt = self.builtin_format()
        return bool(fmt is not None and fmt.detect and fmt.matches(payload))

    @abstractmethod
    def read(
        self,
        payload: dict[str, Any],
        *,
        provider: str,
        task_id: str = "",
        fmt: Any = None,
        **context: Any,
    ) -> SandboxReport:
        """``payload`` read into the neutral form.

        ``fmt`` is the format declaration the payload was recognised as, where
        one was; ``context`` carries what one reader needs beside the payload
        (the task reports a sandbox fetched, a mapping).
        """

    def reading(self, read_from: str = "", provider: str = "") -> Reading:
        """What a report this reader read can fill, by what it read (``read_from``)."""
        from malspark.schemas.sandbox_report import REPORT_LIST_FIELDS, Reading

        return Reading(
            frozenset(REPORT_LIST_FIELDS), signature_indicators=self.signature_indicators
        )

    def task_id(self, payload: Any) -> str | None:
        """The source sandbox's own task id in ``payload``, where the reader knows where it sits."""
        fmt = self.builtin_format()
        return fmt.task_id(payload) if fmt is not None else None

    def target_sha256(self, payload: Any) -> str:
        """The target hash ``payload`` claims, where the reader knows where it sits."""
        fmt = self.builtin_format()
        return fmt.target_sha256(payload) if fmt is not None else ""

    def signature_scale(self) -> SignatureScale | None:
        """What a signature's severity means in this reader's reports, where it is declared."""
        fmt = self.builtin_format()
        return fmt.signature_scale if fmt is not None else None

    def run_facts(self, payload: Any, fmt: Any = None, **context: Any) -> dict[str, Any]:
        """What ``payload`` states about the sandbox run it records, as the report names it.

        The keys of ``SandboxProvider.detonation_facts`` a report can give:
        ``task_ids`` (each identifier under the place it sits), ``guest``,
        ``sandbox_version``, ``sandbox_commit``, ``started``, ``ended`` and
        ``granted_seconds``. Each only where the report states it; a reader
        that knows none of them gives nothing. ``fmt`` is the format
        declaration the provider read the report as for this job, shipped or
        the operator's; ``context`` carries the other parts the provider read
        beside it (as :meth:`read` takes them). This one gives the task id
        where ``fmt`` says it sits, else where the shipped declaration of the
        reader's id does, named by that place; and the analysis time the
        sandbox granted where that declaration places it
        (``granted_seconds_paths``; a time is
        ``core.report_formats.seconds_stated``'s).
        """
        from malspark.core.report_formats import seconds_stated
        from malspark.core.tool_declarations import select

        fmt = fmt if fmt is not None else self.builtin_format()
        facts: dict[str, Any] = {}
        for path in getattr(fmt, "task_id_paths", None) or ():
            stated = next((value for value in select(payload, path) if _stated(value)), None)
            if stated is not None:
                facts["task_ids"] = {path: str(stated)}
                break
        for path in getattr(fmt, "granted_seconds_paths", None) or ():
            seconds = next(
                (s for s in map(seconds_stated, select(payload, path)) if s is not None), None
            )
            if seconds is not None:
                facts["granted_seconds"] = seconds
                break
        return facts

    def name_for_text(self, fmt: Any = None) -> str:
        """The name published text gives the sandbox: the format's, else the reader's own."""
        if fmt is not None:
            return str(getattr(fmt, "display_name", "") or getattr(fmt, "name", "") or "")
        declared = self.builtin_format()
        if declared is not None:
            return declared.display_name or declared.name
        return self.display_name or self.id

    def keep_source(self, report: SandboxReport, payload: dict[str, Any]) -> SandboxReport:
        """``report`` keeping ``payload``'s own arrangement, renamed blocks under new words.

        For a reader whose source already uses the document's arrangement: the
        document laid out from ``report`` is then ``payload`` itself
        (``schemas.sandbox_document.decompose``).
        """
        from malspark.schemas.sandbox_document import kept_source

        # Any platform link key in the source's DNS rows is removed here, and
        # again where the document is built.
        report.published, report.extras, report.arrangement = kept_source(payload, self.renames)
        return report

    def _scaled(self, report: SandboxReport, fmt: Any) -> SandboxReport:
        """``report`` carrying the scale its format declares, else the reader's own."""
        scale = getattr(fmt, "signature_scale", None) if fmt is not None else None
        report.signature_scale = scale if scale is not None else self.signature_scale()
        return report


_READERS: dict[str, ReportReader] = {}
_ENTRY_POINTS_READ: list[bool] = []


def register_report_reader(reader: Any) -> Any:
    """Register ``reader`` (a ``ReportReader`` subclass or instance) under its id.

    Usable as a class decorator. A reader registered under an id already taken
    replaces the earlier one, as an operator's reader of a built-in id is
    meant to.
    """
    instance = reader() if isinstance(reader, type) else reader
    if not isinstance(instance, ReportReader) or not instance.id:
        raise TypeError("a sandbox report reader is a ReportReader with an id")
    _READERS[instance.id] = instance
    return reader


def unregister_report_reader(reader_id: str) -> None:
    """Remove the reader registered under ``reader_id``, if any."""
    _READERS.pop(reader_id, None)


def _read_entry_points() -> None:
    if _ENTRY_POINTS_READ:
        return
    _ENTRY_POINTS_READ.append(True)
    from importlib.metadata import entry_points

    from malspark.core.previous_name import previous_group

    try:
        found = list(entry_points(group=ENTRY_POINT_GROUP))
        # A reader package built before the product's rename declares itself
        # under the previous group: still read, and named so it can move.
        previous = previous_group(ENTRY_POINT_GROUP)
        held = {str(entry.name) for entry in found}
        for entry in entry_points(group=previous) if previous else ():
            if str(entry.name) in held:
                continue
            logger.warning(
                "Sandbox report reader %r is declared in the entry-point group %s; it is "
                "read, and its package should declare it in %s instead.",
                str(entry.name),
                previous,
                ENTRY_POINT_GROUP,
            )
            found.append(entry)
    except Exception as exc:  # noqa: BLE001 — a broken package never stops the built-ins
        logger.warning("Sandbox report readers: entry points unreadable (%s).", type(exc).__name__)
        return
    for entry in found:
        try:
            register_report_reader(entry.load())
        except Exception as exc:  # noqa: BLE001 — one broken reader never stops the others
            logger.warning(
                "Sandbox report readers: one entry point could not be registered (%s).",
                type(exc).__name__,
            )


def fetches_task_reports(provider: str) -> bool:
    """Whether the registered sandbox provider ``provider`` declares it fetches task reports.

    Read from the provider class's declaration
    (``SandboxProvider.FETCHES_TASK_REPORTS``), never from settings; ``False``
    for a provider that declares nothing and for an id no provider is
    registered under (a stored report of a provider since removed).
    """
    from malspark.providers.errors import ProviderConfigurationError
    from malspark.providers.registry import sandbox_provider_class

    try:
        cls = sandbox_provider_class(str(provider or ""))
    except ProviderConfigurationError:
        return False
    return bool(getattr(cls, "FETCHES_TASK_REPORTS", False))


def report_reader(reader_id: str) -> ReportReader | None:
    """The reader registered under ``reader_id``, or ``None``."""
    _read_entry_points()
    return _READERS.get(str(reader_id or ""))


def run_facts_of(
    reader: ReportReader, payload: Any, fmt: Any = None, **context: Any
) -> dict[str, Any] | None:
    """What ``reader`` reads of the run ``payload`` records (``ReportReader.run_facts``).

    ``None`` where it cannot say (a reader that fails, or answers something
    that is not a mapping): reading a report never fails for it.
    """
    try:
        held = reader.run_facts(payload, fmt, **context)
    except Exception as exc:  # noqa: BLE001 — a reader that cannot say states nothing
        logger.debug("the report reader stated nothing of its run (%s).", type(exc).__name__)
        return None
    return dict(held) if isinstance(held, Mapping) else None


def required_reader(reader_id: str) -> ReportReader:
    """The reader registered under ``reader_id``, refused in words where there is none."""
    reader = report_reader(reader_id)
    if reader is None:
        from malspark.providers.errors import ProviderConfigurationError

        raise ProviderConfigurationError(
            f"No sandbox report reader is registered under {reader_id!r}; the registered "
            f"readers are {', '.join(report_reader_ids())}."
        )
    return reader


def report_reader_ids() -> list[str]:
    """Every registered reader's id, in registration order."""
    _read_entry_points()
    return list(_READERS)


def choosable_reader_ids() -> list[str]:
    """The readers an operator may name as the reader of a sandbox's reports, in order."""
    return [reader_id for reader_id in report_reader_ids() if _READERS[reader_id].choosable]


@dataclass(frozen=True)
class ReaderFormat:
    """A registered reader no declaration names, as a format: recognised and read by its code.

    It answers what a declared format answers (``core.report_formats.ReportFormat``)
    so the upload route and the providers take it alike.
    """

    reader_impl: ReportReader
    detect: list[Any] = field(default_factory=list)
    task_id_paths: list[str] = field(default_factory=list)
    target_sha256_paths: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.reader_impl.id

    @property
    def reader(self) -> str:
        return self.reader_impl.id

    @property
    def display_name(self) -> str:
        return self.reader_impl.display_name

    @property
    def signature_scale(self) -> SignatureScale | None:
        return self.reader_impl.signature_scale()

    def matches(self, payload: Any) -> bool:
        return isinstance(payload, Mapping) and bool(payload) and self.reader_impl.sniff(payload)

    def task_id(self, payload: Any) -> str | None:
        return self.reader_impl.task_id(payload)

    def target_sha256(self, payload: Any) -> str:
        return self.reader_impl.target_sha256(payload)


def sandbox_formats(declared: Iterable[ReportFormat] = ()) -> tuple[Any, ...]:
    """The formats a payload is tried against, in order: the registry's ids.

    The operator's newly declared formats a reader of its own reads first,
    then each registered reader that recognises payloads on its own and that
    no declaration names, then the shipped declarations (an operator's
    declaration under a shipped name merged over it), and last the newly
    declared formats read through a mapping (an accepted proposal among
    them): ``core.report_formats.effective_formats`` with the registered
    readers in their place. A format read through a mapping is recognised by
    the blocks it reads, which a built-in report may hold too; tried after
    every built-in sniffer, it never takes a report a built-in reader reads.
    """
    formats = effective_formats(declared)
    builtin_names = {fmt.name for fmt in BUILTIN_REPORT_FORMATS}
    named = {fmt.name for fmt in formats}
    new = [fmt for fmt in formats if fmt.name not in builtin_names]
    mapped = [fmt for fmt in new if format_reads_mapping(fmt)]
    own = [fmt for fmt in new if not format_reads_mapping(fmt)]
    shipped = [fmt for fmt in formats if fmt.name in builtin_names]
    reader_only = [
        ReaderFormat(reader)
        for reader_id in report_reader_ids()
        if (reader := _READERS[reader_id]).sniffs and reader_id not in named
    ]
    return (*own, *reader_only, *shipped, *mapped)


def format_reads_mapping(fmt: Any) -> bool:
    """Whether format ``fmt`` is read through a mapping: its reader is the mapping reader."""
    reader = report_reader(getattr(fmt, "reader", ""))
    return bool(reader is not None and reader.reads_mapping)


def format_mapping(fmt: Any, fallback: Any = None) -> Any:
    """The mapping a report of format ``fmt`` is read through: its own, else ``fallback``."""
    own = getattr(fmt, "mapping", None) if fmt is not None else None
    return own if own is not None else fallback


def mapping_refusal(fmt: Any) -> str:
    """Why format ``fmt`` cannot be read as declared, in words; empty where it can.

    A format that declares a mapping must name a registered reader that reads
    through one: otherwise its mapping would be read by nothing.
    """
    if fmt is None or getattr(fmt, "mapping", None) is None:
        return ""
    reader = report_reader(getattr(fmt, "reader", ""))
    if reader is None or reader.reads_mapping:
        return ""
    return (
        f"The report format {fmt.name!r} declares a mapping, but its reader "
        f"{fmt.reader!r} reads no mapping; name a reader that does (the mapping "
        "reader is 'generic') or remove the mapping."
    )


def sandbox_format_named(name: str, formats: Iterable[Any]) -> Any:
    """The format among ``formats`` named ``name``, or ``None``."""
    for fmt in formats:
        if fmt.name == name:
            return fmt
    return None


def _stated(value: Any) -> bool:
    """Whether a report's value states something: a non-empty string or a number."""
    if isinstance(value, bool):
        return False
    return isinstance(value, int | float) or (isinstance(value, str) and bool(value.strip()))


# -- the built-in readers ---------------------------------------------------


@register_report_reader
class CapeReportReader(ReportReader):
    """A CAPE report: read into the form, keeping the report's own arrangement."""

    id = "cape2"
    keeps_source_arrangement = True
    renames = CAPE_RENAMES
    traffic_process_fields = ("procid", "pid")
    # A signature's marks (``data`` in the report's own arrangement): a mark
    # names the process it was seen in by the process list's id, an API call's
    # mark its call (the API under ``call.api``), an indicator's mark its
    # category and the indicator itself.
    # A request record states the User-Agent header it carried under this field.
    request_user_agent_fields = ("user-agent",)
    signature_indicators = IndicatorFields(
        lists=("marks", "data"),
        process=("pid", "process_id"),
        event=("call.api", "category"),
        description=("description",),
    )

    def read(
        self,
        payload: dict[str, Any],
        *,
        provider: str,
        task_id: str = "",
        fmt: Any = None,
        **context: Any,
    ) -> SandboxReport:
        from malspark.schemas.sandbox_report import cape_report_to_sandbox_report

        report = cape_report_to_sandbox_report(
            payload,
            provider=provider,
            source_format=self.id,
            task_id=task_id,
            keep_arrangement=self.keeps_source_arrangement,
            renames=self.renames,
            traffic_process_fields=self.traffic_process_fields,
        )
        return self._scaled(report, fmt)

    def reading(self, read_from: str = "", provider: str = "") -> Reading:
        from malspark.schemas.sandbox_report import (
            CAPE_NORMALISER_FILLS,
            READ_FROM_MODEL,
            Reading,
        )

        return Reading(
            CAPE_NORMALISER_FILLS,
            rendered=read_from == READ_FROM_MODEL,
            signature_indicators=self.signature_indicators,
            request_user_agent_fields=self.request_user_agent_fields,
        )

    def run_facts(self, payload: Any, fmt: Any = None, **context: Any) -> dict[str, Any]:
        """The task id where the format says it sits, and the report's ``info`` block.

        From ``info``: the machine, CAPE's analysis machine as the report
        names it (its ``name``, ``label``, ``platform``, ``arch`` and
        ``manager``; an older report names it by one string); ``version``
        and ``CAPE_current_commit``, the sandbox's build; ``started`` and
        ``ended``, as the sandbox host's clock wrote them. A reader of this
        shape with no shipped declaration of its own (the mock's fixture)
        reads the task id where CAPE's says it sits.
        """
        if fmt is None and self.builtin_format() is None:
            fmt = format_named(CapeReportReader.id)
        facts = super().run_facts(payload, fmt)
        info = payload.get("info") if isinstance(payload, Mapping) else None
        if not isinstance(info, Mapping):
            return facts
        machine = info.get("machine")
        if isinstance(machine, Mapping):
            guest = {
                key: str(machine[key])
                for key in ("name", "label", "platform", "arch", "manager")
                if _stated(machine.get(key))
            }
        else:
            guest = {"name": str(machine)} if _stated(machine) else {}
        if guest:
            facts["guest"] = guest
        for key, place in (
            ("sandbox_version", "version"),
            ("sandbox_commit", "CAPE_current_commit"),
            ("started", "started"),
        ):
            if _stated(info.get(place)):
                facts[key] = str(info[place])
        if _stated(info.get("ended")):
            facts["ended"] = str(info["ended"])
        return facts


@register_report_reader
class CuckooReportReader(CapeReportReader):
    """A Cuckoo report: the shape CAPE inherited, read by the same reader."""

    id = "cuckoo"


@register_report_reader
class MockReportReader(CapeReportReader):
    """The mock sandbox's fixture: a recorded report in CAPE's shape, or its empty stand-in."""

    id = "mock"
    sniffs = False
    choosable = False
    # The stand-in the mock sandbox builds is marked synthetic, and a fixture
    # it reads is marked recorded: the platform's marks, set by the platform.
    platform_marks = frozenset({SYNTHETIC_KEY, FIXTURE_KEY})

    def read(
        self,
        payload: dict[str, Any],
        *,
        provider: str,
        task_id: str = "",
        fmt: Any = None,
        **context: Any,
    ) -> SandboxReport:
        report = super().read(payload, provider=provider, task_id=task_id, fmt=fmt)
        # A fixture is an observation of some earlier detonation, not of this
        # run; the stand-in is marked synthetic instead.
        report.recorded_fixture = not report.synthetic
        return report


@register_report_reader
class TriageReportReader(ReportReader):
    """A Triage overview, with the behavioural task reports a sandbox fetched beside it."""

    id = "triage"
    PARTIAL = "read from its overview alone"
    traffic_process_fields = TRIAGE_TRAFFIC_PROCESS_FIELDS
    # An overview signature's indicators are its marks; a task report lists
    # each signature again with the indicators seen in that task, each naming
    # the process that acted (and the one acted on) by the task's process ids.
    # The guest's pid beside them (``pid``, ``pid_target``) is another number,
    # never the report's process id: it stays among the indicator's values,
    # but where it is the guest's pid of the process the indicator resolves
    # to, which that process states.
    signature_indicators = IndicatorFields(
        lists=("marks",),
        process=("procid",),
        target=("procid_target",),
        description=("description",),
        task_channel=TASK_SIGNATURES_CHANNEL,
        task_name="name",
        task_lists=("indicators",),
        # A process row of a task report holds the guest's pid under its
        # ``extra``, beside the report's own process id.
        guest_pid=("extra.pid",),
        process_guest_pid=("pid",),
        target_guest_pid=("pid_target",),
        # A file, a key or an address; "File created" and "Key opened" are
        # descriptions.
        act_in_description=("ioc",),
    )

    def read(
        self,
        payload: dict[str, Any],
        *,
        provider: str,
        task_id: str = "",
        fmt: Any = None,
        **context: Any,
    ) -> SandboxReport:
        from malspark.schemas.sandbox_report import triage_overview_to_sandbox_report

        report = triage_overview_to_sandbox_report(
            payload,
            provider=provider,
            source_format=self.id,
            task_reports=context.get("task_reports"),
            task_id=task_id,
        )
        self._mark_unread(report, list(context.get("unread") or ()))
        return self._scaled(report, fmt)

    @staticmethod
    def _mark_unread(report: SandboxReport, unread: list[dict[str, str]]) -> None:
        """State the task reports that were not read (``ArtefactFetchFailed.record``).

        A list only task reports fill, left empty beside a task that was not
        read, is unavailable: whether that task saw any is not known.
        """
        from malspark.schemas.sandbox_report import (
            TRIAGE_NORMALISER_FILLS,
            TRIAGE_OVERVIEW_FILLS,
            name_unavailable,
        )

        report.unread = [*report.unread, *unread]
        if unread:
            name_unavailable(report, TRIAGE_NORMALISER_FILLS - TRIAGE_OVERVIEW_FILLS - {"channels"})

    def reading(self, read_from: str = "", provider: str = "") -> Reading:
        from malspark.schemas.sandbox_report import (
            READ_FROM_OVERVIEW,
            READ_FROM_TASKS,
            TRIAGE_NORMALISER_FILLS,
            TRIAGE_OVERVIEW_FILLS,
            Reading,
        )

        if not read_from:
            # Not said: a provider that declares it fetches task reports
            # (``SandboxProvider.FETCHES_TASK_REPORTS``) is taken to have.
            read_from = READ_FROM_TASKS if fetches_task_reports(provider) else READ_FROM_OVERVIEW
        if read_from == READ_FROM_OVERVIEW:
            return Reading(
                TRIAGE_OVERVIEW_FILLS,
                partial=self.PARTIAL,
                signature_indicators=self.signature_indicators,
                dropped_writer_fields=self.DROPPED_WRITER_FIELDS,
                dropped_guest_pid_fields=self.DROPPED_GUEST_PID_FIELDS,
                dropped_region_marks=self.DROPPED_REGION_MARKS,
                dropped_size_fields=self.DROPPED_SIZE_FIELDS,
            )
        # A task report's dumped file names its guest path under ``path``.
        return Reading(
            TRIAGE_NORMALISER_FILLS,
            guest_path_fields=("path",),
            dropped_size_fields=self.DROPPED_SIZE_FIELDS,
            dropped_writer_fields=self.DROPPED_WRITER_FIELDS,
            dropped_guest_pid_fields=self.DROPPED_GUEST_PID_FIELDS,
            dropped_region_marks=self.DROPPED_REGION_MARKS,
            signature_indicators=self.signature_indicators,
        )

    # A dumped file's row names its writer by the task's process id under
    # ``procid``, and the guest's pid of that process under ``pid``.
    DROPPED_WRITER_FIELDS = ("procid",)
    DROPPED_GUEST_PID_FIELDS = ("pid",)
    # A written file's row states its size under ``size``, a dumped region's
    # its length under ``length``.
    DROPPED_SIZE_FIELDS = ("size", "length")
    # The list holds the files and the memory regions the sandbox dumped; a
    # region's row says so, and its process is the one whose memory it was.
    DROPPED_REGION_MARKS = (("kind", "region"),)

    # What a behavioural task's row in the overview, and its task report's
    # ``task`` block, say of the machine the task ran in: ``resource`` is the
    # machine image, ``os`` its operating system, ``platform`` its family.
    # ``target`` is the analysed file and ``backend`` the sandbox's own worker.
    GUEST_KEYS = ("resource", "os", "platform")
    # What a behavioural task's row in the overview says of the analysis time
    # the sandbox granted the task, in seconds.
    GRANTED_SECONDS_KEY = "timeout"

    def run_facts(self, payload: Any, fmt: Any = None, **context: Any) -> dict[str, Any]:
        """The sample id, and per behavioural task its guest and its granted analysis time.

        Each behavioural task is keyed by its name. Its guest is the
        ``resource`` (the machine image), ``os`` and ``platform`` its overview
        row names, and those its task report's ``task`` block names over them
        (``task_reports`` in ``context``, by task name). Its granted time is
        the ``timeout`` its overview row gives, the time the sandbox granted
        the task, whatever the submission asked; every behavioural task is
        stated, one whose row gives no time (``seconds_stated``) as
        ``"not reported"``. No part states one detonation's
        start or end, nor the sandbox's version: the sample's own times
        (``created``, ``completed``) are not a detonation's.
        """
        from malspark.core.report_formats import seconds_stated
        from malspark.tools.capabilities import NOT_REPORTED

        facts = super().run_facts(payload, fmt)
        if not isinstance(payload, Mapping):
            return facts
        tasks = payload.get("tasks")
        listed = list(tasks.values()) if isinstance(tasks, Mapping) else tasks
        reports = context.get("task_reports")
        reports = reports if isinstance(reports, Mapping) else {}
        guest: dict[str, dict[str, str]] = {}
        seconds: dict[str, int | float | str] = {}
        for task in listed if isinstance(listed, list) else ():
            if not isinstance(task, Mapping) or task.get("kind") != "behavioral":
                continue
            if not _stated(task.get("name")):
                continue
            name = str(task["name"])
            report = reports.get(name)
            own = report.get("task") if isinstance(report, Mapping) else None
            own = own if isinstance(own, Mapping) else {}
            held = {key: str(task[key]) for key in self.GUEST_KEYS if _stated(task.get(key))}
            held.update({key: str(own[key]) for key in self.GUEST_KEYS if _stated(own.get(key))})
            if held:
                guest[name] = held
            given = seconds_stated(task.get(self.GRANTED_SECONDS_KEY))
            seconds[name] = NOT_REPORTED if given is None else given
        if guest:
            facts["guest"] = guest
        if seconds:
            facts["granted_seconds"] = seconds
        return facts


@register_report_reader
class MappedReportReader(ReportReader):
    """Any sandbox's JSON, read through the operator's JSONPath mapping (``sandbox.rest``)."""

    id = "generic"
    platform_marks = frozenset({CALLS_NOT_COUNTED_KEY, CHANNELS_READ_IN_PART_KEY})
    sniffs = False
    reads_mapping = True
    # The mapping's ``field_names`` declare where a signature states its
    # indicators (``signatures.platform_indicators`` and the fields of each,
    # ``signatures.platform_indicators.<process|target|event|description>``):
    # the reader writes them on the row in the neutral form.
    signature_indicators = NEUTRAL_FIELDS

    def read(
        self,
        payload: dict[str, Any],
        *,
        provider: str,
        task_id: str = "",
        fmt: Any = None,
        **context: Any,
    ) -> SandboxReport:
        from malspark.providers.sandbox.rest_mapping import (
            CompiledMapping,
            apply_mapping,
            compile_mapping,
        )

        mapping = context.get("mapping")
        if mapping is None:
            from malspark.core.config import RestMappingConfig

            mapping = RestMappingConfig()
        compiled = mapping if isinstance(mapping, CompiledMapping) else compile_mapping(mapping)
        given = context.get("signature_scale")
        scale = given if given is not None else getattr(fmt, "signature_scale", None)
        # A severity the sandbox wrote as its rung's word is that rung's score.
        report = apply_mapping(
            compiled, payload, provider=provider, task_id=task_id, signature_scale=scale
        ).report
        report.signature_scale = scale
        return report

    def reading(self, read_from: str = "", provider: str = "") -> Reading:
        from malspark.providers.sandbox.rest_mapping import REST_MAPPING_FILLS
        from malspark.schemas.sandbox_report import Reading

        return Reading(REST_MAPPING_FILLS, signature_indicators=self.signature_indicators)


@register_report_reader
class UnreadReportReader(ReportReader):
    """A report no format recognises, accepted where the operator allows it: raw blocks only.

    Every top-level block becomes a ``report.<block>`` channel the dynamic
    analyst reads (the mapping reader with no path at all), every section is
    named unavailable, and no observed fact is drawn from it. It is never
    sniffed and never chosen: an upload is read by it only when its row
    recorded it as accepted unread.
    """

    id = UNREAD_FORMAT
    sniffs = False
    choosable = False

    def read(
        self,
        payload: dict[str, Any],
        *,
        provider: str,
        task_id: str = "",
        fmt: Any = None,
        **context: Any,
    ) -> SandboxReport:
        from malspark.core.report_mapping import RestMappingConfig
        from malspark.providers.sandbox.rest_mapping import apply_mapping, compile_mapping

        nothing = compile_mapping(RestMappingConfig(target_sha256=""))
        report = apply_mapping(nothing, payload, provider=provider, task_id=task_id).report
        report.source_format = self.id
        return report

    def reading(self, read_from: str = "", provider: str = "") -> Reading:
        from malspark.schemas.sandbox_report import Reading

        return Reading(frozenset({"channels"}))


# The built-in reader instances, as this module registered them at import:
# before any entry point is read and before anything registers at run time.
_BUILTIN_READERS: dict[str, ReportReader] = dict(_READERS)


def earned_marks(reader: Any) -> frozenset[str]:
    """The platform marks ``reader`` may set on what it reads (``ReportReader.platform_marks``).

    Honoured only for the very built-in instance this module registered at
    import, compared by identity: a reader registered later under the same id
    (a plug-in that replaces ``mock``), or one that declares marks of its own,
    sets none, so its report's marks are taken out at intake like a
    sandbox's.
    """
    builtin = _BUILTIN_READERS.get(str(getattr(reader, "id", "") or ""))
    if builtin is None or builtin is not reader:
        return frozenset()
    return frozenset(builtin.platform_marks)


def named_reader_refusal(reader_id: str) -> str:
    """Why an operator may not name the reader ``reader_id``, in words; empty where they may.

    A reader that is not ``choosable`` reads only what the platform hands it
    (the mock sandbox's fixtures and stand-in): named for a sandbox's reports,
    it would read a live report as a recorded fixture. The unread reader is
    named by the upload's own allow-list (``sandbox.upload.allowed_formats``)
    and stays allowed there. An id no reader is registered under is refused
    where it is read, in its own words.
    """
    reader = report_reader(reader_id)
    if reader is None or reader.choosable or reader.id == UNREAD_FORMAT:
        return ""
    return (
        f"The sandbox report reader {reader.id!r} reads only the platform's own fixtures and "
        f"cannot be named for a sandbox's reports; name one of "
        f"{', '.join(choosable_reader_ids())}."
    )
