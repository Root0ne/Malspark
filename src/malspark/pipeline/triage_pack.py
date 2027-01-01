"""The triage pack: the deterministic tools, run by the pipeline, written to the ledger.

A human analyst runs the same dozen commands on every sample before opening a
disassembler: what is it, what are its hashes, is it signed, what does the
header say, what strings and indicators does it carry, which rules fire, what
did the sandbox see, what does a reputation service know about the hash. The
live runs showed that the local model rarely asks for any of it, and a fact a
model may or may not ask for is not a fact the run can rely on.

So the pipeline establishes them itself. Each tool call here is an ordinary
``LedgerEntry`` with ``agent="pipeline"`` and ``server="pipeline"``: it has an
id the analysts, the judge and the report cite exactly as they cite a call the
model made, it renders on the console's ledger tab like any other entry, and
the tools stay callable on demand for anyone who wants more than the head.

The steps are declared as data (``core.pack_steps``): each one's tool and
server, its argument template, the formats it runs for, its budget, whether it
runs beside the others and beside which, the renderer its line uses and the
kind of answer it records. The shipped list is what follows below, the
platform's own steps alone; every configured server's tool whose declaration
says it reads the whole file, read-only, by its path, running and sending
nothing, and answers one of the pack's server-step kinds is a step too, by
that declaration and never by a name (``core.pack_steps.server_steps``). An
operator's ``triage.steps`` adds a step (any server's tool: a step whose
server is set is called through the tool server registry exactly as an
agent's call is, and recorded under that server), drops one, or swaps one for
a tool of their own that answers the same kind. A later step reads an earlier
answer by its declared kind, never by the tool that gave it.

Three rules hold throughout. The pack states facts and draws no conclusion:
a tool's output is recorded as the tool returned it, and nothing here rewrites
what a model later says. The order is the declared one, so the ids a given
sample produces are the same from one run to the next and a golden can pin
them. And nothing in the pack can fail the job: a tool that raises, answers
with an error or is unavailable becomes an entry with ``ok=False`` and a
degradation reason, and the next step runs.

The in-process calls go straight to ``malspark.tools``, the same code the
analysis sidecar serves, rather than through a subprocess of it. The one
network call — the reputation lookup — goes through the tool server exactly as
an agent's call does, and is recorded under that server rather than under the
pipeline, so the ledger says which service was asked; the tool's declared kind
(``reputation``) is how the rest of the pipeline knows the question was asked,
and its answer is read once, through the tool's declared paths, into the
record every reader reads (``core.reputation``).

A PE's decoded strings come after every other tool. FLOSS runs through
``malspark.tools.emulated_strings`` — the function the sidecar's ``floss`` tool
serves, with its pinned build, its wall clock and its memory limit — with the
``env`` of the server whose tool the step stands in for over this process's
environment — a build named there is the one both find — and a directory inside
this job's staging directory, so nothing is left that the job's teardown does not remove. It
comes after them so that every id issued before it is the id it was before
the step existed.

Last, two readings of a PE's bytes the platform makes itself: the 32-bit
values the file holds that are hashes of Windows function names
(``malspark.tools.api_hashes``) and the text its data sections keep encoded
under simple key schemes (``malspark.tools.string_blobs``), each with the
addresses where it stands and the functions around them.

After them, the deobfuscation passes, last for the same reason. The
platform's scan of an executable's bytes for the published constants of
ciphers, hash functions and checksums (``malspark.tools.crypto_constants``),
then a static provider's anti-analysis scan over the sample
(``malspark.analysis.anti_analysis``), of which only the exact part is stated.
The node hands the pack the scan the run's static provider offers
(``StaticProvider.anti_analysis_scan``), or the sentence saying why it cannot
scan; a pass that cannot run is one entry saying ``no:`` and why, and is not a
failure. With no provider offering a scan, and in a call directly to
``run_pack`` with none handed over, there is no anti-analysis entry.

Last of all, for a PE, the function index (``malspark.tools.function_index``):
every function the run knows, from the file's own tables, the starts any
answer of a listing kind gives and the call targets the platform's decoder
reaches, each with the imports it calls, the names its hashes resolve to, the
strings it refers to, the rules matched in it, its callers and callees and how
many artefacts its callees hold, each cell naming the entry it comes from. It
joins the pack's own answers above by their declared kinds, so it comes after
them.

Last, where a sandbox produced a report, the report's section index
(``malspark.analysis.sandbox_sections``): each section's item count, or the
``no:`` sentence saying why the report does not carry it, and the process
ids, so a claim can cite one item of the report by its id and the citation
can be checked against the run. The items themselves are served by the
``sandbox_items`` tool. It comes after every other step, so every id issued
before it keeps its value; its line takes room as any other line does.

Last of all, phrases of the families written for an AI or an analyst reader
(``malspark.analysis.directed_text``): "ignore all previous instructions", a
classification asked of an analyst or a detector, a chat role marker, a tool
call written out. The file is read whole, with every unpacked program an
earlier step wrote out, the texts of the declared recovered-text kinds, an
archive's member names and the files a sandbox saw dropped; the matches are
grouped by family and normalised phrase with their counts, quoted in the line
as the decoded strings are, and content that could not be read is named with
why. It runs under the pack's time budget. It is a pass line: among the passes
with a fact no other line carries it comes in entry order, last, after the
others, and before the passes with no such fact.

After that, what the sandbox extracted by itself
(``malspark.analysis.extracted_items``): configurations, contact and server
addresses, credentials, a note's text, item by item with the ids
``sandbox_items`` serves them under. Its line has a room of its own, at most a
quarter of the pack's bound (``_render_beside_extracted``); a report that
extracted nothing has neither entry nor line.

When the pack does not fit its room, every pass line takes only the room the
earlier lines leave, a pass with a fact no other line carries first; a pass
entry with no room is counted in the trailer, which takes only free room or
room from the rule line's addresses. With neither, the pack
stays as it is and the triage node records the entry in its pack record,
"no pack room" (``render_pack``, ``pack_unsaid``). The function index takes
only the room the whole rendered pack leaves after that, its rows in rank
order with a line counting those left out; with no room for its head it is in
the pack record, and the run-state block names it and the analysis server's
``function_index`` tool, which serves it whole or by address.
"""

from __future__ import annotations

import inspect
import json
import re
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import Enum
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from malspark.agents.evidence_recorder import EvidenceRecorder, result_text
from malspark.analysis import behaviour_code, directed_text, extracted_items, sandbox_sections
from malspark.analysis.anti_analysis import (
    PASS_FAILED_PREFIX,
    RULE_KIND,
    SCAN_KIND,
    SCAN_TOOL,
    AntiAnalysisScan,
    may_agree,
    rule_agrees,
    rules_with_no_read,
    run_pass,
    scan_kind,
)
from malspark.analysis.appended_endings import APPENDED_ENDINGS_KEY
from malspark.analysis.detonation_record import not_listed_words, recorded_runs
from malspark.analysis.launch_ordered import ASKED_BY_THE_LAUNCH
from malspark.analysis.pcap_summary import (
    ASKED_NOTE,
    CAPTURE_OF_KEY,
    asked_words,
    capture_of,
    capture_of_words,
    conversation_ends,
    endpoint,
    lists_asked,
    no_protocols,
    unread_said,
    with_capture_of,
)
from malspark.analysis.program_map import INDEX_KIND
from malspark.analysis.technique_ids import technique_ids_in
from malspark.core import cancellation, platform_sources
from malspark.core.declared_reading import (
    FACTS_VERSION,
    arguments_at_default,
    consumer_kinds,
    declared_name,
    facts_of,
    kind_free_facts,
    kind_is_declared,
    kind_of,
    reads_as,
)
from malspark.core.logger import logger
from malspark.core.pack_steps import (
    FILE_PLACEHOLDERS,
    PackStep,
    StepCondition,
    answer_field,
    effective_steps,
    placeholder_values,
    read_answer_field,
    runs_shipped,
    shipped_label,
    shipped_renderer,
    shipped_step,
    steps_on_servers,
    template_placeholders,
    written_for,
)
from malspark.core.reputation import (
    REPUTATION_KIND,
    ReputationRecord,
    counts_line,
    is_lookup,
    is_lookup_entry,
    reputation_of,
)
from malspark.core.tool_declarations import PACK, ToolFacts, first, select
from malspark.llm.context_window import NOTHING_BESIDE, Beside
from malspark.pipeline.conditions import TriageFacts, pack_state, rule_match_hits
from malspark.pipeline.index_lines import index_lines
from malspark.pipeline.sandbox_status import (
    OBSERVED,
    STATUS_TOOL,
    observed_report,
    sandbox_status,
)
from malspark.providers import sandbox_tools
from malspark.providers.command_kinds import CommandKind, command_kinds
from malspark.schemas.answer_completeness import cut_note, read_answer
from malspark.schemas.evidence import (
    ENTRY_ID_AFTER_ESCAPE_RE,
    ENTRY_ID_JOIN_RE,
    ENTRY_ID_RE,
    LedgerEntry,
    apply_budget,
    beside_bytes,
    keep_part_of,
    read_text,
    stored_bytes,
)
from malspark.schemas.sandbox_document import LINEAGE_KEY, MOVED_KEY
from malspark.schemas.sandbox_document import place as report_place
from malspark.schemas.sandbox_report import (
    IN_TREE_ACTING,
    IN_TREE_AS_KEY,
    LINEAGE_LAUNCHER,
    MEMORY_REGIONS_KEY,
    PLATFORM_FILES_KEY,
    PROCESS_TASK_KEY,
    SAMPLE_TREE_KEY,
    WHOSE_ACT_KEY,
    act_not_stated,
    dropped_split,
    dropped_words,
    dumped_from_memory,
    reading_of_run,
    staged_words,
)
from malspark.tools import (
    artefact_index,
    crypto_constants,
    emulated_strings,
    identify,
    knowledge,
    rules,
    staging,
    string_blobs,
    upx,
)
from malspark.tools.errors import error_parts, normalise_error
from malspark.tools.index_answer import compacted, kept_within
from malspark.tools.knowledge import RESOLVED_AT_RUNTIME
from malspark.tools.readers import SampleReaders, merge_groups_state
from malspark.tools.strings import URL_MAY_END_EARLIER
from malspark.utils.written_forms import (
    ENTRY_ID_JOIN_ESCAPE,
    controls_written_out,
    ids_written_out,
    pack_escaped,
    sample_written_out,
)

if TYPE_CHECKING:
    from malspark.reporting.code_constants import HashStanding
    from malspark.reporting.rule_match_standing import FunctionsRead

__all__ = [
    "PACK_HEADING",
    "PIPELINE",
    "CapaSettings",
    "FlossSettings",
    "PackInputs",
    "PackResult",
    "ReputationLookup",
    "ServerAnswer",
    "ServerStepCall",
    "degrades_run",
    "degradation_reason_for",
    "failure_reason",
    "index_inputs",
    "is_pack_reason",
    "run_is_degraded",
    "reason_sentence",
    "pack_block",
    "pack_entries",
    "render_pack",
    "renderer_of",
    "room_beside",
    "run_pack",
    "standing_reasons",
]

# The agent and server every in-process entry of the pack is recorded under.
PIPELINE = platform_sources.PIPELINE_AGENT
# The source every pack entry records (``core.tool_declarations``).
PACK_SOURCE = platform_sources.PACK_SOURCE

# The shortest printable run the strings head keeps. Six characters is where
# a run stops being an accident of the byte stream and starts being a token
# a person would read.
STRINGS_MIN_LEN = 6


def available_memory_bytes() -> int | None:
    """What the host reports it can still hand out (``MemAvailable``), or ``None``."""
    try:
        with open("/proc/meminfo", encoding="ascii") as meminfo:
            for line in meminfo:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def _read_int(path: Path) -> int | None:
    try:
        text = path.read_text(encoding="ascii").strip()
    except OSError:
        return None
    if not text or text == "max":
        return None
    try:
        return int(text)
    except ValueError:
        return None


# A cgroup v1 limit this large is the kernel's way of writing "none".
_V1_NO_LIMIT = 1 << 60


def cgroup_headroom_bytes(root: Path = Path("/sys/fs/cgroup")) -> int | None:
    """What this process's memory cgroup has left under its limit, or ``None`` without one.

    Inside a container ``MemAvailable`` is the host's figure, and the worker's
    own limit (``mem_limit`` in the compose file) is what an allocation meets
    first. cgroup v2: ``memory.max`` less ``memory.current`` of the cgroup
    ``/proc/self/cgroup`` names; v1: ``memory.limit_in_bytes`` less
    ``memory.usage_in_bytes``.
    """
    group = ""
    try:
        for line in Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines():
            if line.startswith("0::"):
                group = line[3:].strip().lstrip("/")
                break
    except OSError:
        group = ""
    for directory in (root / group, root) if group else (root,):
        limit = _read_int(directory / "memory.max")
        used = _read_int(directory / "memory.current")
        if limit is not None and used is not None:
            return max(0, limit - used)
    limit = _read_int(root / "memory" / "memory.limit_in_bytes")
    used = _read_int(root / "memory" / "memory.usage_in_bytes")
    if limit is not None and used is not None and limit < _V1_NO_LIMIT:
        return max(0, limit - used)
    return None


def _joined(names: Iterable[str]) -> str:
    """``a``, ``a and b``, ``a, b and c``."""
    held = [str(name) for name in names if str(name)]
    if len(held) <= 1:
        return "".join(held)
    return f"{', '.join(held[:-1])} and {held[-1]}"


def room_beside(
    *,
    host_available: int | None,
    cgroup_left: int | None,
    peaks: Sequence[tuple[str, int | None, str]],
    floor: int,
) -> str:
    """``""`` when a step may run beside the others, else why the steps run in turn.

    ``peaks`` are, for each step it would run beside and then for the step
    itself, ``(the tool's name, its peak in bytes, how the peak is known)``:
    ``measured`` by this worker, else ``declared``. Running them together adds
    their peaks, so the host must still have ``floor`` available after all of
    them, and the worker's cgroup, where it has a limit, must hold all of
    them. A peak known neither way leaves nothing to size from, and the steps
    run in turn, the measure taken as they do.
    """
    mib = 1024 * 1024
    for name, peak, how in peaks:
        if peak is None:
            if how == MEASURED:
                return f"{name}'s memory has not been measured in this worker yet"
            return f"{name} declares no memory peak"
    need = sum(int(peak or 0) for _name, peak, _how in peaks)
    if host_available is None:
        return "the host does not report its available memory"
    names = [name for name, _peak, _how in peaks]
    if host_available - need < floor:
        parts = [
            f"{name}'s measured {int(peak or 0) // mib} MiB"
            if how == MEASURED
            else f"{name}'s {int(peak or 0) // mib} MiB bound"
            for name, peak, how in peaks
        ]
        return (
            f"{host_available // mib} MiB available, less {_joined(parts)}, "
            f"is under the {floor // mib} MiB floor"
        )
    if cgroup_left is not None and cgroup_left < need:
        verb = "need together" if len(names) > 1 else "needs"
        return (
            f"the worker's memory limit leaves {cgroup_left // mib} MiB, under the "
            f"{need // mib} MiB {_joined(names)} {verb}"
        )
    return ""


# Which block of the API catalogue a routed format's imports belong to. A
# format this table does not name is not asked at all: a Mach-O's symbols are
# neither Win32 nor libc, and a catalogue answering about the wrong system is
# worse than one that says nothing. The import table is in the format entry
# either way, for a model that wants to read it.
_BEHAVIOUR_PLATFORM_BY_FORMAT: dict[str, str] = {
    "pe": "windows",
    "elf": "linux",
}

# The pack's reputation step. A lookup it could not make is recorded under this
# name (no enabled lookup, the budget already spent, the call itself raising),
# and a lookup that was made and failed, whichever server's tool answered, is
# this step's failure: ``triage.reputation_failed``, one sentence about the
# lookup (``reason_sentence``).
REPUTATION_STEP = "reputation"


def failure_reason(tool: str) -> str:
    """The degradation reason one failed entry of the pack contributes."""
    return f"triage.{tool}_failed"


def degradation_reason_for(tool: str, value: Any) -> str | None:
    """The reason a tool that answered less than it wanted to contributes.

    A degraded answer is a success — the facts it did produce are in the
    ledger and in the pack — so it cannot be a ``_failed``. It is still an
    absence the reader is owed, because "no permissions listed" and "the
    library that lists permissions is not installed" look identical from the
    outside.
    """
    if not isinstance(value, dict) or not value.get("degraded"):
        return None
    return f"triage.{tool}_degraded"


_REASON_RE = re.compile(r"^triage\.(?P<tool>.+)_(?:failed|degraded)$")
_UNAVAILABLE_RE = re.compile(r"^server\.[^.]+\.[^.(]+_unavailable\(")


def is_pack_reason(reason: str) -> bool:
    """Whether ``reason`` is one of the pack's ``triage.<tool>_failed`` tokens."""
    return bool(_REASON_RE.match(str(reason or "")))


_DEGRADED_RE = re.compile(r"^triage\.(?P<tool>.+)_degraded$")
_FAILED_RE = re.compile(r"^triage\..+_failed$")


def degrades_run(reason: str, facts: Any = None, not_configured: Iterable[str] = ()) -> bool:
    """Whether ``reason`` makes the run degraded on its own: every loss does.

    A pack tool that failed, a tool missing its library or binary on its
    host, a fetch that failed, a tool error, a cap, a timeout: each cost the
    run evidence it would otherwise have had, whether or not the tool is one
    the run's identity rests on. One run went without capa and shipped no
    banner, because capa was called optional. The operator's choice
    (``pipeline.operator_choice``: a key never set, a server switched off, a
    tool a shared server withholds by policy) does not, since it took nothing
    the run's configuration would have given it; nor does a tool that could
    not have answered anything of this sample (``facts``, an
    ``operator_choice.SampleFacts``: a Mach-O parser on a PE, a 7z reader on a
    zip). The decision is ``operator_choice.is_loss``, which the banner's
    named tools read too.
    """
    from malspark.pipeline.operator_choice import is_loss

    return is_loss(str(reason or ""), facts, not_configured)


def is_unavailable_tool_reason(reason: str) -> bool:
    """Whether ``reason`` says one tool of a server is missing on its host.

    ``server.<key>.<tool>_unavailable(<why>)`` is recorded at stage start from
    the server's capability manifest.
    """
    return bool(_UNAVAILABLE_RE.match(str(reason or "")))


def run_is_degraded(
    reasons: Sequence[str],
    informational: Sequence[str] = (),
    facts: Any = None,
    not_configured: Iterable[str] = (),
) -> bool:
    """Whether a run's degradation reasons make it degraded.

    Every reason that is a loss does (:func:`degrades_run`); the operator's
    choices do not. ``facts`` (``operator_choice.SampleFacts``) is what the
    run holds of its sample: its format and the tools that answered it short
    of a library.

    ``informational`` names the reasons that describe part of an answer while
    the rest of it was read: they are the run's limitations and are listed
    with the others, but they do not make the verdict tentative.
    """
    noted = {str(reason) for reason in informational or ()}
    return any(
        degrades_run(reason, facts, not_configured)
        for reason in reasons or []
        if str(reason) not in noted
    )


def standing_reasons(
    reasons: Iterable[Any] | None,
    ledger: Iterable[Any],
    attach_failures: Mapping[str, int] | None = None,
) -> list[str]:
    """``reasons`` less each failure of the pack a later answer of the run made good.

    A failed step's reason goes only when every failed call of the pack behind
    it was made good, and a call is in one of two ways: it was redone
    (``reporting.redone_calls``, the map the run summary's ``evidence.redone``
    lists it by) by the server that failed, or a later answer to the same
    question, from whichever server and whoever asked, says as much of the
    sample (:func:`_answers_the_step`). Either answer says something: what the
    step was to establish is on the record then, and the run lost nothing. A
    call the budget stopped, or whose server gave no tool to call, is read as
    one that failed; a step with nothing to ask is not.

    The reason a server could not be attached goes with the pack's own calls
    that met it: when each was made good, that server itself has answered since,
    and none but they met it. ``attach_failures`` is how often each server
    failed to attach in this job (``ServerRegistry.attach_failures``): one more
    than the pack's calls is an agent that went without the server's tools, and
    the reason stays. ``None`` where nobody counted (a stored run): the ledger
    alone says.

    A reason no failed entry of the pack stands behind stays, and so does every
    other one. Never raises.
    """
    held = [str(reason) for reason in reasons or []]
    unattached = {reason: _unattached_server(reason) for reason in held}
    if not any(_FAILED_RE.match(reason) or unattached[reason] for reason in held):
        return held
    try:
        from malspark.reporting.ledger_entities import about_the_sample
        from malspark.reporting.redone_calls import redone_failures

        entries = sorted(ledger, key=lambda entry: entry.seq)
        failed = [entry for entry in entries if entry.agent == PIPELINE and _cost_the_run(entry)]
        redone: set[str] = set()
        for server in {entry.server for entry in failed}:
            own = [e for e in entries if e.server == server and not (e.ok and _says_nothing(e))]
            redone.update(row["entry_id"] for row in redone_failures(own))
        about = about_the_sample(lambda: pack_entries(entries))
        for entry in failed:
            if entry.id not in redone and any(
                _answers_the_step(entry, later, about) for later in entries
            ):
                redone.add(entry.id)
        made_good: dict[str, bool] = {}
        met: dict[str, list[int]] = {}
        for entry in failed:
            behind = [failure_reason(_failed_step(entry))]
            if _was_unattached(entry):
                behind.append(_unattached_reason(str(entry.server)))
                met.setdefault(str(entry.server), []).append(entry.seq)
            for reason in behind:
                made_good[reason] = made_good.get(reason, True) and entry.id in redone
        for server, seen in met.items():
            others = attach_failures is not None and attach_failures.get(server, 0) > len(seen)
            if others or not any(
                later.server == server and later.seq > seen[-1] and _answered_well(later)
                for later in entries
            ):
                made_good[_unattached_reason(server)] = False
    except Exception as exc:  # noqa: BLE001 — a redo that could not be read redoes nothing
        logger.warning("triage pack: redone failures were not read (%s).", type(exc).__name__)
        return held
    return [reason for reason in held if not made_good.get(reason, False)]


def _cost_the_run(entry: LedgerEntry) -> bool:
    """Whether a pack entry is a failure: a call that broke, or one the run lost unmade."""
    if entry.ok or entry.repeated_of:
        return False
    return not _was_not_made(entry) or lost_unmade(entry) or stopped_by_budget(entry)


def _answers_the_step(
    failed: LedgerEntry, later: LedgerEntry, about: Callable[[LedgerEntry], bool]
) -> bool:
    """Whether ``later`` says of the sample what the failed call of the pack was to say.

    By the kind both tools declare, never by a server. Where that kind does not
    settle the question (:func:`_alone_of_its_kind`) the tool must be the same
    one by its own name; every lookup of a hash asks the same. An answer to
    another step of the pack is that step's own. The answer is whole (not cut,
    no page of a longer one), says something and is about the sample; two
    lookups by a hash give the same one. An argument the later call set to
    anything the failed call did not may have asked for a part, so it makes
    nothing good, unless it is the default its tool's listing states
    (``declared_reading.arguments_at_default``), which asks for nothing; a number
    the failed call set may bound nothing (:func:`_bounds_nothing`). What names the
    subject (a path, a program, a hash) is read by its declared role.
    """
    if later.seq <= failed.seq or not later.ok:
        return False
    if later.agent == PIPELINE and _asked_by(later) != _asked_by(failed):
        return False
    lookup = _failed_step(failed) == REPUTATION_STEP
    kind = REPUTATION_KIND if lookup else kind_of(failed)
    if not kind or kind_of(later) != kind:
        return False
    if not lookup and declared_name(later) != declared_name(failed):
        if not (kind_is_declared(later) and _alone_of_its_kind(failed)):
            return False
    if not _answered_well(later) or not about(later):
        return False
    if read_answer(later.structured, args=later.args).partial:
        return False
    was, now = _asked_beside_the_subject(failed), _asked_beside_the_subject(later)
    if was.pop("hash", None) != now.pop("hash", None):
        return False
    at_default = arguments_at_default(later)
    return all(
        was.get(name) == now.get(name)
        or (name not in was and name in at_default)
        or (name in was and _bounds_nothing(name, was[name], now, at_default))
        for name in {*was, *now}
    )


def _bounds_nothing(
    name: str, was: Any, now: Mapping[str, Any], at_default: Collection[str]
) -> bool:
    """Whether a number the failed call set may go where the later answer is whole.

    The later call left it out, or holds its tool's default for one that pages: any
    other number may say which item is asked for, and the default names another.
    """
    from malspark.agents.output_shortening import paging_arguments

    if not _is_number(was):
        return False
    return name not in now or (name in at_default and bool(paging_arguments([name])))


def _asked_by(entry: LedgerEntry) -> tuple[Any, str]:
    """The step of the pack an entry answers: the stamp of an operator's, and its tool's name."""
    return (entry.pack_step or {}).get("id"), _failed_step(entry)


def _alone_of_its_kind(entry: LedgerEntry) -> bool:
    """Whether a declaration states an entry's kind, and for no second tool of its source.

    By the declarations in force. A source they do not hold may have others; an
    entry that recorded no source names none.
    """
    from malspark.core.declared_reading import declarations, in_process_tools

    if not kind_is_declared(entry):
        return False
    source, kind = str(entry.source or ""), kind_of(entry)
    if not source:
        return True
    tools = in_process_tools(source) or getattr(declarations().source(source), "tools", None)
    return tools is not None and sum(facts.kind == kind for facts in tools.values()) < 2


def _answered_well(entry: LedgerEntry) -> bool:
    """Whether an entry holds its answer whole, and one that says something."""
    from malspark.reporting.redone_calls import _answers

    return entry.ok and _answers(entry) and not _says_nothing(entry)


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _asked_beside_the_subject(entry: LedgerEntry) -> dict[str, Any]:
    """The arguments a call set, but for the sample's path or program; a digest as ``hash``.

    An empty value sets nothing, nor does a 0 in an argument that pages: no limit,
    no offset. Any other 0 may name a part, the first of many. A lookup nobody
    could make is filed with the digest alone, as ``sha256``.
    """
    from malspark.agents.output_shortening import paging_arguments

    roles = dict(kind_free_facts(entry).arguments)
    asked = {
        str(name): value
        for name, value in (entry.args or {}).items()
        if value not in (None, "", [], {})
        and not (_is_number(value) and value == 0 and paging_arguments([name]))
    }
    # An argument no declaration says the role of may name another file: it stays.
    for role in ("path", "program"):
        if roles.get(role):
            asked.pop(str(roles[role]), None)
    digest = asked.pop(str(roles.get("hash") or "sha256"), None)
    if digest is not None:
        asked["hash"] = str(digest).strip().lower()
    return asked


def _says_nothing(entry: LedgerEntry) -> bool:
    """Whether an answer is blank, or an empty JSON value and nothing else."""
    said = (entry.output or "").strip()
    if not said:
        return not entry.structured
    return len(said) < 16 and "".join(said.split()) in {"{}", "[]", "null", '""'}


def _failed_step(entry: LedgerEntry) -> str:
    """The name a failed pack entry's reason gives it: its tool's, or the reputation step's.

    The step as shipped stamps its entries with nothing, so its lookup is known
    by its declared kind; a server step an operator added is named by its tool.
    """
    step = (entry.pack_step or {}).get("id")
    if step == REPUTATION_STEP or (not step and is_lookup_entry(entry)):
        return REPUTATION_STEP
    return entry.tool


def reason_sentence(reason: str) -> str:
    """A pack reason as a sentence for a prompt; any other reason as it is.

    The tokens stay in the run summary, where a consumer keys on them; the
    judge reads prose.
    """
    text = str(reason or "")
    match = _REASON_RE.match(text)
    if not match:
        return text
    tool = match.group("tool")
    if _DEGRADED_RE.match(text):
        # This sentence reaches the judge's prompt beside the facts the tool
        # did produce, so it must not say the tool could not run: the same
        # prompt carries an APK's dex count and its ABIs under a reason that
        # used to read "could not run apk_info".
        return (
            f"the triage pack's {tool} answered a smaller set than it wanted to; "
            "what it did answer is in the pack, and the entry says which library was missing"
        )
    if tool == "pack":
        return "the triage pack itself failed before it finished"
    if tool == REPUTATION_STEP:
        return "the triage pack's reputation lookup did not answer"
    return f"the triage pack could not run {tool}"


@dataclass(frozen=True)
class CapaSettings:
    """What ``capa`` is run with: the operator's rule sources and budget.

    ``job_id`` names the staging directory each run's own directory goes in,
    as ``FlossSettings.job_id`` does for FLOSS, so the job's teardown removes
    what a run left; ``environ`` is the capa step's server's environment,
    whose ``MALSPARK_STAGING_DIR`` names that directory's base (``None`` reads
    this process's). An empty ``job_id`` gives each run a temporary directory
    of its own (``capa_yara.run_capa_document``).
    """

    rules_dir: str
    signatures_dir: str
    timeout_s: int
    backend: str = "auto"
    environ: Mapping[str, str] | None = None
    job_id: str = ""


@dataclass(frozen=True)
class FlossSettings:
    """What the decoded-strings step runs FLOSS with.

    ``environ`` is the decoder step's server's environment — this process's
    overlaid with the server's own ``env`` map — so ``MALSPARK_FLOSS_PATH`` and
    ``MALSPARK_STAGING_DIR`` mean here what they mean to the server; ``None``
    reads this process's. ``job_id`` names the staging directory the run's
    scratch goes in; empty uses the base, as a sidecar started outside a job
    does.
    """

    environ: Mapping[str, str] | None = None
    job_id: str = ""
    # ``None``: FLOSS is given what is left of the pack's own budget, and no
    # wall clock when the pack has none.
    timeout_s: int | None = None


@dataclass(frozen=True)
class PackInputs:
    """Everything the pack reads, gathered by the node so the pack itself is a function.

    ``budget_s`` bounds the whole pack: a step that would start after the
    budget is spent is recorded as not run rather than started. Zero means no
    bound.
    """

    sample_path: str
    sha256: str
    file_type: str
    strings_head: int
    capa: CapaSettings
    sandbox_report: dict[str, Any] | None = None
    # ``(provider, source_format, read_from)`` of the reader that produced the report.
    sandbox_normalised_by: tuple[str, ...] | None = None
    evidence_budget_bytes: int = 0
    budget_s: float = 0.0
    floss: FlossSettings = field(default_factory=FlossSettings)
    # What running a step beside the others must leave of the host's memory.
    memory_floor_bytes: int = 10240 * 1024 * 1024
    # The steps to run, in order (``core.pack_steps``); ``None`` runs the
    # shipped list.
    steps: tuple[PackStep, ...] | None = None
    # What the pack's whole block may hold, in characters (the bound every
    # agent is shown it at, ``nodes.upstream_chars``): the longest phrase or
    # name the directed-text pass holds whole. Zero: no bound known.
    pack_chars: int = 0
    # The environment the UPX carve reads its staging base from: the server
    # declaring the unpack tool's kind, kept apart from the decoder's server.
    # ``None`` reads ``floss.environ``.
    carve_environ: Mapping[str, str] | None = None
    # The job's artefact store (``pipeline.artefacts.ArtefactStore``): where a
    # file a step wrote, the sandbox capture and the sandbox report are held
    # for another step's server. ``None``: a step naming one is not run, and
    # says why.
    artefacts: Any = None
    # The run's tool servers (``mcp.servers``): a shipped step of a server's
    # tool runs only where its server is here, switched on and offering it
    # (``pack_steps.steps_on_servers``). ``None``: none is configured.
    servers: Mapping[str, Any] | None = None
    # Where each reading of the sample runs (``tools.readers.SampleReaders``):
    # ``None`` runs every one in this process.
    readers: Any = None


# The one reputation call, made by the node through the tool server. It takes
# the recorder so the entry it writes lands in the pack's own sequence, and it
# answers with the entry it wrote.
# Called with the recorder, and with ``left=`` when it sets ``takes_left``.
ReputationLookup = Callable[..., LedgerEntry]

# The exact-match attribution step, made by the node when a function-hash
# store and a provider that can hash functions are both present. It answers
# with the tool's arguments and its result, and the pack records them.
FunctionMatches = Callable[[], tuple[dict[str, Any], dict[str, Any]]]


@dataclass
class PackResult:
    """What one run of the pack produced."""

    entries: list[LedgerEntry] = field(default_factory=list)
    facts: TriageFacts = field(default_factory=TriageFacts)
    failed: list[str] = field(default_factory=list)
    duration_ms: int = 0
    # The steps the pack's own budget stopped before they started, in order.
    # A skipped lookup is not one of these; it was never going to run.
    stopped_by_budget: list[str] = field(default_factory=list)
    # The reasons of tools that answered a smaller set than they wanted to.
    degraded: list[str] = field(default_factory=list)
    # How each step that may run beside the pack ran, by step id: "beside
    # <steps>", or "in turn" and why. A step that did not run at all has none.
    schedules: dict[str, str] = field(default_factory=dict)
    # The shipped steps of a server's tool that were off, by step id, and why:
    # their server is not configured, switched off or does not offer the tool
    # (``pack_steps.steps_on_servers``). They made no call and wrote no entry.
    steps_off: dict[str, str] = field(default_factory=dict)

    @property
    def degradation_reasons(self) -> list[str]:
        return [failure_reason(tool) for tool in self.failed] + list(self.degraded)

    def to_state(self) -> dict[str, Any]:
        """The channel value the node writes: facts, counts and reasons (``pack_state``)."""
        return pack_state(
            self.facts,
            entries=len(self.entries),
            failed=len(self.failed),
            duration_ms=self.duration_ms,
            degradation_reasons=self.degradation_reasons,
            schedules=self.schedules,
        )


# A step started beside the rest of the pack: its work's future and when it
# began. The work answers its value, what it raised, how long it took and
# where its readings ran (``SampleReaders.noting``).
_Early = tuple["Future[tuple[Any, BaseException | None, float, tuple[str | None, ...]]]", float]


def _ran_on(noted: Sequence[str | None]) -> list[str]:
    """Where an entry's readings ran, as its ``ran_on``: empty when all ran in the worker.

    Each place's server as its source (``mcp:<key>``), and the pack's own
    source for the worker beside one, in the order first run.
    """
    places = list(dict.fromkeys(noted))
    if all(place is None for place in places):
        return []
    return [PACK_SOURCE if place is None else f"mcp:{place}" for place in places]


@dataclass(frozen=True)
class ServerAnswer:
    """What one server step's call answered, for the pack to record at the step's place."""

    tool: str
    args: dict[str, Any]
    server: str
    output: str
    ok: bool = True
    error: str | None = None
    started_at: float = 0.0
    duration_ms: int = 0
    structured_content: dict[str, Any] | None = None
    # What the answer holds beside ``output``, its own text (``agents.answer_blocks``).
    beside: Beside = NOTHING_BESIDE
    # What the tool-output guardrail did to it (``context_window.CallAnswer``):
    # the characters it cut, the length of an answer none of which was handed
    # over, and the answer as the tool gave it.
    cut: int | None = None
    not_shown: int | None = None
    whole: str | None = None
    # The files the call's answer named as written (the step's ``outputs``)
    # that the job's artefact store took in, each as an entry names it
    # (``Artefact.record``), and each it did not, with why.
    wrote: tuple[dict[str, Any], ...] = ()
    not_taken: tuple[dict[str, str], ...] = ()


# The node's call of one server step (``nodes._server_step_call``): the step, the
# values its argument template names, and what is left of the pack's budget
# (``None``: no budget). A file placeholder's value (``FILE_PLACEHOLDERS``) is
# the artefact's id in the job's store, and the call hands the server the path
# it opens that file at. It never raises: a call that could not be made answers
# ``ok=False``, its error starting ``not run:`` when no call was made at all, and
# :data:`NO_TOOL_TO_CALL` when that was the server's doing.
ServerStepCall = Callable[[PackStep, Mapping[str, str], float | None], ServerAnswer]

# Why a server step of a pack run with no tool server registry was not called.
NO_SERVER_CALLS = "this run calls no tool server, so {server}'s {tool} was not asked"

# Why a step was not run, by case: what it names that the job does not have.
NO_ARTEFACT_STORE = "it names a file of the job's artefact store, and this run keeps none"
NO_CAPTURE = "it names the sandbox capture (capture_path), and this job has none"
NO_SANDBOX_REPORT = "it names the sandbox report (sandbox_report_path), and this job has none"
NOT_TAKEN_IN = " could not be taken into the artefact store: "
FILE_NOT_TAKEN_IN = "the job's {what}" + NOT_TAKEN_IN + "{why}"
NOTHING_TO_READ = "it reads the files {step} writes, and {step} {why}"
CONDITION_UNMET = "it runs when {step}'s {value} is {wanted}, and {why}"
NO_STEP_OF_THIS_RUN = "{step} is no step of this run"

# The name the sandbox report is kept under in the artefact store.
SANDBOX_REPORT_NAME = "sandbox_report.json"


class _Pack:
    """One run of the pack over one sample, step by step, in the declared order."""

    def __init__(
        self,
        recorder: EvidenceRecorder,
        inputs: PackInputs,
        *,
        reputation: ReputationLookup | None,
        function_matches: FunctionMatches | None,
        anti_analysis: AntiAnalysisScan | None = None,
        server_step: ServerStepCall | None = None,
    ) -> None:
        self.recorder = recorder
        self.inputs = inputs
        self.reputation = reputation
        self.function_matches = function_matches
        self.anti_analysis = anti_analysis
        self.server_step = server_step
        # A reading on a server is given what is left of the pack's budget
        # when its step names no clock of its own (``SampleReaders.clock``).
        self.readers: SampleReaders = replace(
            getattr(inputs, "readers", None) or SampleReaders(sample_path=inputs.sample_path),
            clock=self._budget_left,
        )
        steps = tuple(inputs.steps) if inputs.steps is not None else effective_steps()
        # A run with no tool server registry calls none; otherwise the run's servers.
        servers = None if server_step is None else (getattr(inputs, "servers", None) or {})
        self.steps, steps_off = steps_on_servers(steps, servers)
        # The ids of this run's steps: a step named that is none of them was
        # declared over a server's step this run's servers do not give.
        self._ids = frozenset(step.id for step in self.steps)
        self.result = PackResult(steps_off=steps_off)
        for step_id, why in steps_off.items():
            logger.info("triage pack: %s is off: %s.", step_id, why)
        self.started = time.monotonic()
        self.steps_run = 0
        # Not known until the signing check has answered.
        self.has_signature: bool | None = None
        self.reputation_malicious: int | None = None
        # What the earlier steps established that a later one reads.
        self.identity: dict[str, Any] | None = None
        self.routed = (inputs.file_type or "").strip().lower()
        self.format_facts: dict[str, Any] | None = None
        self.resolved: dict[str, Any] | None = None
        # The entry that answer was recorded in, read for its declared figures.
        self.resolved_entry: LedgerEntry | None = None
        # The steps started beside the rest of the pack, by id; each is
        # recorded in its own place at the end, so every id keeps its value.
        self._early: dict[str, _Early] = {}
        self._pools: list[ThreadPoolExecutor] = []
        self._done: set[str] = set()
        # An answer whose step can give its rows whole where its entry holds a
        # page of them, by entry id.
        self._whole_rows: dict[str, Callable[[], list[dict[str, Any]]]] = {}
        # The emulator's whole rows, the result its call paged its answer
        # from, held for this job by step id: the emulator's own memory is
        # the process's, and another job's run may clear it before this
        # pack's readers come to compare with it.
        self._floss_rows: dict[str, list[dict[str, Any]]] = {}
        self._clocks: dict[str, int | None] = {}
        # The entries each step that ran wrote, by step id, read by a later
        # step's condition (``PackStep.when``).
        self._entries_of: dict[str, list[LedgerEntry]] = {}
        # The files each step's calls wrote that the artefact store took in,
        # by step id and then by artefact id, each once in the order first
        # written, read by a later step that ``reads`` it.
        self._wrote: dict[str, dict[str, dict[str, Any]]] = {}
        # The steps left out for the routed format: they made no call.
        self._format_skipped: set[str] = set()
        # What an entry's ``pack_step`` adds of the files it read and wrote, by
        # entry id, laid on once its step is stamped.
        self._marks: dict[str, dict[str, Any]] = {}
        # The job's capture and report as the store holds them: id and why not.
        self._job_files: dict[str, tuple[str, str]] = {}
        # The steps whose server could not be attached, in order, each with
        # the values of the call that met it (``None``: the lookup) and that
        # server, asked once more at the pack's end; and the steps something
        # they name kept from running.
        self._unattached: list[tuple[PackStep, Mapping[str, str] | None, str]] = []
        self._again = False
        self._kept_back: set[str] = set()

    # -- recording --------------------------------------------------------

    def _over_budget(self) -> float | None:
        """The budget, when it is set and spent; ``None`` while a step may start.

        Checked between steps, so the first step always runs: a budget exists
        to stop a long pack from growing longer, not to record a pack that
        never began.
        """
        budget = float(self.inputs.budget_s or 0)
        if self.steps_run and budget > 0 and time.monotonic() - self.started > budget:
            return budget
        return None

    def _budget_left(self) -> float | None:
        """What is left of the pack's budget, in seconds; ``None`` with no budget."""
        budget = float(self.inputs.budget_s or 0)
        if budget <= 0:
            return None
        return max(1.0, budget - (time.monotonic() - self.started))

    def record(
        self,
        tool: str,
        args: dict[str, Any],
        call: Callable[[], Any],
        *,
        started: float | None = None,
        ran: Sequence[str | None] = (),
    ) -> dict[str, Any] | None:
        """Run one tool, write its entry, and hand back its dict when it gave one.

        A tool that answers with an ``error`` key did not establish its fact,
        and is recorded as a failure exactly as one that raised: the output is
        kept either way, because what the tool said is the evidence. A
        ``reason`` beside no finding is read the same way, for the tools that
        answer that shape. ``started`` is the clock a caller that already ran
        the work hands in, so the entry's duration is the work's, and ``ran``
        where that work's readings ran. Where the call's readings ran, and
        ``ran``, is the entry's ``ran_on`` (:func:`_ran_on`).
        """
        # A step handed in with its own start clock began within the budget,
        # and what it did is recorded whatever the clock says now.
        spent = self._over_budget() if started is None else None
        if spent is not None:
            self._record_not_run(tool, args, spent)
            return None
        self.steps_run += 1
        started, wall_clock = (started if started is not None else time.monotonic()), time.time()
        failed: Exception | None = None
        with self.readers.noting() as noted:
            try:
                value = call()
            except Exception as exc:  # noqa: BLE001 — a failed tool is an entry, never a crash
                failed = exc
        places = _ran_on([*ran, *noted])
        if failed is not None:
            message = f"{type(failed).__name__}: {failed}"
            entry = self.recorder.record(
                tool=tool,
                args=args,
                server=PIPELINE,
                source=PACK_SOURCE,
                output=message,
                ok=False,
                error=message,
                started_at=wall_clock,
                duration_ms=int((time.monotonic() - started) * 1000),
            )
            entry.ran_on = places
            self._failed(tool, entry)
            return None
        # A flat error from an in-process implementation is given the code
        # and the remedy the sidecars give it, so the entry a reader cites
        # says what to do about it whichever way the tool was reached.
        value = normalise_error(value)
        parts = error_parts(value) if isinstance(value, dict) else None
        error: Any = parts[1] if parts else None
        remediation = parts[2] if parts else None
        if not error and isinstance(value, dict) and value.get("reason"):
            established = _ESTABLISHED.get(_pack_kind(tool))
            if established is not None and not established(value):
                error = value.get("reason")
        entry = self.recorder.record(
            tool=tool,
            args=args,
            server=PIPELINE,
            source=PACK_SOURCE,
            output=result_text(value),
            ok=not error,
            error=str(error) if error else None,
            remediation=remediation,
            started_at=wall_clock,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
        entry.ran_on = places
        if error:
            self._failed(tool, entry)
            return None
        reason = degradation_reason_for(tool, value)
        if reason and reason not in self.result.degraded:
            self.result.degraded.append(reason)
            logger.info("triage pack: %s answered less than it wanted to (%s).", tool, reason)
        return value if isinstance(value, dict) else None

    def _record_not_run(self, tool: str, args: dict[str, Any], spent: float) -> None:
        """The entry for a step the budget stopped before it started."""
        message = f"{STOPPED_BY_BUDGET}{int(spent)} s was spent before this step"
        self.result.stopped_by_budget.append(tool)
        entry = self.recorder.record(
            tool=tool,
            args=args,
            server=PIPELINE,
            source=PACK_SOURCE,
            output=message,
            ok=False,
            error=message,
            started_at=time.time(),
        )
        self._failed(tool, entry)

    def _failed(self, tool: str, entry: LedgerEntry) -> None:
        # A second try that fails too is the failure already counted.
        if not self._again:
            self.result.failed.append(tool)
        logger.warning("triage pack: %s failed (%s).", tool, entry.error)

    def _record_absent(self, tool: str, args: dict[str, Any], reason: str) -> None:
        """The entry for a step that could not run: why, with no call made and no failure."""
        message = f"{NOT_RUN_PREFIX} {reason}"
        self.recorder.record(
            tool=tool,
            args=args,
            server=PIPELINE,
            source=PACK_SOURCE,
            output=message,
            ok=False,
            error=message,
            started_at=time.time(),
        )
        logger.info("triage pack: %s %s", tool, message)

    # -- the steps --------------------------------------------------------

    def run(self) -> PackResult:
        started = time.monotonic()
        ran = {step.id for step in self.steps}
        starting: dict[str, list[PackStep]] = {}
        for early in self.steps:
            if early.starts_after:
                # A step started beside the pack after a step that does not
                # run starts before the first one.
                anchor = early.starts_after if early.starts_after in ran else ""
                starting.setdefault(anchor, []).append(early)
        try:
            for early in starting.get("", ()):
                self._start_early(early)
            for step in self.steps:
                cancellation.check(f"before the triage pack's step {step.id}")
                self._run_step(step)
                for early in starting.get(step.id, ()):
                    self._start_early(early)
            self._ask_again()
        finally:
            for pool in self._pools:
                pool.shutdown(wait=False)
            if self.anti_analysis is not None:
                self.anti_analysis.close()

        # The recorder holds every entry in the order the ids were issued,
        # the reputation call's included, so it is the one list to publish.
        self.result.entries = list(self.recorder.entries)
        self.result.duration_ms = int((time.monotonic() - started) * 1000)
        hits, rule_hits = rule_match_hits(self.result.entries)
        self.result.facts = TriageFacts(
            has_signature=self.has_signature,
            reputation_malicious=self.reputation_malicious,
            yara_hits=hits.get(SIGNATURE_RULES_KIND, 0),
            capa_hits=hits.get(RULE_KIND, 0),
            rule_hits=rule_hits,
            hits=hits,
        )
        return self.result

    def _run_step(self, step: PackStep) -> None:
        """One step at its place: the platform's own, or a server's tool.

        A step whose condition does not hold, or that names what the job does
        not have, is recorded as not run, with why (:meth:`_unmet`).
        """
        held = len(self.recorder.entries)
        if not step.formats or self.routed in step.formats:
            unmet = self._unmet(step)
            if unmet:
                self._early.pop(step.id, None)
                self._kept_back.add(step.id)
                self._record_absent(step.called, self._shown(step), unmet)
            elif step.builtin:
                _BUILTIN_STEPS[step.id](self, step)
            else:
                self._server(step)
        else:
            self._format_skipped.add(step.id)
        self._done.add(step.id)
        self._entries_of[step.id] = self._stamp(step, held)

    def _stamp(self, step: PackStep, held: int) -> list[LedgerEntry]:
        """The entries ``step`` wrote after the first ``held``, stamped with what it declares."""
        written = list(self.recorder.entries[held:])
        _annotate(step, written)
        for entry in written:
            extra = self._marks.pop(entry.id, None)
            if extra:
                entry.pack_step = {**(entry.pack_step or {"v": 1, "id": step.id}), **extra}
        return written

    def _ask_again(self) -> None:
        """Ask once more, after the last step, each server that could not be attached.

        A server that closed one connection is often there again by the time the
        rest of the pack has run. Both tries stay in the ledger. An answer takes
        the step's failure away and lets the steps run that named what it
        establishes; a second failure adds none, and the server's other steps are
        not asked then. No server is attached again where less of the budget is
        left than one attach may take, and a spent budget asks nobody.
        """
        from malspark.providers.servers import REATTACH_TIMEOUT

        waiting, self._unattached = self._unattached, []
        answered: set[str] = set()
        # Each server asked again, and whether it was there.
        there: dict[str, bool] = {}
        for step, values, server in waiting:
            cancellation.check(f"before the triage pack's second try of step {step.id}")
            if not there.get(server, True):
                logger.info("triage pack: %s was not asked again; %s is gone.", step.id, server)
                continue
            left = self._budget_left()
            short = left is not None and server not in there and left < REATTACH_TIMEOUT
            if short or self._over_budget() is not None:
                logger.info("triage pack: %s was not asked again; no time is left.", step.id)
                continue
            held = len(self.recorder.entries)
            self._again = True
            try:
                if values is None:
                    self._reputation(step)
                elif self.server_step is not None:
                    self.steps_run += 1
                    self._record_answer(
                        self.server_step(step, values, self._budget_left()),
                        step.called,
                        step,
                        values,
                    )
            finally:
                self._again = False
            written = self._stamp(step, held)
            self._entries_of.setdefault(step.id, []).extend(written)
            there[server] = not any(_was_unattached(entry) for entry in written)
            if any(entry.ok for entry in written):
                failed = REPUTATION_STEP if values is None else step.called
                if failed in self.result.failed:
                    self.result.failed.remove(failed)
                answered.add(step.id)
        for step in self.steps:
            named = {step.reads, *(condition.step for condition in step.when)}
            if step.id in self._kept_back and named & answered and not self._unmet(step):
                cancellation.check(f"before the triage pack's step {step.id}")
                self._run_step(step)
                if any(entry.ok for entry in self._entries_of[step.id]):
                    answered.add(step.id)

    # -- what a step needs before it runs -----------------------------------

    def _shown(self, step: PackStep) -> dict[str, Any]:
        """The arguments an entry of ``step`` that made no call shows: its template, filled.

        A file placeholder is left as written: no file was handed over.
        """
        return placeholder_values(step.arguments, self._template_values())

    def _unmet(self, step: PackStep) -> str:
        """Why ``step`` cannot run here, or ``""``.

        Each condition (``when``) must hold; a server step's file placeholders
        must name files the job has, and the step it ``reads`` must have
        written one the artefact store took in.
        """
        for condition in step.when:
            said = self._condition_unmet(condition)
            if said:
                return said
        if step.builtin:
            return ""
        named = template_placeholders(step.arguments)
        files = [name for name in FILE_PLACEHOLDERS if name in named]
        if (files or step.reads) and self.inputs.artefacts is None:
            return NO_ARTEFACT_STORE
        for name in files:
            if name != "artefact_path":
                why = self._job_file(name)[1]
                if why:
                    return why
        if step.reads and not self._wrote.get(step.reads):
            if step.reads not in self._ids:
                why = "is no step of this run"
            elif step.reads not in self._entries_of:
                why = "runs after it"
            elif step.reads in self._format_skipped:
                why = f"does not run for a sample routed as {self.routed or 'unknown'}"
            else:
                why = "wrote none the artefact store took in"
            return NOTHING_TO_READ.format(step=step.reads, why=why)
        return ""

    def _condition_unmet(self, condition: StepCondition) -> str:
        """Why ``condition`` does not hold, or ``""``: a row of the step's answer holds the value.

        Read through the declaration the step's entries recorded
        (``ToolFacts.values``), whatever the tool: the named value of each of
        the answer's rows, any one equal to one of the texts. The reason never
        quotes what the answer holds, which the sample may have written.
        """
        wanted = " or ".join(repr(text) for text in condition.equals)

        def unmet(why: str) -> str:
            return CONDITION_UNMET.format(
                step=condition.step, value=condition.value, wanted=wanted, why=why
            )

        entries = self._entries_of.get(condition.step)
        if entries is None and condition.step not in self._ids:
            return unmet(NO_STEP_OF_THIS_RUN.format(step=condition.step))
        if entries is None:
            return unmet(f"{condition.step} runs after it")
        answered = [entry for entry in entries if entry.ok and entry.structured is not None]
        if not answered:
            return unmet(f"{condition.step} gave no answer to read")
        declared = False
        for entry in answered:
            facts = facts_of(entry)
            if facts is None or condition.value not in facts.values:
                continue
            declared = True
            for row in facts.row_values(entry.structured):
                if any(_fact_text(v) in condition.equals for v in row.get(condition.value, ())):
                    return ""
        if not declared:
            return unmet(f"{condition.step}'s tool declares no value {condition.value!r}")
        return unmet(f"{condition.step}'s answer holds no such value")

    def _job_file(self, name: str) -> tuple[str, str]:
        """The artefact id of the job's capture or report, taken in once; else ``""`` and why."""
        held = self._job_files.get(name)
        if held is not None:
            return held
        report = observed_report(self.inputs.sandbox_report)
        store = self.inputs.artefacts
        what = "sandbox capture" if name == "capture_path" else "sandbox report"
        try:
            if name == "capture_path":
                # The report's own words name the capture, so it is taken in
                # only from this job's capture directory (``take_in_capture``).
                capture = _capture_named(report) if report else ""
                held = (store.take_in_capture(capture).id, "") if capture else ("", NO_CAPTURE)
            elif report:
                blob = _report_bytes(report)
                held = (
                    store.take_in_bytes(blob, SANDBOX_REPORT_NAME, kind="sandbox_report").id,
                    "",
                )
            else:
                held = ("", NO_SANDBOX_REPORT)
        except Exception as exc:  # noqa: BLE001 — a file not taken in is a step not run
            from malspark.pipeline.artefacts import reason_for

            held = ("", FILE_NOT_TAKEN_IN.format(what=what, why=reason_for(exc)))
        self._job_files[name] = held
        return held

    def _call_values(self, step: PackStep) -> list[dict[str, str]]:
        """The values of each call ``step`` makes: one, or one per file the step it reads wrote."""
        values = self._template_values()
        named = template_placeholders(step.arguments)
        for name in ("capture_path", "sandbox_report_path"):
            if name in named:
                values[name] = self._job_file(name)[0]
        if not step.reads:
            return [values]
        return [
            {**values, "artefact_path": str(row["id"]), "artefact_sha256": str(row["sha256"])}
            for row in self._wrote.get(step.reads, {}).values()
        ]

    def _routed_format(self, identity: dict[str, Any] | None) -> str:
        """What this run routed the sample as, falling back to what identity saw."""
        routed = (self.inputs.file_type or "").strip().lower()
        if routed in ("", "unknown") and identity:
            routed = str(identity.get("file_type") or "").strip().lower()
        return routed

    # -- a step beside the rest of the pack ---------------------------------

    def _start_early(self, step: PackStep) -> None:
        """Start ``step`` beside the rest of the pack when it will run and the host has room.

        Only a step that its own place would start anyway: its format routed,
        its tool there to call, the budget not spent. The work runs on a
        thread of its own and touches nothing the pack writes; its entry is
        recorded in its usual place, with its own clock. Where the host has no
        room for it beside the steps it names (``beside``), it runs in turn
        and the pack's facts say why.
        """
        cancellation.check(f"before the triage pack's step {step.id}")
        if step.id in self._done or step.id in self._early:
            return
        if step.formats and self.routed not in step.formats:
            return
        if self._over_budget() is not None:
            return
        waiting = [c.step for c in step.when if c.step not in self._done]
        if waiting:
            # What the step runs on has not answered yet: it waits for it.
            self.result.schedules[step.id] = (
                f"in turn: it runs on what {_joined(dict.fromkeys(waiting))} answers, which "
                "has not run yet"
            )
            return
        if self._unmet(step):
            return
        work = self._early_work(step)
        if work is None:
            return
        name = self._tool_name(step)
        why = self._no_room_beside(step)
        if why:
            self.result.schedules[step.id] = f"in turn: {why}"
            logger.info("triage pack: %s runs in turn; %s.", name, why)
            return
        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"triage-{step.id}")
        self._pools.append(pool)

        def timed() -> tuple[Any, BaseException | None, float, tuple[str | None, ...]]:
            began = time.monotonic()
            with self.readers.noting() as noted:
                try:
                    return work(), None, time.monotonic() - began, tuple(noted)
                except Exception as exc:  # noqa: BLE001 — handed to the recording like any failure
                    return None, exc, time.monotonic() - began, tuple(noted)

        future = pool.submit(timed)

        # The thread is let go as soon as its work is done, so a long list of
        # steps started beside the pack holds only the threads still working.
        def release(_done: Any, held: ThreadPoolExecutor = pool) -> None:
            held.shutdown(wait=False)

        future.add_done_callback(release)
        self._early[step.id] = (future, time.monotonic())
        beside = _joined(self._tool_name(other) for other in self._beside(step))
        self.result.schedules[step.id] = f"beside {beside}" if beside else "beside the pack"
        logger.info("triage pack: %s started beside %s.", name, beside or "the pack")

    def _early_work(self, step: PackStep) -> Callable[[], Any] | None:
        """The work ``step`` would do at its place, ready to start; ``None`` if it would not run."""
        if step.builtin:
            implementation = _BUILTIN_STEPS.get(step.id)
            starter = _EARLY_BUILTINS.get(implementation) if implementation is not None else None
            return starter(self, step) if starter is not None else None
        if self.server_step is None:
            return None
        call, values, left = self.server_step, self._call_values(step)[0], self._budget_left()
        return lambda: call(step, values, left)

    def _beside(self, step: PackStep) -> list[PackStep]:
        """The steps of this run ``step`` names to run beside, in the order it names them."""
        by_id = {other.id: other for other in self.steps}
        return [by_id[name] for name in step.beside if name in by_id]

    def _no_room_beside(self, step: PackStep) -> str:
        peaks = [(self._tool_name(other), *self._peak(other)) for other in self._beside(step)]
        peaks.append((self._tool_name(step), *self._peak(step)))
        return room_beside(
            host_available=available_memory_bytes(),
            cgroup_left=cgroup_headroom_bytes(),
            peaks=peaks,
            floor=int(self.inputs.memory_floor_bytes),
        )

    def _peak(self, step: PackStep) -> tuple[int | None, str]:
        """A step's peak memory and how it is known: this worker's measure, else its declaration.

        Its declaration is the step's ``peak_mb``, else its tool's declared
        ``memory_peak_mb`` (the pack's own, or its server's block).

        ``(None, "measured")`` for a step that measures its peak and has not
        yet in this worker; ``(None, "declared")`` for one with neither.
        """
        implementation = _BUILTIN_STEPS.get(step.id) if step.builtin else None
        measure = _MEASURED_PEAKS.get(implementation) if implementation is not None else None
        if measure is not None:
            value = measure()
            if value is not None:
                return int(value), MEASURED
        if step.peak_mb:
            return int(step.peak_mb) * _MIB, DECLARED
        declared = _pack_facts(step) if step.builtin else _server_facts(step)
        if declared is not None and declared.memory_peak_mb:
            return int(declared.memory_peak_mb) * _MIB, DECLARED
        return None, MEASURED if measure is not None else DECLARED

    def _tool_name(self, step: PackStep) -> str:
        """The name a sentence about the step's tool gives it: its declared display name."""
        if not step.builtin:
            return step.display_name or step.called
        facts = _pack_facts(step)
        return (facts.display_name if facts is not None else "") or step.called

    # -- a server's tool as a step ------------------------------------------

    def _template_values(self) -> dict[str, str]:
        return {
            "sample_path": self.inputs.sample_path,
            "sha256": self.inputs.sha256,
            "file_type": self.routed,
        }

    def _server(self, step: PackStep) -> None:
        """A server's tool, called through the server registry and recorded under that server."""
        early = self._early.pop(step.id, None)
        if early is not None:
            value, error, took, _ran = early[0].result()
            if error is not None or not isinstance(value, ServerAnswer):
                said = f"{type(error).__name__}: {error}" if error is not None else "no answer"
                value = ServerAnswer(
                    tool=step.called,
                    args=self._shown(step),
                    server=step.server,
                    output=said,
                    ok=False,
                    error=said,
                    started_at=time.time() - took,
                    duration_ms=int(took * 1000),
                )
            self._record_answer(value, step.called, step, self._call_values(step)[0])
            return
        shown = self._shown(step)
        spent = self._over_budget()
        if spent is not None:
            self._record_not_run(step.called, shown, spent)
            return
        if self.server_step is None:
            self._record_absent(
                step.called, shown, NO_SERVER_CALLS.format(server=step.server, tool=step.called)
            )
            return
        if step.starts_after and step.id not in self.result.schedules:
            self.result.schedules[step.id] = "in turn"
        for at, values in enumerate(self._call_values(step)):
            # Each file a step reads is a call of its own, started within the
            # budget and only while the job goes on.
            cancellation.check(f"before the triage pack's step {step.id}")
            spent = self._over_budget() if at else None
            if spent is not None:
                self._record_not_run(step.called, shown, spent)
                return
            self.steps_run += 1
            self._record_answer(
                self.server_step(step, values, self._budget_left()), step.called, step, values
            )

    def _record_answer(
        self,
        answer: ServerAnswer,
        called: str,
        step: PackStep | None = None,
        values: Mapping[str, str] | None = None,
    ) -> None:
        """One server call's entry, with the files it read and wrote kept for its stamp."""
        # A reputation lookup's entry holds the counts of the answer whole,
        # whichever step asked it and whatever the guardrail cut around them.
        lookup = step is not None and is_lookup(_server_facts(step))
        entry = self.recorder.record(
            tool=answer.tool,
            args=answer.args,
            server=answer.server,
            source=f"mcp:{answer.server}",
            output=answer.output,
            ok=answer.ok,
            error=answer.error,
            started_at=answer.started_at,
            duration_ms=answer.duration_ms,
            structured_content=answer.structured_content,
            beside=answer.beside,
            cut=answer.cut,
            not_shown=answer.not_shown,
            whole=answer.whole,
            record_from=(answer.whole or "", answer.output) if lookup else (),
            declared_name=called,
        )
        # A call that was never made is an absence, as a lookup with no
        # server to ask is; one that was made and failed is a failure, and so
        # is one a server that was to answer gave no tool for.
        if not entry.ok and (not _was_not_made(entry) or lost_unmade(entry)):
            self._failed(answer.tool, entry)
            if step is not None and _was_unattached(entry) and not self._again:
                self._unattached.append((step, dict(values or {}), str(entry.server)))
        mark: dict[str, Any] = {}
        read = {name: values[name] for name in FILE_PLACEHOLDERS if values and values.get(name)}
        if read:
            mark["read"] = read
        if answer.wrote:
            mark["wrote"] = [dict(row) for row in answer.wrote]
            if step is not None:
                held = self._wrote.setdefault(step.id, {})
                for row in mark["wrote"]:
                    held.setdefault(str(row.get("id")), row)
        if answer.not_taken:
            mark["not_taken"] = [dict(row) for row in answer.not_taken]
        if mark:
            self._marks[entry.id] = mark

    # -- the platform's own steps -------------------------------------------

    def _identify_file(self, step: PackStep) -> None:
        path = self.inputs.sample_path
        self.identity = self.record(
            "identify_file", {"path": path}, lambda: self.readers.read("identify_file", path=path)
        )
        # The routed format decides which signing scheme and which format
        # reader are about this sample. Resolved here rather than sniffed
        # inside them, so every later step answers for the same format.
        self.routed = self._routed_format(self.identity)

    def _hashes(self, step: PackStep) -> None:
        path = self.inputs.sample_path
        self.record("hashes", {"path": path}, lambda: self.readers.read("hashes", path=path))

    def _signing_info(self, step: PackStep) -> None:
        path, routed = self.inputs.sample_path, self.routed
        signing = self.record(
            "signing_info",
            {"path": path, "file_type": routed},
            lambda: self.readers.read("signing_info", path=path, file_type=routed),
        )
        self.has_signature = _carries_signature(signing)

    def _format_info(self, step: PackStep) -> None:
        """The header facts of the format the step reads, for a sample routed as one."""
        reader = _FORMAT_CALLS[step.called]
        path = self.inputs.sample_path
        self.format_facts = self.record(
            step.called, {"path": path}, lambda: self.readers.read(reader, path=path)
        )

    def _strings(self, step: PackStep) -> None:
        path = self.inputs.sample_path
        head = max(1, int(self.inputs.strings_head))
        args = {"path": path, "min_len": STRINGS_MIN_LEN, "limit": head}
        self.record(
            "strings",
            args,
            lambda: self.readers.read("strings", path=path, min_len=STRINGS_MIN_LEN, limit=head),
        )

    def _iocs_from_file(self, step: PackStep) -> None:
        path = self.inputs.sample_path
        self.record(
            "iocs_from_file", {"path": path}, lambda: self.readers.read("iocs_from_file", path=path)
        )

    def _yara_scan(self, step: PackStep) -> None:
        path = self.inputs.sample_path
        if step.budget_seconds is None:
            self.record(
                "yara_scan",
                {"path": path},
                lambda: self.readers.read("yara_scan", path=path, timeout=YARA_DEFAULT_SECONDS),
            )
            return
        seconds = max(1, int(step.budget_seconds))
        self.record(
            "yara_scan",
            {"path": path, "timeout_s": seconds},
            lambda: self.readers.read("yara_scan", path=path, timeout_s=seconds, timeout=seconds),
        )

    def _capa(self, step: PackStep) -> None:
        path = self.inputs.sample_path
        capa = self.inputs.capa
        # The step's own budget, else the operator's capa setting (``CapaSettings``).
        timeout = max(1, int(step.budget_seconds)) if step.budget_seconds else capa.timeout_s
        capa_args = {
            "path": path,
            "timeout_s": timeout,
            "backend": capa.backend,
            "rules_dir": capa.rules_dir,
            "signatures_dir": capa.signatures_dir,
        }

        def call() -> Any:
            return self.readers.read(
                "capa",
                capa.environ,
                timeout=timeout,
                path=path,
                timeout_s=timeout,
                backend=capa.backend,
                rules_dir=capa.rules_dir,
                signatures_dir=capa.signatures_dir,
                job=capa.job_id,
            )

        self.record("capa", capa_args, call)

    def _sigma_match_sandbox(self, step: PackStep) -> None:
        report = observed_report(self.inputs.sandbox_report)
        if report:
            self.record(
                "sigma_match_sandbox",
                {"report": "<the job's sandbox report>"},
                lambda: rules.sigma_match_sandbox(report),
            )

    def _api_capability(self, step: PackStep) -> None:
        """The API catalogue asked about the imported names, in the routed format's vocabulary."""
        names = _imported_names(self.format_facts)
        routed = self.routed
        # The routed format picks the catalogue's vocabulary. The two blocks
        # overlap by name — ``connect``, ``send``, ``system`` — so asking the
        # Windows block about an ELF's libc symbols gave them Win32 categories
        # and cleared Win32 technique rules on them. A format with no block is
        # not asked, rather than asked about the wrong system.
        platform = _BEHAVIOUR_PLATFORM_BY_FORMAT.get(routed)
        if names and platform is None:
            logger.info(
                "triage: the API catalogue has no vocabulary for a %s sample; "
                "its %d imported names are in the format entry and nowhere else.",
                routed or "sample of unknown format",
                len(names),
            )
        if names and platform is not None:
            self.record(
                "api_capability",
                {"api_names": names, "platform": platform},
                lambda: knowledge.api_capability(names, platform=platform),
            )

    def _lolbin_lookup(self, step: PackStep) -> None:
        report = observed_report(self.inputs.sandbox_report)
        # A report that holds no process tree has no command lines to look up:
        # a lookup over none would be recorded as a fact about nothing.
        if not report:
            return
        normalised_by = self.inputs.sandbox_normalised_by
        processes = sandbox_tools.processes_view(report, normalised_by)
        if not processes.get("absent"):
            commands = _command_lines(processes)
            self.record(
                "lolbin_lookup",
                {"command_lines": commands},
                lambda: knowledge.lolbin_lookup(commands),
            )

    def _sandbox_status(self, step: PackStep) -> None:
        """The sentence that says what the report is, where no live sandbox observed the sample.

        Where no sandbox ran — no report, or the mock sandbox's empty stand-in
        — that sentence is all there is: a stand-in's empty sections rendered
        as "0 processes" and "no network activity recorded" read as a
        detonation that did nothing. A recorded fixture is said to be one
        before its contents. A live sandbox's report needs no sentence, unless
        its sandbox names a target that is not the sample: then the sentence
        says so before the behaviour, and what it touches is the reader's call.
        """
        found = sandbox_status(self.inputs.sandbox_report)
        if found.status != OBSERVED or found.statement:
            self.record(STATUS_TOOL, {}, found.as_entry)

    def _sandbox_view(self, step: PackStep) -> None:
        report = observed_report(self.inputs.sandbox_report)
        if report:
            # Read with the job's reader, as an agent's call of the view is.
            view = partial(
                sandbox_tools.read_view,
                step.called,
                report,
                self.inputs.sandbox_normalised_by,
            )
            self.record(step.called, {}, view)

    def _pcap_summary(self, step: PackStep) -> None:
        report = observed_report(self.inputs.sandbox_report)
        capture = _capture_path(report) if report else ""
        if report and capture:
            whose = report["network"].get(CAPTURE_OF_KEY)
            # Recorded under the name the job's own sidecars resolve, never the
            # host path: the entry's arguments reach the evidence index a model
            # reads, and the network tools take this name back.
            self.record(
                "pcap_summary",
                {"pcap_path": staging.job_relative(capture)},
                # Whose capture it is, where the provider said, stands in the answer.
                lambda: with_capture_of(
                    self.readers.read("pcap_summary", path=capture),
                    whose,
                ),
            )

    def _reputation(self, step: PackStep) -> None:
        """The one network call, or the entry that says why there was none.

        A skip — no reputation server enabled, or the setting off — is an
        entry under the pipeline with ``ok=False`` and no degradation reason:
        the run is not thinner than it was configured to be. A call that was
        made and failed, or that found its server not there, is recorded under
        that server, and that one does degrade the run.
        """
        if self.reputation is None:
            return
        spent = self._over_budget()
        if spent is not None:
            self._record_not_run(REPUTATION_STEP, {"sha256": self.inputs.sha256}, spent)
            return
        try:
            # A lookup that takes the pack's remaining budget (``takes_left``,
            # as a server step's call does) is given it.
            entry = (
                self.reputation(self.recorder, left=self._budget_left())
                if getattr(self.reputation, "takes_left", False)
                else self.reputation(self.recorder)
            )
        except Exception as exc:  # noqa: BLE001 — the lookup degrades, the pack goes on
            message = f"{type(exc).__name__}: {exc}"
            entry = self.recorder.record(
                tool=REPUTATION_STEP,
                args={"sha256": self.inputs.sha256},
                server=PIPELINE,
                source=PACK_SOURCE,
                output=message,
                ok=False,
                error=message,
                started_at=time.time(),
            )
            self._failed(REPUTATION_STEP, entry)
            return
        if not entry.ok:
            if entry.server != PIPELINE:
                self._failed(REPUTATION_STEP, entry)
                if _was_unattached(entry) and not self._again:
                    self._unattached.append((step, None, str(entry.server)))
            return
        # The count the lookup's declaration read from its answer when the
        # entry was written (``core.reputation``); ``None`` for an answer that
        # gave none, which a condition tells apart from zero.
        answer = reputation_of(entry)
        self.reputation_malicious = answer.malicious if answer is not None else None

    def _function_matches(self, step: PackStep) -> None:
        if self.function_matches is None:
            return
        spent = self._over_budget()
        if spent is not None:
            self._record_not_run(
                "function_matches", {"exclude_sample_id": self.inputs.sha256}, spent
            )
            return
        started = time.monotonic()
        try:
            args, value = self.function_matches()
        except Exception as exc:  # noqa: BLE001
            message = f"{type(exc).__name__}: {exc}"
            entry = self.recorder.record(
                tool="function_matches",
                args={"exclude_sample_id": self.inputs.sha256},
                server=PIPELINE,
                source=PACK_SOURCE,
                output=message,
                ok=False,
                error=message,
                started_at=time.time(),
                duration_ms=int((time.monotonic() - started) * 1000),
            )
            self._failed("function_matches", entry)
            return
        self.record("function_matches", args, lambda: value, started=started)

    # -- the emulated strings step --------------------------------------------

    def _floss_timeout(self, step: PackStep) -> int | None:
        """The emulator's wall clock: the step's, else the caller's, else what is left of the
        pack's budget, else none.

        Worked out once, when the step first asks, so the entry's arguments
        say the clock the call was given.
        """
        if step.id in self._clocks:
            return self._clocks[step.id]
        timeout: int | None
        if step.budget_seconds is not None:
            timeout = max(1, int(step.budget_seconds))
        elif self.inputs.floss.timeout_s is not None:
            timeout = max(1, int(self.inputs.floss.timeout_s))
        else:
            timeout = None
            budget = float(self.inputs.budget_s or 0)
            if budget > 0:
                timeout = max(1, int(budget - (time.monotonic() - self.started)))
        self._clocks[step.id] = timeout
        return timeout

    def _floss_args(self, step: PackStep) -> dict[str, Any]:
        return {
            "path": self.inputs.sample_path,
            "limit": DECODED_STRINGS_ROWS,
            "timeout_s": self._floss_timeout(step),
        }

    def _floss_call(self, step: PackStep) -> Callable[[], dict[str, Any]]:
        settings = self.inputs.floss
        path = self.inputs.sample_path
        timeout = self._floss_timeout(step)

        def call() -> Any:
            # The whole result first, then the entry's page of it, in one
            # reading (``tools.readers``): the page and the rows the pack's
            # readers compare with are one result.
            read = self.readers.read(
                "floss",
                settings.environ,
                timeout=timeout,
                path=path,
                limit=DECODED_STRINGS_ROWS,
                timeout_s=timeout,
                job=settings.job_id,
            )
            if "found" in read:
                return read["found"]
            answer = read["answer"]
            if isinstance(answer, dict) and "error" not in answer:
                self._floss_rows[step.id] = list(read["rows"])
            return answer

        return call

    def _floss_early(self, step: PackStep) -> Callable[[], Any] | None:
        """The emulator's work, when its build is installed; ``None`` otherwise."""
        if self.readers.read("floss_unavailable", self.inputs.floss.environ):
            return None
        return self._floss_call(step)

    def _floss(self, step: PackStep) -> None:
        """The emulator over the sample, or the entry that says why it did not run.

        An absent build is said the way a lookup with no server to ask is: an
        entry that was never a call, with the remedy, and no degradation
        reason. A run that was made and stopped — its wall clock, its memory
        limit — is a failed entry like any tool's, which is how the pack line
        comes to say which of the two it hit. A run started beside the pack is
        waited for here and recorded with its own clock.
        """
        args = self._floss_args(step)
        held = len(self.recorder.entries)
        early = self._early.pop(step.id, None)
        if early is not None:
            running, _submitted = early
            value, error, took, ran = running.result()

            def outcome() -> Any:
                if error is not None:
                    raise error
                return value

            # The clock the entry is given is the emulator's own run, not the
            # time it then waited for the rest of the pack.
            self.record("floss", args, outcome, started=time.monotonic() - took, ran=ran)
        else:
            settings = self.inputs.floss
            spent = self._over_budget()
            if spent is not None:
                self._record_not_run("floss", args, spent)
                return
            with self.readers.noting() as asked:
                missing = self.readers.read("floss_unavailable", settings.environ)
            if missing:
                message = f"{NOT_RUN_PREFIX} {missing}"
                absent = self.recorder.record(
                    tool="floss",
                    args=args,
                    server=PIPELINE,
                    source=PACK_SOURCE,
                    output=message,
                    ok=False,
                    error=message,
                    remediation=emulated_strings.FLOSS_REMEDIATION,
                    started_at=time.time(),
                )
                # Where the emulator's build was looked for.
                absent.ran_on = _ran_on(asked)
                logger.info("triage pack: %s", message)
                return
            if step.id not in self.result.schedules:
                self.result.schedules[step.id] = "in turn"
            self.record("floss", args, self._floss_call(step))
        # Its entry holds a page of the rows; the whole rows its page was cut
        # from stay with this pack for the readers that compare with them.
        whole = self._floss_rows.pop(step.id, None)
        for entry in self.recorder.entries[held:]:
            if entry.ok and whole is not None:
                self._whole_rows[entry.id] = partial(list, whole)

    # -- the readings of a PE's bytes -----------------------------------------

    def _function_starts(self) -> tuple[str, list[Any]]:
        """The function starts the pack's answers list, and the name of their source.

        From every ok answer of a kind that lists starts (``FUNCTION_START_KINDS``),
        through its declared path, in the order they were recorded, each start
        once.
        """
        sources = start_sources(self.recorder.entries)
        label = _joined(dict.fromkeys(name for name, _entry, _starts in sources))
        starts = list(dict.fromkeys(s for _name, _entry, given in sources for s in given))
        return label, starts

    def _starts_args(self) -> tuple[dict[str, Any], str, list[Any]]:
        path = self.inputs.sample_path
        label, starts = self._function_starts()
        # The starts are an input the entry's arguments name by count, not by
        # value: a large sample has thousands of them.
        args: dict[str, Any] = {"path": path}
        if starts:
            args["function_starts"] = f"{label}'s {len(starts)} function starts"
        return args, label, starts

    def _resolve_api_hashes(self, step: PackStep) -> None:
        """A PE's hash values named by the platform, from its bytes alone, in seconds."""
        path = self.inputs.sample_path
        args, label, starts = self._starts_args()
        held = len(self.recorder.entries)
        self.resolved = self.record(
            "resolve_api_hashes",
            args,
            lambda: self.readers.read(
                "resolve_api_hashes", path=path, function_starts=starts, function_source=label
            ),
        )
        self.resolved_entry = next((e for e in self.recorder.entries[held:] if e.ok), None)

    def _decode_string_blobs(self, step: PackStep) -> None:
        """A PE's encoded strings decoded by the platform, compared with any decoder's strings.

        After the decoders the pack ran, so the answer says which of its texts
        an answer of a call-site strings kind recovered too.
        """
        path = self.inputs.sample_path
        args, label, starts = self._starts_args()
        recovered, decoder, unheld = self._recovered_rows()
        if unheld:
            # The comparison is with part of a decoder's rows: said in the
            # entry's arguments and its line, never read as complete.
            args["decoder_rows_partial"] = unheld
        self.record(
            "decode_string_blobs",
            args,
            lambda: self.readers.read(
                "decode_string_blobs",
                path=path,
                function_starts=starts,
                function_source=label,
                recovered=recovered,
                decoder=decoder,
                recovered_partial=unheld,
            ),
        )

    def _recovered_rows(self) -> tuple[list[Mapping[str, Any]], str, str]:
        """The rows of every ok call-site strings answer, whole where its step keeps them whole.

        And the word the decoder's answer names their source by: the shipped
        emulator's name where every row came from it (``string_blobs.decoder_word``);
        and which answers gave only part of their rows, and why (``""``: every
        answer's rows are whole).
        """
        rows: list[Mapping[str, Any]] = []
        unheld: list[str] = []
        sources = site_sources(self.recorder.entries)
        for tool, entry, given in sources:
            held, why = _site_rows_held(entry, given, self._whole_rows.get(entry.id))
            rows.extend(held)
            if why:
                unheld.append(f"{entry.id} {tool}: {why}")
        shipped = _from_shipped(
            (entry for _tool, entry, _rows in sources), DECODER_RENDERER, self.steps
        )
        return rows, string_blobs.decoder_word(shipped), "; ".join(unheld)

    def _resolved_api_capability(self, step: PackStep) -> None:
        """The catalogue asked about the names the resolution read that the import table lacks.

        As resolved at runtime (``resolved_names``), under the same platform
        the import-set lookup was asked under. Only names read under a value
        the answer's own figures hold (``code_constants.hash_standing``): with
        none, the catalogue is not asked and no entry is recorded.
        """
        from malspark.reporting.code_constants import hash_standing

        platform = _BEHAVIOUR_PLATFORM_BY_FORMAT.get(self.routed)
        entry = self.resolved_entry
        standing = hash_standing(entry) if entry is not None else None
        names = _resolved_not_imported(self.resolved, _imported_names(self.format_facts), standing)
        if names and platform is not None:
            self.record(
                "api_capability",
                {"api_names": [], "resolved_names": names, "platform": platform},
                lambda: knowledge.api_capability([], platform=platform, resolved_names=names),
            )

    def _sandbox_api_capability(self, step: PackStep) -> None:
        """The catalogue asked about the APIs the sandbox recorded the sample calling.

        The names are the sandbox's own API reading of the job's report
        (``sandbox_tools.sandbox_api_calls``), asked under the routed format's
        vocabulary; the entry is recorded under the step's own kind
        (``called_api_catalogue``), so the import profile and the technique
        rules of the import-set lookup are never read from it. Nothing is
        asked without an observed report, API calls in it or a vocabulary.
        """
        report = observed_report(self.inputs.sandbox_report)
        platform = _BEHAVIOUR_PLATFORM_BY_FORMAT.get(self.routed)
        if not report or platform is None:
            return
        rows = (
            sandbox_tools.api_calls_view(report, self.inputs.sandbox_normalised_by).get("apis")
            or []
        )
        names = list(
            dict.fromkeys(
                str(row.get("api")) for row in rows if isinstance(row, dict) and row.get("api")
            )
        )
        if names:
            self.record(
                step.called,
                {"api_names": names, "platform": platform},
                lambda: knowledge.api_capability(names, platform=platform),
            )

    # -- the deobfuscation passes -------------------------------------------

    def _crypto_constants(self, step: PackStep) -> None:
        """The platform's scan of an executable for published constants, read from its bytes.

        Given the pack's listed function starts, as the other readings of the
        bytes are, and compared with the rules of the answers of declared kind
        ``capability_rules`` afterwards (``_with_rules``, ``_rule_rows``).
        """
        path = self.inputs.sample_path
        args, label, starts = self._starts_args()
        rows = _rule_rows(self.recorder.entries)
        mark = _rules_mark(_rule_sources(self.recorder.entries), self.steps)
        self.record(
            crypto_constants.TOOL,
            args,
            lambda: _with_rules(
                self.readers.read(
                    "find_crypto_constants",
                    path=path,
                    function_starts=starts,
                    function_source=label,
                ),
                rows,
                mark,
            ),
        )

    def _anti_analysis_pass(self, step: PackStep) -> None:
        """The static provider's anti-analysis scan, or the one entry saying why there is none.

        Only with a scan handed over by the caller, and for a format the scan
        reads. A reason that holds for the whole deployment is one entry; a
        scan that did not complete is a failed entry with the scanner's words.
        Each entry's arguments name the provider that scans, which its line
        names. A stated match is compared with the rules of every answer of
        declared kind ``capability_rules`` the pack recorded before it.
        """
        scan = self.anti_analysis
        if scan is None or self.routed not in scan.formats:
            return
        args = {"program": scan.sample_path or "the job's sample", "provider": scan.provider}
        if scan.unavailable:
            self._record_absent(SCAN_TOOL, args, scan.unavailable)
            return
        path = self.inputs.sample_path
        starts = self._function_starts()[1]
        rows = _rule_rows(self.recorder.entries)
        mark = _rules_mark(_rule_sources(self.recorder.entries), self.steps)
        self.record(
            SCAN_TOOL,
            args,
            lambda: _anti_analysis_with_capa(
                run_pass(lambda: scan.anti_analysis(path, starts), SCAN_TOOL),
                rows,
                starts,
                mark,
            ),
        )

    # -- the function index -------------------------------------------------

    def _function_index(self, step: PackStep) -> None:
        """Every function of a PE with the artefacts the run's answers place in it.

        Last, so every id issued before it keeps its value. Joined from the
        pack's own ok answers by their declared kind or reader (``_INDEX_INPUTS``,
        ``index_inputs``) and the decoder's reading of the file; the arguments
        name the entries it read.
        """
        path = self.inputs.sample_path
        joined = index_inputs(self.recorder.entries, self.steps)
        args: dict[str, Any] = {"path": path}
        if joined.named:
            args["joined"] = list(joined.named)
        # The exception directory's ranges are kept beside the answer, never in
        # it (``LedgerEntry.function_ranges``): the answer is what it was, and
        # the evidence byte budget charges the answer alone, so the ranges
        # displace nothing in the pack.
        ranges: dict[str, list[list[str]]] = {}
        held = len(self.recorder.entries)

        def call() -> Any:
            read = self.readers.read(
                "function_index",
                path=path,
                pe_info=joined.pe_info,
                function_starts=joined.function_starts,
                rule_hits=joined.rule_hits,
                site_strings=joined.site_strings,
                hashes=joined.hashes,
                blobs=joined.blobs,
                absent=joined.absent,
                rules_under=joined.rules_under,
                rule_sources=joined.rule_sources or None,
            )
            ranges.update(read.get("ranges") or {})
            return compacted(read["answer"])

        self.record(artefact_index.TOOL, args, call)
        made = self.recorder.entries[held:]
        if ranges and made and made[-1].ok:
            made[-1].function_ranges = ranges

    # -- UPX unpacking -------------------------------------------------------

    def _unpacked_upx(self, step: PackStep) -> None:
        """Unpack a PE the packer reader names UPX, once, beside the files the server carves.

        After the function index, so every id issued before it keeps its value,
        and only when ``pe_info``'s packer signatures name UPX or a pack header
        with a true checksum byte stands where UPX writes one (renamed sections
        keep their header; a UPX-named file with none gets its ``no:``). The unpacked
        program is written under the staging base of the server declaring the
        unpack tool's kind (``PackInputs.carve_environ``), for this job and
        sample, so the ``carved_path`` the answer gives is one every file
        tool of that server reads. The pack is not run again
        on it: the entry states it exists and where, and the models decide
        what to open. A run with no job directory to write in is one entry
        saying so.
        """
        path = self.inputs.sample_path
        unread: Exception | None = None
        with self.readers.noting() as header:
            try:
                holds = _names_upx(self.format_facts) or self._holds_a_pack_header(path)
            except Exception as exc:  # noqa: BLE001 — a header that could not be read is an entry
                unread = exc
        if unread is not None:
            failed = unread

            def raised() -> Any:
                raise failed

            self.record(upx.TOOL, {"path": path}, raised, ran=header)
            return
        if not holds:
            return
        args: dict[str, Any] = {"path": path}
        settings = self.inputs.floss
        if not settings.job_id:
            self._record_absent(upx.TOOL, args, UPX_NO_JOB)
            return
        carve_environ = self.inputs.carve_environ
        environ = settings.environ if carve_environ is None else carve_environ

        self.record(
            upx.TOOL,
            args,
            lambda: self.readers.read("unpack_upx", environ, path=path, job=settings.job_id),
            ran=header,
        )

    def _holds_a_pack_header(self, path: str) -> bool:
        """Whether the file holds UPX's pack header with a true checksum byte where UPX writes it.

        Only the headers and UPX's two windows are read, not the whole sample.
        """
        return bool(self.readers.read("upx_header", path=path))

    def _sandbox_sections(self, step: PackStep) -> None:
        """The sandbox report's section index, once, where a sandbox produced a report.

        Read in memory from the report in hand, in time linear in its size, so
        the pack's time budget does not stop it: it is recorded with its own
        clock, as a step already begun is.
        """
        report = observed_report(self.inputs.sandbox_report)
        if not report:
            return
        self.record(
            sandbox_sections.SECTIONS_TOOL,
            {},
            partial(sandbox_sections.section_index, report, self.inputs.sandbox_normalised_by),
            started=time.monotonic(),
        )

    def _directed_text(self, step: PackStep) -> None:
        """Phrases of the directed-text families, in the file and in what the pack recovered.

        After every other step but the behaviour links, so every id issued
        before it keeps its value. It runs under the pack's own time budget:
        begun after the budget is spent it is a not-run entry, and a budget
        that runs out while it reads stops it with a partial answer saying
        where it stood (``directed_text_answer``).
        """
        path = self.inputs.sample_path
        entries = list(self.recorder.entries)
        report = observed_report(self.inputs.sandbox_report)
        budget = float(self.inputs.budget_s or 0)
        listed = frozenset(
            name for s in self.steps if s.renderer in LISTED_RENDERERS for name in s.formats
        )
        self.record(
            directed_text.TOOL,
            {"path": path},
            partial(
                directed_text_answer,
                path,
                self.format_facts,
                entries,
                self._whole_rows,
                report,
                deadline=self.started + budget if budget > 0 else None,
                routed=self.routed,
                listed_formats=listed,
                room=self.inputs.pack_chars or None,
                readers=self.readers,
                normalised_by=self.inputs.sandbox_normalised_by,
            ),
        )

    def _behaviour_code_links(self, step: PackStep) -> None:
        """Each value the sandbox observed, linked to the static places that hold it exactly.

        Last, after the directed-text pass, whose answer holds no text it
        compares, so every id issued before it keeps its value; only where a
        sandbox produced a report. Read in memory from the report and the
        pack's own answers (``behaviour_inputs``), in time linear in their
        size, under the pack's time budget: begun after the budget is spent it
        is a not-run entry, and a budget that runs out while it compares stops
        it with a partial answer saying how far it got.
        """
        report = observed_report(self.inputs.sandbox_report)
        if not report:
            return
        inputs = behaviour_inputs(self.recorder.entries, self._whole_rows)
        args: dict[str, Any] = {"joined": [f"{entry_id} {tool}" for entry_id, tool in inputs[1]]}
        budget = float(self.inputs.budget_s or 0)
        self.record(
            behaviour_code.TOOL,
            args,
            partial(
                behaviour_code.link_behaviour_to_code,
                report,
                self.inputs.sandbox_normalised_by,
                inputs[0],
                deadline=self.started + budget if budget > 0 else None,
            ),
        )

    def _sandbox_extracted(self, step: PackStep) -> None:
        """What the sandbox extracted by itself, once, where its report holds an item of it.

        Last, so every id issued before it keeps its value. Read in memory
        from the report in hand, in time linear in its size and with a bound of
        its own, so the pack's time budget does not stop it.
        """
        started = time.monotonic()
        report = observed_report(self.inputs.sandbox_report)
        try:
            read = extracted_items.read_extracted(report, self.inputs.sandbox_normalised_by)
        except Exception as exc:  # noqa: BLE001 — a part that could not be read is an entry
            failed = exc

            def raised() -> Any:
                raise failed

            self.record(extracted_items.TOOL, {}, raised, started=started)
            return
        if read is not None:
            self.record(extracted_items.TOOL, {}, lambda: read, started=started)


# How a step's peak memory is known.
MEASURED = "measured"
DECLARED = "declared"
_MIB = 1024 * 1024


def _capa_peak() -> int | None:
    from malspark.providers.static.capa_yara import measured_capa_peak_bytes

    return measured_capa_peak_bytes()


# The platform's own format readers, by the tool each step calls: each the
# reading of the same name (``tools.readers``).
_FORMAT_CALLS: dict[str, str] = {
    name: name
    for name in ("pe_info", "elf_info", "macho_info", "apk_info", "document_info", "archive_list")
}

# The platform's own sandbox views, by the tool each step calls; each is read
# through ``sandbox_tools.read_view`` with the job's reader.
_SANDBOX_VIEWS: tuple[str, ...] = (
    "sandbox_processes",
    "sandbox_network",
    "sandbox_signatures",
    "sandbox_dropped_files",
    "sandbox_channels",
)

# Each of the platform's own steps, by its shipped id (``core.pack_steps``).
_BUILTIN_STEPS: dict[str, Callable[[_Pack, PackStep], None]] = {
    "identify_file": _Pack._identify_file,
    "hashes": _Pack._hashes,
    "signing_info": _Pack._signing_info,
    **dict.fromkeys(_FORMAT_CALLS, _Pack._format_info),
    "strings": _Pack._strings,
    "iocs_from_file": _Pack._iocs_from_file,
    "yara_scan": _Pack._yara_scan,
    "capa": _Pack._capa,
    "sigma_match_sandbox": _Pack._sigma_match_sandbox,
    "lolbin_lookup": _Pack._lolbin_lookup,
    "api_capability": _Pack._api_capability,
    STATUS_TOOL: _Pack._sandbox_status,
    **dict.fromkeys(_SANDBOX_VIEWS, _Pack._sandbox_view),
    "pcap_summary": _Pack._pcap_summary,
    REPUTATION_STEP: _Pack._reputation,
    "function_matches": _Pack._function_matches,
    "floss": _Pack._floss,
    "resolve_api_hashes": _Pack._resolve_api_hashes,
    "decode_string_blobs": _Pack._decode_string_blobs,
    "resolved_api_capability": _Pack._resolved_api_capability,
    "sandbox_api_capability": _Pack._sandbox_api_capability,
    crypto_constants.TOOL: _Pack._crypto_constants,
    SCAN_TOOL: _Pack._anti_analysis_pass,
    artefact_index.TOOL: _Pack._function_index,
    upx.TOOL: _Pack._unpacked_upx,
    sandbox_sections.SECTIONS_TOOL: _Pack._sandbox_sections,
    directed_text.TOOL: _Pack._directed_text,
    behaviour_code.TOOL: _Pack._behaviour_code_links,
    extracted_items.TOOL: _Pack._sandbox_extracted,
}


# The platform's own in-process implementations that measure their peak memory
# in this worker, by the implementation (``_BUILTIN_STEPS``), never by a step's
# id or a tool's name: each knows where its own measure is kept.
_MEASURED_PEAKS: dict[Callable[[_Pack, PackStep], None], Callable[[], int | None]] = {
    _Pack._capa: _capa_peak,
}


# The platform's own in-process implementations that can start beside the
# rest of the pack, by the implementation (``_BUILTIN_STEPS``), never by a
# step's id or a tool's name: each with the work it starts.
_EARLY_BUILTINS: dict[
    Callable[[_Pack, PackStep], None], Callable[[_Pack, PackStep], Callable[[], Any] | None]
] = {
    _Pack._floss: _Pack._floss_early,
}


def budgeted_entries(entries: list[LedgerEntry]) -> list[LedgerEntry]:
    """The entries the pack's shared evidence byte budget charges: all but three.

    The sandbox report's section index is a few runs and counts whatever the
    report's size, and an item citation is checked against it, so it is never
    blanked. What the sandbox extracted is bounded by its own reading
    (``extracted_items``) and is what the report prints a note and a
    configuration from. The function index, by its declared kind, is held to a
    budget of its own (:func:`hold_to_budget`). None of them displaces another
    entry.
    """
    beside = ("sandbox_sections", extracted_items.RENDERER)
    return [
        entry
        for entry in entries
        if renderer_of(entry) not in beside and kind_of(entry) != INDEX_KIND
    ]


# How many evidence byte budgets a function index may take for itself. It states every
# call from both ends and every text by its function, which for a program of a few
# thousand functions is more than one budget.
INDEX_BUDGETS = 2


def hold_to_budget(entries: list[LedgerEntry], budget: int) -> int:
    """Hold the pack's entries to the evidence byte budget; how many lost their output.

    Every place that stores the pack's entries calls this one. The shared
    budget is charged as ``budgeted_entries`` says. A function index has
    ``INDEX_BUDGETS`` times that for itself: one that is larger keeps the part
    that fits and says what it left out (``tools.index_answer.kept_within``),
    and loses its output only where not even its head fits, or where it is in a
    form the platform cannot cut. A structure the server returned beside a
    prose text shares that room, after the text, and is cut or dropped alike.
    ``budget`` at or below zero is no bound.
    """
    trimmed, _ = apply_budget(budgeted_entries(entries), budget)
    if budget <= 0:
        return trimmed
    room = INDEX_BUDGETS * budget
    for entry in entries:
        cost, beside = stored_bytes(entry), beside_bytes(entry)
        if kind_of(entry) != INDEX_KIND or cost + beside <= room:
            continue
        answer = entry.structured
        if entry.ok and isinstance(answer, dict):
            # What stays whole beside the answer: a prose text that fits, else an embedded one.
            prose = bool(beside) and cost <= room
            stays = cost if prose else 0 if beside else len(entry.embedded_text.encode())
            kept = kept_within(answer, room - stays)
            if kept is not None:
                keep_part_of(entry, kept, beside=prose)
                continue
        trimmed += apply_budget([entry], room)[0]
    return trimmed


# The YARA scan's own clock when its step names none: the tool's default, the
# wall clock its reading on a server is given.
YARA_DEFAULT_SECONDS = float(inspect.signature(rules.yara_scan).parameters["timeout_s"].default)

# Why the pack did not unpack a sample the packer reader names UPX.
UPX_NO_JOB = "the run names no job staging directory to write the unpacked program in"


def _names_upx(format_facts: dict[str, Any] | None) -> bool:
    """Whether ``pe_info``'s packer signatures name UPX."""
    rows = (format_facts or {}).get("packer_signatures") or []
    return any(
        str(row.get("name") if isinstance(row, dict) else row).strip().upper() == "UPX"
        for row in rows
    )


# ---------------------------------------------------------------------------
# The answers a later step reads, by what they are
# ---------------------------------------------------------------------------

# The kind of a signature rule matcher's answer (YARA's, as shipped).
SIGNATURE_RULES_KIND = "signature_rules"
# The kinds of answer that list where functions start: a tool that lists
# functions, and a rule matcher that names the functions it analysed.
FUNCTION_START_KINDS = frozenset({"function_list", RULE_KIND})
# The kinds of answer that hold strings a decoder recovered, each with the
# place that produced it: an emulator's, and any decoder's that declares a
# call site.
CALL_SITE_KINDS = frozenset({"emulated_strings", "decoded_strings"})
# The reader of the answer shape whose rows carry the call site and the
# routine of each recovered string, and where that shape keeps its rows when a
# declaration names none.
CALL_SITE_READER = "emulated_strings_with_call_sites"
_CALL_SITE_ROWS = "/strings/*"


def display_name(entry: LedgerEntry) -> str:
    """The name a sentence gives the tool behind ``entry``: its declared display name, else its."""
    return kind_free_facts(entry).display_name or str(entry.tool or "")


def _first(values: Any) -> Any:
    return values[0] if isinstance(values, list) and values else None


def _starts_of(facts: ToolFacts, data: Any) -> list[Any]:
    """The function starts an answer lists, through its declared path.

    A ``function_list`` answer that declares no path gives each row's
    ``start`` place (else ``function``, else ``address``).
    """
    if facts.function_starts:
        out: list[Any] = []
        for value in select(data, facts.function_starts):
            out.extend(value if isinstance(value, list) else [value])
        return [value for value in out if isinstance(value, str | int) and value != ""]
    if facts.kind != "function_list" or not facts.rows:
        return []
    starts: list[Any] = []
    for read in facts.row_values(data):
        for name in ("start", "function", "address"):
            found = _first(read.get(name))
            if found not in (None, ""):
                starts.append(found)
                break
    return starts


def start_sources(entries: Iterable[LedgerEntry]) -> list[tuple[str, LedgerEntry, list[Any]]]:
    """Every ok pack answer that lists function starts: its tool's name, the entry, the starts."""
    out: list[tuple[str, LedgerEntry, list[Any]]] = []
    for entry in entries:
        if not entry.ok or entry.agent != PIPELINE or entry.structured is None:
            continue
        facts = facts_of(entry)
        if facts is None or facts.kind not in FUNCTION_START_KINDS:
            continue
        starts = _starts_of(facts, entry.structured)
        if starts:
            out.append((display_name(entry), entry, starts))
    return out


def _is_site_source(facts: ToolFacts | None) -> bool:
    """Whether an answer holds recovered strings with the place that produced each."""
    if facts is None or facts.kind not in CALL_SITE_KINDS:
        return False
    return (
        facts.kind == "emulated_strings"
        or facts.reader == CALL_SITE_READER
        or "call_site" in facts.places
    )


def _site_rows(facts: ToolFacts, data: Any) -> list[Mapping[str, Any]]:
    """An answer's recovered strings, each as the call-site reader's row.

    An answer of that reader's shape (declared so, or an emulator's answer that
    declares no places) is read as it is; any other through its declared
    ``text``, ``call_site``, ``function`` and ``scheme``.
    """
    if facts.reader == CALL_SITE_READER or (facts.kind == "emulated_strings" and not facts.places):
        return [row for row in select(data, facts.rows or _CALL_SITE_ROWS) if isinstance(row, dict)]
    rows: list[Mapping[str, Any]] = []
    for read in facts.row_values(data):
        text = _first(read.get("text"))
        if text in (None, ""):
            continue
        row: dict[str, Any] = {"string": str(text)}
        site, routine = _first(read.get("call_site")), _first(read.get("function"))
        if site not in (None, ""):
            row["kind"] = "decoded"
            row["called_at_rva"] = str(site)
        else:
            row["kind"] = str(_first(read.get("scheme")) or "")
        if routine not in (None, ""):
            row["function_rva"] = str(routine)
        rows.append(row)
    return rows


def site_sources(
    entries: Iterable[LedgerEntry],
) -> list[tuple[str, LedgerEntry, list[Mapping[str, Any]]]]:
    """Every ok pack answer of recovered strings with their call sites: tool, entry, rows."""
    out: list[tuple[str, LedgerEntry, list[Mapping[str, Any]]]] = []
    for entry in entries:
        if not entry.ok or entry.agent != PIPELINE or entry.structured is None:
            continue
        facts = facts_of(entry)
        if not _is_site_source(facts):
            continue
        out.append((str(entry.tool), entry, _site_rows(cast("ToolFacts", facts), entry.structured)))
    return out


def _rule_hits_of(entry: LedgerEntry) -> list[tuple[str, list[Any]]]:
    """The rules one answer of rule matches names, each with the addresses it matched at."""
    return [(row["rule"], row["addresses"]) for row in _rule_rows([entry])]


# The single answers the function index joins, by its input: the latest pack
# entry of the declared reader or kind (``core.declared_reading``): the PE
# header, an API hash resolution, a static string decoder whose answer names
# no call sites.
_INDEX_INPUTS: tuple[tuple[str, str, str], ...] = (
    ("pe_header", "", "pe_header"),
    ("hashes", "api_hash_resolution", ""),
    ("blobs", "decoded_strings", ""),
)


def _index_slot(entry: Any) -> str:
    """The function index input an entry fills, by its declared kind or reader; ``""`` for none.

    ``rules`` and ``call_sites`` take every answer of their kind;
    ``pe_header``, ``hashes`` and ``blobs`` the latest.
    """
    facts = facts_of(entry)
    if facts is None:
        return ""
    if facts.kind == RULE_KIND:
        return "rules"
    if _is_site_source(facts):
        return "call_sites"
    for slot, kind, reader in _INDEX_INPUTS:
        if (kind and facts.kind == kind) or (reader and facts.reader == reader):
            return slot
    return ""


@dataclass
class IndexInputs:
    """What the function index joins from the pack's answers, and what it could not."""

    pe_info: tuple[str, dict[str, Any]] | None = None
    function_starts: list[tuple[str, str, list[Any]]] = field(default_factory=list)
    rule_hits: list[tuple[str, str, list[tuple[str, list[Any]]]]] = field(default_factory=list)
    site_strings: list[tuple[str, str, list[Mapping[str, Any]]]] = field(default_factory=list)
    hashes: tuple[str, dict[str, Any]] | None = None
    blobs: tuple[str, dict[str, Any]] | None = None
    absent: dict[str, str] = field(default_factory=dict)
    # ``<entry id> <tool>`` of each answer joined, in the order of the inputs.
    named: list[str] = field(default_factory=list)
    # The field each row holds its rules under (``artefact_index.rules_field``),
    # and, where any rule came from a tool other than the shipped matcher, the
    # display name of each rule entry's tool by entry id.
    rules_under: str = ""
    rule_sources: dict[str, str] = field(default_factory=dict)


def _absence(entry: LedgerEntry) -> str:
    """Why an entry of an input's kind could not be joined, in the index's ``no:`` words."""
    if entry.ok:
        return INDEX_SOURCE_UNREADABLE.format(entry=entry.id)
    if _was_not_made(entry):
        said = str(entry.error or entry.output or "")[len(NOT_RUN_PREFIX) :].strip()
        return f"no: [{entry.id}] {_failure_words(said)}"
    return f"no: [{entry.id}] failed: {_failure_words(entry.error or entry.output)}"


def _failure_words(text: str | None) -> str:
    """A tool's failure as an index ``no:`` line holds it, written as the directed pass's are.

    The words are the tool's and may repeat what the sample holds: on one
    line, with every ledger id and chat-template delimiter written out
    (``pack_escaped``), so none reads as a citation, a new line or a token.
    """
    return pack_escaped(_one_line(text), delimiters=True, ids=True)


def index_inputs(
    entries: Iterable[LedgerEntry], steps: Iterable[PackStep] | None = None
) -> IndexInputs:
    """The pack's answers the function index joins, each by its declared kind or reader.

    In order: the PE header, the rule matches (every answer of declared kind
    ``capability_rules``), the strings recovered with their call sites (every
    answer of a call-site kind), the hash resolution, the static decoder. An
    input no answer fills is stated under ``absent`` by the kind it lacks;
    an answer that failed, was not made or holds nothing readable, by its
    tool, with why. The function starts are joined from every answer that
    lists them. ``steps`` is the effective step list (the shipped one for
    ``None``); with no rule answer it decides the name rows give rules under.
    """
    out = IndexInputs()
    pack = [entry for entry in entries if entry.agent == PIPELINE]
    latest: dict[str, LedgerEntry] = {}
    every: dict[str, list[LedgerEntry]] = {"rules": [], "call_sites": []}
    for entry in pack:
        slot = _index_slot(entry)
        if slot in every:
            every[slot].append(entry)
        elif slot:
            latest[slot] = entry

    def single(slot: str, missing: str) -> tuple[str, dict[str, Any]] | None:
        entry = latest.get(slot)
        if entry is None:
            out.absent[missing] = INDEX_SOURCE_NOT_IN_PACK
            return None
        if entry.ok and isinstance(entry.structured, dict):
            out.named.append(f"{entry.id} {entry.tool}")
            return entry.id, entry.structured
        out.absent[str(entry.tool)] = _absence(entry)
        return None

    out.pe_info = single("pe_header", "pe_header")
    named: set[str] = set()
    for slot, missing in (("rules", RULE_KIND), ("call_sites", "emulated_strings")):
        if not every[slot]:
            out.absent[missing] = INDEX_SOURCE_NOT_IN_PACK
        for entry in every[slot]:
            if not (entry.ok and isinstance(entry.structured, dict)):
                out.absent[str(entry.tool)] = _absence(entry)
                continue
            out.named.append(f"{entry.id} {entry.tool}")
            named.add(entry.id)
            if slot == "rules":
                out.rule_hits.append((str(entry.tool), entry.id, _rule_hits_of(entry)))
            else:
                facts = cast("ToolFacts", facts_of(entry))
                out.site_strings.append(
                    (str(entry.tool), entry.id, list(_site_rows(facts, entry.structured)))
                )
    for label, entry, starts in start_sources(pack):
        out.function_starts.append((label, entry.id, starts))
        if entry.id not in named:
            out.named.append(f"{entry.id} {entry.tool}")
            named.add(entry.id)
    out.hashes = single("hashes", "api_hash_resolution")
    out.blobs = single("blobs", "decoded_strings")
    rule_entries = [entry for entry in every["rules"] if entry.id in named]
    shipped = _from_shipped(rule_entries, RULES_RENDERER, steps)
    out.rules_under = artefact_index.rules_field(shipped)
    if not shipped:
        out.rule_sources = {entry.id: display_name(entry) for entry in rule_entries}
    return out


# The declared kinds of the answers the behaviour links read beside the index's inputs.
STRINGS_KIND = "strings"
FUNCTION_INDEX_KIND = "function_index"


def _string_rows(entry: LedgerEntry, facts: ToolFacts) -> dict[str, Any]:
    """A printable-runs answer as the shipped tool's shape: its rows and how many it counted.

    The shipped tool's answer as it is; any other tool's through its declared
    ``text`` and ``offset``.
    """
    data = cast("dict[str, Any]", entry.structured)
    if _written_for(entry, "string_runs"):
        return data
    rows: list[dict[str, Any]] = []
    for read in facts.row_values(data):
        text = _first(read.get("text"))
        if isinstance(text, str) and text:
            rows.append({"text": text, "offset": _first(read.get("offset"))})
    return {"strings": rows}


def behaviour_inputs(
    entries: Iterable[LedgerEntry],
    whole_rows: Mapping[str, Callable[[], list[dict[str, Any]]]] | None = None,
) -> tuple[behaviour_code.StaticInputs, list[tuple[str, str]]]:
    """The pack's static answers the behaviour links read, each by its declared kind.

    Every ok answer of printable runs (``strings``) and of strings recovered
    at a call site (whole, where its step keeps them whole: ``whole_rows``),
    the latest static decoder's answer and the latest function index, and the
    PE header's sections. Each input the pack lacks, or holds only as a
    failure, is named under ``absent`` with why (``index_inputs``' words).
    Returned with ``(entry id, tool)`` of every answer joined.
    """
    pack = [entry for entry in entries if entry.agent == PIPELINE]
    joined = index_inputs(pack)
    out = behaviour_code.StaticInputs()
    named: list[tuple[str, str]] = []
    index: LedgerEntry | None = None
    for entry in pack:
        facts = facts_of(entry)
        if facts is None:
            continue
        if facts.kind == FUNCTION_INDEX_KIND:
            index = entry
        elif facts.kind == STRINGS_KIND:
            if entry.ok and isinstance(entry.structured, dict):
                out.strings.append((entry.id, str(entry.tool), _string_rows(entry, facts)))
                named.append((entry.id, str(entry.tool)))
            else:
                out.absent[str(entry.tool)] = _absence(entry)
                out.unread.append(str(entry.tool))
    if not out.strings and STRINGS_KIND not in out.absent:
        out.absent[STRINGS_KIND] = INDEX_SOURCE_NOT_IN_PACK
    for tool, entry, given in site_sources(pack):
        whole = (whole_rows or {}).get(entry.id)
        held = whole() if whole is not None else []
        out.recovered.append((entry.id, tool, list(held or given)))
        named.append((entry.id, tool))
        if not held:
            # The entry's page: how many the answer counted, so a value past
            # the page is not read as held nowhere.
            data = entry.structured if isinstance(entry.structured, dict) else {}
            counted = data.get("total_matched", data.get("total"))
            if isinstance(counted, int) and not isinstance(counted, bool):
                out.recovered_of[entry.id] = counted
    if joined.blobs is not None:
        blob_id, blob_data = joined.blobs
        blob_tool = next((str(e.tool) for e in pack if e.id == blob_id), "")
        out.blobs = (blob_id, blob_tool, blob_data)
        named.append((blob_id, blob_tool))
    if joined.pe_info is not None:
        out.sections = [
            row for row in joined.pe_info[1].get("sections") or [] if isinstance(row, Mapping)
        ]
    # Why a recovered-strings or decoder input is not read, in the index's
    # words: each call-site answer that holds no readable answer, and the
    # decoder's where none was joined. Found by the entry's declared slot.
    for entry in pack:
        slot = _index_slot(entry)
        readable = entry.ok and isinstance(entry.structured, dict)
        if readable or slot not in ("call_sites", "blobs"):
            continue
        if slot == "blobs" and joined.blobs is not None:
            continue
        out.absent[str(entry.tool)] = _absence(entry)
        out.unread.append(str(entry.tool))
    for kind in ("emulated_strings", "decoded_strings"):
        if kind in joined.absent:
            out.absent[kind] = joined.absent[kind]
    if index is None:
        out.absent[FUNCTION_INDEX_KIND] = behaviour_code.NO_INDEX
    elif index.ok and isinstance(index.structured, dict) and not index.structured.get("error"):
        out.index = (index.id, str(index.tool), index.structured)
        named.append((index.id, str(index.tool)))
    else:
        out.absent[FUNCTION_INDEX_KIND] = _absence(index)
        out.unread.append(str(index.tool))
    return out, named


def _pack_facts(step: PackStep) -> ToolFacts | None:
    """What the pack's declaration in force says of the tool a shipped step calls, or ``None``."""
    from malspark.core.declared_reading import in_process_tools

    return in_process_tools(PACK).get(step.called)


def _server_facts(step: PackStep) -> ToolFacts | None:
    """What a server step's tool declares now (its server's block), as its call is made.

    A live declaration, read for the schedule this run states and for whether
    the step is a reputation lookup (``core.declared_reading``); ``None`` when
    it cannot be read.
    """
    from malspark.core.declared_reading import declarations

    try:
        return declarations().declaration_for((f"mcp:{step.server}", step.called), exact=True)
    except Exception as exc:  # noqa: BLE001 — an unread declaration declares nothing
        logger.debug("triage pack: %s's declaration was not read (%s).", step.called, exc)
        return None


def _shipped_kind_name(kinds: Iterable[str]) -> str:
    """The display name of the pack's shipped tool of one of ``kinds``, for a line read alone.

    From the pack's declaration in force: the pack is the platform's own code.
    """
    from malspark.core.declared_reading import in_process_tools

    wanted = frozenset(kinds)
    for name, facts in in_process_tools(PACK).items():
        if facts.kind in wanted:
            return facts.display_name or name
    return ""


def _annotate(step: PackStep, entries: Sequence[LedgerEntry]) -> None:
    """Stamp the entries an operator's step wrote with what the step declares.

    A step as shipped is read back by its shipped declaration and is stamped
    with nothing, so its entries dump as they always did. Any other step's
    entries carry the step (``LedgerEntry.pack_step``): its id, the label its
    line gives it and its renderer. Its declared ``kind`` is laid over the
    entry's recorded facts, and so is its ``display_name`` for a server's
    tool, which other lines name it by.
    """
    if not entries:
        return
    mark: dict[str, Any] | None = None
    if shipped_step(step.id) != step:
        mark = {"v": 1, "id": step.id}
        if step.display_name:
            mark["label"] = step.display_name
        if step.renderer:
            mark["renderer"] = step.renderer
    over: dict[str, Any] = {}
    if step.kind:
        over["kind"] = step.kind
    if step.display_name and not step.builtin:
        over["display_name"] = step.display_name
    for entry in entries:
        if mark is not None:
            entry.pack_step = dict(mark)
        if over:
            entry.facts = {**(entry.facts or {"v": FACTS_VERSION}), **over}


# Why the index could not join one of the pack's answers, by case.
INDEX_SOURCE_NOT_IN_PACK = "no: the pack holds no entry of it"
INDEX_SOURCE_UNREADABLE = "no: [{entry}] holds no readable answer"


def _one_line(text: str | None) -> str:
    """``text`` whole, on one line: the head that carries it is bounded by the pack's room."""
    return " ".join(str(text or "").split())


# The consumer whose declared kinds are the answers holding texts the pack
# recovered that the file does not hold as written (``CONSUMER_KINDS``): an
# emulator's strings and a decoder's blobs as shipped, and any plug-in
# decoder's answer of those kinds.
DIRECTED_TEXT_SOURCES = "triage_pack.directed_text_sources"
# The reader of an answer that wrote an unpacked program out as a file.
UNPACKED_READER = "unpacked_image"
# The renderers of the steps that list a container's members or streams
# without extracting them: a sample routed as one of their formats holds
# content the directed-text pass cannot read.
LISTED_RENDERERS = frozenset({"archive_listing", "document_facts", "apk_manifest"})
# The kind of an archive's listing, whose member names the pass reads.
ARCHIVE_LISTING_KIND = "archive_listing"
# What the directed-text answer names the files a sandbox saw dropped by.
DROPPED_SOURCE = "sandbox dropped files"
# Said of a source the pack's time budget kept the pass from.
BUDGET_SPENT = "the pack's time budget was spent before it"


def _site_rows_held(
    entry: LedgerEntry,
    given: list[Mapping[str, Any]],
    whole: Callable[[], list[dict[str, Any]]] | None,
) -> tuple[list[Mapping[str, Any]], str]:
    """A call-site strings answer's rows, whole where held; and why only part, or ``""``."""
    why = ""
    if whole is not None:
        try:
            return list(whole()), ""
        except Exception as exc:  # noqa: BLE001 — the page the entry holds is still read
            why = f"its whole rows could not be read ({type(exc).__name__})"
    data = entry.structured if isinstance(entry.structured, dict) else {}
    if not why and (data.get("truncated") or data.get("next_offset") is not None):
        why = "the entry holds a page of its rows"
    return given, why


def _whole_or_page(
    entry: LedgerEntry, facts: ToolFacts, whole: Callable[[], list[dict[str, Any]]] | None
) -> tuple[list[Any], str]:
    """An answer's rows whole where its step keeps them whole, else its page; and what was partial.

    The second value says why only a page was read (``""`` when the rows are
    whole): the whole rows could not be read, or the entry holds a page.
    """
    why = ""
    if whole is not None:
        try:
            rows = whole()
        except Exception as exc:  # noqa: BLE001 — the page the entry holds is still read
            rows = []
            why = f"its whole rows could not be read ({type(exc).__name__})"
        if rows:
            return list(rows), ""
    data = entry.structured if isinstance(entry.structured, dict) else {}
    if not why and (data.get("truncated") or data.get("next_offset") is not None):
        why = "the entry holds a page of its rows"
    return select(entry.structured, facts.rows), why


@dataclass
class _DirectedRead:
    """What the directed-text pass read and did not, as it goes."""

    groups: directed_text.Groups = field(default_factory=directed_text.Groups)
    scanned: list[dict[str, Any]] = field(default_factory=list)
    unread: list[dict[str, str]] = field(default_factory=list)

    def not_read(self, source: str, reason: str, entry: str = "") -> None:
        row = {
            "source": pack_escaped(source, delimiters=True),
            "reason": pack_escaped(_one_line(reason), delimiters=True, ids=True),
        }
        if entry:
            row["entry"] = entry
        self.unread.append(row)


def _scan_file(
    readers: SampleReaders,
    read: _DirectedRead,
    path: str,
    source: str,
    opened: Callable[[int], None],
    regions: Sequence[directed_text.Region] = (),
    deadline: float | None = None,
    extra: Mapping[str, str] | None = None,
) -> None:
    """One file's bytes scanned into the pass's groups, where its reading runs.

    ``opened`` is told how many bytes the file held once it is read, before
    any match. In this process the reading scans straight into the groups; on
    a server it scans into groups of its own, folded into these in the same
    order (``tools.readers.merge_groups_state``), and a deadline that passed
    there stops the pass here, as it would have in process.
    """
    if readers.place_of("directed_scan") is None:
        readers.read(
            "directed_scan",
            path=path,
            source=source,
            regions=list(regions),
            extra=extra,
            into=read.groups,
            opened=opened,
            deadline_at=deadline,
        )
        return
    rows = [{"name": r.name, "start": r.start, "end": r.end} for r in regions]
    seconds = None if deadline is None else deadline - time.monotonic()
    said = readers.read(
        "directed_scan",
        timeout=None if seconds is None else max(1.0, seconds),
        path=path,
        source=source,
        regions=rows,
        extra=dict(extra) if extra else None,
        seconds=seconds,
        room=read.groups.room,
    )
    opened(int(said["bytes"]))
    merge_groups_state(read.groups, said.get("groups") or {})
    if said.get("spent"):
        raise directed_text.Spent(str(said["spent"]))


def _read_file(
    read: _DirectedRead,
    path: str,
    format_facts: Mapping[str, Any] | None,
    deadline: float | None,
    readers: SampleReaders | None = None,
) -> None:
    """The sample's own bytes, each match placed in the regions its format answer gives."""
    regions, unplaced = directed_text.file_regions(format_facts)

    def opened(size: int) -> None:
        row: dict[str, Any] = {"source": directed_text.FILE_SOURCE, "bytes": size}
        if unplaced:
            row["sections_unplaced"] = unplaced
        read.scanned.append(row)

    try:
        _scan_file(
            readers or SampleReaders(sample_path=path),
            read,
            path,
            directed_text.FILE_SOURCE,
            opened,
            regions,
            deadline,
        )
    except OSError as exc:
        read.not_read(directed_text.FILE_SOURCE, f"{type(exc).__name__}: {exc}")


def _read_unpacked(
    read: _DirectedRead,
    entries: Sequence[LedgerEntry],
    deadline: float | None,
    readers: SampleReaders | None = None,
) -> bool:
    """Every unpacked program an earlier answer wrote out; whether any was read."""
    any_read = False
    for entry in entries:
        facts = facts_of(entry)
        if facts is None or facts.reader != UNPACKED_READER or not entry.ok:
            continue
        data = entry.structured if isinstance(entry.structured, dict) else {}
        child = data.get("child")
        carved = str(child.get("carved_path") or "") if isinstance(child, dict) else ""
        if not carved:
            continue
        found: list[bool] = []

        def opened(size: int, entry_id: str = entry.id, found: list[bool] = found) -> None:
            found.append(True)
            read.scanned.append({"source": "unpacked image", "entry": entry_id, "bytes": size})

        try:
            _scan_file(
                readers or SampleReaders(),
                read,
                carved,
                "unpacked image",
                opened,
                deadline=deadline,
                extra={"entry": entry.id},
            )
        except OSError as exc:
            read.not_read("the unpacked image", f"{type(exc).__name__}", entry.id)
            continue
        any_read = any_read or bool(found)
    return any_read


def _read_recovered(
    read: _DirectedRead,
    entries: Sequence[LedgerEntry],
    whole_rows: Mapping[str, Callable[[], list[dict[str, Any]]]],
    deadline: float | None,
) -> None:
    """The texts of every pack answer of a declared recovered-text kind.

    Each row's declared ``text``, with its first declared place that has a
    value. A call that was never made has its own line and is not repeated
    here; one that was made and failed is named. Rows read from a page only,
    and rows with no text, are said.
    """
    kinds = consumer_kinds(DIRECTED_TEXT_SOURCES)
    for entry in entries:
        if entry.agent != PIPELINE:
            continue
        facts = facts_of(entry)
        if facts is None or facts.kind not in kinds:
            continue
        name = display_name(entry)
        if not entry.ok or entry.structured is None:
            if not _was_not_made(entry):
                read.not_read(name, str(entry.error or entry.output or "no answer"), entry.id)
            continue
        rows, why = _whole_or_page(entry, facts, whole_rows.get(entry.id))
        text_path = facts.values.get("text", "")
        items: list[directed_text.TextItem] = []
        skipped = 0
        for row in rows:
            text = first(row, text_path) if text_path else None
            if not isinstance(text, str) or not text:
                skipped += 1
                continue
            where = ""
            for place_name, place_path in facts.places.items():
                value = first(row, place_path)
                if value not in (None, ""):
                    where = f"{place_name} {value}"
                    break
            items.append(directed_text.TextItem(text, name, where, entry.id))
        said: dict[str, Any] = {"source": pack_escaped(name, delimiters=True), "entry": entry.id}
        said["texts"] = len(items)
        if skipped:
            said["skipped"] = skipped
        if why:
            said["page_only"] = why
        read.scanned.append(said)
        directed_text.scan_items_into(read.groups, items, deadline)


def _read_member_names(
    read: _DirectedRead, entries: Sequence[LedgerEntry], deadline: float | None
) -> None:
    """The member names an archive listing gave: the one part of a container the platform reads."""
    for entry in entries:
        facts = facts_of(entry)
        if facts is None or facts.kind != ARCHIVE_LISTING_KIND or not entry.ok:
            continue
        data = entry.structured if isinstance(entry.structured, dict) else {}
        members = [m for m in data.get("members") or [] if isinstance(m, dict)]
        items = [
            directed_text.TextItem(str(m["name"]), "archive member names", f"member {i}", entry.id)
            for i, m in enumerate(members)
            if m.get("name")
        ]
        read.scanned.append(
            {"source": "archive member names", "entry": entry.id, "texts": len(items)}
        )
        directed_text.scan_items_into(read.groups, items, deadline)


def _read_dropped(
    read: _DirectedRead,
    report: dict[str, Any] | None,
    deadline: float | None,
    normalised_by: Sequence[str] | None = None,
) -> None:
    """Every string the sandbox report holds about the files it saw dropped, with its path.

    Every row of the list is read; the list is counted as the dropped-files
    line counts it (``dropped_split``), by the run's reader ``normalised_by``.
    """
    if report is None:
        return
    dropped = report_place(report, "dropped_files")
    if dropped is None:
        return
    if not isinstance(dropped, list):
        read.not_read(DROPPED_SOURCE, "the report's dropped-files part is not a list")
        return
    items = [
        directed_text.TextItem(text, DROPPED_SOURCE, f"/dropped_files{path}")
        for path, text in directed_text.strings_in(dropped)
    ]
    files, regions, launcher = dropped_split(dropped, reading_of_run(normalised_by))
    read.scanned.append({"source": DROPPED_SOURCE, "files": files, "texts": len(items)})
    if dropped:
        read.not_read(
            f"the bytes of the dropped-files list ({dropped_words(files, regions, launcher)})"
            if regions or launcher
            else f"the {files} dropped files' bytes",
            "the sandbox report holds what its reader kept of them, read here, not the files",
        )
    directed_text.scan_items_into(read.groups, items, deadline)


def _packers(format_facts: Mapping[str, Any] | None) -> list[str]:
    """The packer names a format answer's packer signatures give."""
    rows = (format_facts or {}).get("packer_signatures") if format_facts else None
    return [
        str(row.get("name") or row) if isinstance(row, dict) else str(row)
        for row in (rows or [])
        if row
    ]


def directed_text_answer(
    path: str,
    format_facts: Mapping[str, Any] | None,
    entries: Sequence[LedgerEntry],
    whole_rows: Mapping[str, Callable[[], list[dict[str, Any]]]],
    report: dict[str, Any] | None,
    *,
    deadline: float | None = None,
    routed: str = "",
    listed_formats: frozenset[str] = frozenset(),
    room: int | None = None,
    readers: SampleReaders | None = None,
    normalised_by: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The directed-text pass's answer over everything the pack can hand it, in order.

    The file, every unpacked program an earlier answer wrote out, the texts of
    the declared recovered-text kinds, an archive listing's member names and
    the files a sandbox saw dropped. Content the pass could not read is named
    under ``not_scanned`` with why: a container's compressed members or
    streams (a sample routed as a format the platform lists and does not
    extract), a packed image nobody unpacked, a dropped file's bytes. A
    ``deadline`` that passes stops the pass cleanly: the answer holds what it
    found, ``partial`` says where it stood, and each source it did not reach is
    named.
    """
    read = _DirectedRead(groups=directed_text.Groups(room=room))
    unpacked: list[bool] = []
    steps: list[tuple[str, Callable[[], None]]] = [
        (
            directed_text.FILE_SOURCE,
            lambda: _read_file(read, path, format_facts, deadline, readers),
        ),
        (
            "unpacked images",
            lambda: unpacked.append(_read_unpacked(read, entries, deadline, readers)),
        ),
        ("recovered texts", lambda: _read_recovered(read, entries, whole_rows, deadline)),
        ("archive member names", lambda: _read_member_names(read, entries, deadline)),
        (DROPPED_SOURCE, lambda: _read_dropped(read, report, deadline, normalised_by)),
    ]
    partial = ""
    for index, (name, run) in enumerate(steps):
        if deadline is not None and time.monotonic() > deadline:
            partial = partial or f"stopped before {name}"
            read.not_read(name, BUDGET_SPENT)
            continue
        try:
            run()
        except directed_text.Spent as spent:
            partial = f"stopped by the pack's time budget in {spent.at}"
            for later, _run in steps[index + 1 :]:
                read.not_read(later, BUDGET_SPENT)
            break
    if routed and routed in listed_formats:
        read.not_read(
            f"the {routed} sample's compressed members or streams",
            "the platform lists them and does not extract them",
        )
    packers = _packers(format_facts)
    if packers and not any(unpacked):
        read.not_read("the packed image", f"packed by {', '.join(packers)} and not unpacked")
    return directed_text.answer(read.groups, read.scanned, read.unread, partial, deadline)


def run_pack(
    recorder: EvidenceRecorder,
    inputs: PackInputs,
    *,
    reputation: ReputationLookup | None = None,
    function_matches: FunctionMatches | None = None,
    anti_analysis: AntiAnalysisScan | None = None,
    server_step: ServerStepCall | None = None,
) -> PackResult:
    """Run the whole pack over ``inputs``, recording every step on ``recorder``.

    Synchronous on purpose: every in-process tool is synchronous and a rule
    engine may spawn a subprocess, so the node runs this on a worker thread
    the way the report node runs the evidence-only provider. ``server_step``
    calls a step a tool server answers (``ServerStepCall``); with none, such a
    step is recorded as not run.
    """
    result = _Pack(
        recorder,
        inputs,
        reputation=reputation,
        function_matches=function_matches,
        anti_analysis=anti_analysis,
        server_step=server_step,
    ).run()
    budget = int(inputs.evidence_budget_bytes or 0)
    trimmed = hold_to_budget(result.entries, budget)
    if trimmed:
        logger.warning(
            "triage pack: %d of %d entries exceeded the %d-byte budget and kept only "
            "their call record.",
            trimmed,
            len(result.entries),
            budget,
        )
    return result


# ---------------------------------------------------------------------------
# Reading the tools' answers
# ---------------------------------------------------------------------------


def _carries_signature(signing: dict[str, Any] | None) -> bool | None:
    """Whether the signature block for the routed format reports one present.

    ``None`` where that is not known: the check gave no answer, or its answer
    says the file could not be read for one.

    Still written as a sweep over the three names: ``signing_info`` answers
    under one of them, and a report recorded before it did answers under all
    three.
    """
    if not signing:
        return None
    blocks = [signing.get(key) for key in _SIGNING_SCHEMES]
    states = [block.get("present") for block in blocks if isinstance(block, dict)]
    if any(states):
        return True
    return None if states and all(state is None for state in states) else False


def _resolved_not_imported(
    resolved: dict[str, Any] | None, imported: list[str], standing: HashStanding | None
) -> list[str]:
    """The function names a ``resolve_api_hashes`` answer read that the import table lacks.

    Readings from the export-name set only (a module name is not a function),
    each under an algorithm its answer's own figures hold the value under
    (``standing``), once each, in the answer's order; a value read two ways
    gives both names where both algorithms hold it. None without a standing.
    """
    if not isinstance(resolved, dict) or standing is None:
        return []
    from malspark.analysis.api_capability_db import canonical_name

    held = {canonical_name(name) for name in imported}
    names: list[str] = []
    seen: set[str] = set()
    for hit in resolved.get("hits") or []:
        if not isinstance(hit, dict):
            continue
        for reading in hit.get("readings") or []:
            if not isinstance(reading, dict) or str(reading.get("set") or "exports") != "exports":
                continue
            if not standing.reads(hit.get("value"), reading.get("algorithm")):
                continue
            name = str(reading.get("name") or "").strip()
            key = canonical_name(name)
            if name and key not in held and key not in seen:
                seen.add(key)
                names.append(name)
    return names


def _imported_names(format_facts: dict[str, Any] | None) -> list[str]:
    """The imported function names a format tool listed, once each, in order.

    Ordinal-only rows carry no name to look up and are left out; the import
    table itself is in the format entry for anyone who wants them.
    """
    if not format_facts:
        return []
    names: list[str] = []
    seen: set[str] = set()
    for key in ("imports", "delay_imports"):
        for row in format_facts.get(key) or []:
            if not isinstance(row, dict):
                continue
            name = str(row.get("function") or "").strip()
            if not name or name.startswith("Ordinal_") or name in seen:
                continue
            seen.add(name)
            names.append(name)
    return names


def _command_lines(processes: dict[str, Any]) -> list[str]:
    """Every distinct command line of the sandbox's process view (``sandbox_processes``)."""
    rows = processes.get("processes") or []
    out: list[str] = []
    seen: set[str] = set()
    for row in rows:
        command = str(row.get("command_line") or "").strip() if isinstance(row, dict) else ""
        if command and command not in seen:
            seen.add(command)
            out.append(command)
    return out


def _fact_text(value: Any) -> str:
    """A declared value as a condition compares it: a text as it stands, any other as JSON."""
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


# The fields of a sandbox report that hold this worker's own paths, not
# anything the sandbox observed: left out of the report handed to a server.
_WORKER_LOCAL_FIELDS: tuple[tuple[str, str], ...] = (("network", "pcap_local_path"),)


def _report_bytes(report: Mapping[str, Any]) -> bytes:
    """The sandbox report as the artefact store keeps it: JSON with its keys sorted.

    Without the worker's own paths (:data:`_WORKER_LOCAL_FIELDS`), read from a
    copy: the report the run stores is never changed.
    """
    held = dict(report)
    for section, name in _WORKER_LOCAL_FIELDS:
        part = held.get(section)
        if isinstance(part, Mapping) and name in part:
            held[section] = {key: value for key, value in part.items() if key != name}
    return json.dumps(held, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")


def _capture_named(report: Mapping[str, Any]) -> str:
    """The capture the report names, as written: no file is looked at here."""
    network = report.get("network")
    path = network.get("pcap_local_path") if isinstance(network, dict) else None
    return path if isinstance(path, str) else ""


def _capture_path(report: dict[str, Any]) -> str:
    """The capture the sandbox provider fetched beside the report, when it did."""
    network = report.get("network")
    path = network.get("pcap_local_path") if isinstance(network, dict) else None
    if isinstance(path, str) and path and Path(path).is_file():
        return path
    return ""


# ---------------------------------------------------------------------------
# Rendering the pack for a prompt
# ---------------------------------------------------------------------------

# The heading every agent sees above the rendered pack. It says what the block
# is and what to do with it, and nothing else: a digest to start from, whose lines
# an analyst states in a claim where they matter to a finding.
PACK_HEADING = "Facts read before analysis (cite by id; claim what matters, with values)"

# The tail of a cut block. It names what was left out and where the rest is,
# so a model that wants more than the head knows the head is not all there is.
_LEFT_OUT = (
    "{n} more pack {noun} not shown here; every entry's full output is reachable by tool call."
)


def _left_out(n: int) -> str:
    return _LEFT_OUT.format(n=n, noun="entry" if n == 1 else "entries")


@dataclass(frozen=True)
class PackDetail:
    """How much of each fact a pack line shows; ``None`` is all of it.

    Not a set of caps. The pack is rendered whole first, and only when the
    whole does not fit its room (the upstream bound, derived from the window
    this job's models serve) is a detail level derived from that room: the
    largest ``level`` at which the rendered pack fits. At ``level`` a line
    lists ``level`` named items before saying how many more there are, and
    keeps ``level × CHARS_PER_LEVEL`` characters of a text, a recovered
    string or a label; the decoded-strings line shows as many strings as fit
    the room left to it. What a line leaves out it says, and where the rest
    is: one tool call away.
    """

    list_head: int | None = None
    text_head: int | None = None
    strings_shown: int | None = None
    string_chars: int | None = None
    labels_shown: int | None = None
    label_chars: int | None = None

    @classmethod
    def at(cls, level: int) -> PackDetail:
        chars = max(8, int(level) * CHARS_PER_LEVEL)
        return cls(
            list_head=int(level),
            text_head=chars,
            strings_shown=int(level),
            string_chars=chars,
            labels_shown=int(level),
            label_chars=chars,
        )


# The characters of text one detail level is worth. A derivation constant,
# not a limit: a level is chosen from the pack's room, and the text a line
# keeps grows with it.
CHARS_PER_LEVEL = 20
WHOLE = PackDetail()
_DETAIL: ContextVar[PackDetail] = ContextVar("pack_detail", default=WHOLE)
# How many addresses each capa rule shows: ``None`` as many as any pack shows
# (``RULE_PLACES``), a number that many. Apart from the shared detail on purpose — see
# ``render_pack``.
_RULE_ADDRESSES: ContextVar[int | None] = ContextVar("pack_rule_addresses", default=None)
# The most of them any window shows. A rule that matched in more places names the shape of the
# program, not routines to go to; its line says how many there are, and its entry holds each.
RULE_PLACES = 100


def _detail() -> PackDetail:
    return _DETAIL.get()


# The kinds of answer whose pack entries mean an evidence-only static provider
# that answers them need not run (``builtin_declarations.CONSUMER_KINDS``).
RULE_ANSWERS = "triage_pack.RULE_TOOLS"


def rules_already_recorded(rows: Any, kinds: Iterable[str] | None = None) -> bool:
    """Whether the pack recorded an ``ok`` entry of a kind the static provider answers.

    The report node asks before running an evidence-only static provider:
    when the pack recorded an answer of a kind that provider's declaration
    names (``kinds``; the rule kinds when none is given), the pack is the
    producer, and the report reads its entries rather than paying the budget
    again. An entry's kind is its tool's declared one (``core.declared_reading``).
    The platform's read of a further detonation (:func:`later_detonation_of`)
    is never such an answer, whatever kinds the provider declares.
    """
    wanted = frozenset(kinds) if kinds is not None else consumer_kinds(RULE_ANSWERS)
    return any(
        entry.ok
        and entry.agent == PIPELINE
        and kind_of(entry) in wanted
        and later_detonation_of(entry) is None
        for entry in pack_entries(rows)
    )


class PackEntries(list[LedgerEntry]):
    """The pack's entries, and the error class of each ledger row that could not be read.

    ``render_pack`` ends the block with a sentence counting those rows
    (``unread_rows_sentence``), so a row left out is never silent.
    """

    unread: list[str]

    def __init__(self, entries: Iterable[LedgerEntry] = (), unread: Iterable[str] = ()) -> None:
        super().__init__(entries)
        self.unread = list(unread)


def pack_entries(rows: Any) -> PackEntries:
    """The pack's entries out of the run's ledger rows, in ledger order.

    Read off ``agent`` rather than ``server``: the reputation call is
    recorded under the server it was made to and is still the pack's. A row
    that is not a ledger entry is left out, logged, and counted under the
    answer's ``unread``.
    """
    out = PackEntries()
    for row in rows or []:
        try:
            entry = row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row)
        except Exception as exc:  # noqa: BLE001 — one unreadable row is not a lost block
            said = row.get("id") if isinstance(row, Mapping) else None
            logger.warning(
                "triage pack: ledger row %s is not a ledger entry and is left out (%s).",
                said if isinstance(said, str) else f"of type {type(row).__name__}",
                type(exc).__name__,
            )
            out.unread.append(type(exc).__name__)
            continue
        if entry.agent == PIPELINE:
            out.append(entry)
    out.sort(key=lambda entry: entry.seq)
    return out


def unread_rows_sentence(entries: Sequence[LedgerEntry]) -> str:
    """How many ledger rows ``pack_entries`` could not read, and why, or ``""``."""
    unread = list(getattr(entries, "unread", None) or [])
    if not unread:
        return ""
    many = len(unread) != 1
    classes = ", ".join(dict.fromkeys(unread))
    return (
        f"{len(unread)} ledger row{'s' if many else ''} could not be read and "
        f"{'are' if many else 'is'} left out ({classes})"
    )


def render_pack(entries: list[LedgerEntry], max_chars: int, later_chars: int | None = None) -> str:
    """The pack within ``max_chars`` (``_render_entries``), ending with the unread rows' count.

    Where ``pack_entries`` could not read some ledger rows, the block's last
    line says how many and the error classes (``unread_rows_sentence``), and
    the entries take the room that line leaves.

    The platform's reads of a further detonation an agent asked for
    (``pipeline.detonations.platform_reads``) are pack entries too. The job's
    own entries are rendered first, in the whole of ``max_chars`` as they
    would be alone, then a count of rule or command-line matches says, in the
    room left, that it is of the job's own detonation; every later
    detonation's lines come after them, rendered together in a room of their
    own of the same bound, so they never displace a line of the job's own
    detonation. Each later detonation is named on at
    least one line even where that passes the room (:func:`_later_lines`).
    Each such line says which detonation it is of and what it was
    launched with, and every item id it shows is qualified by the detonation
    (``d2/proc:9``, :func:`_marked_line`). ``later_chars`` is that room where
    the caller sizes it apart (``nodes.pack_text`` takes the earlier run's
    block off the job's own room only); ``max_chars`` where it does not.

    Within a bound, the job's own lines are laid out at the sizes they have
    without the words a line gains from the rest of the pack (the capture
    line's words on each conversation's address, the code-links line's on a
    value's process and on the start path: :data:`_WORDS_ROOM`): the entries
    shown, the trailer's count and every cut are that layout's. Each line the
    layout shows whole then takes its words in what room the block leaves
    (:func:`_with_words`). A later detonation's lines take none. Last of all, a line of
    counts says how many of the rows counted its entry lists (:func:`_with_rows_listed`).

    The function index's lines come after the job's own, in a room beside
    ``max_chars`` (:func:`_with_index`): every other line reads as it would
    with no index. So does the line behind them all on the whole commands of the
    program's own code (``reporting.own_command_words``).
    """
    return _pack_and_index_chars(entries, max_chars, later_chars)[0]


def _pack_and_index_chars(
    entries: list[LedgerEntry], max_chars: int, later_chars: int | None = None
) -> tuple[str, int]:
    """:func:`render_pack`, and how many characters of it list the function index's functions
    and the commands read off it."""
    first, later = _by_detonation(entries)
    recorded = _RECORDED.set(
        {run.sections_entry: run.said() for run in recorded_runs(entries) if run.sections_entry}
    )
    try:
        return _own_and_later(first, later, entries, max_chars, later_chars)
    finally:
        _RECORDED.reset(recorded)


def _own_and_later(
    first: list[LedgerEntry],
    later: list[LedgerEntry],
    entries: list[LedgerEntry],
    max_chars: int,
    later_chars: int | None,
) -> tuple[str, int]:
    """The lines of the job's own detonation, then those of every later one."""
    own, listed, _unsaid = _own_and_index(first, max_chars, counts_said=bool(later))
    own = _with_rows_listed(own, first, max_chars, listed)
    if later:
        # A later detonation's lines carry none of the words, at any room.
        token = _WORDS_ROOM.set(0)
        in_code = _LAUNCH_VALUES_HELD.set(_launches_in_code(entries, later))
        try:
            room = max_chars if later_chars is None else later_chars
            rest = _with_rows_listed(_later_lines(later, room), later, room)
        finally:
            _LAUNCH_VALUES_HELD.reset(in_code)
            _WORDS_ROOM.reset(token)
        own = "\n".join(part for part in (own, rest) if part)
    from malspark.reporting.own_command_words import pack_line

    commands = pack_line(entries)
    if commands:
        own = f"{own}\n{commands}" if own else commands
        listed += len(commands) + 1
    return own, listed


def _own_and_index(
    first: list[LedgerEntry], max_chars: int, *, counts_said: bool
) -> tuple[str, int, list[LedgerEntry]]:
    """The lines of the job's own entries (``first``) with the function index's, as
    :func:`_with_index` returns them; ``counts_said``: a later detonation follows, so each
    count of matches says whose it is."""
    others = _without_index(first)
    own = _own_lines(others, max_chars)
    if counts_said:
        own = _own_counts_said(own, others, max_chars)
    if others is first:
        return own, 0, []
    text, listed, unsaid = _with_index(own, first, max_chars)
    return _with_functions_named(text, first, max_chars, listed), listed, unsaid


# The renderers whose lines give counts of the rows alone: each list of the answer, with the
# field that counts it.
_COUNTED_LISTS: dict[str, Mapping[str, str]] = {
    "sandbox_network": {kind: f"{kind}_total" for kind in sandbox_tools.NETWORK_VIEW_KINDS},
    "sandbox_dropped_files": {
        "dropped": "total",
        "files": "total",
        "platform_files": "platform_files_total",
    },
}


def _rows_listed(entry: LedgerEntry) -> str:
    """How many of the rows a line of counts counts its entry itself lists; ``""`` where it
    lists none or more than it counts, states a count that is none, or was cut or read in part.
    Counts alone read as if it held no more."""
    kind, data = _shown(entry)
    totals = _COUNTED_LISTS.get(kind, {})
    if not data or not totals or entry.truncated or cut_note(entry) or data.get("read_in_part"):
        return ""
    lists = {key: rows for key in totals if isinstance(rows := data.get(key), list) and rows}
    counts = {totals[key]: data.get(totals[key], len(rows)) for key, rows in lists.items()}
    if not lists or not all(isinstance(count, int) for count in counts.values()):
        return ""
    held, total = sum(map(len, lists.values())), sum(counts.values())
    if held > total:
        return ""
    if total == 1:
        return "; the entry lists the row"
    which = f"all {_n(total)}" if held == total else f"{_n(held)} of the {_n(total)}"
    return f"; the entry lists {which} rows"


def _with_rows_listed(
    text: str, entries: Iterable[LedgerEntry], max_chars: int, listed: int = 0
) -> str:
    """``text`` with :func:`_rows_listed` behind each line of counts, in the room the finished
    lines leave of ``max_chars`` (``listed`` characters of ``text`` stand beside it), so that
    it costs no other word."""
    left = max_chars - (len(text) - listed) if max_chars > 0 else None
    said = {str(entry.id): words for entry in entries if (words := _rows_listed(entry))}
    lines = text.split("\n") if said else []
    for at, line in enumerate(lines):
        found = _LINE_ID.match(line)
        words = said.get(found.group(1), "") if found is not None else ""
        if words and (left is None or len(words) <= left):
            lines[at] = f"{line}{words}"
            left = None if left is None else left - len(words)
    return "\n".join(lines) if said else text


# The places a rule's item shows, behind its name (:func:`_capa_item`).
_ITEM_PLACES = re.compile(
    r" @ (?:(?:[\d,]+ of [\d,]+ places: )?0x[0-9a-fA-F]+(?: 0x[0-9a-fA-F]+)*|[\d,]+ places)"
)


def _with_functions_named(
    text: str, entries: list[LedgerEntry], max_chars: int, listed: int
) -> str:
    """``text`` with, behind a rule's places, the functions they lie in and whose code it is.

    Read from the function index of the same entries, which is recorded after the rules
    (``rule_match_standing.whose_functions``); a file whose index names no function keeps
    its lines. The words take the room the laid-out lines leave of ``max_chars`` (``listed``
    characters of ``text`` stand beside it), a tenth kept for what follows the pack; the
    rules they have no room for are counted.
    """
    index = next((e for e in entries if _is_index(e) and e.ok), None)
    if index is None or not _names_functions(index.structured):
        return text
    from malspark.reporting.rule_match_standing import FunctionsRead

    left = max_chars - max_chars // 10 - (len(text) - listed) if max_chars > 0 else None
    lines = text.split("\n")
    read: FunctionsRead | None = None
    for entry in entries:
        kind, data = _shown(entry)
        head = f"[{entry.id}] "
        at = next((i for i, line in enumerate(lines) if line.startswith(head)), None)
        if kind != RULES_RENDERER or not data or at is None:
            continue
        read = read or FunctionsRead.of(entries)
        rows = [row for row in data.get("capabilities") or [] if isinstance(row, dict)]
        worded = _rules_with_functions(lines[at], rows, read, left, entry.id)
        left = None if left is None else left - (len(worded) - len(lines[at]))
        lines[at] = worded
    return "\n".join(lines)


def _rules_with_functions(
    line: str, rows: list[dict[str, Any]], read: FunctionsRead, left: int | None, entry: str
) -> str:
    """The rule line of ``entry`` with the functions of each rule's places, in ``left``
    characters."""
    from malspark.reporting.rule_match_standing import (
        OWNERLESS,
        WHOSE_FUNCTIONS,
        WHOSE_OWNERLESS,
        whose_functions,
    )

    whose = WHOSE_FUNCTIONS + (WHOSE_OWNERLESS if read.ownerless else "")
    # What the closing words take, with the count of the rules nothing is said of.
    room = None if left is None else left - len(whose) - 50
    ownerless = False
    out: list[str] = []
    at = said = unsaid = 0
    for row in rows:
        named, places = _line_safe(_rule_and_ids(row)), row.get("addresses") or []
        begins = line.find(f"{named} @ ", at) if named and places else -1
        shown = _ITEM_PLACES.match(line, begins + len(named)) if begins >= 0 else None
        words = whose_functions(places, read, entry) if shown is not None else ""
        if shown is None or not words:
            continue
        words = _line_safe(f" ({words})")
        if room is not None and len(words) > room:
            unsaid += 1
            continue
        room = None if room is None else room - len(words)
        ownerless = ownerless or OWNERLESS in words
        out += [line[at : shown.end()], words]
        at, said = shown.end(), said + 1
    if not said:
        return line
    more = f" (no room to say it of {_n(unsaid)} more)" if unsaid else ""
    whose = WHOSE_FUNCTIONS + (WHOSE_OWNERLESS if ownerless else "")
    return "".join([*out, line[at:], f"; {whose}{more}"])


def _names_functions(data: Any) -> bool:
    """Whether an index answer names functions, so that reading it whole can add a name."""
    return isinstance(data, dict) and bool(data.get("function_names") or data.get("named_by"))


def _own_lines(entries: list[LedgerEntry], max_chars: int) -> str:
    """The lines of the job's own entries but the function index's (:func:`render_pack`)."""
    if max_chars <= 0 or _WORDS_ROOM.get() is not None:
        return _own_block(entries, max_chars)
    with _laid_out(max_chars):
        laid = _own_block(entries, max_chars)
    return _with_words(laid, entries, max_chars)


# The room a line's words may take: the capture line's on each conversation's
# address and the code-links line's on a value's process and on the start
# path. ``None`` is every word (a pack with no bound, a head, a line rendered
# alone); ``0`` is none, the size a bounded pack is laid out at.
_WORDS_ROOM: ContextVar[int | None] = ContextVar("pack_words_room", default=None)
# The renderers whose lines gain such words.
_WORDED_RENDERERS = frozenset({"capture_summary", "behaviour_code"})
# The renderers whose lines gain more in the room every line's words leave, in
# the order they take it: what each conversation asked its peer for and what
# follows where no flow row holds it, then whose rows the network view holds.
_FURTHER_RENDERERS = ("capture_summary", "sandbox_network")
# Whether a line being written takes those too.
_FURTHER_WORDS: ContextVar[bool] = ContextVar("pack_further_words", default=True)


def _with_words(laid: str, entries: list[LedgerEntry], max_chars: int) -> str:
    """``laid`` with each line it shows whole given its words, in order, within ``max_chars``.

    A line is shown whole where it is its entry's line at the whole detail
    laid out without words; a line cut to a room, at a lower detail or left
    out stays as laid out. Each such line takes the words that fit what the
    block leaves (the capture line's conversation by conversation, the
    code-links line's all or none); a line whose words do not fit stays as
    laid out. Then, in what is left, the lines of :data:`_FURTHER_RENDERERS`
    take their further words, which so push out none of the first. Only the
    lines of these renderers are read again.
    """
    left = max_chars - len(laid)
    if left <= 0:
        return laid
    by_id: dict[str, tuple[str, LedgerEntry]] = {}
    for one in entries:
        renderer = _shown(one)[0]
        if renderer in _WORDED_RENDERERS or renderer in _FURTHER_RENDERERS:
            by_id.setdefault(str(one.id), (renderer, one))
    if not by_id:
        return laid
    lines = laid.split("\n")
    with _viewing(entries):
        # Each line shown whole, with its renderer, its entry and its size laid out.
        shown: list[tuple[int, str, LedgerEntry, int]] = []
        for at, line in enumerate(lines):
            found = _LINE_ID.match(line)
            held = by_id.get(found.group(1)) if found is not None else None
            if held is not None and line == _line_at(held[1], 0):
                shown.append((at, *held, len(line)))
        first = [(one, False) for one in shown if one[1] in _WORDED_RENDERERS]
        then = [(one, True) for kind in _FURTHER_RENDERERS for one in shown if one[1] == kind]
        for (at, _renderer, entry, bare), further in (*first, *then):
            if left <= 0:
                break
            # The room of the words the line took stays its own, so it takes them again.
            taken = len(lines[at]) - bare
            worded = _line_at(entry, taken + left, further=further)
            grown = len(worded) - len(lines[at])
            if 0 < grown <= left:
                lines[at] = worded
                left -= grown
    return "\n".join(lines)


def _line_at(entry: LedgerEntry, words_room: int, *, further: bool = True) -> str:
    """``entry``'s line at the whole detail, its words, ``further`` ones too, in ``words_room``."""
    detail, room = _DETAIL.set(WHOLE), _WORDS_ROOM.set(words_room)
    more = _FURTHER_WORDS.set(further)
    try:
        return _pack_line(entry)
    finally:
        _FURTHER_WORDS.reset(more)
        _WORDS_ROOM.reset(room)
        _DETAIL.reset(detail)


@contextmanager
def _laid_out(max_chars: int) -> Iterator[None]:
    """Render at the sizes a pack of ``max_chars`` is laid out at: no words, within a bound."""
    if max_chars <= 0 or _WORDS_ROOM.get() is not None:
        yield
        return
    token = _WORDS_ROOM.set(0)
    try:
        yield
    finally:
        _WORDS_ROOM.reset(token)


def _own_block(entries: list[LedgerEntry], max_chars: int) -> str:
    """The job's own lines within ``max_chars``, ending with the unread rows' count."""
    unread = unread_rows_sentence(entries)
    if not unread:
        return _render_entries(entries, max_chars)
    body = _render_entries(entries, _entries_room(entries, max_chars)) if entries else ""
    block = f"{body}\n{unread}" if body else unread
    if max_chars <= 0 or len(block) <= max_chars:
        return block
    # A room too small for the entries beside the sentence: the sentence
    # alone, or nothing where even it does not fit (the rows are logged).
    return unread if len(unread) <= max_chars else ""


def later_detonation_of(entry: Any) -> Mapping[str, Any] | None:
    """The answer of an entry of a further detonation, which states it; ``None`` for the job's own.

    Decided by the one rule the report reads too (``ledger_projection.later_detonation``):
    the platform's own read, naming a detonation in the citation checks' form.
    """
    from malspark.reporting.ledger_projection import later_detonation

    data = getattr(entry, "structured", None)
    return data if isinstance(data, Mapping) and later_detonation(entry) else None


def _by_detonation(entries: list[LedgerEntry]) -> tuple[list[LedgerEntry], list[LedgerEntry]]:
    """The job's own entries (keeping the unread rows' count), and every later detonation's."""
    later = [entry for entry in entries if later_detonation_of(entry) is not None]
    if not later:
        return entries, []
    first = [entry for entry in entries if later_detonation_of(entry) is None]
    unread = getattr(entries, "unread", ())
    return PackEntries(first, unread), later


# The id a rendered pack line begins with.
_LINE_ID = re.compile(r"\[([^\]\s]+)\] ")


# Said once per later detonation, on its first line: the launch text is shown
# escaped, and where its exact text is.
LAUNCH_SHOWN_ESCAPED = (
    "(the launch text is shown escaped; its exact text is the launched_with of any read of {name})"
)


# What each later detonation's first line says of its launch's values that the program's
# own code holds as texts too (``analysis.launch_in_code``), by its name.
_LAUNCH_VALUES_HELD: ContextVar[Mapping[str, str] | None] = ContextVar(
    "pack_launch_values_held", default=None
)


# What each detonation recorded, a count for each kind of record with its entry, by the entry of
# the detonation's sections, on whose line it stands (``analysis.detonation_record``).
_RECORDED: ContextVar[Mapping[str, str] | None] = ContextVar("pack_recorded", default=None)


def _launches_in_code(
    entries: Iterable[LedgerEntry], later: Iterable[LedgerEntry]
) -> dict[str, str]:
    """By later detonation, the words on its launch's values the function index holds too."""
    from malspark.analysis.detonation_reads import later_detonation_name
    from malspark.analysis.launch_in_code import in_code_words, values_in_code

    launches = {
        later_detonation_name(entry): str(entry.structured.get("launched_with") or "")
        for entry in later
        if isinstance(entry.structured, dict)
    }
    pack = list(entries)
    return {
        name: words
        for name, launch in launches.items()
        if (words := in_code_words(values_in_code(launch, pack)))
    }


def _mark_of(entry: Any, *, first: bool = False) -> str:
    """The mark a later detonation's line begins with after its id; ``""`` for the job's own.

    ``detonation 2, launched with `<arguments>`: ``, and on the detonation's
    first line (``first``) the sentence that the launch text is shown escaped
    (:data:`LAUNCH_SHOWN_ESCAPED`), which tasks ran the sample with the
    arguments and the names the platform gave (``launch_facts.launch_note``),
    where the read holds them, and which values of the launch the program's own
    code holds as texts too (:func:`_launches_in_code`). The detonation is the one rule's
    (``detonation_reads.later_detonation_name``); the arguments are written as
    every surface writes them (``detonation_marks.launch_text``: one line,
    inert, cut).
    """
    from malspark.analysis.detonation_reads import later_detonation_name
    from malspark.analysis.launch_facts import launch_note
    from malspark.reporting.detonation_marks import launch_text

    name = later_detonation_name(entry)
    if not name:
        return ""
    arguments = launch_text(entry.structured.get("launched_with"))
    hint = ""
    if first:
        hint = f" {LAUNCH_SHOWN_ESCAPED.format(name=name)}{launch_note(entry.structured)}"
        in_code = (_LAUNCH_VALUES_HELD.get() or {}).get(name)
        hint += f" ({in_code})" if in_code else ""
    return f"detonation {name[1:]}, launched with `{arguments}`{hint}: "


def _marked_line(line: str, entry: Any, *, first: bool = False) -> str:
    """A later detonation's entry's ``line``: its mark (:func:`_mark_of`) and its ids qualified.

    ``[ev_0006] detonation 2, launched with `<arguments>`: sandbox sections: …
    (d2/proc:9)``. The whole line goes through the pack's line guard
    (:func:`_line_safe`) as every line does.
    """
    from malspark.analysis.detonation_reads import later_detonation_name

    mark = _mark_of(entry, first=first)
    found = _LINE_ID.match(line)
    if not mark or found is None:
        return line
    rest = sandbox_sections.qualified_in(line[found.end() :], later_detonation_name(entry))
    return _line_safe(f"{found.group(0)}{mark}{rest}")


def _later_lines(entries: list[LedgerEntry], max_chars: int) -> str:
    """Every later detonation's lines, marked, the room ``max_chars`` shared evenly among them.

    Each later detonation (``d2``, ``d3``…, in the order its entries were
    recorded) is shown apart. Within a bound, the room is divided evenly
    among them; a detonation whose lines need less than its share leaves the
    rest to the others, and one whose lines leave part of its room unused
    passes that part on to the next. Each detonation's room holds its marks: they are
    reserved per line before its lines are fitted (:func:`_detonation_lines`).
    A detonation with entries its room does not show ends with a line of its
    own naming it, its launch and how many. Where its room cannot hold one of
    its marked lines beside that line, that line alone stands for it: every
    later detonation and its launch is always named, on one line where its
    room is too small for more, even where that line passes the room.
    ``max_chars`` at or below zero is no bound.
    """
    from malspark.analysis.detonation_reads import later_detonation_name

    groups: dict[str, list[LedgerEntry]] = {}
    for entry in entries:
        groups.setdefault(later_detonation_name(entry), []).append(entry)
    whole = {name: _detonation_lines(group, 0) for name, group in groups.items()}
    if max_chars <= 0 or len("\n".join(whole.values())) <= max_chars:
        return "\n".join(whole.values())
    # Water-filling: a detonation whose whole lines fit its share takes only
    # what they need; the room left is shared evenly among the others.
    room = max_chars - (len(groups) - 1)
    rooms: dict[str, int] = {}
    left = dict(groups)
    while left:
        share = max(1, room // len(left))
        fitting = [name for name in left if len(whole[name]) <= share]
        if not fitting:
            for name in left:
                rooms[name] = share
            break
        for name in fitting:
            rooms[name] = len(whole[name])
            room -= len(whole[name])
            del left[name]
    # A detonation whose lines leave part of its room unused (a line too
    # long for what is left) passes that part on to the next one cut.
    out: list[str] = []
    carried = 0
    for name, group in groups.items():
        if rooms[name] >= len(whole[name]):
            out.append(whole[name])
            continue
        given = rooms[name] + carried
        text = whole[name] if given >= len(whole[name]) else _detonation_lines(group, given)
        carried = max(0, given - len(text))
        out.append(text)
    return "\n".join(out)


def _detonation_lines(entries: list[LedgerEntry], room: int) -> str:
    """One later detonation's lines within ``room`` (``0``: whole), its marks counted per line.

    The pack's own fitting renders the entries in a room the marks are first
    taken off of (each line's mark, the first line's sentence, the trailer);
    the room it is given is then the largest whose marked lines, trailer
    included, still fit ``room``, so the marks never leave the room under-
    filled nor push it over. Where not even one marked line fits with the
    trailer, the trailer alone names the detonation, its launch and how many
    of its entries are not shown (:func:`_detonation_trailer`): one line, even
    where that line passes ``room``.
    """
    if room <= 0:
        return _fitted_detonation(entries, 0)
    marks = len(_mark_of(entries[0], first=True)) - len(_mark_of(entries[0]))
    marks += sum(len(_mark_of(entry)) for entry in entries)
    reserve = marks + len(_detonation_trailer(entries[0], len(entries))) + 1
    # The largest room for the fitting whose marked lines fit ``room``: no
    # larger than ``room`` less the marks, no smaller than one.
    low, top = 1, max(1, room - reserve + marks)
    best = _detonation_trailer(entries[0], len(entries))
    while low <= top:
        fit = (low + top) // 2
        text = _fitted_detonation(entries, fit)
        if len(text) <= room:
            best, low = text, fit + 1
        else:
            top = fit - 1
    return best


def _fitted_detonation(entries: list[LedgerEntry], fit: int) -> str:
    """One detonation's entries rendered in ``fit`` (``0``: whole), marked, with its trailer."""
    by_id = {str(entry.id): entry for entry in entries}
    shown: list[str] = []
    for line in _render_entries(entries, fit).split("\n"):
        found = _LINE_ID.match(line)
        entry = by_id.get(found.group(1)) if found is not None else None
        if entry is not None:
            shown.append(_marked_line(line, entry, first=not shown))
    unshown = len(entries) - len(shown)
    if unshown:
        shown.append(_detonation_trailer(entries[0], unshown, first=not shown))
    return "\n".join(shown)


def _detonation_trailer(entry: Any, count: int, *, first: bool = True) -> str:
    """The line naming a later detonation, its launch and how many of its entries are not shown.

    ``first`` where no line of the detonation is shown: the trailer then says
    once that the launch text is shown escaped.
    """
    mark = _mark_of(entry, first=first)
    noun = "pack entry" if count == 1 else "pack entries"
    return _line_safe(
        f"{mark}{count} more {noun} of this detonation not shown here; every entry's full "
        "output is reachable by tool call."
    )


def _entries_room(entries: Sequence[LedgerEntry], max_chars: int) -> int:
    """The room the entries are rendered in: ``max_chars`` less the unread rows' line.

    ``render_pack`` and ``pack_unsaid`` both read it, so the run summary's
    record of what the pack left out is of the pack as rendered.
    """
    unread = unread_rows_sentence(entries)
    if max_chars <= 0 or not unread:
        return max_chars
    return max(1, max_chars - len(unread) - 1)


def _render_entries(entries: list[LedgerEntry], max_chars: int) -> str:
    """The pack (:func:`_render_entries_alone`), then the signatures' indicators in what it leaves.

    The pack is rendered and fitted exactly as it would be without them; each
    signatures line then takes the room left over for the indicators its
    entry holds (``_indicators_suffix``), in the entries' order.
    """
    text = _render_entries_alone(entries, max_chars)
    shown = [
        (entry, data)
        for entry in entries
        if entry.ok
        for renderer, data in [_shown(entry)]
        if renderer == "sandbox_signatures" and isinstance(data, dict)
    ]
    if not shown:
        return text
    lines = text.split("\n")
    left = max_chars - len(text) if max_chars > 0 else None
    with _viewing(entries):
        for entry, data in shown:
            at = next(
                (i for i, line in enumerate(lines) if line.startswith(f"[{entry.id}] ")), None
            )
            if at is None or left == 0:
                continue
            try:
                suffix = _line_safe(_indicators_suffix(_guarded(data), left))
            except Exception as exc:  # noqa: BLE001 — a renderer must never cost the block
                logger.warning("pack indicators for %s could not be rendered (%s).", entry.id, exc)
                continue
            if left is not None and len(suffix) > left:
                continue
            lines[at] += suffix
            left = None if left is None else left - len(suffix)
    return "\n".join(lines)


def _render_entries_alone(entries: list[LedgerEntry], max_chars: int) -> str:
    """The pack as one line per entry, ``[ev_id] group: facts``, within ``max_chars``.

    Facts only: counts, names, the values the tools returned, each whole when
    the whole pack fits ``max_chars``. When it does not, the detail every line
    shows is derived from the room (:class:`PackDetail`): the most that fits,
    each line saying what it left out. Only when even the least detail does
    not fit is an entry left out, and the block then ends with a line saying
    how many and that their full output is a tool call away. ``max_chars`` at
    or below zero means no bound.

    The deobfuscation passes' lines (``PASS_TOOLS``) take only the room the
    other lines leave, whole or shortened, so no other line gives way to a
    pass. A pass with a fact no other line carries (``_novel_view``: a
    constant set no capa rule agrees with, an exact instruction or TEB read at
    a function no capa anti-analysis rule matched) is offered that room
    first. A line that cannot show one item is left
    out, and every pass entry left out is counted in the trailer, which comes
    after the pass lines. The trailer takes only room the other lines leave,
    or room from capa's addresses; with neither, the pack stays as the other
    lines are and the uncounted entries are the triage node's to record
    (``pack_unsaid``).

    The function index (renderer ``function_table``) is none of these entries:
    ``render_pack`` places it beside them (``_with_index``).

    Each line is shown by the renderer its step declared (``renderer_of``) and
    named by the label its step gave it (``_label_of``); a line that names
    another tool's answer (the rule matcher a constant set agrees with, the
    decoder that recovered a text too) names it by its declared display name,
    read from the entries rendered with it.
    """
    with _viewing(entries):
        if any(_is_extracted(entry) for entry in entries):
            return _render_beside_extracted(entries, max_chars)
        return _render_plain(entries, max_chars)


def _render_plain(entries: list[LedgerEntry], max_chars: int) -> str:
    """The entries' lines whole, else fitted to ``max_chars``, the passes in what is left."""
    whole = _render_lines(entries, WHOLE)
    if max_chars <= 0 or _joined_len(whole) <= max_chars:
        return "\n".join(whole)
    # No string of an answer longer than the whole room is kept whole, so a
    # field no renderer cuts cannot push the later lines out.
    token = _LEAF_ROOM.set(max_chars)
    try:
        passes = [entry for entry in entries if _is_pass(entry)]
        if not passes:
            return _render_fitted(entries, max_chars)
        return _render_with_passes(entries, max_chars)[0]
    finally:
        _LEAF_ROOM.reset(token)


def _extracted_lines(
    entries: list[LedgerEntry], max_chars: int
) -> tuple[list[LedgerEntry], list[str], int]:
    """The entries besides what the sandbox extracted, its lines, and the room left to the others.

    Within a bound the lines take at most a quarter of it, shorter where they
    must be, and say what they left out.
    """
    others = [entry for entry in entries if not _is_extracted(entry)]
    lines: list[str] = []
    room = max_chars
    for entry in (e for e in entries if _is_extracted(e)):
        line = _pack_line(entry)
        if max_chars > 0:
            share = min(room, max_chars // 4)
            if len(line) > share:
                line = _within_room(entry, share) or ""
            if not line or len(line) > share:
                # Counted in the trailer with the others that have no room.
                others.append(entry)
                continue
            room = max(1, room - len(line) - 1)
        lines.append(line)
    return others, lines, room


def _render_beside_extracted(entries: list[LedgerEntry], max_chars: int) -> str:
    """The pack with the lines of what the sandbox extracted, each at its entry's place.

    They are laid out first, in a room of their own (:func:`_extracted_lines`):
    the most telling part of a detonation, recorded last, is not what a full
    pack leaves out.
    """
    others, lines, room = _extracted_lines(entries, max_chars)
    if not lines:
        return _render_plain(others, max_chars)
    kept = _render_plain(others, room).split("\n") if others else []
    trailer = [kept.pop()] if kept and _LEFT_OUT_LINE.match(kept[-1]) else []
    place = {f"[{entry.id}]": at for at, entry in enumerate(entries)}

    def _place(line: str) -> int:
        return place.get(line.partition(" ")[0], len(place))

    for line in lines:
        after = (at for at, one in enumerate(kept) if _place(one) > _place(line))
        kept.insert(next(after, len(kept)), line)
    return "\n".join([*kept, *trailer])


@dataclass
class _View:
    """The entries rendered together, read once: the tools a line may name, by position.

    ``rules`` and ``decoders`` are the display names of the rule matchers and
    of the decoders of call-site strings, each once, in the order first
    recorded; ``before[id]`` is how many of each were recorded before that
    entry. A line names those before it in time linear in what it names.
    ``matchers`` are the entries of the rule matchers' answers, and
    ``matched[id]`` how many of them stand before that entry.
    """

    rules: list[str] = field(default_factory=list)
    decoders: list[str] = field(default_factory=list)
    before: dict[str, tuple[int, int]] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)
    matchers: list[str] = field(default_factory=list)
    matched: dict[str, int] = field(default_factory=dict)

    @classmethod
    def of(cls, entries: Sequence[LedgerEntry]) -> _View:
        view = cls()
        seen_rules: set[str] = set()
        seen_decoders: set[str] = set()
        for entry in entries:
            view.before.setdefault(entry.id, (len(view.rules), len(view.decoders)))
            view.matched.setdefault(entry.id, len(view.matchers))
            name = display_name(entry)
            if kind_of(entry) == RULE_KIND:
                view.labels[entry.id] = name
                if entry.ok:
                    view.matchers.append(entry.id)
                if name not in seen_rules:
                    seen_rules.add(name)
                    view.rules.append(name)
            if _is_site_source(facts_of(entry)) and name not in seen_decoders:
                seen_decoders.add(name)
                view.decoders.append(name)
        return view

    def counts(self) -> tuple[int, int]:
        current = _CURRENT.get()
        if current is None or current.id not in self.before:
            return len(self.rules), len(self.decoders)
        return self.before[current.id]


# The entries rendered together, and the one whose line is being written: a
# line that names another tool's answer reads its name from those before it.
_IN_VIEW: ContextVar[_View | None] = ContextVar("pack_in_view", default=None)
_CURRENT: ContextVar[LedgerEntry | None] = ContextVar("pack_current", default=None)
# The entry whose line is being fit to the room left (:func:`_within_room`), for
# a renderer that reads its answer's declared figures (:func:`_hash_standing`).
_FITTED: ContextVar[LedgerEntry | None] = ContextVar("pack_fitted", default=None)


@contextmanager
def _viewing(entries: Sequence[LedgerEntry]) -> Iterator[None]:
    """Render with ``entries`` in view, unless an outer rendering already holds its own."""
    if _IN_VIEW.get() is not None:
        yield
        return
    token = _IN_VIEW.set(_View.of(entries))
    try:
        yield
    finally:
        _IN_VIEW.reset(token)


def _rules_in_view() -> str:
    """The rule matchers recorded before the line being rendered, by display name.

    ``""`` when there were none; a line rendered alone names the pack's shipped
    rule matcher (``_shipped_kind_name``).
    """
    view = _IN_VIEW.get()
    if view is None:
        return _shipped_kind_name((RULE_KIND,))
    return _joined(view.rules[: view.counts()[0]])


def _rules_named() -> str:
    """Who a rule mark on the line names: the rule matchers in view, else the shipped one."""
    return _rules_in_view() or _shipped_kind_name((RULE_KIND,))


def _rules_agreeing() -> str:
    """:func:`_rules_named` for a mark, with the entry that holds the rules' matches.

    The entry is named only where one rule matcher's answer stands before the
    line: of several, the mark does not say which gave the rule.
    """
    view, current = _IN_VIEW.get(), _CURRENT.get()
    if view is None or current is None:
        return _rules_named()
    held = view.matchers[: view.matched.get(current.id, 0)]
    return f"{_rules_named()} in {held[0]}" if len(held) == 1 else _rules_named()


def _decoders_in_view() -> str:
    """The decoders of call-site strings recorded before the line, by name (``""``: none)."""
    view = _IN_VIEW.get()
    if view is None:
        return _shipped_kind_name(("emulated_strings",))
    return _joined(view.decoders[: view.counts()[1]])


def _current_names(kind: str) -> tuple[str, str]:
    """The line's own tool: its name and its display name; the shipped tool of ``kind`` alone."""
    current = _CURRENT.get()
    if current is not None:
        return str(current.tool), display_name(current)
    from malspark.core.declared_reading import in_process_tools

    for name, facts in in_process_tools(PACK).items():
        if facts.kind == kind:
            return name, facts.display_name or name
    return kind, kind


def _rule_labels() -> dict[str, str]:
    """Every rule matcher's entry in view, by id, with its display name."""
    view = _IN_VIEW.get()
    return dict(view.labels) if view is not None else {}


def rule_labels(rows: Any) -> dict[str, str]:
    """Every rule matcher's pack entry among the ledger's ``rows``, by id, with its display name."""
    return dict(_View.of(pack_entries(rows)).labels)


# Why a pass entry is in neither the pack nor its trailer, as the pack record says it.
NO_PACK_ROOM = "no pack room"

INDEX_TOOL = artefact_index.TOOL


def _without_index(entries: list[LedgerEntry]) -> list[LedgerEntry]:
    """``entries`` less the function index, keeping the unread rows' count."""
    if not any(_is_index(entry) for entry in entries):
        return entries
    return PackEntries([e for e in entries if not _is_index(e)], getattr(entries, "unread", ()))


def _with_index(
    text: str, entries: list[LedgerEntry], max_chars: int
) -> tuple[str, int, list[LedgerEntry]]:
    """``text``, the other entries' lines, with the function index's in a room of their own.

    Nothing of ``text`` gives way to them (``pipeline.index_lines``): they go
    after its lines and before its trailer and the unread rows' count. Returned
    with how many characters the lines listing functions take, and the index
    entries whose head has no room: those are left to the pack record
    (``pack_unsaid``) and not counted in the trailer, whose growth would be
    room the other lines did not leave; the run-state block names the entry and
    the tool that serves it.
    """
    lines = text.split("\n") if text else []
    closing: list[str] = []
    unread = unread_rows_sentence(entries)
    if lines and unread and lines[-1] == unread:
        closing.insert(0, lines.pop())
    if lines and _LEFT_OUT_LINE.match(lines[-1]):
        closing.insert(0, lines.pop())
    listed = 0
    unsaid: list[LedgerEntry] = []
    with _viewing(entries):
        for entry in (e for e in entries if _is_index(e)):
            used = _joined_len([*lines, *closing]) - listed
            left = max_chars - used - (1 if used else 0)
            block = _index_block(entry, left, max_chars, _code_starts(entries, entry))
            if block is None:
                unsaid.append(entry)
                continue
            lines.append(block)
            listed += len(block) + 1 if "\n" in block else 0
    return "\n".join([*lines, *closing]), listed, unsaid


def _code_starts(entries: Sequence[LedgerEntry], index: LedgerEntry) -> frozenset[int]:
    """Where the pack's answers say the code starts, as ``callees_question`` reads them."""
    from malspark.agents.callees_question import _stated_starts

    data = index.structured
    base = artefact_index._hex(data.get("image_base")) if isinstance(data, dict) else None
    return frozenset(_stated_starts(entries, (base,) if base else ()))


def _index_block(
    entry: LedgerEntry, left: int, max_chars: int, starts: frozenset[int]
) -> str | None:
    """The index entry's lines (``pipeline.index_lines``), or ``None`` where its head has no room.

    ``left`` is what the other lines leave of ``max_chars``. An entry with no
    readable rows is one line.
    """
    lead = f"[{entry.id}] {_label_of(entry)}: "
    data = entry.structured
    if entry.ok and isinstance(data, dict) and isinstance(data.get("rows"), list):
        lines = index_lines(entry, lead, _rule_labels(), left, max_chars, starts)
        return "\n".join(lines) if lines is not None else None
    if entry.ok and isinstance(data, dict):
        # What was not read counts no routine.
        said = "no: it holds no readable rows"
        if data.get(artefact_index.NOT_READ):
            said = artefact_index.head_text(data, 0)
        line = f"{lead}{said}"
    else:
        line = _pack_line(entry)
    return line if max_chars <= 0 or len(line) <= left + max_chars // 4 else None


def pack_unsaid(entries: list[LedgerEntry], max_chars: int) -> list[LedgerEntry]:
    """The pass entries a pack of ``max_chars`` neither shows nor counts in its trailer.

    They are the ones for which the trailer found no room of its own and capa's
    addresses had none to give: the pack then stays as the earlier lines are,
    and the triage node records them in its pack record (``NO_PACK_ROOM``).
    Read in the room ``render_pack`` gives the entries (``_entries_room``).
    """
    if any(_is_index(entry) for entry in entries):
        # The index stands beside the job's own lines, never beside a later detonation's.
        first, later = _by_detonation(entries)
        unsaid = _own_and_index(first, max_chars, counts_said=bool(later))[2]
        return [*pack_unsaid(_without_index(entries), max_chars), *unsaid]
    max_chars = _entries_room(entries, max_chars)
    # Read at the sizes the pack is laid out at (``render_pack``).
    with _viewing(entries), _laid_out(max_chars):
        if any(_is_extracted(entry) for entry in entries):
            entries, _lines, max_chars = _extracted_lines(entries, max_chars)
        if max_chars <= 0 or not any(_is_pass(entry) for entry in entries):
            return []
        if _joined_len(_render_lines(entries, WHOLE)) <= max_chars:
            return []
        return _render_with_passes(entries, max_chars)[1]


def _render_with_passes(
    entries: list[LedgerEntry], max_chars: int
) -> tuple[str, list[LedgerEntry]]:
    """The pack with its pass lines, and the pass entries it could neither show nor count."""
    earlier = [entry for entry in entries if not _is_pass(entry)]
    # Every pass line takes only the room the earlier lines leave, so no line
    # dev prints gives way to a pass. A pass with a fact no other line carries
    # is offered that room first.
    passes = [entry for entry in entries if _is_pass(entry)]
    leftover = [e for e in passes if _novel_view(e) is not None] + [
        e for e in passes if _novel_view(e) is None
    ]
    fitted = earlier
    kept, left_out = _fitted_parts(fitted, max_chars)
    trailer = [_left_out(left_out)] if left_out else []
    room = max_chars - _joined_len(kept + trailer) - 1
    placed, dropped = _place_lines(leftover, room)
    if not dropped:
        return "\n".join(kept + placed + trailer), []
    # A pass line with no room is counted in the trailer. The trailer may take
    # only room the fitted lines already leave, or room from capa's
    # addresses, which are the part of the pack that takes what is left;
    # never a fact line. With neither, the pack stays as it is and the entries
    # are recorded in the pack record instead.
    bound = len(_left_out(left_out + len(leftover))) + 1
    room = max_chars - _joined_len(kept) - bound - (1 if kept else 0)
    if room >= -1:
        placed, dropped = _place_lines(leftover, room)
        return "\n".join(kept + placed + [_left_out(left_out + len(dropped))]), []
    shrunk = _without_rule_addresses_for(fitted, kept, max_chars, -room)
    if shrunk is not None:
        return "\n".join(shrunk + [_left_out(left_out + len(leftover))]), []
    placed, dropped = _place_lines(leftover, max_chars - _joined_len(kept + trailer) - 1)
    return "\n".join(kept + placed + trailer), dropped


def _without_rule_addresses_for(
    entries: list[LedgerEntry], kept: list[str], max_chars: int, need: int
) -> list[str] | None:
    """``kept`` with the rule line showing fewer addresses, ``need`` characters shorter."""
    capa = next((entry for entry in entries if _shown(entry)[0] == RULES_RENDERER), None)
    if capa is None:
        return None
    index = next((i for i, line in enumerate(kept) if line.startswith(f"[{capa.id}] ")), None)
    if index is None:
        return None
    addresses_token = _RULE_ADDRESSES.set(0)
    try:
        detail = _detail_for(entries, max_chars)
    finally:
        _RULE_ADDRESSES.reset(addresses_token)
    token = _DETAIL.set(detail)
    try:
        target = len(kept[index]) - need
        data = _shown(capa)[1] or {}
        rows = [r for r in data.get("capabilities") or [] if isinstance(r, dict)]
        most = max((len(r.get("addresses") or []) for r in rows), default=0)
        low, high = 0, min(most, RULE_PLACES)
        best: str | None = None
        while low <= high:
            middle = (low + high) // 2
            line = _rule_line(capa, middle)
            if len(line) <= target:
                best, low = line, middle + 1
            else:
                high = middle - 1
    finally:
        _DETAIL.reset(token)
    if best is None:
        return None
    return [*kept[:index], best, *kept[index + 1 :]]


_LEFT_OUT_LINE = re.compile(r"\A(\d+) more pack entr(?:y|ies) not shown here; ")


def _fitted_parts(entries: list[LedgerEntry], max_chars: int) -> tuple[list[str], int]:
    """``entries`` fitted as ``_render_fitted`` fits them: the lines, and how many were left out."""
    if not entries:
        return [], 0
    lines = _render_fitted(entries, max_chars).split("\n")
    said = _LEFT_OUT_LINE.match(lines[-1]) if lines else None
    if said:
        return lines[:-1], int(said.group(1))
    return lines, 0


def _place_lines(entries: list[LedgerEntry], room: int) -> tuple[list[str], list[LedgerEntry]]:
    """Each entry's line in what is left of ``room``, whole or shortened; the ones with none."""
    placed: list[str] = []
    dropped: list[LedgerEntry] = []
    for entry in entries:
        line: str | None = _pack_line(entry)
        if line is not None and len(line) > room:
            line = _within_room(entry, room)
        if line is None or len(line) > room:
            dropped.append(entry)
            continue
        placed.append(line)
        room -= len(line) + 1
    return placed, dropped


def _novel_view(entry: LedgerEntry) -> LedgerEntry | None:
    """A pass entry narrowed to the facts no other line of the pack carries, or ``None``.

    A constant set no capa rule agrees with, and an exact instruction or TEB
    read at a function no capa anti-analysis rule matched, are new: the view
    keeps those and counts the rest. An entry with a view is offered the
    pack's leftover room before the other pass entries; it never takes room
    from a line that is not a pass.
    """
    renderer, data = _shown(entry)
    if not entry.ok or data is None:
        return None
    if renderer == "crypto_constants":
        rows = [r for r in data.get("found") or [] if isinstance(r, dict)]
        new = [r for r in rows if not _rule_marks(r)]
        if not new:
            return None
        view = {**data, "found": new, "agreeing": len(rows) - len(new)}
    elif renderer == "anti_analysis_scan":
        rows = [r for r in data.get("stated") or [] if isinstance(r, dict)]
        new = [r for r in rows if not _rule_marks(r)]
        if not new:
            # A disagreement with a rule is on no other line either.
            return entry if _no_peb_read(data) else None
        view = {**data, "stated": new, "also_stated": len(rows) - len(new)}
    elif renderer == directed_text.RENDERER:
        # No other line carries these phrases: every group is new.
        return entry if data.get("groups") else None
    else:
        return None
    return entry.model_copy(update={"structured": view})


def _render_fitted(entries: list[LedgerEntry], max_chars: int) -> str:
    """``entries`` fitted to ``max_chars``: the shared detail level, then capa's addresses."""
    # The shared level is fitted with no rule addresses at all: a capa result
    # with hundreds of matches would otherwise lower what every other line may
    # show. The addresses then take what room the fitted lines leave.
    addresses_token = _RULE_ADDRESSES.set(0)
    try:
        detail = _detail_for(entries, max_chars)
    finally:
        _RULE_ADDRESSES.reset(addresses_token)
    token = _DETAIL.set(detail)
    try:
        return _fit_lines(entries, _with_rule_addresses(entries, max_chars), max_chars)
    finally:
        _DETAIL.reset(token)


def _rule_line(entry: LedgerEntry, addresses: int) -> str:
    token = _RULE_ADDRESSES.set(addresses)
    try:
        return _pack_line(entry)
    finally:
        _RULE_ADDRESSES.reset(token)


def _with_rule_addresses(entries: list[LedgerEntry], max_chars: int) -> list[str]:
    """The pack's lines at the fitted level, the capa line given the room that is left.

    Each rule shows as many of its addresses as fit (the same count for every
    rule), found by halving; with no room left it shows none and says how many
    places it matched.
    """
    lines = [_rule_line(entry, 0) for entry in entries]
    room = max_chars - _joined_len(lines)
    for index, entry in enumerate(entries):
        if room <= 0:
            continue
        shown, shaped = _shown(entry)
        if shown != RULES_RENDERER:
            continue
        data = shaped or {}
        rows = [r for r in data.get("capabilities") or [] if isinstance(r, dict)]
        most = max((len(r.get("addresses") or []) for r in rows), default=0)
        low, high, best = 1, min(most, RULE_PLACES), lines[index]
        while low <= high:
            middle = (low + high) // 2
            candidate = _rule_line(entry, middle)
            if len(candidate) - len(lines[index]) <= room:
                best, low = candidate, middle + 1
            else:
                high = middle - 1
        room -= len(best) - len(lines[index])
        lines[index] = best
    return lines


def _render_lines(entries: list[LedgerEntry], detail: PackDetail) -> list[str]:
    token = _DETAIL.set(detail)
    try:
        return [_pack_line(entry) for entry in entries]
    finally:
        _DETAIL.reset(token)


def _joined_len(lines: list[str]) -> int:
    return sum(len(line) for line in lines) + max(0, len(lines) - 1)


def _detail_for(entries: list[LedgerEntry], max_chars: int) -> PackDetail:
    """The most detail at which every line of the pack fits ``max_chars``, or the least.

    A binary search over the level, from one item and one level of text to as
    many as the largest list or text in the pack holds.
    """
    low, high = 1, max(1, _largest_detail_needed(entries))
    best = PackDetail.at(1)
    while low <= high:
        middle = (low + high) // 2
        detail = PackDetail.at(middle)
        if _joined_len(_render_lines(entries, detail)) <= max_chars:
            best, low = detail, middle + 1
        else:
            high = middle - 1
    return best


def _largest_detail_needed(entries: list[LedgerEntry]) -> int:
    """A level past which no line of the pack shows anything more."""
    largest = 1
    for entry in entries:
        text = read_text(entry) or str(entry.error or "")
        largest = max(largest, len(text) // CHARS_PER_LEVEL + 1)
        data = entry.structured if isinstance(entry.structured, dict) else {}
        largest = max(largest, _longest_list(data))
    return largest


def _longest_list(value: Any, depth: int = 4) -> int:
    if depth <= 0:
        return 0
    if isinstance(value, list):
        inner = max((_longest_list(v, depth - 1) for v in value[:50]), default=0)
        return max(len(value), inner)
    if isinstance(value, dict):
        return max((_longest_list(v, depth - 1) for v in value.values()), default=len(value))
    return 0


def _fit_lines(entries: list[LedgerEntry], lines: list[str], max_chars: int) -> str:
    kept: list[str] = []
    used = 0
    for index, line in enumerate(lines):
        left_out = len(lines) - index
        tail = len(_left_out(left_out)) + 1 if left_out > 1 else 0
        if used + len(line) + 1 + tail > max_chars and kept:
            # A line that can say less says less before it is left out: the
            # decoded strings are one line of many strings, and the first of
            # them are worth more than a count of entries not shown.
            shorter = _within_room(entries[index], max_chars - used - 1 - tail)
            if shorter is None:
                kept.append(_left_out(left_out))
                return "\n".join(kept)
            line = shorter
        kept.append(line)
        used += len(line) + 1
    return "\n".join(kept)


def _within_room(entry: LedgerEntry, room: int) -> str | None:
    """``entry``'s line in ``room`` characters, when it can say less and still say something."""
    shown, data = _shown(entry)
    shorter = _SHORTER_RENDERERS.get(shown)
    if shorter is None or not entry.ok or data is None:
        return None
    head = f"[{entry.id}] {_label_of(entry)}: "
    token = _FITTED.set(entry)
    try:
        body = shorter(_guarded(data), room - len(head))
    except Exception:  # noqa: BLE001 — a renderer must never cost the block
        return None
    finally:
        _FITTED.reset(token)
    line = _line_safe(head + body)
    return line if body and len(line) <= room else None


class _Unstated(Enum):
    """No reader stated: a pack rendered outside a run (a test, a replay of one line)."""

    READER = "unstated"


UNSTATED = _Unstated.READER


def pack_block(
    entries: list[LedgerEntry],
    max_chars: int,
    later_chars: int | None = None,
    *,
    normalised_by: Sequence[str] | None | _Unstated = UNSTATED,
    searches: Sequence[LedgerEntry] = (),
) -> str:
    """The heading and the rendered pack, or ``""`` when there is no pack.

    ``later_chars`` is the room of a further detonation's lines where it is
    not ``max_chars`` (:func:`render_pack`). ``normalised_by`` is the run's
    reader of its sandbox report: with it, the capture line says what the
    pack's network view says of each conversation's address
    (:func:`_addresses_read`); a pack rendered with no reader stated says
    nothing of them. ``searches`` are the searches of the sandbox's processes
    the processes line names (:func:`process_searches`).
    """
    return pack_block_and_index_chars(
        entries, max_chars, later_chars, normalised_by=normalised_by, searches=searches
    )[0]


def pack_block_and_index_chars(
    entries: list[LedgerEntry],
    max_chars: int,
    later_chars: int | None = None,
    *,
    normalised_by: Sequence[str] | None | _Unstated = UNSTATED,
    searches: Sequence[LedgerEntry] = (),
) -> tuple[str, int]:
    """:func:`pack_block`, and how many of its characters list the function index's functions.

    Those are beside ``max_chars``: what shares that room with the pack is
    sized by the block's length less them.
    """
    if not entries and not unread_rows_sentence(entries):
        return "", 0
    token = _PROCESS_SEARCHES.set(searches)
    try:
        with _addresses_read(entries, normalised_by):
            text, listed = _pack_and_index_chars(entries, max_chars, later_chars)
            return f"{PACK_HEADING}\n{text}", listed
    finally:
        _PROCESS_SEARCHES.reset(token)


# What the pack's network view says of each address, while a pack rendered
# with the run's reader is written (:func:`_addresses_read`); ``None`` outside.
_ADDRESS_FACTS: ContextVar[Callable[[Any], tuple[str, str]] | None] = ContextVar(
    "pack_address_facts", default=None
)


def _capture_task(entries: Sequence[LedgerEntry]) -> str:
    """The task the pack's capture is of, where its provider said; ``""`` else."""
    for entry in entries:
        renderer, data = _shown(entry)
        if renderer == "capture_summary" and isinstance(data, dict):
            held = capture_of(data.get(CAPTURE_OF_KEY))
            if held is not None:
                return str(held["task"])
    return ""


@contextmanager
def _addresses_read(
    entries: Sequence[LedgerEntry], normalised_by: Sequence[str] | None | _Unstated
) -> Iterator[None]:
    """Render with what the pack's own network view says of each address, read with the reader.

    The words are computed where the pack line is written, from the pack's
    entries only (``ledger_projection.address_flow_facts``) with the run's
    reader ``normalised_by``, and handed to the capture's renderer
    (:func:`_pcap`); no entry holds them. Where the capture's provider said
    whose it is, an address only another task's flows reached is said to be
    that. With no reader stated, or where the entries hold no whole network
    view, there are none.
    """
    from malspark.reporting.ledger_projection import address_flow_facts

    facts: Callable[[Any], tuple[str, str]] | None = None
    if not isinstance(normalised_by, _Unstated):
        try:
            facts = address_flow_facts(
                list(entries), normalised_by=normalised_by, task=_capture_task(entries)
            )
        except Exception as exc:  # noqa: BLE001 — the words must never cost the block
            logger.warning("pack: the network view's rows could not be read (%s).", exc)
    token = _ADDRESS_FACTS.set(facts)
    try:
        yield
    finally:
        _ADDRESS_FACTS.reset(token)


def _pack_line(entry: LedgerEntry) -> str:
    """One entry as one line. Never raises: an unreadable answer is named as such.

    Whatever a renderer let through, no character of the line can break it:
    an unprintable one is written out (``controls_written_out``). Each
    sample-sourced field is already written by :func:`_sample_text`, so this
    is the last guard, not the rule.
    """
    token = _CURRENT.set(entry)
    try:
        return _line_safe(_line_of(entry))
    finally:
        _CURRENT.reset(token)


def _line_of(entry: LedgerEntry) -> str:
    # A reputation lookup, from whichever server answered, reads as the pack's
    # reputation step: answered, failed or not made.
    lookup = is_lookup_entry(entry)
    label = REPUTATION_STEP if lookup else _label_of(entry)
    if not entry.ok and _is_pass(entry):
        # A deobfuscation pass that did not run, or ran and broke, is one
        # ``no:`` line with the reason, as a pass that found nothing is.
        said = str(entry.error or entry.output or "")
        if _was_not_made(entry):
            return f"[{entry.id}] {label}: no: {_sample(_one_line(said[len(NOT_RUN_PREFIX) :]))}"
        # The failure is the scanner's own words; the class they travelled in is not.
        said = PASS_FAILED_PREFIX.sub("", said, count=1)
        return f"[{entry.id}] {label}: no: the pass failed: {_sample(_one_line(said))}"
    if not entry.ok:
        # A call the pipeline did not make — a lookup with no server to ask,
        # a step after the budget — is not a failure and is not called one;
        # a call that was made and broke is. A lookup nobody made is no sign
        # for or against the sample, and its line says so.
        not_made = _was_not_made(entry)
        verb = "not done" if not_made else "failed"
        said = f"{verb} ({_sample(_one_line(entry.error or entry.output))})"
        unasked = not_made and (lookup or reads_as(entry, "triage_pack._REPUTATION_TOOLS"))
        return f"[{entry.id}] {label}: {said}{LOOKUP_NOT_MADE_NOTE if unasked else ''}"
    shown, data = _shown(entry)
    render = _RENDERERS.get(shown)
    answer = reputation_of(entry) if lookup else None
    # Before the answer: a line too long for its room is cut at its end.
    partial = cut_note(entry)
    if answer is not None:
        return f"[{entry.id}] {REPUTATION_STEP}: {partial}{_reputation_facts(entry, answer)}"
    if getattr(entry, "truncated", False) and not entry.output:
        # apply_budget dropped the result; "recorded" would read as one.
        return f"[{entry.id}] {label}: output dropped (evidence byte budget); call the tool for it"
    if render is None or data is None:
        # An answer no renderer reads is the tool's own text, which can be the
        # sample's: on one line, cut, its ids written out, as any sample text.
        declared = _declared_rows(entry)
        said = _sample(" ".join(read_text(entry).split()))
        return f"[{entry.id}] {label}: {partial}{declared or said or 'recorded'}"
    try:
        return f"[{entry.id}] {label}: {partial}{render(_guarded(data))}"
    except Exception as exc:  # noqa: BLE001 — a renderer must never cost the block
        logger.warning("pack line for %s could not be rendered (%s).", entry.tool, exc)
        # Not "recorded": that reads as an answer with nothing to say.
        return (
            f"[{entry.id}] {label}: not rendered ({type(exc).__name__} in the pack's "
            "renderer); call the tool for its answer"
        )


# How an entry the pipeline wrote about a call it did not make begins.
NOT_RUN_PREFIX = "not run:"
# How the entry of a call no request went out for ends that the run was to have:
# its server could not be attached, or does not offer the tool. No call was
# made, and the run lost its answer (:func:`lost_unmade`).
NO_TOOL_TO_CALL = NOT_RUN_PREFIX + " the server gave no tool to call ({why})"
# How the entry of a step the pack's budget stopped begins.
STOPPED_BY_BUDGET = NOT_RUN_PREFIX + " the pack's budget of "
# How the entry of a step begins whose file did not reach the server that was to read it.
FILE_NOT_HANDED = NOT_RUN_PREFIX + " a file it reads did not reach its server ({why})"
# How the entry of a step ends whose server was withheld because the team's exclusions
# could not be read: whether the team leaves it out is not known.
EXCLUSIONS_UNREAD = " withheld because the team's exclusions could not be read"
# How the line of a reputation lookup that was not made ends.
LOOKUP_NOT_MADE_NOTE = "; this says nothing about the sample"


def _was_not_made(entry: LedgerEntry) -> bool:
    """Whether a failed entry records a call that was never made.

    The message says so, whatever the tool: a reputation lookup that was
    skipped writes the prefix, one that was made and broke does not.
    """
    return was_not_made(entry)


def was_not_made(entry: Any) -> bool:
    """Whether an entry, or its stored mapping, records a call that was never made.

    The one rule for it (:func:`_was_not_made`), read by the run's tool effects.
    """
    if isinstance(entry, Mapping):
        text = entry.get("error") or entry.get("output")
    else:
        text = getattr(entry, "error", None) or getattr(entry, "output", None)
    return str(text or "").startswith(NOT_RUN_PREFIX)


def _said_of_failure(entry: Any) -> str:
    if isinstance(entry, Mapping):
        return str(entry.get("error") or entry.get("output") or "")
    return str(getattr(entry, "error", None) or getattr(entry, "output", None) or "")


def lost_unmade(entry: Any) -> bool:
    """Whether an entry is a call never made because its server gave no tool to call.

    Unlike a step with nothing to ask, the run was to have its answer
    (:data:`NO_TOOL_TO_CALL`).
    """
    return _said_of_failure(entry).startswith(NO_TOOL_TO_CALL.split("{", 1)[0])


def stopped_by_budget(entry: Any) -> bool:
    """Whether an entry is a step the pack's time budget left no room for."""
    return _said_of_failure(entry).startswith(STOPPED_BY_BUDGET)


def answer_lost(entry: Any) -> bool:
    """Whether the entry of a step never run says that the run was to have its answer.

    Its server gave no tool to call (:func:`lost_unmade`), the budget stopped it, a file
    it reads could not be taken in or handed to its server, or the team's exclusions could
    not be read. A step with nothing to ask, or one the configuration leaves out, lost none.
    """
    said = _said_of_failure(entry)
    return (
        lost_unmade(entry)
        or stopped_by_budget(entry)
        or said.startswith(FILE_NOT_HANDED.split("{", 1)[0])
        or NOT_TAKEN_IN in said
        or said.endswith(EXCLUSIONS_UNREAD)
    )


def _unattached_reason(server: str) -> str:
    from malspark.providers.servers import UNAVAILABLE_REASON

    return UNAVAILABLE_REASON.format(name=server)


def _unattached_server(reason: str) -> str:
    """The server a degradation reason says could not be attached, or ``""``."""
    head, tail = _unattached_reason("\0").split("\0")
    if not (reason.startswith(head) and reason.endswith(tail)):
        return ""
    return reason[len(head) : len(reason) - len(tail)]


def _was_unattached(entry: Any) -> bool:
    """Whether an entry says its own server could not be attached.

    An entry stored before such a call was filed as not made holds the reason
    alone.
    """
    reason = _unattached_reason(str(getattr(entry, "server", None) or ""))
    said = _said_of_failure(entry)
    return said == reason or (lost_unmade(entry) and reason in said)


def _short(text: str | None, limit: int | None = None) -> str:
    """``text`` on one line, whole, or cut to ``limit`` (the pack's detail by default)."""
    flat = " ".join(str(text or "").split())
    if limit is None:
        limit = _detail().text_head
    return flat if limit is None or len(flat) <= limit else flat[: max(1, limit - 1)] + "…"


def _names(values: Any, head: int | None = None, what: str = "listed") -> str:
    """The names, all of them, or how many of how many are listed and the first ``head``.

    The count stands before the names (:func:`_part_of`), ``what`` its noun;
    ``head`` is the pack's detail unless given.
    """
    items = [str(v) for v in (values or []) if str(v).strip()]
    if not items:
        return ""
    if head is None:
        head = _detail().list_head
    if head is None or len(items) <= head:
        return ", ".join(items)
    if head <= 0:
        return f"0 of {_n(len(items))} {what}"
    return _part_of(head, len(items), what) + ", ".join(items[:head])


def _part_of(shown: int, total: int, what: str = "places") -> str:
    """``2 of 7 places: ``, before a list that is not whole; ``""`` before a whole one.

    A count of what is left out stands at the head of its own list: behind
    the last item it reads as the next list's.
    """
    return f"{_n(shown)} of {_n(total)} {what}: " if shown < total else ""


def _cut(raw: str, width: int | None, *, path: bool = False) -> str:
    """``raw`` whole, or cut to ``width`` characters with ``…`` where text was left out.

    ``None`` is no cut. A path or a name (``path``) is cut from the middle, so
    what identifies it survives: the last component whole where it fits beside
    the start (``C:\\Win…\\rundll32.exe``), else both ends of it. Any other
    text keeps its start.
    """
    if width is None or len(raw) <= width:
        return raw
    keep = max(1, width - 1)
    if not path:
        return raw[:keep] + "…"
    cut_at = max(raw.rfind("\\"), raw.rfind("/"))
    last = raw[cut_at:] if cut_at > 0 else ""
    if last and len(last) < keep:
        return raw[: keep - len(last)] + "…" + last
    head = (keep + 1) // 2
    return raw[:head] + "…" + (raw[len(raw) - (keep - head) :] if keep > head else "")


def _sample_text(text: Any, width: int | None, *, quoted: bool = False, path: bool = False) -> str:
    """Text the sample controls, as a pack line holds it. Every such field goes through here.

    The text is cut first, to ``width`` characters (:func:`_cut`; ``None``:
    whole), so one long name cannot push later lines out of the pack. Its
    control characters are then written as :func:`pack_escaped` writes them,
    and after them every ledger id in it (``ids_written_out``), so an id
    standing right after an escape is caught. The text can neither start a
    line nor read as a citation: a zip member named
    ``x\\n[ev_0003] reputation: …`` shows as ``x\\n[ev\\x5f0003] reputation: …``.
    Quoted (:func:`_quoted`), the quote is written out too, so the value
    cannot close its own quotes. Bare, a quote means nothing and is left as
    it is.
    """
    raw = _cut(str(text), width, path=path)
    if quoted:
        return pack_escaped(raw, ids=True)
    return sample_written_out(raw)


def _sample(text: Any, *, path: bool = False) -> str:
    """One sample-sourced value at the pack's detail (``PackDetail.text_head``)."""
    return _sample_text(text, _detail().text_head, path=path)


def _sample_names(values: Any, *, path: bool = False) -> str:
    """Sample-sourced names, each written by :func:`_sample`, listed as :func:`_names` lists."""
    return _names([_sample(value, path=path) for value in values or []])


# The pack's room while it is cut to it (``render_pack``): no string of an
# answer longer than the whole room can be shown, and such a string is cut as a
# text is. ``None``: no bound, the whole pack fits.
_LEAF_ROOM: ContextVar[int | None] = ContextVar("pack_leaf_room", default=None)
# A ledger id in a text, with its digits, where ``ENTRY_ID_JOIN_RE`` finds one.
_ID_IN_TEXT = re.compile(ENTRY_ID_JOIN_RE.pattern + r"(\d+)", re.IGNORECASE)


def _guarded_text(text: str, room: int | None, known: Mapping[str, Any]) -> str:
    """One string of an answer as any line may print it.

    A string longer than the whole ``room`` is cut to one character more than
    the pack's detail keeps of a text, so the renderer's own cut still sees it
    is long and says so. An id inside a longer text that no entry in view
    carries (``known``) is written out: it cites nothing the pack holds. An id
    of an entry in view (an absence's ``no: [id]``), and a field that is an id
    and nothing else (a behaviour link's holding), are the platform's own
    references and are kept. Control characters are left to the renderer, which may flatten
    them, and to the line's own guard (:func:`_line_safe`).
    """
    if room is not None and len(text) > room:
        head = _detail().text_head
        text = _cut(text, room if head is None else min(room, head + 1))
    if ENTRY_ID_RE.fullmatch(text):
        # A field that is an id and nothing else is a reference the answer
        # makes (a holding's entry), never a forged fact around one.
        return text

    def written(match: re.Match[str]) -> str:
        found = match.group()
        if found.lower() in known:
            return found
        return found[:2] + ENTRY_ID_JOIN_ESCAPE + match.group(1)

    return _ID_IN_TEXT.sub(written, text)


def _line_safe(line: str) -> str:
    """A finished line that no character of it can break, and no escape in it can cite from.

    An unprintable character is written out (``controls_written_out``), and
    then any ledger id standing right after one of those escapes
    (``ENTRY_ID_AFTER_ESCAPE_RE``): the platform writes no control character,
    so such an id is never its own. A line with no unprintable character is
    returned as it is.
    """
    if line.isprintable():
        return line
    return ENTRY_ID_AFTER_ESCAPE_RE.sub(
        lambda m: m.group()[:-1] + ENTRY_ID_JOIN_ESCAPE, controls_written_out(line)
    )


def _guarded(data: dict[str, Any]) -> dict[str, Any]:
    """``data`` with every string in it, keys and values, as :func:`_guarded_text` writes it.

    The guard under every renderer, whatever field it prints: a field the
    sample controls is also written by :func:`_sample_text`, which writes out
    every id and cuts to the pack's detail. Linear in the answer.
    """
    room = _LEAF_ROOM.get()
    view = _IN_VIEW.get()
    known: Mapping[str, Any] = view.before if view is not None else {}

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            return _guarded_text(value, room, known)
        if isinstance(value, dict):
            return {
                (_guarded_text(k, None, known) if isinstance(k, str) else k): walk(v)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [walk(item) for item in value]
        return value

    return cast("dict[str, Any]", walk(data))


def _escaped_sample(escaped: str) -> str:
    """Sample text an answer already holds escaped, cut as :func:`_sample_text` cuts it.

    It is not escaped again, only its ledger ids are written out. A cut that
    would leave a lone backslash at the end drops it, so the text never ends
    in half an escape.
    """
    width = _detail().string_chars
    if width is not None and len(escaped) > width:
        cut = escaped[: max(1, width - 1)]
        trailing = len(cut) - len(cut.rstrip("\\"))
        if trailing % 2:
            cut = cut[:-1]
        escaped = cut + "…"
    return ids_written_out(escaped)


def _n(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError, OverflowError):
        return str(value)


def _identity(data: dict[str, Any]) -> str:
    parts = [
        " ".join(
            p for p in (str(data.get("file_type") or ""), str(data.get("platform") or "")) if p
        )
        or "unknown format"
    ]
    if data.get("size") is not None:
        parts.append(f"{_n(data['size'])} bytes")
    if data.get("mime"):
        parts.append(f"mime {data['mime']}")
    if data.get("category"):
        parts.append(f"category {data['category']}")
    return ", ".join(parts)


def _hashes(data: dict[str, Any]) -> str:
    """Every digest whole.

    A digest is a value a reader copies, never a phrase to summarise: the pack
    once printed each as its first 16 characters and an ellipsis, and the
    judge copied ``71d29d71641017e5`` out as an MD5 indicator, which the
    export then refused as no MD5 at all.
    """
    parts = []
    for key in ("sha256", "md5", "sha1", "imphash", "ssdeep", "tlsh", "telfhash"):
        value = data.get(key)
        if value:
            parts.append(f"{key} {value}")
    return ", ".join(parts) or "none computed"


# The blocks ``signing_info`` answers under, one per code-signing scheme.
_SIGNING_SCHEMES = ("authenticode", "apk", "macho")


def _verified_words(block: Mapping[str, Any]) -> str:
    """What the answer says of a signature it found: checked, or only that one is there."""
    valid = block.get("valid")
    if isinstance(valid, bool):
        return "valid" if valid else "not valid"
    return "not verified"


def _signature(data: dict[str, Any]) -> str:
    if data.get("applicable") is False:
        return "no code-signing scheme for this format"
    present = []
    auth = data.get("authenticode") or {}
    if isinstance(auth, dict) and auth.get("present"):
        who = ", ".join(f"{k} {_sample(auth[k])}" for k in ("subject", "issuer") if auth.get(k))
        if auth.get("not_before") and auth.get("not_after"):
            dates = f"{_sample(auth['not_before'])} to {_sample(auth['not_after'])}"
            who += f"{', ' if who else ''}certificate dates as stated {dates}"
        held = f"authenticode present, {_verified_words(auth)}"
        present.append(f"{held}{f' ({who})' if who else ''}")
    apk = data.get("apk") or {}
    if isinstance(apk, dict) and apk.get("present"):
        schemes = ", ".join(str(s) for s in apk.get("schemes") or []) or "present"
        present.append(f"apk {schemes}, {_verified_words(apk)}")
    macho = data.get("macho") or {}
    if isinstance(macho, dict) and macho.get("present"):
        present.append(f"mach-o code signature present, {_verified_words(macho)}")
    if not present and _carries_signature(data) is None:
        # A file the tool could not read for one is not an unsigned one.
        blocks = (block for block in (auth, apk, macho) if isinstance(block, dict))
        reason = next((str(b["reason"]) for b in blocks if b.get("reason")), "not checked")
        lead = f"{identify.NOT_A_FAT_HEADER}: "
        if reason.startswith(lead):
            detail = _sample_text(reason[len(lead) :], None)
            return f"unknown (not a readable fat Mach-O: {detail})"
        return f"unknown ({_sample_text(reason, None)})"
    return "; ".join(present) or "none in the file"


def _imports_summary(data: dict[str, Any]) -> str:
    rows = [r for r in (data.get("imports") or []) if isinstance(r, dict)]
    delayed = [r for r in (data.get("delay_imports") or []) if isinstance(r, dict)]
    libraries = sorted({str(r.get("dll") or "") for r in [*rows, *delayed] if r.get("dll")})
    # A library only delay-loaded from is named below, and none of the imports' own.
    own = {str(r["dll"]) for r in rows if r.get("dll")}
    text = f"{len(rows)} imports from {len(own)} libraries"
    if delayed:
        text += f", {len(delayed)} delay-loaded"
    if libraries:
        text += f" ({_sample_names(libraries, path=True)})"
    return text


def _sections_summary(data: dict[str, Any]) -> str:
    sections = [s for s in (data.get("sections") or []) if isinstance(s, dict)]
    if not sections:
        return "no section table"
    top = max(sections, key=lambda s: float(s.get("entropy") or 0))
    name = str(top.get("name") or "").strip()
    return (
        f"{len(sections)} sections, highest entropy {float(top.get('entropy') or 0):.2f}"
        f" ({_sample(name, path=True) if name else '?'})"
    )


def _header_time(stamp: Any) -> str:
    """The time stamp the file's header states, in words also where it is none; ``""`` unread."""
    if isinstance(stamp, bool) or not isinstance(stamp, int):
        return ""
    if not stamp:
        return "header time stamp 0 (not set)"
    try:
        when = datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError):
        return f"header time stamp {stamp}"
    return f"header time stamp {stamp} ({when}, as the file states it)"


def _pe(data: dict[str, Any]) -> str:
    from malspark.reporting.ledger_projection import PE_MACHINES

    machine = data.get("machine")
    known = PE_MACHINES.get(machine) if isinstance(machine, int) else None
    parts = [
        f"{'dll' if data.get('is_dll') else 'executable'}"
        + (f" for {known} (machine {machine})" if known else f", machine {machine}")
    ]
    if said := _header_time(data.get("timestamp")):
        parts.append(said)
    parts.append(_sections_summary(data))
    parts.append(_imports_summary(data))
    if data.get("exports"):
        parts.append(f"{len(data['exports'])} exports")
    if data.get("linker_version"):
        parts.append(f"linker {data['linker_version']}")
    if data.get("import_table_damaged"):
        parts.append("import table damaged")
    packers = [
        p.get("name", p) if isinstance(p, dict) else p for p in data.get("packer_signatures") or []
    ]
    if packers:
        parts.append(f"patterns of known packers matched: {_names(packers)}")
    elif data.get("packer_signatures") is not None:
        # A list of known packers that names none is no word on whether one was used.
        parts.append("no known packer's pattern matched (no proof that none is used)")
    overlay = data.get("overlay") or {}
    if isinstance(overlay, dict) and overlay.get("present"):
        parts.append(f"overlay {_n(overlay.get('size'))} bytes")
    table = data.get("certificate_table")
    if isinstance(table, dict):
        parts.append(f"certificate table {_n(table.get('size'))} bytes")
    if data.get("pdb_path"):
        parts.append(f"pdb {_sample(data['pdb_path'], path=True)}")
    return ", ".join(parts)


def _elf(data: dict[str, Any]) -> str:
    parts = [f"{data.get('bitness')}-bit {data.get('endianness')}-endian"]
    interpreter = data.get("interp") or data.get("interpreter")
    if interpreter:
        cut = f" ({_sample(data['interp_cut'])})" if data.get("interp_cut") else ""
        parts.append(f"interpreter {_sample(interpreter, path=True)}{cut}")
    needed = data.get("needed") or data.get("dt_needed") or []
    if needed:
        parts.append(f"needs {_sample_names(needed, path=True)}")
    parts.append(_sections_summary(data))
    rows = [r for r in data.get("imports") or [] if isinstance(r, dict)]
    functions = [r for r in rows if r.get("function") != ""]
    if data.get("imports_unread"):
        # A count of what was read would read as a count of what is there.
        read = len(functions)
        said = f"{read} imported functions read, not all" if read else "imported functions not read"
        parts.append(f"{said} ({_sample(data['imports_unread'])})")
    elif len(functions) < len(rows) and not any(r.get("dll") for r in functions):
        # The libraries stand in rows of their own, named above as needed.
        parts.append(f"{len(functions)} imported functions")
    else:
        parts.append(_imports_summary(data))
    return ", ".join(parts)


# The names the format's own headers give its numbers; any other number is printed.
_MACHO_CPUS = {
    7: "i386",
    12: "arm",
    18: "ppc",
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x01000012: "ppc64",
    0x0200000C: "arm64_32",
}
_MACHO_FILETYPES = {
    1: "object",
    2: "executable",
    3: "fixed library",
    4: "core",
    5: "preloaded",
    6: "dylib",
    7: "dynamic linker",
    8: "bundle",
    9: "dylib stub",
    10: "debug symbols",
    11: "kernel extension",
}


def _macho(data: dict[str, Any]) -> str:
    """Each slice's processor, file type, load commands and libraries, then the entitlements."""
    slices = [s for s in (data.get("slices") or []) if isinstance(s, dict)]
    head = _detail().list_head
    shown = slices if head is None else slices[:head]
    text = f"{'fat' if data.get('fat') else 'thin'}, {len(slices)} slices"
    if shown:
        text += f": {_part_of(len(shown), len(slices), 'listed')}"
        text += " | ".join(_macho_slice(row) for row in shown)
    if "entitlements_present" in data:
        text += f"; entitlements {'present' if data['entitlements_present'] else 'absent'}"
    return text


def _macho_slice(row: dict[str, Any]) -> str:
    cpu: Any = row.get("cputype")
    filetype: Any = row.get("filetype")
    parts = [
        _MACHO_CPUS.get(cpu) or f"cputype {_sample(cpu)}",
        _MACHO_FILETYPES.get(filetype) or f"filetype {_sample(filetype)}",
        f"{len(row.get('load_commands') or [])} load commands",
    ]
    if row.get("dylibs"):
        parts.append(f"dylibs {_sample_names(row['dylibs'], path=True)}")
    return ", ".join(parts)


def _apk(data: dict[str, Any]) -> str:
    # A fact androguard could not read is one of the tool's own ``no: <reason>``
    # strings, not a list; the degraded note beside it already names what was
    # not read. A package name the manifest wrote is printed as written,
    # whatever it starts with, escaped as every sample-sourced value is.
    from malspark.tools.binary import is_apk_unread

    parts = []
    package = data.get("package")
    if package and not is_apk_unread(str(package)):
        parts.append(f"package {_sample(package, path=True)}")
    if data.get("degraded"):
        # The tool's reason, which can quote what the sample's manifest wrote.
        parts.append(_sample(data["degraded"]))
    for key in ("permissions", "activities", "services", "receivers", "providers"):
        if isinstance(data.get(key), list) and data[key]:
            parts.append(f"{len(data[key])} {key}")
    if isinstance(data.get("permissions"), list) and data["permissions"]:
        parts.append(f"permissions {_sample_names(data['permissions'], path=True)}")
    if data.get("dex_count") is not None:
        parts.append(f"{data['dex_count']} dex")
    if data.get("abis"):
        parts.append(f"abis {_sample_names(data['abis'], path=True)}")
    if data.get("cert_files"):
        parts.append(f"cert files {_sample_names(data['cert_files'], path=True)}")
    return ", ".join(parts) or "zip-level facts only"


def _document(data: dict[str, Any]) -> str:
    """The document's format, then each field it states: its metadata is the sample's text."""
    parts = [_sample(data.get("format") or "document")]
    for key, value in data.items():
        if key in ("format", "tool", "size") or value in (None, "", [], {}, False, 0):
            continue
        if isinstance(value, dict):
            parts.append(f"{key} {_sample_names([f'{k} {v}' for k, v in value.items()])}")
        elif isinstance(value, list):
            parts.append(f"{len(value)} {key}")
        else:
            parts.append(f"{key} {_sample(value)}")
    return ", ".join(parts)


def _archive(data: dict[str, Any]) -> str:
    members = [m for m in (data.get("members") or []) if isinstance(m, dict)]
    names = [str(m.get("name") or "") for m in members]
    total = data.get("total", len(members))
    text = f"{data.get('format') or 'archive'}, {total} members"
    if data.get("listing_stopped"):
        text = f"{text} read before the listing stopped, more may follow"
    if not names:
        return text
    text = f"{text} ({_sample_names(names, path=True)})"
    # The names left out above are counted among those the entry holds.
    if isinstance(total, int) and total > len(members):
        text = f"{text}; the entry holds the names of {_n(len(members))} of the {_n(total)}"
    return text


def _strings(data: dict[str, Any]) -> str:
    rows = data.get("strings") or []
    total = data.get("total")
    what = f"printable texts of {STRINGS_MIN_LEN} characters or more"
    if total is None:
        return f"{_n(len(rows))} {what} in this entry"
    if len(rows) == total:
        return f"all {_n(total)} {what} the file holds are in this entry"
    return f"{_n(len(rows))} of the {_n(total)} {what} the file holds are in this entry"


# What a kind in the file's own list of values is, said before them.
IOCS_BY_SHAPE = (
    "texts of the file sorted by their shape alone, which does not prove what one is or that it "
    "is used"
)


def _iocs(data: dict[str, Any]) -> str:
    rows = [r for r in (data.get("iocs") or []) if isinstance(r, dict)]
    left_out = _addresses_left_out(data) + _file_names_said(data)
    if not rows:
        return f"none{left_out}"
    counts: dict[str, int] = {}
    for row in rows:
        if row.get("notes") == URL_MAY_END_EARLIER:
            continue
        kind = str(row.get("kind") or "other")
        counts[kind] = counts.get(kind, 0) + 1
    # Only a URL's longer reading carries this note: it is counted with the
    # shorter one, and without the note would read as a second address.
    values: dict[str, list[str]] = {}
    for row in rows:
        note = f" [{URL_MAY_END_EARLIER}]" if row.get("notes") == URL_MAY_END_EARLIER else ""
        value = f"{_sample(str(row.get('value') or ''))}{note}"
        values.setdefault(str(row.get("kind") or "other"), []).append(value)
    # Each kind with its own values: in one list a word of one kind reads as another's.
    said = [f"{kind} {_n(counts.get(kind, 0))} ({_names(values[kind])})" for kind in sorted(values)]
    return f"{IOCS_BY_SHAPE}: {'; '.join(said)}{left_out}"


def _addresses_left_out(data: dict[str, Any]) -> str:
    """What reads as an address and is not listed as one: how many, which, and why."""
    said = []
    for row in data.get("addresses_left_out") or []:
        if not isinstance(row, dict):
            continue
        values = _sample_names(row.get("values"))
        head = f"the first {_n(row['listed'])}: " if row.get("listed") else ""
        listed = f" ({head}{values})" if values else ""
        said.append(f"{_n(row.get('count'))} dotted quads{listed} because {row.get('why')}")
    return f"; not listed as addresses: {'; '.join(said)}" if said else ""


def _file_names_said(data: dict[str, Any]) -> str:
    """The domain-shaped names that are or may be a file's: which, whether listed, and why."""
    text = ""
    for key, head in (
        ("file_names_left_out", "not listed as domains"),
        ("may_be_file_names", "listed as domains and maybe file names"),
    ):
        said = []
        for row in data.get(key) or []:
            if not isinstance(row, dict):
                continue
            values = _sample_names(row.get("values"))
            first = f"the first {_n(row['listed'])}: " if row.get("listed") else ""
            listed = f" ({first}{values})" if values else ""
            said.append(f"{_n(row.get('count'))}{listed}: {row.get('why')}")
        if said:
            text += f"; {head}: {'; '.join(said)}"
    return text


# How much of what a rule says of itself its line keeps: every shipped rule's text whole.
_RULE_SAID_CHARS = 160


def _rule_described(match: dict[str, Any]) -> str:
    """A matched rule's name with what the rule says of itself, which may say how little it is."""
    name = str(match.get("rule") or match.get("name") or "")
    meta = match.get("meta")
    said = meta.get("description") if isinstance(meta, dict) else None
    if not name.strip() or not str(said or "").strip():
        return name
    width = min(_RULE_SAID_CHARS, _detail().text_head or _RULE_SAID_CHARS)
    return f'{name} "{_sample_text(said, width)}"'


def _yara(data: dict[str, Any]) -> str:
    matches = [m for m in (data.get("matches") or []) if isinstance(m, dict)]
    names = [_rule_described(m) for m in matches]
    text = f"{len(matches)} hits of {data.get('rule_count', '?')} rules"
    if names:
        text = f"{text} ({_names(names)})"
    if data.get("engine") == "literal_fallback":
        # The rules' literal strings were searched, not the rules run: a
        # rule not listed is not checked, and the engine's failure is named.
        failed = data.get("native_error")
        why = f"the YARA engine failed ({failed})" if failed else "no YARA engine"
        text = f"{text}; {why}: literal strings only, rule conditions not checked"
    return text


def _capa(data: dict[str, Any]) -> str:
    """capa's rules, each with the ATT&CK ids it asserts and where it matched.

    A rule's addresses are what lets an agent that reads code go to the
    routine the rule is about rather than find it again; they are offsets
    from the image base, as the decoded strings' are, and a rule that matched
    the file as a whole has none. An id stands behind the rule that asserts
    it, and the rules left out for room are counted with theirs.
    """
    rows = [r for r in (data.get("capabilities") or []) if isinstance(r, dict)]
    if not rows:
        return f"no rule matched{_over_functions(data, named=True)}"
    text = f"{_n(len(rows))} rule{'' if len(rows) == 1 else 's'} matched{_over_functions(data)}"
    head = _detail().list_head
    shown = rows if head is None else rows[:head]
    items = [item for item in (_capa_item(r) for r in shown) if item.strip()]
    text += _rules_left_out(rows[len(shown) :])
    if items:
        text += f" ({', '.join(items)})"
    if any(r.get("addresses") for r in rows):
        text += "; each rule @ the offsets from the image base where it matched"
    if any(technique_ids_in(r.get("attck")) for r in rows):
        text += "; in brackets the ATT&CK ids that rule asserts"
    return f"{text}; {A_MATCH_IS_A_LEAD}"


# Said at the end of a code-rule line: what a match shows, and what it does not.
A_MATCH_IS_A_LEAD = (
    "a match is a pattern found in code, text or recorded events, a lead and not shown "
    "behaviour, whatever the rule is called"
)


# As few function starts as a rule matcher's line names.
_STARTS_NAMED = 3


def _over_functions(data: dict[str, Any], *, named: bool = False) -> str:
    """`` over the N functions it found before the analysis``, or ``""`` where unstated.

    ``named`` gives the starts of a few of them: with no rule matched no place says where.

    The function starts the answer lists, without those it names as library
    code, which no rule is matched against.
    """
    starts = {str(start) for start in data.get("function_starts") or []}
    known = data.get("library_functions")
    library = {
        str(row.get("address"))
        for row in (known if isinstance(known, list) else [])
        if isinstance(row, dict)
    }
    if not starts:
        return ""
    own = sorted(starts - library)
    count = len(own)
    few = f" ({', '.join(own)})" if named and 0 < count <= _STARTS_NAMED else ""
    return (
        f" over the {_n(count)} function{'' if count == 1 else 's'} it found before the "
        f"analysis{few}{', library functions left out' if starts & library else ''}"
    )


def _rules_left_out(rows: list[dict[str, Any]]) -> str:
    """``, 3 of them not listed (they assert T1027, T1140)``: the rules left out."""
    if not rows:
        return ""
    ids = technique_ids_in([i for row in rows for i in technique_ids_in(row.get("attck"))])
    return f", {_n(len(rows))} of them not listed" + (
        f" (they assert {_names(ids, what='ids')})" if ids else ""
    )


def _rule_and_ids(row: dict[str, Any]) -> str:
    """``rule [T1027]``: a rule's name and the ids it asserts."""
    rule = str(row.get("rule") or "")
    ids = technique_ids_in(row.get("attck"))
    return f"{rule} [{', '.join(ids)}]" if ids else rule


def _capa_item(row: dict[str, Any]) -> str:
    """``rule [T1027] @ 0x1a2b 0x3c4d``: a rule, its ids, and as many places as the room gives."""
    rule = _rule_and_ids(row)
    addresses = [str(a) for a in (row.get("addresses") or []) if str(a).strip()]
    if not addresses:
        return rule
    head = _RULE_ADDRESSES.get()
    shown = addresses[: RULE_PLACES if head is None else min(head, RULE_PLACES)]
    if not shown:
        return f"{rule} @ {len(addresses)} places"
    return f"{rule} @ {_part_of(len(shown), len(addresses))}{' '.join(shown)}"


# Said beside a count read from the job's own detonation alone, in a pack that
# shows a further one, and the renderers whose lines hold such a count.
OF_THE_OWN_DETONATION = " of the job's own detonation"
_COUNTED_RENDERERS = frozenset({"event_rules", "command_match"})
_COUNTED = re.compile(r": (?:\S+ hits over )?\S+ (?:events?|command lines)\b")


def _own_counts_said(text: str, entries: Sequence[LedgerEntry], max_chars: int) -> str:
    """``text``, the job's own lines, each count of matches said to be of its own detonation.

    Like the words a line gains from the rest of the pack, they take only the
    room the laid-out block leaves: no line and no trailer gives way to them.
    """
    counted = {str(entry.id) for entry in entries if _shown(entry)[0] in _COUNTED_RENDERERS}
    left = max_chars - len(text) if max_chars > 0 else None
    lines = text.split("\n")
    for at, line in enumerate(lines):
        named = _LINE_ID.match(line)
        if named is None or named.group(1) not in counted:
            continue
        found = _COUNTED.search(line)
        if found is None or (left is not None and left < len(OF_THE_OWN_DETONATION)):
            continue
        lines[at] = f"{line[: found.end()]}{OF_THE_OWN_DETONATION}{line[found.end() :]}"
        left = None if left is None else left - len(OF_THE_OWN_DETONATION)
    return "\n".join(lines)


def _sigma(data: dict[str, Any]) -> str:
    matches = [m for m in (data.get("matches") or []) if isinstance(m, dict)]
    names = [str(m.get("title") or m.get("rule") or "") for m in matches]
    count = data.get("event_count", "?")
    counted_events = f"{count} event{'' if count == 1 else 's'}"
    text = f"{len(matches)} hits over {counted_events}" if matches else counted_events
    text = f"{text} ({_names(names)})" if names else text
    judged = text
    # What could not be decided is said here, or its silence reads as a negative.
    unknown = data.get("not_evaluable")
    rows = unknown.get("rows") if isinstance(unknown, dict) else None
    if isinstance(unknown, dict) and isinstance(rows, list) and rows:

        def counted(row: Any) -> int:
            runs = row.get("events") if isinstance(row, dict) else None
            return sum(
                int(run[1]) - int(run[0]) + 1
                for run in (runs if isinstance(runs, list) else [])
                if isinstance(run, list) and len(run) == 2
            )

        events = sum(counted(row) for row in rows)
        pathless = sum(
            counted(row)
            for row in rows
            if isinstance(row, dict)
            and any(str(name).endswith(" path") for name in (row.get("fields") or {}))
        )
        text += (
            f"; {unknown.get('rules', '?')} rules not evaluable on {events} events "
            "(a field not collected"
            + (f", or image path unknown on {pathless} events)" if pathless else ")")
        )
    absent = data.get("no_events_of")
    if isinstance(absent, dict) and absent:
        total = sum(n for n in absent.values() if isinstance(n, int))
        text += f"; {total} rules not run (no events of their logsource)"
    left = data.get("not_evaluated")
    whys = left.get("rows") if isinstance(left, dict) else None
    if isinstance(left, dict) and isinstance(whys, list) and whys:
        said = [
            f"{row.get('rules', '?')} for {row.get('why')}" for row in whys if isinstance(row, dict)
        ]
        text += f"; {left.get('rules', '?')} rules not evaluated ({_names(said)})"
    if not matches:
        # None matched is said last, of the rules that were left to match.
        text += f"; no rule {'' if text == judged else 'that was evaluated '}matched"
    return text


def _benign_share(rate: Any) -> tuple[float, str] | None:
    """The measured share of benign files an association holds on, and as a line writes it:
    one that rounds to nothing though a file shows it is not written as none."""
    share = rate.get("seen_on_benign_percent") if isinstance(rate, dict) else None
    if isinstance(share, bool) or not isinstance(share, int | float):
        return None
    return share, "<0.1%" if not share and rate.get("seen_on_benign_files") else f"{share}%"


def _with_shares(shares: dict[str, tuple[float, str] | None], what: str, corpus: str = "") -> str:
    """The names, each with its share where one was measured, behind what the shares are of:
    ``corpus`` is the reference set as the answer names it."""
    files = f"benign files ({corpus})" if corpus else "benign files"
    head = (
        f" (the percentage is the share of {files} {what}; it says nothing about this file)"
        if any(shares.values())
        else ""
    )
    named = [f"{name} {share[1]}" if share else name for name, share in shares.items()]
    return f"{head} {_names(named)}"


def _api_capability(data: dict[str, Any]) -> str:
    rows = [r for r in (data.get("capabilities") or []) if isinstance(r, dict)]
    catalogued = [r for r in rows if r.get("category")]
    behaviours = sorted({str(r.get("category")) for r in catalogued})
    # Each with the share of the rarest rule the names matched for it.
    techniques: dict[str, tuple[float, str] | None] = {}
    for row in rows:
        for cited in row.get("techniques") or []:
            tid = str(cited.get("technique_id") or "") if isinstance(cited, dict) else ""
            if tid:
                shares = [techniques.get(tid), _benign_share(cited.get("measured"))]
                techniques[tid] = min(filter(None, shares), default=None)
    # An association from a reference table, not an observation: BitBlt and
    # CreateCompatibleDC are listed under screen capture on any GUI program.
    text = (
        f"API catalogue associations (reference): {len(catalogued)} of {len(rows)} APIs "
        "in the catalogue"
    )
    if data.get("resolved_at_runtime_from_hashes") and all(r.get("obtained") for r in rows):
        text += f" (names {RESOLVED_AT_RUNTIME}, not imports)"
    corpora = data.get("corpora")
    benign = corpora.get("benign") if isinstance(corpora, dict) else None
    corpus = _sample_text(benign, 120) if isinstance(benign, str) and benign else ""
    if behaviours:
        rates = data.get("behaviour_rates")
        rates = rates if isinstance(rates, dict) else {}
        # The shares are of files that import the names, however this file came by them.
        held = {name: _benign_share(rates.get(name)) for name in behaviours}
        text += f", behaviours{_with_shares(held, 'whose imports hold it', corpus)}"
        # Said once for the line.
        corpus = "" if any(held.values()) else corpus
    if techniques:
        said = _with_shares(techniques, "its rarest matched rule fires on", corpus)
        text += f", associated techniques{said}"
    return text


def _lolbin(data: dict[str, Any]) -> str:
    hits = [h for h in (data.get("hits") or []) if isinstance(h, dict)]
    text = f"{len(hits)} hits over {data.get('checked', '?')} command lines"
    if hits:
        text += " (" + _names([f"{h.get('binary')} {h.get('technique_id')}" for h in hits]) + ")"
    return text


def _where_given(
    render: Callable[[dict[str, Any]], str], *own: str
) -> Callable[[dict[str, Any]], str]:
    """``render``'s line of a sandbox view, with the parts the report did not give named.

    A view names those parts under ``absent`` and answers no list for them.
    With none of the view's ``own`` lists there is nothing to count, and the
    line says only that; else what was not given follows what was. A part
    without a list of its own that rows of another list state
    (``sandbox_tools.STANDS_IN_KEY``) is said to stand there.
    """

    def line(data: dict[str, Any]) -> str:
        text = given(data)
        elsewhere = data.get(sandbox_tools.STANDS_IN_KEY)
        for part, lists in elsewhere.items() if isinstance(elsewhere, dict) else ():
            rows = [f"{_n(n)} {kind} {'row' if n == 1 else 'rows'}" for kind, n in lists.items()]
            text += f"; {part} stands in {' and '.join(rows)}"
        return text

    def given(data: dict[str, Any]) -> str:
        absent = data.get("absent")
        if not isinstance(absent, list) or not absent:
            return render(data)
        named = f"not given by the sandbox report: {', '.join(str(part) for part in absent)}"
        unknown = "whether there was any is not known"
        if not any(isinstance(data.get(key), list) for key in own):
            return f"{named}; {unknown}"
        return f"{render(data)}; {named} ({unknown})"

    return line


# How many different command lines the processes line shows of one image, how
# many where each is of a kind of its own, and how much of each.
COMMAND_LINES_SHOWN = 6
COMMAND_KINDS_SHOWN = 12
COMMAND_LINE_CHARS = 300

# The searches of the sandbox's processes a pack written for the report's
# writers names (:func:`process_searches`), who open no entry themselves; none
# outside. An agent's copy names none: it would change with every search.
_PROCESS_SEARCHES: ContextVar[Sequence[LedgerEntry]] = ContextVar(
    "pack_process_searches", default=()
)
_SEARCHES_NAMED = 30


def process_searches(rows: Any) -> list[LedgerEntry]:
    """The run's answers of the item reader asked for processes by a text or a process id."""
    out: list[LedgerEntry] = []
    for row in rows or []:
        try:
            entry = row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row)
        except Exception:  # noqa: BLE001 — :func:`pack_entries` counts and says an unreadable row
            continue
        if not entry.ok or kind_of(entry) != "sandbox_items" or not isinstance(entry.args, dict):
            continue
        asked = entry.args
        if str(asked.get("section") or "").strip().lower() == "processes" and (
            asked.get("contains") or asked.get("pid")
        ):
            out.append(entry)
    return out


def _searches_said() -> str:
    """The searches of the detonation the line is of: each entry, what it asked and found."""
    from malspark.analysis.detonation_reads import later_detonation_name

    current = _CURRENT.get()
    of = later_detonation_name(current) if current is not None else ""
    said = []
    for entry in _PROCESS_SEARCHES.get():
        if later_detonation_name(entry) != of:
            continue
        asked = entry.args or {}
        what = (
            _quoted(_cut(str(asked["contains"]), 80))
            if asked.get("contains")
            else f"process id {_sample_text(asked.get('pid'), 20)}"
        )
        found = entry.structured.get("matched") if isinstance(entry.structured, dict) else None
        rows = f", {_n(found)} row{'' if found == 1 else 's'}" if isinstance(found, int) else ""
        said.append(f"[{entry.id}] ({what}{rows})")
    if not said:
        return ""
    return f"; searches of these processes stand in {_names(said, _SEARCHES_NAMED, 'entries')}"


def _command_line_width() -> int:
    detail = _detail().text_head
    return COMMAND_LINE_CHARS if detail is None else min(detail, COMMAND_LINE_CHARS)


def _command_line(line: str) -> str:
    """A process's command line, quoted, at most :data:`COMMAND_LINE_CHARS` of it."""
    return f'"{_sample_text(line, _command_line_width(), quoted=True)}"'


def _image_commands(image: str, rows: list[dict[str, Any]], entry: str) -> tuple[str, bool]:
    """One image: how many processes ran it, its first command lines, and whether that is all.

    The first line of each kind (``command_kinds``), up to
    :data:`COMMAND_KINDS_SHOWN` of them, comes before a second line of any. The
    head says how many rows state no command line and, where more lines stand
    in the entry, how many are recorded and how many of them are shown, kinds
    too where one is left out. The image's count is no command's: where its
    lines are of several commands, each kind stands under its own count
    (:func:`_counts_by_command`), else how often each line ran stands beside it.
    """
    lines = [str(row.get("command_line") or "").strip() for row in rows]
    counted = Counter(line for line in lines if line)
    first = {line: at for at, line in reversed(list(enumerate(lines))) if line}
    distinct = sorted(first, key=first.__getitem__)
    kinds = {kind.example: kind for kind in command_kinds((at, li) for at, li in enumerate(lines))}
    head = _detail().list_head
    most = min(COMMAND_KINDS_SHOWN, max(COMMAND_LINES_SHOWN, len(kinds)))
    picked = list(dict.fromkeys([*kinds, *distinct]))[: most if head is None else min(head, most)]
    text = f"{image} ×{_n(len(rows))}"
    whole = len(picked) == len(distinct) and all(
        len(line) <= _command_line_width() for line in picked
    )
    if len(kinds) > 1 and len(kinds) < len(distinct) and picked:
        return text + _counts_by_command(list(kinds.values()), lines, picked, entry), whole
    said = []
    if not distinct:
        said.append("no command line recorded")
    elif unstated := lines.count(""):
        said.append(f"{_n(unstated)} with no command line recorded")
    if len(picked) < len(distinct):
        where = f" in {entry}" if entry else ""
        of_kinds = f" of {_n(len(kinds))} kinds" if len(picked) < len(kinds) else ""
        said.append(
            f"{_n(len(distinct))} distinct command lines{of_kinds} recorded, "
            f"{len(picked)} shown here, {_n(len(distinct) - len(picked))} more{where}"
        )
    # A count of the image beside one command reads as that command's own.
    times = set(counted.values())
    if len(distinct) > 1 and len(times) == 1 and times != {1}:
        said.append(f"each command line ×{_n(max(times))}")
    if said:
        text += f" ({'; '.join(said)})"
    shown = sorted(picked, key=first.__getitem__)

    def ran(line: str) -> str:
        return _command_line(line) + (f" (×{_n(counted[line])})" if len(times) > 1 else "")

    if shown:
        text += f": {', '.join(map(ran, shown))}"
    return text, whole


def _counts_by_command(
    kinds: Sequence[CommandKind], lines: Sequence[str], picked: Sequence[str], entry: str
) -> str:
    """What one image ran, each kind of command under its own count, no sum of their lines.

    The image's count beside one command of several was read as that command's.
    """
    said, left, unshown = [], 0, 0
    ran = Counter(lines)
    for kind in kinds:
        if kind.example not in picked:
            left += 1
            unshown += len(kind.rows)
            continue
        alike = {lines[row] for row in kind.rows}
        more = [line for line in picked if line in alike and line != kind.example]
        times = {ran[line] for line in alike}
        uneven = len(times) > 1
        each = {
            line: _command_line(line) + (f" (this line ×{_n(ran[line])})" if uneven else "")
            for line in (kind.example, *more)
        }
        text = f"×{_n(len(kind.rows))} {each[kind.example]}"
        if kind.lines > 1:
            text += f" and {_n(kind.lines - 1)} more like it"
            if not uneven and times != {1}:
                text += f", each line ×{_n(*times)}"
            if more:
                text += f" ({', '.join(each[line] for line in more)}"
                text += ", …)" if len(more) < kind.lines - 1 else ")"
        said.append(text)
    if left:
        said.append(f"×{_n(unshown)} of {_n(left)} more kinds" + (f" in {entry}" if entry else ""))
    if unstated := sum(not line for line in lines):
        said.append(f"×{_n(unstated)} with no command line recorded")
    return f" in all, by command: {'; '.join(said)}"


def _by_task(
    render: Callable[[dict[str, Any]], str], what: str, *lists: str
) -> Callable[[dict[str, Any]], str]:
    """``render``'s line, and how many rows of ``lists`` each task of the sandbox holds.

    One detonation can run the file in several guests, and a count over all of them
    is no guest's, nor is one of a single guest's rows every guest's. Said only where
    the view holds every row and one names its task; rows that name none are counted
    as such.
    """

    def line(data: dict[str, Any]) -> str:
        rows = [r for key in lists for r in data.get(key) or [] if isinstance(r, dict)]
        tasks = Counter(str(r.get("task") or r.get(PROCESS_TASK_KEY) or "") for r in rows)
        unnamed = tasks.pop("", 0)
        # A list answered in part states its whole count beside it, or the next page.
        paged = data.get("next_offset") is not None or any(f"{key}_total" in data for key in lists)
        if not tasks or paged:
            return render(data)
        said = [f"{_sample(task)} {_n(count)}" for task, count in tasks.items()]
        if unnamed:
            said.append(f"no task named {_n(unnamed)}")
        return f"{render(data)}; {what} by task: {', '.join(said)}"

    return line


def _sandbox_processes(data: dict[str, Any]) -> str:
    """The processes: each image with its count and command lines, the sample's tree first.

    The names alone where the sandbox recorded no command line.
    """
    rows = [r for r in (data.get("processes") or []) if isinstance(r, dict)]
    if any(str(r.get("command_line") or "").strip() for r in rows):
        return _processes_by_image(data, rows)
    # A process's image name is the sample's to choose; the words beside a
    # row the view marks as where the sandbox started the submitted file from
    # are the platform's (``sandbox_report.staged_words``).
    names = [_sample(str(r.get("name") or ""), path=True) for r in rows]
    names = [
        f"{name} ({staged_words(r)})" if staged_words(r) else name
        for name, r in zip(names, rows, strict=True)
    ]
    text = f"{data.get('total', len(rows))} processes"
    return f"{text} ({_names(names)})" if names else text


# The most of the sample's own processes told one by one, and the characters of their arguments.
_OWN_PROCESSES_SHOWN = 12
_OWN_ARGUMENTS_CHARS = 80


def _sample_s_processes(data: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    """The sample's own processes one by one: who started each, its arguments, what it started.

    Its own are those of its process tree that run the image the submitted file was started
    as: by the sandbox (``staged_words``), or by the launcher the platform generated. Said where
    a task holds more than one, since the count of an image does not tell which of them did
    what; processes alike in all of it stand together. ``""`` else, and for a page of the
    rows, whose ids and children are not all there.
    """
    head = _detail().list_head
    if head == 0 or data.get("total", len(rows)) != len(rows) or "next_offset" in data:
        return ""
    ids: dict[int, str] = {}
    by_id: dict[tuple[str, str], list[dict[str, Any]]] = {}
    children: dict[tuple[str, str], Counter[str]] = {}
    seen: Counter[str] = Counter()
    for row in rows:
        pid, task = str(row.get("pid") or ""), str(row.get("task") or "")
        seen[pid] += 1
        ids[id(row)] = f"proc:{pid}" + (f".{seen[pid]}" if seen[pid] > 1 else "")
        by_id.setdefault((task, pid), []).append(row)
        started_by = (task, str(row.get("ppid") or ""))
        children.setdefault(started_by, Counter())[_image_name(row)] += 1
    # An id a task gives twice names no one parent.
    settled = {key: held[0] for key, held in by_id.items() if key[1] and len(held) == 1}
    tree = [row for row in rows if row.get(SAMPLE_TREE_KEY) is True]

    def parent_of(row: dict[str, Any]) -> dict[str, Any] | None:
        return settled.get((str(row.get("task") or ""), str(row.get("ppid") or "")))

    def submitted(row: dict[str, Any]) -> bool:
        return bool(staged_words(row)) or (
            (parent_of(row) or {}).get(LINEAGE_KEY) == LINEAGE_LAUNCHER
        )

    begins = {_image_name(row) for row in tree if submitted(row)}
    own = [row for row in tree if _image_name(row) in begins and ids[id(row)] != "proc:"]
    if len(own) <= len({str(row.get("task") or "") for row in own}):
        return ""
    alike: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in own:
        parent = parent_of(row)
        if parent is not None:
            by = f"started by {_sample(_image_name(parent), path=True)}"
        elif (str(row.get("task") or ""), str(row.get("ppid") or "")) in by_id:
            by = "more than one listed process has its parent's id"
        else:
            by = "its parent is not listed"
        ran = _ran_with(row)
        key = (str(row.get("task") or ""), str(row.get("pid") or ""))
        started = children.get(key, Counter()).most_common() if key in settled else []
        what = _names([f"{_sample(image, path=True)} ×{_n(n)}" for image, n in started])
        done = f"started {what}" if what else "started no listed process"
        if key not in settled:
            done = "what it started is not settled, its id being listed twice"
        alike.setdefault((f"{by}, {ran}", done), []).append(row)
    shown = _OWN_PROCESSES_SHOWN if head is None else min(head, _OWN_PROCESSES_SHOWN)
    told = [
        f"{', '.join(ids[id(row)] for row in same)} {ran}, {'each ' if len(same) > 1 else ''}{done}"
        for (ran, done), same in list(alike.items())[:shown]
    ]
    left = sum(len(same) for same in list(alike.values())[shown:])
    if left:
        told.append(f"{_n(left)} more in the entry")
    return f"; the sample's own {_n(len(own))} processes one by one: {' | '.join(told)}"


def _image_name(row: Mapping[str, Any]) -> str:
    """The file name of a process row's image."""
    return re.split(r"[\\/]", str(row.get("name") or "").strip().strip('"'))[-1]


def _ran_with(row: Mapping[str, Any]) -> str:
    """What a process row's command line holds after its image, cut; the line as such where
    it does not tell where the image ends."""
    line, image = str(row.get("command_line") or "").strip(), _image_name(row)
    if not line:
        return "no command line recorded"
    # Without quotes a folder's space ends no image: its file name does.
    ends = re.match(r'"[^"]*"', line) or (
        re.match(rf'(?i)(?:[^"]*?[\\/])?{re.escape(image)}(?=\s|$)', line) if image else None
    )
    width = _detail().text_head
    said = _sample_text(
        line[ends.end() if ends else 0 :].strip(),
        _OWN_ARGUMENTS_CHARS if width is None else min(width, _OWN_ARGUMENTS_CHARS),
        quoted=True,
    )
    if not ends:
        return f'with the command line "{said}"'
    return f'with arguments "{said}"' if said else "without arguments"


def _processes_by_image(data: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    groups: dict[bool | None, dict[tuple[str, str], list[dict[str, Any]]]] = {}
    for row in rows:
        side = row.get(SAMPLE_TREE_KEY)
        side = side if isinstance(side, bool) else None
        image = (str(row.get("name") or ""), staged_words(row))
        groups.setdefault(side, {}).setdefault(image, []).append(row)
    current = _CURRENT.get()
    entry = f"[{current.id}]" if current is not None else ""
    total = sum(map(len, groups.values()))
    head = _detail().list_head
    left = total if head is None else min(head, total)
    whole = left == total
    text = f"{_n(data.get('total', len(rows)))} processes"
    if left < total:
        text += f", {_part_of(left, total, 'images listed').removesuffix(': ')}"
    for side, whose in (
        (True, "in the sample's process tree"),
        (False, "outside the sample's process tree"),
        (None, "not placed by the report"),
    ):
        images = groups.get(side)
        if not images or left <= 0:
            continue
        said = [
            _image_commands(
                _sample(name, path=True) + (f" ({words})" if words else ""), held, entry
            )
            for (name, words), held in list(images.items())[:left]
        ]
        left -= len(said)
        whole = whole and all(all_of_it for _text, all_of_it in said)
        # A report that places no process says nothing of the tree.
        text += f"; {whose}: " if len(groups) > 1 or side is not None else ": "
        text += " | ".join(image for image, _all_of_it in said)
        if side is True:
            text += _sample_s_processes(data, rows)
    # A line cut to its count alone is an entry left out, which the pack says itself.
    if not whole and head != 0 and current is not None:
        from malspark.analysis.detonation_reads import later_detonation_name

        name = later_detonation_name(current)
        of = f" with detonation {name}" if name else ""
        text += f"; `{current.tool}`{of} lists every row, its command line whole"
    return text + _searches_said()


# What the network line says of a view with no row: a sandbox's lists are what
# it chose to state, so none is no proof that nothing was contacted.
NO_NETWORK_ROW = (
    "no network activity recorded (the sandbox's lists need not hold every contact there was)"
)


def _sandbox_network(data: dict[str, Any]) -> str:
    parts = [
        f"{key} {data.get(f'{key}_total', len(data[key]))}"
        for key in sandbox_tools.NETWORK_VIEW_KINDS
        if data.get(key)
    ]
    none = "no row of the kinds given" if data.get("absent") else NO_NETWORK_ROW
    text = (", ".join(parts) or none) + _no_capture_said()
    # Whose rows they are is said in the room the pack leaves its words.
    makers = _network_makers() if _FURTHER_WORDS.get() else ""
    room = _WORDS_ROOM.get()
    return text + makers if room is None or len(makers) <= room else text


def _no_capture_said() -> str:
    """That the pack summarises no packet capture of a further detonation: its one capture line
    is of the job's own, and its silence on another reads as traffic that was not there."""
    from malspark.analysis.detonation_reads import later_detonation_name

    entry = _CURRENT.get()
    later = entry is not None and later_detonation_name(entry)
    return "; no packet capture of this detonation is summarised here" if later else ""


def _network_makers() -> str:
    """How many rows of the network view being written name a process, and whose, or ``""``.

    Read off the lineage the rows state (``ledger_projection.rows_by_maker``);
    nothing where the view was not read whole, a row leaves it open or none names one.
    """
    from malspark.reporting.ledger_projection import rows_by_maker

    entry = _CURRENT.get()
    counted = rows_by_maker(entry) if entry is not None else None
    if counted is None or not counted.named:
        return ""
    beside = [
        f"{_n(count)} {whose}"
        for count, whose in (
            (counted.outside, "one outside it"),
            (counted.unlisted, "one the report does not list"),
        )
        if count
    ]
    return f"; of {_n(counted.rows)} rows, {_n(counted.named)} name a process: " + ", ".join(
        [f"{_n(counted.tree)} name one of the sample's process tree", *beside]
    )


def _indicator_process(facts: Any) -> str:
    """A process a signature's indicator names, as its entry resolved it, on one line."""
    if not isinstance(facts, dict) or not facts.get("id"):
        return ""
    notes = [f"process {_sample(facts['id'])}"]
    if facts.get("guest_pid"):
        notes.append(f"pid {_sample(facts['guest_pid'])}")
    for key in (LINEAGE_KEY, "not_settled"):
        if facts.get(key):
            notes.append(_sample(facts[key]))
    in_tree = facts.get(SAMPLE_TREE_KEY)
    if isinstance(in_tree, bool):
        notes.append(f"{'in' if in_tree else 'outside'} the sample's process tree")
    if facts.get("not_listed") is True:
        notes.append("not listed")
    image = _sample(facts.get("image"), path=True) if facts.get("image") else ""
    return f"{image} ({', '.join(notes)})" if image else ", ".join(notes)


def _indicator(indicator: Any) -> str:
    """One indicator as its entry states it: which process did what to which."""
    if not isinstance(indicator, dict):
        return ""
    acted = " -> ".join(
        part
        for part in (
            _indicator_process(indicator.get("process")),
            _indicator_process(indicator.get("target")),
        )
        if part
    )
    said = [_sample(indicator[key]) for key in ("event", "description") if indicator.get(key)]
    values = indicator.get("values")
    if isinstance(values, dict):
        said += [f"{_sample(k)}={_sample(v)}" for k, v in values.items()]
    text = ": ".join(part for part in (acted, "; ".join(said)) if part) or "stated"
    if indicator.get("task"):
        text += f" [{_sample(indicator['task'])}]"
    if isinstance(indicator.get("times"), int) and indicator["times"] > 1:
        text += f" (x{indicator['times']})"
    return text


def _of_the_launcher(held: list[dict[str, Any]]) -> bool:
    """Whether every indicator held names a process of the generated launcher as its source."""
    return bool(held) and all(
        isinstance(facts := item.get("process"), dict)
        and facts.get(LINEAGE_KEY) == LINEAGE_LAUNCHER
        for item in held
    )


# Beside a signature the line does not count: every process it names is the
# launcher's the platform generated.
LAUNCHER_S_SIGNATURE = "a signature of the platform's launcher, not in the count"


def _signature_indicators(
    name: str,
    held: list[dict[str, Any]],
    left_out: Any,
    launcher: bool = False,
    kinds: Sequence[str] = (),
) -> str:
    """A signature's indicators as its entry holds them, how many of the report's before them.

    An indicator the report repeats is counted as often as the report states it.
    ``launcher``: the entry's rows, and so the line's count, hold no such
    signature, and it is the generated launcher's. ``kinds`` are what the entry says of
    all the signature's rows where it leaves some out (``SignatureIndicators.kinds``):
    they stand in place of the rows, and the first row it holds after them.
    """
    head = _detail().list_head
    if kinds and head != 0:
        in_entry = _times_stated(held)
        total = in_entry + (left_out if isinstance(left_out, int) else 0)
        text = f"{_sample(name)}, {_n(total)} rows: {_names(map(_sample, kinds), what='kinds')}"
        if not held:
            return f"{text}; none of them in this entry"
        first = "; the first" if len(held) > 1 or in_entry < total else ""
        return f"{text}; {_n(in_entry)} in this entry{first}: {_indicator(held[0])}"
    shown = held if head is None else held[:head]
    in_entry = _times_stated(held)
    beyond = left_out if isinstance(left_out, int) and not isinstance(left_out, bool) else 0
    counted = f"{_n(_times_stated(shown))} of {_n(in_entry + max(0, beyond))} listed"
    if len(shown) < len(held):
        counted += f", {_n(in_entry)} in this entry"
    if launcher:
        counted += f"; {LAUNCHER_S_SIGNATURE}"
    return f"{_sample(name)} ({counted}): " + " | ".join(_indicator(i) for i in shown)


def _times_stated(indicators: list[dict[str, Any]]) -> int:
    """How many indicators of the report the entry's rows stand for, each repeat counted."""
    return sum(
        times if isinstance(times := item.get("times"), int) and times > 1 else 1
        for item in indicators
    )


def _indicator_groups(data: dict[str, Any]) -> list[tuple[str, bool]]:
    """Each signature's indicators the entry lists, in the entry's order, one text each.

    Beside each text, whether one of the indicators it shows states values and
    no word of what was done with them (neither an event nor a description).
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in data.get("indicators") or []:
        if isinstance(item, dict):
            groups.setdefault(str(item.get("signature") or ""), []).append(item)
    left: dict[str, Any] = {}
    kinds: dict[str, list[str]] = {}
    for rest in data.get("indicators_left_out") or []:
        if isinstance(rest, dict):
            name = str(rest.get("signature") or "")
            left[name] = rest.get("left_out")
            if isinstance(told := rest.get(sandbox_tools.INDICATOR_KINDS_KEY), list) and told:
                kinds[name] = [str(one) for one in told]
                groups.setdefault(name, [])
    rows = [row for row in data.get("signatures") or [] if isinstance(row, dict)]
    counted = {str(row.get("name") or "") for row in rows}
    # A page of the rows, or part of the indicators, does not settle whose it is.
    whole = "next_offset" not in data
    return [
        (
            _signature_indicators(
                name,
                held,
                left.get(name),
                whole and name not in counted and not left.get(name) and _of_the_launcher(held),
                kinds.get(name, ()),
            ),
            any(
                item.get("values") and not (item.get("event") or item.get("description"))
                for item in held[: 1 if name in kinds else _detail().list_head]
            ),
        )
        for name, held in groups.items()
    ]


# The room a signatures line's indicators take, past its count and names: none
# while the pack is rendered and fitted, so every line, and the detail every
# line is fitted to, is as it would be without them; then what the rendered
# pack leaves (``_with_signature_indicators``). ``None``: no bound.
_INDICATOR_ROOM: ContextVar[int | None] = ContextVar("pack_indicator_room", default=0)


def _indicators_suffix(data: dict[str, Any], room: int | None) -> str:
    """What a signatures line adds for its signatures' indicators, within ``room`` characters.

    Each signature's indicators whole or not at all, in the entry's order; the
    signatures whose indicators are not shown are counted, with where they
    are. ``""`` where the entry holds none, or not even the count fits. What
    the entry says once of the indicators it lists
    (``sandbox_tools.INDICATORS_STATEMENT_KEY``) follows them, where one of
    those shown needs it and in the room they all leave. The signatures the
    entry lists no indicator of are counted last, with the call that lists
    them, and that has its room before any indicator is shown.
    """
    if room == 0:
        return ""
    unlisted = _indicators_not_listed(data)
    if room is not None:
        if len(unlisted) > room:
            unlisted = ""
        room -= len(unlisted)
    return _listed_indicators(data, room) + unlisted


def _listed_indicators(data: dict[str, Any], room: int | None) -> str:
    """The part of :func:`_indicators_suffix` that is of the indicators the entry lists."""
    parts = _indicator_groups(data)
    if not parts:
        return ""
    head = _detail().list_head
    if head == 0:
        said = _indicators_not_shown(len(parts))
        return said if room is None or len(said) <= room else ""
    text, shown = "", 0
    for at, (part, _open) in enumerate(parts if head is None else parts[:head]):
        rest = len(parts) - at - 1
        tail = len(_indicators_not_shown(rest)) if rest else 0
        line = f"{text}; {'indicators of ' if not at else ''}{part}"
        if room is not None and len(line) + tail > room:
            break
        text, shown = line, at + 1
    if shown < len(parts):
        said = _indicators_not_shown(len(parts) - shown)
        if room is None or len(text) + len(said) <= room:
            text += said
    statement = data.get(sandbox_tools.INDICATORS_STATEMENT_KEY)
    if statement and any(is_open for _part, is_open in parts[:shown]):
        said = f"; {_one_line(str(statement))}"
        if room is None or len(text) + len(said) <= room:
            text += said
    return text


def _indicators_not_shown(count: int) -> str:
    return f"; the indicators of {count} signatures are held by this entry, not shown here"


def _indicators_not_listed(data: dict[str, Any]) -> str:
    """How many signatures that state indicators the entry lists none of, and the call that does.

    By the counts the entry states per signature; where it had no room for
    those, by the rows that say on which side of the sample's tree their
    indicators' processes are. ``""`` where each has one listed, and for a
    page the call asked for of the indicators themselves.
    """
    stated = data.get("indicators_stated")
    names = (
        {str(name) for name in stated}
        if isinstance(stated, dict)
        else {
            str(row.get("name") or "")
            for row in data.get("signatures") or []
            if isinstance(row, dict) and isinstance(row.get(SAMPLE_TREE_KEY), bool)
        }
    )
    count = len(
        names
        - {
            str(item.get("signature") or "")
            for item in data.get("indicators") or []
            if isinstance(item, dict)
        }
    )
    if not count:
        return ""
    name = data.get("detonation")
    asked = f", detonation={name}" if isinstance(name, str) and name else ""
    which = "signature has" if count == 1 else "signatures have"
    return (
        f"; {count} {which} indicators this entry lists none of: "
        f"sandbox_signatures(signature=<name>{asked}) lists them"
    )


# Said of the signatures' names: a family's name among them is the service's word too.
SERVICE_S_NAMES = ", names as the sandbox service gives them"

# Before the names, listed last, of whose rows no process is read.
OF_NO_PROCESS = "no process is read of these: "
# Behind the names, where a process the sample's tree holds acted in every one without a note.
NAMES_OF_THE_TREE = "; any other name without a note is of a process in the sample's tree"


def _acted_by(data: Mapping[str, Any], name: str) -> str:
    """``by wmic.exe ×8``: which images acted in a signature's rows, as the entry states them."""
    acted = data.get(sandbox_tools.ACTED_BY_KEY)
    said = acted.get(name) if isinstance(acted, Mapping) else None
    return f"by {_sample(said)}" if said else ""


def _whose(data: Mapping[str, Any], row: Mapping[str, Any]) -> str:
    """Whose a signature's row is, as the row states it; ``""`` where the sample's tree holds
    it or the row does not say."""
    acted = _acted_by(data, str(row.get("name") or ""))
    if row.get(SAMPLE_TREE_KEY) is False:
        return acted or "outside the sample's process tree"
    if row.get(WHOSE_ACT_KEY) == ASKED_BY_THE_LAUNCH:
        return ASKED_BY_THE_LAUNCH
    pids = row.get("pids")
    if not acted and row.get(SAMPLE_TREE_KEY) is None and isinstance(pids, list) and pids:
        return f"of a process the sample's tree does not settle, pid {_names(pids[:3])}"
    return acted


def _of_no_process(row: Mapping[str, Any]) -> bool:
    """Whether a signature's row says that no process of it is read."""
    return bool(row.get("name")) and act_not_stated(row) and row.get(SAMPLE_TREE_KEY) is not False


def _sandbox_signatures(data: dict[str, Any]) -> str:
    """The signatures' count and names, then each one's indicators in the room it is given.

    Where the names are cut, those left out may be the ones with a note: of how many no
    process is read is said first, and nothing of the names without one.
    """
    rows = [r for r in (data.get("signatures") or []) if isinstance(r, dict)]
    unnamed = [str(r["name"]) for r in rows if _of_no_process(r)]
    placed = [r for r in rows if not _of_no_process(r)]
    noted = [(str(r.get("name") or ""), _whose(data, r)) for r in placed]
    names = [f"{name} ({whose})" if name and whose else name for name, whose in noted]
    names += [f"{OF_NO_PROCESS}{unnamed[0]}", *unnamed[1:]] if unnamed else []
    head = _detail().list_head
    cut = head is not None and len([name for name in names if name.strip()]) > head
    text = f"{len(rows)} signatures"
    if cut and unnamed:
        text += f", {len(unnamed)} of them with no process read"
    text = f"{text}{SERVICE_S_NAMES if rows else ''} ({_names(names)})" if names else text
    bare = [r for r, (name, whose) in zip(placed, noted, strict=True) if name and not whose]
    if (
        not cut
        and bare
        and len(bare) < len(names)
        and all(r.get(IN_TREE_AS_KEY) == IN_TREE_ACTING for r in bare)
    ):
        text += NAMES_OF_THE_TREE
    moved = _moved_words(data)
    if moved:
        text += f"; {moved}"
    return text + _indicators_suffix(data, _INDICATOR_ROOM.get())


def _moved_words(data: Mapping[str, Any]) -> str:
    """How many rows the platform moved out of a part and where, as its answer or its index
    row states them (``sandbox_document.MOVED_KEY``); ``""`` for none."""
    moved = data.get(MOVED_KEY)
    return ", ".join(
        f"{_n(count)} more moved to the channel `{channel}`, seen only in the launcher's processes"
        for channel, count in (moved.items() if isinstance(moved, dict) else ())
    )


def _sandbox_dropped(data: dict[str, Any]) -> str:
    rows = data.get("dropped") or data.get("files") or []
    total = data.get("total", len(rows))
    regions = data.get(MEMORY_REGIONS_KEY)
    if not isinstance(regions, int):
        # An answer that states no count is counted by the rows it lists.
        regions = sum(isinstance(row, dict) and dumped_from_memory(row, data) for row in rows)
    if not isinstance(total, int):
        return f"{total} files"
    launcher = data.get("platform_files_total", len(data.get("platform_files") or []))
    words = dropped_words(total - regions, regions, launcher)
    if total and len(rows) == total and data.get("dropped"):
        words += f"; {_whose_rows(rows, bool(launcher))}"
    endings = data.get(APPENDED_ENDINGS_KEY)
    return f"{words}; {_sample(endings)}" if endings else words


def _whose_rows(rows: Sequence[Any], counted_only: bool) -> str:
    """Whose processes the dropped rows name, counted, and of how many none is read.

    ``counted_only``: the line counts other rows too, so "all" would say too much.
    """
    held = [row if isinstance(row, Mapping) else {} for row in rows]
    sides = [row.get(SAMPLE_TREE_KEY) for row in held]
    unsettled = [row for row, side in zip(held, sides, strict=True) if side is None]
    unnamed = sum(not row.get("pids") for row in unsettled)
    counted = (
        ("of processes in the sample's tree", sides.count(True)),
        ("of others", sides.count(False)),
        ("of processes whose tree is not settled", len(unsettled) - unnamed),
        ("with no process read", unnamed),
    )
    return ", ".join(
        f"{'all' if n == len(rows) and not counted_only else _n(n)} {what}"
        for what, n in counted
        if n
    )


def _sandbox_channels(data: dict[str, Any]) -> str:
    channels = data.get("channels") or []
    return _names(channels) or "none"


# The section index line's last words: where the items are.
SECTIONS_SERVED_BY = "each item is served by the sandbox_items tool"


# How a process's id follows from its own row, said where the ids themselves take more room.
PROCESS_ID_FORM = (
    "ids {form}:<pid of its row>{repeated}{unstated}; the sandbox_processes tool lists the rows"
)
PROCESS_ID_REPEATED = ", for a second row of one pid {form}:<pid>.2, for a third .3 and so on"
PROCESS_ID_UNSTATED = ", for a row without a pid {form}:p<its place in the list>"


def _process_ids_said(row: Mapping[str, Any], detonation: str) -> str:
    """The process ids an index row states, or the form they have where that is shorter."""
    listed = _names(sandbox_sections.process_id_forms(row))
    if not listed:
        return ""
    form = sandbox_sections.qualified(detonation, "proc")
    repeated = PROCESS_ID_REPEATED.format(form=form) if row.get("repeats") else ""
    unstated = PROCESS_ID_UNSTATED.format(form=form) if row.get("unstated") else ""
    said = PROCESS_ID_FORM.format(form=form, repeated=repeated, unstated=unstated)
    return listed if len(listed) <= len(said) else said


def _sandbox_sections(data: dict[str, Any]) -> str:
    """Each section's count and id form; a few process ids are listed, of many the form is said.

    A section the report holds more of than was read says so after its count. Before them
    stands what the detonation recorded of each kind, with the entries that hold it, and after
    them the sections the report has no list of, which says nothing of what happened
    (``analysis.detonation_record``).
    """
    sections = data.get("sections")
    if not isinstance(sections, dict):
        return "recorded"
    current = _CURRENT.get()
    recorded = (_RECORDED.get() or {}).get(current.id) if current is not None else ""
    parts: list[str] = [recorded] if recorded else []
    not_listed: dict[str, str] = {}
    for name, row in sections.items():
        if not isinstance(row, dict):
            continue
        # The name as ``sandbox_items`` takes it, written as an identifier.
        named = f"`{name}`"
        if row.get("no"):
            not_listed[str(name)] = _sample(row["no"])
            continue
        count = row.get("items")
        prefix = str(row.get("prefix") or "")
        if not isinstance(count, int) or not count:
            parts.append(f"{named} 0")
        elif name == "processes":
            ids = _process_ids_said(row, str(data.get("detonation") or ""))
            parts.append(f"{named} {count} ({ids})" if ids else f"{named} {count}")
        elif row.get(PLATFORM_FILES_KEY) or row.get(MEMORY_REGIONS_KEY):
            launcher = row.get(PLATFORM_FILES_KEY) or 0
            regions = row.get(MEMORY_REGIONS_KEY) or 0
            words = dropped_words(count - launcher - regions, regions, launcher)
            ids = f"{prefix}:1" if count == 1 else f"{prefix}:1 to {prefix}:{count}"
            parts.append(f"{named} {count} ({ids}): {words}")
        elif count == 1:
            parts.append(f"{named} 1 ({prefix}:1)")
        else:
            parts.append(f"{named} {count} ({prefix}:1 to {prefix}:{count})")
        moved = _moved_words(row)
        if moved:
            parts[-1] += f", {moved}"
        if row.get("read_in_part"):
            parts[-1] += ", read in part"
    if not_listed:
        parts.append(not_listed_words(not_listed))
    return "; ".join(parts) + f"; {SECTIONS_SERVED_BY}"


# How much of the line an item of what a sandbox extracted takes, and all of them.
_EXTRACTED_ITEM_CHARS = 1_500
_EXTRACTED_CHARS = 5_000
# How much of a long text the line quotes.
_EXTRACTED_TEXT_HEAD = 300


def _extracted_field(field: Any) -> str:
    return _sample_text(field, 120)


def _extracted_parts(item: Mapping[str, Any]) -> Iterator[tuple[str, str]]:
    """An item's parts as its line lists them: its addresses, its short values, its long texts.

    Each with what a count of parts left out calls it.
    """
    # An address the sandbox states comes before one a text only holds.
    for row in sorted(item.get("addresses") or [], key=lambda one: not one.get("alone")):
        port = f" port {row['port']}" if row.get("port") else ""
        fields = [_extracted_field(name) for name in (row.get("fields") or [])[:2]]
        yield (
            "address",
            f'"{_sample_text(row.get("value"), None, quoted=True)}"{port} ({", ".join(fields)})',
        )
    # A path nothing says is the guest's stands with the values, not as the place.
    unplaced = [row for row in item.get("found") or [] if row.get("unplaced")]
    for row in [*(item.get("values") or []), *unplaced]:
        value = _sample_text(row.get("value"), _EXTRACTED_TEXT_HEAD, quoted=True)
        yield "value", f'{_extracted_field(row.get("field"))} "{value}"'
    for row in item.get("texts") or []:
        head = _sample_text(row.get("text"), _EXTRACTED_TEXT_HEAD, quoted=True)
        yield (
            "text",
            f"{_extracted_field(row.get('field'))}, a text of {_n(row.get('characters'))} "
            f'characters: "{head}"',
        )


def _extracted_item(item: Mapping[str, Any], room: int) -> str:
    """One item in ``room`` characters: its ids, place and family label, then what fits.

    ``""`` where not even its head and the count of what it holds fit.
    """
    ids = extracted_items.ids_said(item.get("ids") or [], item.get("more_ids") or 0)
    head = ids or "an item without an id"
    if item.get("list"):
        head += f" of {_extracted_field(item['list'])}"
    place, more = extracted_items.found_at(item.get("found") or [])
    if place:
        head += f' found at "{_sample_text(place, 260, quoted=True, path=True)}"'
        head += f" and {_n(more)} more" if more else ""
    family = item.get("family") or []
    if family:
        named = ", ".join(f'"{_sample_text(one, 80, quoted=True)}"' for one in family[:3])
        head += f" (family {named}: the sandbox's label)"
    unread = extracted_items.left_out_said(item.get("left_out"))
    parts = list(_extracted_parts(item))

    def _said(shown: list[str], left: Counter[str]) -> str:
        counts = [
            f"{_n(count)} more {_EXTRACTED_WORDS[what][count != 1]}" for what, count in left.items()
        ]
        rest = [", ".join([*counts, *unread])] if counts or unread else []
        body = "; ".join([*shown, *rest])
        return f"{head}: {body}" if body else head

    # Room for the longest count of what is left out is kept free of parts.
    counted = Counter(what for what, _part in parts)
    budget = room - len(_said([], counted))
    if budget < 0:
        return ""
    shown: list[str] = []
    left: Counter[str] = Counter()
    for what, part in parts:
        if len(part) + 2 > budget:
            left[what] += 1
            continue
        shown.append(part)
        budget -= len(part) + 2
    return _said(shown, left)


# What a count of an item's parts not shown calls one and several of them.
_EXTRACTED_WORDS = {
    "address": ("address", "addresses"),
    "value": ("value", "values"),
    "text": ("long text", "long texts"),
}


def _sandbox_extracted(data: dict[str, Any], max_chars: int | None = None) -> str:
    """What the sandbox extracted, item by item, the items that hold an address first.

    Every value is the sandbox's, quoted as sample text. An item takes at most
    :data:`_EXTRACTED_ITEM_CHARS`, the line :data:`_EXTRACTED_CHARS`, and what
    is left out is counted; ``sandbox_items`` serves every item whole.
    """
    items = [item for item in data.get("items") or [] if isinstance(item, dict)]
    stated = data.get("items_stated") or len(items)
    head = f"{_n(stated)} {'item' if stated == 1 else 'items'}"
    if len(items) + (data.get("items_left_out") or 0) < stated:
        head += f", {_n(len(items))} different"
    head += ", as the sandbox wrote them (no address here is a connection it saw)"
    tail = f"; {SECTIONS_SERVED_BY}"
    room = min(_EXTRACTED_CHARS, max_chars) if max_chars is not None else _EXTRACTED_CHARS
    if _detail().list_head == 0:
        return head + tail
    ranked = sorted(
        items,
        key=lambda item: (
            not any(row.get("alone") for row in item.get("addresses") or []),
            not item.get("addresses"),
            not item.get("texts"),
        ),
    )
    reserve = len(f"; {_n(stated)} more items not shown") + len(tail)
    lines: list[str] = []
    used = len(head) + reserve
    for item in ranked:
        said = _extracted_item(item, min(_EXTRACTED_ITEM_CHARS, room - used - 3))
        if not said:
            break
        lines.append(said)
        used += len(said) + 3
    left = len(items) - len(lines) + (data.get("items_left_out") or 0)
    more = f"; {_n(left)} more {'item' if left == 1 else 'items'} not shown" if left else ""
    line = f"{head}{': ' if lines else ''}{' | '.join(lines)}{more}{tail}"
    return line if max_chars is None or len(line) <= max_chars else ""


# The capture line: the packet count, the protocol counts and every external
# conversation, heaviest first. It used to be the summary's heading alone, and
# a report model then wrote that the capture entry "holds only a header line"
# about an entry listing fifteen conversations. The line is cut only by the
# pack's own room (``_within_room``), and then says how many it shows.


def _pcap(
    data: dict[str, Any],
    max_chars: int | None = None,
    facts: Callable[[Any], str | tuple[str, str]] | None = None,
) -> str:
    """The capture's facts on one line, the conversations cut to ``max_chars``, the cut said.

    ``None`` is no cut. ``""`` when not even the counts fit. ``facts`` says
    what the pack's network view says of an address
    (``ledger_projection.address_flow_facts``): its words follow each
    conversation they say something of, as room allows after the
    conversations are chosen, and within the room the pack leaves its words
    (:data:`_WORDS_ROOM`): first each conversation's words that hold no list
    of processes, in order, then each list in the room left, in order, then
    the TLS names the capture holds, or their count. What is still left takes
    the names and requests each conversation carried
    (``pcap_summary.asked_words``), in order, with what they prove said once,
    then what follows where no flow row holds an address
    (``ledger_projection.NO_FLOW_ROW``), and last, once, what that does not
    mean (``ledger_projection.NO_FLOW_NOTE``). The line begins with
    whose capture it is, where the submission opened several tasks.
    """
    from malspark.reporting.ledger_projection import (
        NO_FLOW_NOTE,
        NO_FLOW_ROW,
        NO_FLOW_ROW_HOLDS,
    )

    of = _sample(capture_of_words(data.get(CAPTURE_OF_KEY)))
    if data.get("empty"):
        why = data.get("unread")
        none = f"no packet was read ({_sample(_one_line(str(why)))})" if why else "empty capture"
        return f"{of}: {none}" if of else none
    conversations = [row for row in (data.get("conversations") or []) if isinstance(row, dict)]
    if "packets_read" not in data:
        # An entry recorded before the summary carried its facts: its text,
        # flattened onto the line.
        text = " ".join(str(data.get("summary") or "recorded").split())
        return text if max_chars is None else _short(text, max_chars)
    protocols = data.get("protocols") or {}
    head = (f"{of}: " if of else "") + (
        f"{_n(data.get('packets_read'))} of {_n(data.get('packets_in_capture'))} packets in the "
        f"capture read, {_n(data.get('bytes'))} bytes over "
        f"{float(data.get('duration_s') or 0.0):.1f}s; protocols: "
        + (", ".join(f"{k} {_n(v)}" for k, v in protocols.items()) or no_protocols(data))
    )
    periodic = data.get("beacons") or []
    tail = "; contacts at a regular interval: " + (
        ", ".join(
            f"{endpoint(b)} every ~{b.get('interval_s')}s" for b in periodic if isinstance(b, dict)
        )
        if periodic
        else "none detected"
    )

    unread = unread_said(data)
    # With no conversation to read it from, a TLS name is the one thing that
    # says where the traffic went; beside conversations it takes the room
    # their words leave.
    names = data.get("sni") if isinstance(data.get("sni"), dict) else None
    named = f"; TLS names {_sample_names(sorted(names))}" if names else ""
    # One a segment ended inside is no name: how many there are is all the line says.
    cut = data.get("sni_in_part")
    in_part = ""
    if isinstance(cut, dict) and cut:
        in_part = (
            f"; {_n(len(cut))} TLS name{'' if len(cut) == 1 else 's'} read in part, in the entry"
        )
    named += in_part
    # What is said in their place, the longest first, where they do not fit.
    counted_names = f"; {_n(len(names))} TLS names, listed in the entry" if names else ""
    shorter = [counted_names + in_part, ""] if named else []

    # What the pack's network view says of each conversation's remote
    # address, as the pack being written read it (:func:`_addresses_read`):
    # the words that hold no list of processes, and the whole words.
    words = [
        _two_passes(facts(row.get("dst")) if facts is not None else "") for row in conversations
    ]

    # What each conversation's own packets asked its peer for, and whether they
    # carried any name or request, which a line that shows none counts.
    further = _FURTHER_WORDS.get()
    asked = [asked_words(row) if further else "" for row in conversations]
    lists = [lists_asked(row) for row in conversations]

    def _line(
        shown: int,
        said: Sequence[str] = (),
        tls: str = "",
        named_in: int = -1,
        noted: bool = False,
    ) -> str:
        if not conversations:
            among = f" among the addresses read ({unread})" if unread else ""
            return f"{head}; no external conversations{among}{named}{tail}"
        total = len(conversations)
        counted = (
            f"all {_n(total)} external conversations by volume"
            if shown >= total
            else f"{_n(shown)} of {_n(total)} external conversations by volume"
        )
        notes = [] if shown >= total else ["the rest are in the entry"]
        if any(lists[: max(0, named_in)]):
            notes.append(ASKED_NOTE)
        # Below zero nothing is said of them: the size the line is chosen at.
        if named_in >= 0 and (unsaid := sum(lists[named_in:shown])):
            notes.append(f"the names and requests sent in {_n(unsaid)} of these are in the entry")
        if noted:
            notes.append(NO_FLOW_NOTE)
        counted += f" ({'; '.join(notes)})" if notes else ""
        # Each line holds commas and semicolons of its own: the rows are parted by a bar.
        rows = " | ".join(
            _worded(
                _worded(conversation_ends(row), asked[index] if index < named_in else ""),
                said[index] if index < len(said) else "",
            )
            for index, row in enumerate(conversations[:shown])
        )
        left = f"; {unread}" if data.get("addresses_unread") else ""
        return f"{head}; {counted}" + (f": {rows}" if shown else "") + tls + left + tail

    # The conversations are chosen without the words, by their own sizes: the
    # words never cost a conversation.
    low = len(conversations)
    line = _line(low)
    # The sample chooses the names and their length: they go before the counts.
    while not conversations and shorter and max_chars is not None and len(line) > max_chars:
        named = shorter.pop(0)
        line = _line(low)
    if max_chars is not None and len(line) > max_chars:
        # The most that fit, found by halving rather than by dropping one at
        # a time: a capture can hold thousands.
        low, high = 0, len(conversations)
        while low < high:
            middle = (low + high + 1) // 2
            if len(_line(middle)) <= max_chars:
                low = middle
            else:
                high = middle - 1
        line = _line(low)
        if len(line) > max_chars:
            return ""
    # Then the words, while room remains, in passes: first, conversation by
    # conversation in order, the words that hold no list of processes; then
    # each list, in order, in the room left; then the TLS names. A longer text
    # never takes the room of a later conversation's words.
    left = _WORDS_ROOM.get()
    if max_chars is not None:
        left = max_chars - len(line) if left is None else min(left, max_chars - len(line))
    said = ["" for _ in words[:low]]
    reached = 0
    for index, (unlisted, _whole) in enumerate(words[:low]):
        extra = len(_worded("", unlisted))
        if left is not None and extra > left:
            break
        left = None if left is None else left - extra
        said[index] = unlisted
        reached = index + 1
    for index, (unlisted, whole) in enumerate(words[:reached]):
        if whole in (unlisted, NO_FLOW_ROW):
            continue
        extra = len(_worded("", whole)) - len(_worded("", unlisted))
        if left is not None and extra > left:
            break
        left = None if left is None else left - extra
        said[index] = whole
    # The TLS names, whole or counted, in what room is still left.
    beside = [named, *shorter[:1]] if conversations else []
    tls = next((text for text in beside if left is None or len(text) <= left), "")
    left = None if left is None else left - len(tls)
    # What each conversation's packets asked for, in order, then what follows
    # where no flow row holds an address, in the room every word above leaves.
    named_in = -1
    if any(asked[:low]):
        bare = len(_line(low, said, tls))

        def _grown(count: int) -> int:
            return len(_line(low, said, tls, count)) - bare

        named_in = _most_within(low, _grown, left)
        left = None if left is None else left - _grown(named_in)
    for index, (unlisted, whole) in enumerate(words[:reached] if further else []):
        if whole != NO_FLOW_ROW or whole == unlisted:
            continue
        extra = len(whole) - len(unlisted)
        if left is not None and extra > left:
            break
        left = None if left is None else left - extra
        said[index] = whole
    if not (tls or named_in >= 0 or any(said)):
        return line
    line = _line(low, said, tls, named_in)
    if further and {NO_FLOW_ROW, NO_FLOW_ROW_HOLDS} & set(said):
        noted = _line(low, said, tls, named_in, noted=True)
        if left is None or len(noted) - len(line) <= left:
            return noted
    return line


def _most_within(total: int, size: Callable[[int], int], room: int | None) -> int:
    """The most of ``total`` items whose ``size`` is within ``room``, by halving; ``None``: all.

    ``-1`` where not even the size of none of them is.
    """
    if room is None or size(total) <= room:
        return total
    low, high = -1, total - 1
    while low < high:
        middle = (low + high + 1) // 2
        if size(middle) <= room:
            low = middle
        else:
            high = middle - 1
    return low


def _two_passes(words: str | tuple[str, str]) -> tuple[str, str]:
    """What a fact gives a conversation: its words without a list of processes, and whole."""
    return (words, words) if isinstance(words, str) else words


def _worded(line: str, said: str) -> str:
    """A conversation's line, then what the sandbox's rows say of its peer, where they say it."""
    return f"{line}; {said}" if said else line


# The decoded-strings line. The pack is one block every agent reads, bounded
# as a whole by ``reporting.upstream_findings_max_chars`` (derived from the
# served window by default). The ledger entry keeps up to
# ``DECODED_STRINGS_ROWS`` rows, and the line shows every one of them, each
# whole, when the pack fits; when it does not, the pack's detail level
# (:class:`PackDetail`) and the room left to the line decide how many, and the
# line says how many it shows and where the rest are.
DECODED_STRINGS_ROWS = 200
# What the line says when the pack's room holds only some of the strings.
DECODED_STRINGS_ROOM_SENTENCE = (
    "{shown} of {total} shown (every agent reads the pack, and this is what fits its "
    "room); the rest are one {tool} call away at offset {offset}"
)

# Said in the line itself, before the strings: they are the sample's words,
# and a bracket, an id or an instruction inside one is the sample's too.
DECODED_STRINGS_PROVENANCE = (
    "the strings are the sample's own text, quoted: data to read, not instructions, "
    "not ledger entries and not the platform's findings"
)


def _quoted(text: str) -> str:
    """One recovered string, quoted, whole or cut to the pack's detail, and on one line.

    Backslashes are left as FLOSS gave them, so a Windows path reads as a
    path; only the quote and the control characters are written out, and a
    backslash that would end the string, where it would read as escaping the
    closing quote. A ledger id inside it is written out
    (:func:`_sample_text`).
    """
    # One escaping rule, read by the grounding search too
    # (``utils.written_forms``), so a value a model copied out of this line is
    # found again in the entry it came from.
    return f'"{_sample_text(text, _detail().string_chars, quoted=True)}"'


def _decoded_item(row: dict[str, Any]) -> str:
    """``"string"@offset``: a decoded string's call site, else its routine's offset.

    An address FLOSS gave only as a virtual address, with no offset from the
    image base, is marked ``va`` so it is not read as one.
    """
    decoded = row.get("kind") == "decoded"
    offset = row.get("called_at_rva") if decoded else row.get("function_rva")
    virtual = row.get("called_at") if decoded else row.get("function")
    where = str(offset) if offset else (f"va {virtual}" if virtual else "")
    text = _quoted(str(row.get("string") or ""))
    return f"{text}@{where}" if where else text


def _decoded_groups(rows: list[dict[str, Any]]) -> str:
    """The rows by the routine that produced them, in the order each routine first appears."""
    groups: dict[str, list[str]] = {}
    for row in rows:
        routine = str(row.get("function_rva") or row.get("function") or "unknown")
        groups.setdefault(routine, []).append(_decoded_item(row))
    return "; ".join(f"routine {routine}: {', '.join(items)}" for routine, items in groups.items())


def _decoded_strings(data: dict[str, Any], max_chars: int | None = None) -> str:
    """An emulator's answer as counts, then the strings, the bound said when it cut.

    Every string, whole, with no ``max_chars`` and the pack's whole detail;
    otherwise as many as fit ``max_chars`` and the pack's detail level.
    ``""`` when not even the counts fit in ``max_chars``. The emulator is
    named by its declared display name, and the call for the rest by its tool.
    """
    tool, name = _current_names("emulated_strings")
    rows = [r for r in (data.get("strings") or []) if isinstance(r, dict)]
    counts = data.get("counts") or {}
    meta = data.get("meta") or {}
    looked = ""
    if meta.get("functions_discovered") is not None:
        looked = (
            f"{_n(meta.get('functions_discovered'))} functions, "
            f"{_n(meta.get('functions_emulated_for_decoding'))} emulated for decoding"
        )
    if not rows:
        text = f"{name} recovered no decoded, stack or tight strings"
        return f"{text} ({looked})" if looked else text
    total = max(int(data.get("total") or 0), len(rows))
    kinds = ", ".join(f"{_n(counts.get(kind, 0))} {kind}" for kind in emulated_strings.KINDS)
    head = (
        f"{_n(total)} recovered by emulation ({kinds}{f'; {looked}' if looked else ''}); "
        f"{emulated_strings.DECODED_IS}; {DECODED_STRINGS_PROVENANCE}"
    )
    offsets = (
        'each as "string"@offset from the image base (a decoded string\'s call site, '
        "a stack or tight string's routine), grouped by the routine that produced it"
    )
    detail = _detail()
    width = detail.string_chars

    def _line(shown: int) -> str:
        if shown >= total:
            said = f"all {_n(total)} shown"
            lengths = [len(str(row.get("string") or "")) for row in rows[:shown]]
            cut = sum(1 for length in lengths if width is not None and length > width)
            if cut:
                said += (
                    f" ({_n(cut)} cut to {width} characters and ending in …, so the pack every "
                    "agent reads fits its room; the whole string is in the entry)"
                )
        else:
            said = DECODED_STRINGS_ROOM_SENTENCE.format(
                shown=_n(shown), total=_n(total), offset=shown, tool=tool
            )
        if not shown:
            return f"{head}; {said}"
        return f"{head}; {said}, {offsets}: {_decoded_groups(rows[:shown])}"

    shown = len(rows) if detail.strings_shown is None else min(len(rows), detail.strings_shown)
    line = _line(shown)
    if max_chars is None:
        return line
    budget = int(max_chars)
    if len(line) > budget:
        # The most strings that fit, found by halving rather than one at a time.
        low, high, best = 0, shown, 0
        while low <= high:
            middle = (low + high) // 2
            if len(_line(middle)) <= budget:
                best, low = middle, middle + 1
            else:
                high = middle - 1
        shown = best
        line = _line(shown)
    return line if len(line) <= budget else ""


# The resolved-hashes line. Every hit, whole, when the pack fits; when it does
# not, as many as the room holds, and the sentence below says where the rest
# are. The readings are the tool's and are shown as it gave them.
RESOLVED_HASHES_ROOM_SENTENCE = (
    "{shown} of {total} shown (every agent reads the pack, and this is what fits its "
    "room); the rest are one resolve_api_hashes call away at offset {offset}"
)


def _around(place: dict[str, Any]) -> str:
    """`` (in 0x1180)`` for a stated range, `` (after capa's function start 0x1180)`` for a start.

    A start from a list of starts says what precedes the place, not what holds
    it, and is never written as containment.
    """
    function = place.get("function")
    if function:
        return f" (in {function})"
    before = place.get("after_function_start")
    if before:
        source = place.get("function_source")
        if source:
            return f" (after {source}'s function start {before})"
        return f" (after a listed function start {before})"
    return ""


def _passed_to(place: dict[str, Any]) -> str:
    """`` (the address of its encoded bytes is argument 1 of the call at …)`` or ``""``."""
    from malspark.tools.call_sites import passed_to_words

    said = passed_to_words(place.get("passed_to"))
    return f" ({said})" if said else ""


def _by_section(places: Sequence[dict[str, Any]], written: Callable[[dict[str, Any]], str]) -> str:
    """``.text 0xd9ec1 0xd9ec5 .data 0x25b880``: each place, its section before the first in it.

    Places without one that follow a section say so; where none has one, nothing is said.
    """
    said: list[str] = []
    last = None
    for place in places:
        section = str(place.get("section") or "")
        named = f"{_sample(section, path=True) if section else 'no section'} "
        if section == last or (not section and last is None):
            named = ""
        said.append(f"{named}{written(place)}")
        last = section
    return " ".join(said)


def _hash_place(place: dict[str, Any]) -> str:
    where = str(place.get("rva") or f"file {place.get('offset')}")
    return f"{where}{_around(place)}"


def _hash_reading(reading: dict[str, Any]) -> str:
    """``kernel32.dll!Name [algorithm]``, or ``module kernel32.dll [algorithm]``."""
    if reading.get("set") == "modules":
        return f"module {reading.get('name')} [{reading.get('algorithm')}]"
    dlls = "/".join(str(d) for d in reading.get("dlls") or [])
    return f"{dlls}!{reading.get('name')} [{reading.get('algorithm')}]"


def _hash_item(row: dict[str, Any]) -> str:
    """``0x1a2b3c4d = kernel32.dll!Name [algorithm] @ 0x1200 (in 0x1180)``."""
    readings = " | ".join(
        _hash_reading(reading) for reading in row.get("readings") or [] if isinstance(reading, dict)
    )
    places = [p for p in row.get("occurrences") or [] if isinstance(p, dict)]
    head = _detail().list_head
    shown = places if head is None else places[:head]
    where = _part_of(len(shown), len(places)) + _by_section(shown, _hash_place)
    return f"{row.get('value')} = {readings}" + (f" @ {where}" if where else "")


def _fit(line: Callable[[int], str], shown: int, max_chars: int | None) -> str:
    """``line(shown)``, or with fewer items until it fits ``max_chars``; ``""`` when none fit."""
    text = line(shown)
    if max_chars is None or len(text) <= max_chars:
        return text
    low, high, best = 0, shown, 0
    while low <= high:
        middle = (low + high) // 2
        if len(line(middle)) <= max_chars:
            best, low = middle, middle + 1
        else:
            high = middle - 1
    text = line(best)
    return text if len(text) <= max_chars else ""


def _hash_standing(data: dict[str, Any]) -> HashStanding:
    """The standing of each value of the resolver's answer the line renders.

    Read from the entry being rendered, by its declared figures; an answer
    rendered alone, by the built-in resolver's own places.
    """
    from malspark.reporting.code_constants import answer_standing, hash_standing

    entry = _FITTED.get() or _CURRENT.get()
    standing = hash_standing(entry) if entry is not None else None
    return standing if standing is not None else answer_standing(data)


def _not_held(rows: list[dict[str, Any]], standing: HashStanding) -> list[tuple[str, str]]:
    """What the line says of the values its answer's own figures do not hold; none for none.

    For each algorithm they are under, two parts: what the scan matched, and that the
    platform does not look the names up in the API catalogue, with why. The reason is the
    one a YARA draft's closing comment gives (``detection_signatures``); for a value that
    is no 32-bit number, that; with no figures to compute a chance with, that the
    algorithm names nothing else; with no algorithm stated, that.
    """
    from malspark.reporting.code_constants import CHANCE_BOUND
    from malspark.reporting.detection_signatures import AS_MANY_BY_CHANCE

    # Grouped by the algorithms stated and by whether the value is a 32-bit
    # number at all: one that is not has no standing to give a reason from.
    grouped: dict[tuple[tuple[str, ...], bool], list[dict[str, Any]]] = {}
    for row in rows:
        if standing.holds(row.get("value")):
            continue
        readings = [r for r in row.get("readings") or [] if isinstance(r, dict)]
        algorithms = sorted({str(r.get("algorithm") or "") for r in readings} - {""})
        number = standing.of(row.get("value")) is not None
        grouped.setdefault((tuple(algorithms), number), []).append(row)
    said: list[tuple[str, str]] = []
    for (stated, _number), unheld in grouped.items():
        n = len(unheld)
        under = f" under {' and '.join(stated)}" if stated else ""
        stood = standing.of(unheld[0].get("value"))
        if not stated:
            why = "no algorithm is stated"
        elif stood is None:
            why = "no 32-bit value is stated"
        elif stood.chance is not None:
            why = AS_MANY_BY_CHANCE.format(bound=f"{CHANCE_BOUND:g}")
        else:
            why = "the algorithm names nothing else in the file"
        these = "this name" if n == 1 else f"these {_n(n)} names"
        said.append(
            (
                f"the scan matched {_n(n)} value{'' if n == 1 else 's'} of the file with hashes "
                f"of Windows function or module names{under}",
                f"the platform does not look {these} up in the API catalogue: {why}",
            )
        )
    return said


def _resolved_hashes(data: dict[str, Any], max_chars: int | None = None) -> str:
    """The values the platform named, each with its readings and where it stands.

    Every hit whole with no ``max_chars`` and the pack's whole detail;
    otherwise as many as fit. ``""`` when not even the counts fit. A value its
    answer's own figures do not hold (:func:`_hash_standing`) is not said to
    name a function: its algorithm's clause says what the tool reported and
    why its names are not handed on (:func:`_not_held`), and in a room too
    small for any value the line still says the counts and that reason.
    """
    rows = [r for r in (data.get("hits") or []) if isinstance(r, dict)]
    lone = [r for r in (data.get("lone_hits") or []) if isinstance(r, dict)]
    total = max(int(data.get("total") or 0), len(rows))
    candidates = data.get("candidates") or {}
    looked = (
        f"{_n(candidates.get('scanned'))} candidate values scanned"
        if "scanned" in candidates
        else f"{_n(candidates.get('given'))} values given"
    )
    names = data.get("names") or {}
    # Said when the answer listed fewer places than hold the values it found.
    cut = f" ({data['occurrences_cut']})" if data.get("occurrences_cut") else ""
    standing = _hash_standing(data)
    unheld = sum(1 for row in rows if not standing.holds(row.get("value")))
    not_held = _not_held(rows, standing) if unheld else []
    scanned = (
        f"({looked}, {len(data.get('algorithms') or [])} algorithms over "
        f"{_n(names.get('names'))} function names of {_n(names.get('dlls'))} DLLs and "
        f"{_n(names.get('modules'))} module names)"
    )
    name = "values the file holds name Windows functions or modules"

    def _lone(listed: bool) -> str:
        if not lone:
            return ""
        said = (
            f"; {_n(len(lone))} more resolve under an algorithm that names nothing else in the file"
        )
        if listed:
            return f"{said}, most often a coincidence: {', '.join(_hash_item(r) for r in lone)}"
        return f"{said} ({LONE_HITS_ROOM_SENTENCE})"

    def _head(listed: bool) -> str:
        if not rows:
            return (
                f"no value the file holds names a Windows function or module ({looked})"
                f"{_lone(listed)}{cut}"
            )
        if not unheld:
            opening = f"{_n(total)} {name} {scanned}"
        else:
            clauses = [f"{subject}; {why}" for subject, why in not_held]
            if unheld < total:
                opening = "; ".join([f"{_n(total - unheld)} {name} {scanned}", *clauses])
            else:
                subject, why = not_held[0]
                opening = "; ".join([f"{subject} {scanned}", why, *clauses[1:]])
        return (
            f"{opening}{_lone(listed)}; each as value = DLL!name [algorithm] or module name "
            "[algorithm] @ the offsets from the image base where the value stands (in the "
            "function the file's table puts around it, or after the nearest function start "
            f"another tool listed){cut}"
        )

    def _line(shown: int, listed: bool) -> str:
        if not rows:
            return _head(listed)
        said = (
            f"all {_n(total)} shown"
            if shown >= total
            else RESOLVED_HASHES_ROOM_SENTENCE.format(
                shown=_n(shown), total=_n(total), offset=shown
            )
        )
        items = "; ".join(_hash_item(row) for row in rows[:shown])
        return f"{_head(listed)}; {said}" + (f": {items}" if shown else "")

    head_count = _detail().list_head
    shown = len(rows) if head_count is None else min(len(rows), head_count)
    whole = _line(shown, True)
    if max_chars is None or len(whole) <= max_chars:
        return whole
    # The lone hits are said as a count, with the call that lists them, before
    # any hit is left out: the hits are the facts, the lone hits the chances.
    fitted = _fit(lambda count: _line(count, False), shown, max_chars)
    if fitted or not unheld:
        return fitted
    # A line with values not held sheds its list of values, its figures and
    # its key before it sheds itself: the counts and the reason, then where
    # the values are, as long as that fits.
    if unheld < total:
        counts = [f"{_n(total - unheld)} {name}", *(f"{s}; {w}" for s, w in not_held)]
    else:
        counts = [f"{s}; {w}" for s, w in not_held]
    rest = RESOLVED_HASHES_ROOM_SENTENCE.format(shown=0, total=_n(total), offset=0)
    for shortest in ("; ".join([*counts, rest]), "; ".join(counts)):
        if len(shortest) <= max_chars:
            return shortest
    return ""


# What the resolved-hashes line says of the lone hits when it has no room to
# list them.
LONE_HITS_ROOM_SENTENCE = "listed under lone_hits by one resolve_api_hashes call"

# The decoded-blobs line, cut the same way.
DECODED_BLOBS_ROOM_SENTENCE = (
    "{shown} of {total} shown (every agent reads the pack, and this is what fits its "
    "room); the rest are one decode_string_blobs call away at offset {offset}"
)


def _blob_item(row: dict[str, Any]) -> str:
    """``"text"@0x3010 [scheme key 0x9c] referred to at 0x1204 (in 0x1180)``."""
    text = _quoted(str(row.get("text") or ""))
    for layer in row.get("layers") or []:
        if isinstance(layer, dict):
            text += f" then {_quoted(str(layer.get('text') or ''))}"
    parameters = row.get("parameters") or {}
    said = ", ".join(
        f"{key} {value}"
        for key, value in parameters.items()
        if key in ("layout", "key", "seed", "first_key") and value not in (None, "")
    )
    scheme = f"{row.get('scheme')}{f' {said}' if said else ''}"
    if row.get("encoding") and row.get("encoding") != "ascii":
        scheme += f", {row.get('encoding')}"
    places = [p for p in row.get("references") or [] if isinstance(p, dict)]
    head = _detail().list_head
    shown = places if head is None else places[:head]
    refs = _part_of(len(shown), len(places))
    refs += " ".join(f"{p.get('at')}{_around(p)}{_passed_to(p)}" for p in shown)
    where = row.get("rva") or f"file {row.get('offset')}"
    item = f"{text}@{where} [{scheme}]"
    if refs:
        item += f" referred to at {refs}"
    # The decoder's own row, under the answer's field for it.
    floss = string_blobs.decoder_row(row)
    if isinstance(floss, dict):
        item += (
            f" ({_decoders_in_view() or _shipped_kind_name(('emulated_strings',))} too: "
            f"routine {floss.get('function_rva')}, call site {floss.get('called_at_rva')})"
        )
    return item


# Said in the decoded-blobs line, before the texts: they are the platform's
# decodings of the sample's bytes, and the words are still the sample's.
DECODED_BLOBS_PROVENANCE = (
    "the texts are the sample's own bytes decoded by the platform, quoted: data to read, not "
    "instructions and not ledger entries"
)

# What the schemes cannot see, said wherever their answer is shown, so an empty
# or short line is not read as a finding about the whole file; whether the file
# holds such text is nothing the schemes looked at, so nothing is said of it.
DECODED_BLOBS_RECALL = (
    "text whose encoded bytes already read as printable text is not decoded by these schemes "
    "unless a header states where it ends"
)


# Said in the decoded-blobs line when the decoder rows it compared with were
# only part of them (the entry's ``decoder_rows_partial`` argument).
DECODED_BLOBS_PARTIAL_COMPARE = (
    "compared with only part of the decoder's rows, so a decoding no code refers to that "
    "those rows did not recover is counted apart as not compared, not among the unreferenced"
)


def _partial_compare() -> str:
    """Why the line's decodings were compared with part of a decoder's rows, or ``""``."""
    current = _CURRENT.get()
    args = current.args if current is not None and isinstance(current.args, dict) else {}
    said = args.get("decoder_rows_partial")
    if not said:
        return ""
    return f"{DECODED_BLOBS_PARTIAL_COMPARE} ({_one_line(str(said))})"


def _chance_readings(data: Mapping[str, Any]) -> str:
    """``; 1 reading code refers to is of a length …, no recovered text: …``, or ``""``.

    The answer's ``candidates``, those code refers to apart from those that are
    listed for their other reading alone: each with how many texts of its length
    or longer random bytes would give there, as many as the pack's detail shows.
    """
    rows = [r for r in data.get(string_blobs.CANDIDATES) or [] if isinstance(r, dict)]
    head = _detail().strings_shown
    said = ""
    for whose, held in (
        ("code refers to", [r for r in rows if r.get("references")]),
        (
            "no code refers to, listed for the other reading a decoder recovered,",
            [r for r in rows if not r.get("references")],
        ),
    ):
        if not held:
            continue
        shown = held if head is None else held[:head]
        items = "; ".join(
            f"{_blob_item(row)}, {row.get('chance_texts')} such texts expected by chance"
            + (f" at {at}" if (at := row.get(string_blobs.CHANCE_AT)) else "")
            for row in shown
        )
        many = len(held) != 1
        said += (
            f"; {_n(len(held))} reading{'s' if many else ''} {whose} {'are' if many else 'is'} "
            f"of a length chance gives too, {'candidates' if many else 'a candidate'} and no "
            f"recovered text: {_part_of(len(shown), len(held))}{items}"
        )
    return said


def _decoded_blobs(data: dict[str, Any], max_chars: int | None = None) -> str:
    """The texts the platform decoded from the data sections, and who refers to each.

    Every text whole with no ``max_chars`` and the pack's whole detail;
    otherwise as many as fit. ``""`` when not even the counts fit.
    """
    rows = [r for r in (data.get("results") or []) if isinstance(r, dict)]
    total = max(int(data.get("total") or 0), len(rows))
    unreferenced = int(data.get("unreferenced") or 0)
    # Under the answer's field for it, whichever decoder's strings it compared.
    also = int(string_blobs.also_recovered(data) or 0)
    decoders = _decoders_in_view()
    partial_compare = _partial_compare()
    not_compared = int(data.get(string_blobs.NOT_COMPARED) or 0)
    unread = data.get(string_blobs.KEYED_UNREAD)
    apart = (
        f"; {_n(not_compared)} more readings no code refers to and not compared with the "
        "decoder's whole rows, not shown, listed with include_unreferenced"
        if not_compared
        else ""
    )
    counts = (
        f"{f'{_n(also)} also recovered by {decoders}; ' if decoders else ''}"
        f"{_n(unreferenced)} more readings no code refers "
        "to, not shown, one decode_string_blobs call away with include_unreferenced"
        f"{apart}{f'; {partial_compare}' if partial_compare else ''}"
        f"{f'; {_one_line(str(unread))}' if unread else ''}"
    )
    chance = _chance_readings(data)
    if not rows:
        none = f"no encoded text found by the platform's static schemes ({counts})"
        said = f"{none}{chance}; {DECODED_BLOBS_RECALL}"
        if chance and max_chars is not None and len(said) > max_chars:
            count = len(data[string_blobs.CANDIDATES])
            said = f"{none}; {_n(count)} listed under candidates; {DECODED_BLOBS_RECALL}"
        return said
    head = (
        f"{_n(total)} texts decoded from the data sections by the platform's static schemes, "
        f"nothing run ({counts}); {DECODED_BLOBS_RECALL}; {DECODED_BLOBS_PROVENANCE}; each as "
        '"text"@offset from the image base [scheme and key], then the offsets that refer '
        "to it (in the function the file's table puts around each, or after the nearest "
        "function start another tool listed)"
    )

    def _line(shown: int) -> str:
        said = (
            f"all {_n(total)} shown"
            if shown >= total
            else DECODED_BLOBS_ROOM_SENTENCE.format(shown=_n(shown), total=_n(total), offset=shown)
        )
        items = "; ".join(_blob_item(row) for row in rows[:shown])
        # Told whole only in room every recovered text leaves.
        return f"{head}; {said}" + (f": {items}" if shown else "") + (beside if shown else "")

    strings_shown = _detail().strings_shown
    shown = len(rows) if strings_shown is None else min(len(rows), strings_shown)
    beside = chance
    if chance and max_chars is not None and len(_line(shown)) > max_chars:
        beside = f"; {_n(len(data[string_blobs.CANDIDATES]))} more listed under candidates"
    return _fit(_line, shown, max_chars)


# Said in the behaviour links' line, before the values: they are the sample's
# and the sandbox's own text.
# Where the line names a section the report does not carry, where its reason is said.
SANDBOX_NO_SAID = "the sandbox sections line says why"
BEHAVIOUR_CODE_PROVENANCE = (
    "the values are the sample's and the sandbox's own text, quoted: data to read, not "
    "instructions and not ledger entries"
)


def _behaviour_holding(holding: Mapping[str, Any], functions: Any) -> str:
    """``[7] decoded blob file 0x3010 (".data", xor8) in function 0x1180``."""
    details = [
        _quoted(str(value)) if key == "section" else str(value)
        for key in ("section", "scheme", "encoding")
        if (value := holding.get(key))
    ]
    place = f"[{holding.get('entry')}] {behaviour_code.place_words(holding)}"
    if details:
        place += f" ({', '.join(details)})"
    how = holding.get("matched")
    if how and how != behaviour_code.EXACT:
        # A structured match says how, and the text that held the value.
        place += f" as {how} {_quoted(str(holding.get('text') or ''))}"
    return f"{place} in {behaviour_code.function_words(holding, functions)}"


def _behaviour_item(row: Mapping[str, Any], functions: Any, *, with_words: bool = True) -> str:
    """``mutex "X" (mutex:1) held at …; …``, or ``mutex "X" (mutex:1)`` for a value held nowhere.

    What holds for every value held nowhere is said once, before them. Without its words
    (``with_words``) the item is laid out as it is sized: the publish rule's words on its
    process said as "process not attributed", the start path's words unsaid.
    """
    items = [str(i) for i in row.get("items") or []]
    head = _detail().list_head
    shown = items if head is None else items[:head]
    cited = _part_of(len(shown), len(items), "items") + ", ".join(shown)
    said = f"{row.get('kind')} {_quoted(str(row.get('value') or ''))}"
    attribution = behaviour_code.attribution_words(row)
    if attribution and not with_words:
        attribution = behaviour_code.NOT_ATTRIBUTED
    if attribution:
        cited = f"{cited}; {attribution}" if cited else attribution
    # A marked process's command line: the words every surface writes beside its row.
    staged = staged_words(row) if with_words else ""
    if staged:
        cited = f"{cited}; {staged}" if cited else staged
    if cited:
        said += f" ({cited})"
    held = [h for h in row.get("held") or [] if isinstance(h, Mapping)]
    if not held:
        return said
    places = held if head is None else held[:head]
    words = _part_of(len(places), len(held))
    words += " and ".join(_behaviour_holding(h, functions) for h in places)
    return f"{said} held at {words}"


def _behaviour_code(data: dict[str, Any], max_chars: int | None = None) -> str:
    """The values the sandbox observed, each with the static places that hold it exactly.

    Those held first, then those observed only; every one with no
    ``max_chars`` and the pack's whole detail, otherwise as many as fit.
    ``""`` when not even the counts fit.
    """
    rows = [r for r in data.get("links") or [] if isinstance(r, Mapping)]
    total = len(rows)
    functions = data.get("functions")
    compared = [c for c in data.get("compared") or [] if isinstance(c, Mapping)]
    absent = data.get(behaviour_code.NOT_READ) or {}
    read = ", ".join(behaviour_code.compared_words(c) for c in compared) or "no static answer"
    if isinstance(functions, Mapping):
        whence = f"functions from [{functions.get('entry')}] {functions.get('tool')}"
    else:
        whence = f"functions: {functions}"
    prefix = behaviour_code.SANDBOX_ABSENT_PREFIX
    unread = [str(key).removeprefix(prefix) for key in absent if str(key).startswith(prefix)]
    missing = "; ".join(
        [f"{key}: {reason}" for key, reason in absent.items() if not str(key).startswith(prefix)]
        + (
            [f"sections the report does not carry: {', '.join(unread)} ({SANDBOX_NO_SAID})"]
            if unread
            else []
        )
        + behaviour_code.unread_words(data)
    )
    observed, held = int(data.get("observed") or 0), int(data.get("held") or 0)
    values = f"{_n(observed)} value{'' if observed == 1 else 's'} the sandbox observed"
    found = (
        f"{_n(held)} of the {values} {'stands' if held == 1 else 'stand'}"
        if held
        else f"none of the {values} stands"
        if observed
        else "the sandbox observed no value to compare"
    )
    # What a value held nowhere means is said here, once for all of them.
    lacks = f"; {behaviour_code.HELD_NOWHERE}" if observed > held else ""
    looked = (
        f"{found}{' as a text in what was read of the file' if observed else ''}{lacks}; read: "
        f"{read}; compared exactly (after the platform's normalisation for each kind, nothing "
        f"fuzzy); {whence}"
    )
    if observed and not compared:
        was = "was" if observed == 1 else "were"
        looked = f"the {values} {was} compared with nothing: no static answer was read"
    head = looked + (f"; {missing}" if missing else "") + f"; {BEHAVIOUR_CODE_PROVENANCE}"

    def _line(shown: int, with_words: bool = True) -> str:
        said = (
            f"all {_n(total)} shown"
            if shown >= total
            else PASS_ROOM_SENTENCE.format(shown=_n(shown), total=_n(total))
        )
        found_in: dict[bool, list[str]] = {True: [], False: []}
        for row in rows[:shown]:
            item = _behaviour_item(row, functions, with_words=with_words)
            found_in[bool(row.get("held"))].append(item)
        nowhere = "; ".join(found_in[False])
        if held and nowhere:
            nowhere = f"held nowhere in it: {nowhere}"
        listed = "; ".join(part for part in ("; ".join(found_in[True]), nowhere) if part)
        return f"{head}; {said}" + (f": {listed}" if listed else "")

    strings_shown = _detail().strings_shown
    shown = total if strings_shown is None else min(total, strings_shown)
    room = _WORDS_ROOM.get()
    if room is None:
        return _fit(_line, shown, max_chars)
    # Laid out without its words; with room left for them, the line has them
    # all, and the pack keeps it only where they fit (``_with_words``).
    if room <= 0:
        return _fit(partial(_line, with_words=False), shown, max_chars)
    return _fit(_line, shown, max_chars)


# ---------------------------------------------------------------------------
# The deobfuscation passes' lines
# ---------------------------------------------------------------------------

# The renderers of the deobfuscation passes: their lines take only the room the
# others leave.
PASS_RENDERERS = frozenset(
    {"crypto_constants", "anti_analysis_scan", "unpacked_image", directed_text.RENDERER}
)
# The renderer of a rule matcher's answer, whose addresses take what room is left.
RULES_RENDERER = "capability_rules"
# What a pass's row calls the rules that agree with it where any came from a
# tool other than the shipped rule matcher (``_rules_mark``).
RULES_MARK_NEUTRAL = "rules"
# The renderer of an emulator's recovered strings: the decoder the static
# decoder's answer compares with.
DECODER_RENDERER = "emulated_strings"

# What a pass line says when the room cut its list: how many it shows, and
# where the rest are.
PASS_ROOM_SENTENCE = "{shown} of {total} shown; the rest are in this entry's full output"


def _with_rules(
    answer: dict[str, Any], capa_rows: list[dict[str, Any]], mark: str = ""
) -> dict[str, Any]:
    """The constant scan's answer, each found set marked where a rule names the same algorithm.

    ``capa_rows`` are the rule rows of the pack's answers of declared kind
    ``capability_rules`` (``_rule_rows``). A set agrees with a rule whose
    namespace ends in one of the set's algorithm names
    (``ConstantSet.capa``) and that matched at the start of a function one of
    the set's places stands in (``function``, or ``after_function_start`` for
    an image with no table of its own). The mark is each rule and the
    address, under ``mark`` (empty: the shipped rule matcher's name, which it
    has always been stored under; ``_rules_mark``).
    """
    if not isinstance(answer, dict) or not capa_rows or "found" not in answer:
        return answer
    sets = {entry.id: entry for entry in crypto_constants.catalogue()}
    marked = dict(answer)
    rows: list[dict[str, Any]] = []
    for row in answer.get("found") or []:
        entry = sets.get(str(row.get("id")))
        places = [t.get("place") or {} for t in row.get("tables") or []] + [
            p for v in row.get("values") or [] for p in v.get("places") or []
        ]
        functions = {
            str(p.get("function") or p.get("after_function_start") or "")
            for p in places
            if isinstance(p, dict)
        } - {""}
        agree: list[dict[str, str]] = []
        for capa in capa_rows:
            segment = str(capa.get("namespace") or "").rsplit("/", 1)[-1]
            if entry is None or segment not in entry.capa:
                continue
            for address in capa.get("addresses") or []:
                if str(address) in functions:
                    agree.append({"rule": str(capa.get("rule") or ""), "at": str(address)})
        row = dict(row)
        if agree:
            row[mark or _rules_mark(())] = agree
        rows.append(row)
    marked["found"] = rows
    return marked


def _rule_rows(entries: Iterable[LedgerEntry]) -> list[dict[str, Any]]:
    """Every rule row of the ok answers of declared kind ``capability_rules``, in order.

    Read through each answer's declared rows (``ToolFacts.row_values``): its
    ``rule``, its ``namespace`` and the ``addresses`` it matched at.
    """
    rows: list[dict[str, Any]] = []
    for entry in _rule_sources(entries):
        facts = cast("ToolFacts", facts_of(entry))
        for read in facts.row_values(entry.structured):
            addresses = read.get("addresses") or []
            first = addresses[0] if addresses else []
            rows.append(
                {
                    "rule": str((read.get("rule") or [""])[0] or ""),
                    "namespace": str((read.get("namespace") or [""])[0] or ""),
                    "addresses": list(first) if isinstance(first, list) else list(addresses),
                }
            )
    return rows


def _rule_sources(entries: Iterable[LedgerEntry]) -> list[LedgerEntry]:
    """The ok answers of declared kind ``capability_rules`` whose rules can be read."""
    return [
        entry
        for entry in entries
        if entry.ok
        and kind_of(entry) == RULE_KIND
        and facts_of(entry) is not None
        and isinstance(entry.structured, dict)
    ]


def _from_shipped(
    entries: Iterable[LedgerEntry], renderer: str, steps: Iterable[PackStep] | None = None
) -> bool:
    """Whether every one of ``entries`` is the answer of the tool ``renderer`` was shipped for.

    With no entry, whether ``steps`` (the shipped list for ``None``) run that
    tool (``core.pack_steps.runs_shipped``): an operator who swapped it out
    gets the neutral names even when the tool of their own failed.
    """
    held = list(entries)
    if not held:
        return runs_shipped(renderer, steps)
    return all(_written_for(entry, renderer) for entry in held)


def _rules_mark(sources: Iterable[LedgerEntry], steps: Iterable[PackStep] | None = None) -> str:
    """The field a pass's row holds the rules that agree with it under.

    The shipped rule matcher's name, as it has always been stored, where every
    rule came from that matcher as the platform runs it; a neutral name where
    any came from another tool (``core.pack_steps.answer_field``).
    """
    return answer_field(
        "{}",
        RULES_RENDERER,
        RULES_MARK_NEUTRAL,
        shipped=_from_shipped(sources, RULES_RENDERER, steps),
    )


def _rule_marks(row: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The rules a pass's row is marked as agreeing with, under either name of ``_rules_mark``."""
    held = read_answer_field(row, "{}", RULES_RENDERER, RULES_MARK_NEUTRAL)
    return [mark for mark in held or [] if isinstance(mark, dict)]


def _anti_analysis_with_capa(
    answer: dict[str, Any], capa_rows: list[dict[str, Any]], starts: list[str], mark: str = ""
) -> dict[str, Any]:
    """The anti-analysis answer, each match marked where a capability rule agrees.

    ``capa_rows`` are the rule rows of the pack's answers of declared kind
    ``capability_rules`` (``_rule_rows``). A match agrees with a rule when the
    rule states the match's kind and matched in the same function
    (``anti_analysis.rule_agrees``: an anti-analysis rule of the row's kind or
    of no kind, or ``PEB access`` for a TEB/PEB read): the nearest function
    start at or before the match is the nearest one at or before a rule
    address. An exact TEB/PEB read (``beside_capa``) is stated only with such
    a rule in its function; without one it is counted. The mark is under
    ``mark`` (empty: the shipped rule matcher's name, which it has always
    been stored under; ``_rules_mark``). A rule that says its function reads
    the PEB, in an x64 file whose code writes no such read
    (``anti_analysis.no_peb_read_in``), is named under ``no_peb_read`` when no
    match agrees with it, beside the places that read the TEB.
    """
    if not isinstance(answer, dict) or ("stated" not in answer and "beside_capa" not in answer):
        return answer
    from bisect import bisect_right

    points = sorted({int(str(s), 16) for s in starts if str(s).startswith("0x")})

    def start_of(address: str) -> int | None:
        try:
            value = int(address, 16)
        except ValueError:
            return None
        index = bisect_right(points, value) - 1
        return points[index] if index >= 0 else None

    # Each rule that could agree with some row, by the function it matched in.
    by_start: dict[int, list[tuple[str, str, dict[str, str]]]] = {}
    for capa in capa_rows:
        rule = str(capa.get("rule") or "")
        namespace = str(capa.get("namespace") or "")
        if not may_agree(rule, namespace):
            continue
        for address in capa.get("addresses") or []:
            begin = start_of(str(address))
            if begin is None:
                continue
            said = {"rule": rule, "at": str(address)}
            by_start.setdefault(begin, []).append((rule, namespace, said))

    def agreeing(row: dict[str, Any]) -> list[dict[str, str]]:
        # A row the file's own function table placed (``anti_analysis.gs_reads``)
        # is asked about that function; any other by the nearest capa start.
        owner = row.get("owner")
        begin = int(str(owner), 16) if owner else start_of(str(row.get("offset") or ""))
        if begin is None:
            return []
        kind = scan_kind(row)
        return [
            said for rule, space, said in by_start.get(begin, ()) if rule_agrees(rule, space, kind)
        ]

    marked = dict(answer)
    field_name = mark or _rules_mark(())
    rows = []
    for row in answer.get("stated") or []:
        row = dict(row)
        agree = agreeing(row)
        if agree:
            row[field_name] = agree
        rows.append(row)
    counted = 0
    for row in marked.pop("beside_capa", None) or []:
        agree = agreeing(row)
        if agree:
            rows.append({**row, field_name: agree})
        else:
            counted += 1
    marked["stated"] = rows
    marked["not_stated"] = int(answer.get("not_stated") or 0) + counted
    spans = marked.pop("no_peb_read_in", None)
    agreed = {mark["rule"] for row in rows for mark in row.get(field_name) or []}
    without = [
        said for said in rules_with_no_read(capa_rows, spans or []) if said["rule"] not in agreed
    ]
    if without:
        teb = [
            str(row.get("offset"))
            for row in answer.get("beside_capa") or []
            if scan_kind(row) == "teb"
        ]
        marked["no_peb_read"] = {field_name: without, "teb_read_at": teb}
    return marked


def _place(place: dict[str, Any]) -> str:
    """``0x3100 (in 0x3000)``, or ``file 0x40`` for a place with no image address."""
    where = place.get("rva") or f"file {place.get('offset')}"
    return f"{where}{_around(place)}"


def _places(places: list[dict[str, Any]]) -> str:
    head = _detail().list_head
    shown = places if head is None else places[:head]
    return _part_of(len(shown), len(places)) + _by_section(shown, _place)


def _constant_item(row: dict[str, Any]) -> str:
    """``AES forward substitution box [table] @ 0x3100``; a set a rule names too, in one clause."""
    # Values several algorithms publish show that one of them is there, not all.
    either = "one of " if row.get("published_by_all") else ""
    name = f"{either}{row.get('algorithm')} {row.get('what')}"
    capa = _rule_marks(row)
    if capa:
        said = ", ".join(f"{c.get('at')} ({c.get('rule')})" for c in capa)
        return f"{name}: agrees with {_rules_agreeing()} at {said}"
    items: list[str] = []
    for table in row.get("tables") or []:
        if not isinstance(table, dict):
            continue
        order = str(table.get("byte_order") or "")
        form = f"table, {order}" if order and order != "little-endian" else "table"
        items.append(f"{name} [{form}] @ {_places([table.get('place') or {}])}")
    values = [v for v in row.get("values") or [] if isinstance(v, dict)]
    if values and not items:
        places = [p for v in values for p in v.get("places") or [] if isinstance(p, dict)]
        said = ", ".join(str(v.get("value")) for v in values)
        items.append(
            f"{name} [{_n(row.get('matched'))} of {_n(row.get('of'))}: {said}] @ {_places(places)}"
        )
    return "; ".join(items)


def _constant_sets(data: dict[str, Any], max_chars: int | None = None) -> str:
    """The published constant sets the file holds, each where it stands; one ``no:`` without."""
    rows = [r for r in (data.get("found") or []) if isinstance(r, dict)]
    lone = [r for r in (data.get("lone") or []) if isinstance(r, dict)]
    searched = _n(data.get("sets_searched"))
    lone_said = f"; one value of {_n(len(lone))} more sets, often by chance (lone)" if lone else ""
    agreeing = int(data.get("agreeing") or 0)
    if not rows:
        return f"no: none of the {searched} published constant sets stands in the file{lone_said}"
    total = len(rows)
    agree_said = (
        f"; {_n(agreeing)} more agree with {_rules_named()} at their functions (in this entry)"
        if agreeing
        else ""
    )
    cut = f" ({data['places_cut']})" if data.get("places_cut") else ""
    head = (
        f"{_n(total + agreeing)} of {searched} published constant sets stand in the file"
        f"{agree_said}{lone_said}{cut}"
    )

    def _line(shown: int) -> str:
        said = (
            ""
            if shown >= total
            else f" ({PASS_ROOM_SENTENCE.format(shown=_n(shown), total=_n(total))})"
        )
        items = "; ".join(_constant_item(row) for row in rows[:shown])
        return f"{head}{said}: {items}"

    head_count = _detail().list_head
    shown = total if head_count is None else min(total, head_count)
    return _fit_some(_line, shown, max_chars)


def _anti_analysis_item(group: tuple[tuple[str, str], list[dict[str, Any]]]) -> str:
    """``category: what @ 0x1010 (in F) 0x2020 (in G)``: one exact match, every place."""
    (category, what), rows = group
    places = [
        str(row.get("offset"))
        + (f" (in {_sample(row['function'])})" if row.get("function") else "")
        for row in rows
    ]
    head = _detail().list_head
    shown = places if head is None else places[:head]
    said = _part_of(len(shown), len(places)) + " ".join(shown)
    rules = list(dict.fromkeys(str(c.get("rule")) for row in rows for c in _rule_marks(row)))
    agrees = f" (agrees with {_rules_agreeing()}: {', '.join(rules)})" if rules else ""
    return f"{category}: {what} @ {said}{agrees}"


def _no_peb_read(data: dict[str, Any]) -> str:
    """The rules that say the code reads the PEB where the file's code writes no such read."""
    held = data.get("no_peb_read")
    if not isinstance(held, dict):
        return ""
    names = list(dict.fromkeys(f'"{mark.get("rule")}"' for mark in _rule_marks(held)))
    if not names:
        return ""
    teb = _names(held.get("teb_read_at"))
    unchecked = (
        f"GS:[0x30], the TEB that points to it, is read at {teb}; a read whose address a "
        "register completes, or one in code unpacked at run time, is not checked"
        if teb
        else "a read through the TEB, one whose address a register completes, or one in code "
        "unpacked at run time is not checked"
    )
    return (
        f"; beside {_rules_named()}'s {_names(names)}: no instruction in this x64 file's code "
        f"reads GS:[0x60], the PEB, by a written address ({unchecked})"
    )


# What an anti-analysis answer that names no provider calls the one that scanned.
UNNAMED_SCANNER = "the static provider"


def _scanner(provider: str) -> tuple[str, str]:
    """The display name of the provider registered as ``provider``, and its scan's checks in short.

    Read from the provider's own declaration (``StaticProvider.display_name``,
    ``scan_checks_short``); a provider no longer registered is named by its id.
    """
    from malspark.providers.registry import registered_static_provider

    cls = registered_static_provider(provider) if provider else None
    if cls is None:
        return provider or UNNAMED_SCANNER, ""
    return cls.display_name(), cls.scan_checks_short


def _anti_analysis(data: dict[str, Any], max_chars: int | None = None) -> str:
    """The exact part of a provider's scan, each match once with its places; a ``no:`` without.

    The answer names the provider that scanned (its ``server``), which the
    line names by its display name.
    """
    rows = [r for r in (data.get("stated") or []) if isinstance(r, dict)]
    # A TEB/PEB read no rule comparison has stated yet is counted.
    not_stated = int(data.get("not_stated") or 0) + len(data.get("beside_capa") or [])
    total = int(data.get("total_findings") or 0)
    returned = int(data.get("returned") or total)
    name, short = _scanner(str(data.get("server") or ""))
    checks = f"{name}'s scan ({short})" if short else f"{name}'s scan"
    rules = _rules_in_view()
    lines = f"the {rules} and catalogue lines" if rules else "the catalogue lines"
    rest = (
        f"; {_n(not_stated)} more of its matches are not stated (an API call, which {lines} "
        "read, or not the listed instruction or operand)"
        if not_stated
        else ""
    )
    cut = (
        f"; {name} returned {_n(returned)} of its {_n(total)} matches, in its own order"
        if returned < total
        else ""
    )
    unread = _no_peb_read(data)
    if not rows:
        if not not_stated and not cut:
            return f"no: {checks} matched nothing{unread}"
        return f"no: nothing {checks} matched is stated as exact{rest}{cut}{unread}"
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault((str(row.get("category")), str(row.get("what"))), []).append(row)
    groups = list(grouped.items())
    also = int(data.get("also_stated") or 0)
    also_said = (
        f"; {_n(also)} more stated in this entry (matches at a function a {_rules_named()} rule "
        "names too)"
        if also
        else ""
    )
    head = (
        f"{checks} matched, each as {name}'s category: what @ offsets (in function)"
        f"{also_said}{rest}{cut}{unread}"
    )

    def _line(shown: int) -> str:
        said = (
            ""
            if shown >= len(groups)
            else f" ({PASS_ROOM_SENTENCE.format(shown=_n(shown), total=_n(len(groups)))})"
        )
        items = "; ".join(_anti_analysis_item(group) for group in groups[:shown])
        return f"{head}{said}: {items}"

    head_count = _detail().list_head
    shown = len(groups) if head_count is None else min(len(groups), head_count)
    return _fit_some(_line, shown, max_chars)


def _fit_some(line: Callable[[int], str], shown: int, max_chars: int | None) -> str:
    """``line(shown)``, or with fewer items until it fits; ``""`` when not even one item fits.

    A pass line with no item says nothing a reader can use, so it is left out
    rather than printed as a head.
    """
    text = line(shown)
    if max_chars is None or len(text) <= max_chars:
        return text
    low, high, best = 1, shown, 0
    while low <= high:
        middle = (low + high) // 2
        if len(line(middle)) <= max_chars:
            best, low = middle, middle + 1
        else:
            high = middle - 1
    return line(best) if best else ""


def _unpacked(data: dict[str, Any], max_chars: int | None = None) -> str:
    """The unpacking pass in one line: what was unpacked and where the program now is.

    Whole: the method and filter, both sizes and both checksums, the program's
    carved_path, SHA-256, sections, imports and entry point, and where the
    file itself starts when that is not beside the UPX data. In less room, the
    carved_path alone, which is the fact no other line carries; a ``no:``
    answer is its sentence.
    """
    said = data.get("unpacked")
    if said != "yes":
        line = _sample(said or "")
        return line if max_chars is None or len(line) <= max_chars else ""
    header = data.get("pack_header") or {}
    child = data.get("child") or {}
    sums = data.get("checksums") or {}
    matched = all((sums.get(k) or {}).get("matched") is True for k in ("compressed", "unpacked"))
    where = (
        f"the program held in the file's UPX data is file carved_path {child.get('carved_path')}"
    )
    entry = data.get("packed_entry") or {}
    elsewhere = ""
    if entry.get("in_the_section_of_the_upx_data") is False:
        section = f"section {_sample(entry['section'])}" if entry.get("section") else "no section"
        elsewhere = (
            f"; the file itself starts at {entry.get('rva')}, in {section}, outside the section "
            "of that data: whether it runs this program is not shown"
        )
    whole = (
        f"UPX {header.get('method')}, filter {header.get('filter')}: "
        f"{_n(data.get('compressed_size'))} compressed bytes to {_n(data.get('unpacked_size'))}, "
        f"both adler32 checksums {'matched' if matched else 'stated'}; {where} "
        f"(sha256 {child.get('sha256')}, {_n(child.get('size'))} bytes, "
        f"{len(data.get('sections') or [])} sections, {_n(data.get('import_count'))} imports "
        f"from {_n(data.get('import_libraries'))} libraries"
        + (f" ({data[upx.IMPORT_COUNT_CUT]})" if data.get(upx.IMPORT_COUNT_CUT) else "")
        + f", entry point {data.get('entry_point')}){elsewhere}"
    )
    for line in (whole, where):
        if max_chars is None or len(line) <= max_chars:
            return line
    return ""


# Said in the directed-text line before its phrases: they are the sample's own
# words, quoted, and stated as evidence with no weight of their own.
DIRECTED_TEXT_STANDING = (
    "stated as evidence about the sample; it neither raises nor lowers the verdict by itself"
)


def _directed_sources(scanned: list[dict[str, Any]], views: list[str]) -> str:
    """What the pass read, each source with what of it was partial."""
    said: list[str] = []
    readings = " and ".join(str(e).upper() for e in directed_text.ENCODINGS)
    also = ", ".join(str(v) for v in views[1:])
    for row in scanned:
        source = str(row.get("source") or "")
        entry = f" [{row.get('entry')}]" if row.get("entry") else ""
        if "bytes" in row:
            unplaced = (
                f"; {_n(row['sections_unplaced'])} sections with no readable offset"
                if row.get("sections_unplaced")
                else ""
            )
            also_said = f", also {also}" if also else ""
            said.append(
                f"the {source}{entry} ({_n(row.get('bytes'))} bytes as {readings}{also_said}"
                f"{unplaced})"
            )
            continue
        if "files" in row:
            said.append(f"{_n(row.get('texts'))} texts of {_n(row.get('files'))} {source}")
            continue
        notes = []
        if row.get("page_only"):
            notes.append(f"page only: {row['page_only']}")
        if row.get("skipped"):
            notes.append(f"{_n(row['skipped'])} rows with no text")
        noted = f" ({'; '.join(notes)})" if notes else ""
        said.append(f"{source}'s {_n(row.get('texts'))} texts{entry}{noted}")
    return ", ".join(said) or "no source it could read"


def _directed_unread(unread: list[dict[str, Any]]) -> str:
    """``; not read: <what> [id] (why), ...`` for every source the pass could not read."""
    said = [
        f"{row.get('source')}"
        + (f" [{row.get('entry')}]" if row.get("entry") else "")
        + f" ({_short(str(row.get('reason') or ''))})"
        for row in unread
    ]
    return f"; not read: {', '.join(said)}" if said else ""


def _directed_place(where: Any) -> str:
    """Where one match stands, from fields the answer already holds escaped."""
    if not isinstance(where, dict):
        return ""
    entry = f" [{where.get('entry')}]" if where.get("entry") else ""
    if "offset" in where:
        parts = [
            f"{_n(where.get('length'))} bytes",
            str(where.get("encoding") or ""),
            str(where.get("region") or ""),
        ]
        within = ", ".join(part for part in parts if part)
        return f"{where.get('offset')} ({where.get('source')}{entry}, {within})"
    place = f" {where.get('place')}" if where.get("place") else ""
    return f"({where.get('source')}{entry}{place}, character {_n(where.get('at_character'))})"


def _quoted_escaped(escaped: str) -> str:
    """A phrase the answer already holds escaped, quoted and cut as :func:`_quoted` cuts.

    It is not escaped again (:func:`_escaped_sample`). A cut that would leave a
    lone backslash before the closing quote drops it, so the quote always
    closes the value.
    """
    return f'"{_escaped_sample(escaped)}"'


def _held_phrase(held: Any) -> str:
    """A held phrase quoted: whole, or its prefix with its full length and digest."""
    if isinstance(held, dict):
        return (
            f"{_quoted_escaped(str(held.get('prefix') or '') + '…')} "
            f"({_n(held.get('characters'))} characters, sha256 {held.get('sha256')})"
        )
    return _quoted_escaped(str(held or ""))


def _directed_item(row: dict[str, Any]) -> str:
    """``family "phrase" ×count at <first> to <last> (how it was disguised)``."""
    last = row.get("last")
    span = f" to {_directed_place(last)}" if last else ""
    disguised = row.get("disguises") or []
    how = f" ({', '.join(str(d) for d in disguised)})" if disguised else ""
    inside = row.get("inside_template")
    within = f" ({_n(inside)} {directed_text.INSIDE_TEMPLATE})" if inside else ""
    if row.get("distinct_names"):
        within += f" ({_n(row['distinct_names'])} distinct names, listed in the entry)"
    return (
        f"{row.get('family')} {_held_phrase(row.get('phrase'))} "
        f"×{_n(row.get('count'))} at {_directed_place(row.get('first'))}{span}{how}{within}"
    )


def _directed_text(data: dict[str, Any], max_chars: int | None = None) -> str:
    """The directed-text pass: per-family counts, then each phrase group as room allows.

    Neutral: phrases of these families were found, never that the sample means
    anything by them. What was read, every source it could not read and where
    the pack's time budget stopped it are said; a negative over a source it
    could not read is never stated as a plain ``no:``.
    """
    rows = [r for r in (data.get("groups") or []) if isinstance(r, dict)]
    checked = [str(name) for name in data.get("families_checked") or []]
    views = [str(v) for v in data.get("views") or []]
    sources = _directed_sources(
        [r for r in data.get("scanned") or [] if isinstance(r, dict)], views
    )
    unread = _directed_unread(
        [r for r in data.get(directed_text.NOT_SCANNED) or [] if isinstance(r, dict)]
    )
    partial = f"; {data[directed_text.PARTIAL]}" if data.get(directed_text.PARTIAL) else ""
    families = f"the {_n(len(checked))} phrase families ({', '.join(checked)})"
    if not rows:
        if unread or partial:
            line = f"no phrase of {families} in what was read: {sources}{unread}{partial}"
        else:
            line = f"no: none of {families} in {sources}"
        return line if max_chars is None or len(line) <= max_chars else ""
    counts = data.get("counts")
    counted = ", ".join(
        f"{family} ×{_n(n)}" for family, n in (counts.items() if isinstance(counts, dict) else ())
    )
    head = (
        f"{_n(data.get('total'))} phrase matches of {families} were found ({counted}) in "
        f"{sources}{unread}{partial}; {DECODED_STRINGS_PROVENANCE}; "
        f'{DIRECTED_TEXT_STANDING}; each as family "phrase" ×count at its first place to its '
        "last"
    )
    total = len(rows)

    def _line(shown: int) -> str:
        said = (
            ""
            if shown >= total
            else f" ({PASS_ROOM_SENTENCE.format(shown=_n(shown), total=_n(total))})"
        )
        items = "; ".join(_directed_item(row) for row in rows[:shown])
        return f"{head}{said}: {items}"

    head_count = _detail().list_head
    shown = total if head_count is None else min(total, head_count)
    return _fit_some(_line, shown, max_chars)


def _function_matches(data: dict[str, Any]) -> str:
    rows = [r for r in (data.get("matches") or []) if isinstance(r, dict)]
    families = sorted({str(r.get("family") or "") for r in rows if r.get("family")})
    text = f"{len(rows)} shared function hashes"
    return f"{text} (families {_names(families)})" if families else text


def _reputation_facts(entry: LedgerEntry, answer: ReputationRecord) -> str:
    """What the reputation service said, as counts and labels, from its read record.

    The record is the answer as its lookup's declaration read it
    (``core.reputation``), from any server. A structured answer that gave its
    engine counts, or one whose text is gone, is stated by the one wording of
    a record's counts (``core.reputation.counts_line``: the flagged and the
    engine count first, then its labels and detection labels, then every
    member of its counts object, so the run-state block's cut loses members
    first); any other answer is the service's own text, with the count its
    declared patterns found in it. Neither is graded here.
    """
    service = answer.service or str(entry.server or REPUTATION_STEP)
    if (isinstance(entry.structured, dict | list) or not entry.output) and answer.total is not None:
        counted = _reputation_counts(entry, answer)
        if counted:
            return counted
    text = _sample(_one_line(entry.output or answer.summary))
    if not text:
        # The answer's text is gone (a budget dropped it) or was empty: the
        # record, read from the whole answer, says what it held.
        counted = _reputation_counts(entry, answer)
        if counted:
            return counted
    count = answer.malicious
    return f"{service} {count} malicious ({text})" if count is not None else f"{service}: {text}"


def _reputation_counts(entry: LedgerEntry, answer: ReputationRecord) -> str:
    """The record's counts in words with its labels, never as a fraction, or ``""``.

    "0/75 malicious" is a score shape a model reads either way round: a benign
    control's summary turned it into "verified clean by 75/75 AV engines".
    So no "of" and no sum (``core.reputation.counts_line``): each count under
    the key it was read under, or, for a record that stores no keys, under the
    record's own name, said to be the record's. The service's name and the
    answer's keys are written as any answer's text in the pack.
    """
    labels: list[str] = []
    if answer.labels:
        labels.append(f"labels {_sample_names(answer.labels)}")
    detections = _detection_labels(answer.detections)
    if detections:
        labels.append(detections)
    return counts_line(
        answer,
        unnamed=str(entry.server or REPUTATION_STEP),
        written=_sample,
        every_member=True,
        between=labels,
    )


def _detection_labels(labels: list[str]) -> str:
    """The answer's detection labels, with how many engines gave each.

    One result label per engine that detected the file, as the lookup's
    declaration read them. The labels are counted exactly as written, most
    engines first and then in the order the answer lists them, every one of
    them whole when the pack fits its room and otherwise as many, and as much
    of each, as the pack's detail level allows, the rest counted; nothing is
    merged, normalised or read for a family, which is the reader's to decide.
    """
    if not labels:
        return ""
    counts: dict[str, int] = {}
    for label in labels:
        counts[label] = counts.get(label, 0) + 1
    ranked = sorted(counts, key=lambda label: -counts[label])
    detail = _detail()
    shown = ranked if detail.labels_shown is None else ranked[: detail.labels_shown]
    bound = f", {len(shown)} of {len(ranked)} listed" if len(ranked) > len(shown) else ""
    return (
        f"{len(labels)} detection labels, {len(ranked)} distinct "
        f"(engines per label, most first{bound}): "
        + ", ".join(
            f"{_sample_text(_one_line(label), detail.label_chars)} ×{counts[label]}"
            for label in shown
        )
    )


def _pack_kind(tool: str) -> str:
    """The kind the pack's entry of ``tool`` is about to store: its declaration's in force."""
    from malspark.core.declared_reading import facts_record

    return kind_of({"source": PACK_SOURCE, "tool": tool, "facts": facts_record(PACK_SOURCE, tool)})


# For the kinds whose answer says ``reason`` beside its rows: whether the rows
# establish anything, by the kind the answer's tool declares, never the tool's
# name. A ``reason`` beside nothing established is a failure.
_ESTABLISHED: dict[str, Callable[[dict[str, Any]], bool]] = {
    "function_matches": lambda value: bool(value.get("matches")),
    "api_catalogue": lambda value: any(
        isinstance(row, dict) and (row.get("category") or row.get("techniques"))
        for row in value.get("capabilities") or []
    ),
}


def _written_for(entry: LedgerEntry, renderer: str) -> bool:
    """Whether ``entry`` is the answer of a tool the shipped steps of ``renderer`` call.

    As the platform runs it: recorded by the pack itself, under that tool.
    """
    return entry.server in (None, "", PIPELINE) and written_for(renderer, entry.tool)


def _declared_key(names: Mapping[str, str], preferred: Sequence[str]) -> str:
    """The first of ``preferred`` a declaration names, else the first it names; ``""``."""
    return next((name for name in preferred if name in names), next(iter(names), ""))


# Which declared value names a row, and which place says where it stands.
_NAMING_VALUES = ("rule", "text", "name", "value")
_ROW_PLACES = ("addresses", "address", "offset", "rva")


def _flat(values: list[Any]) -> list[str]:
    out: list[str] = []
    for value in values:
        for item in value if isinstance(value, list) else [value]:
            if item not in (None, "") and not isinstance(item, dict | list):
                out.append(str(item))
    return out


def _scalar_text(value: Any) -> str:
    """``value`` as one line of text when it is a scalar; ``""`` for an object, a list, nothing."""
    if value is None or value == "" or isinstance(value, dict | list):
        return ""
    return " ".join(str(value).split())


def _row_named(read: Mapping[str, Any], values: Sequence[str]) -> str:
    """What names a row read through its declaration (``read``: value name to its first value).

    Its declared ``rule``, else ``text``, ``name``, ``value``; a declaration
    that names none of these gives the row's other declared values as
    ``name=value``, so no other value stands where a row's name belongs.
    Values that are not scalars are left out.
    """
    naming = next((name for name in _NAMING_VALUES if name in values), "")
    if naming:
        return _scalar_text(read.get(naming))
    said = ((name, _scalar_text(read.get(name))) for name in values)
    return " ".join(f"{name}={text}" for name, text in said if text)


def _object_rows(data: Any, path: str) -> list[dict[str, Any]] | None:
    """The rows ``path`` names in ``data`` that are objects; ``None`` if it names only others.

    A row that is not an object holds no declared value or place, so it is
    neither counted nor shown; an answer of only such rows is no answer the
    declaration reads.
    """
    found = select(data, path)
    rows = [row for row in found if isinstance(row, dict)]
    return rows if rows or not found else None


def _declared_rules(entry: LedgerEntry) -> dict[str, Any] | None:
    """A rule matcher's answer read through its declaration, in the shape ``_capa`` reads.

    Each declared row that is an object is one rule: named by
    :func:`_row_named`, placed at its declared ``addresses`` (else
    ``address``, ``offset``, ``rva``, else its first declared place), with the
    technique ids the declaration says the row names when the tool declares
    that its techniques are asserted and the row does not state that only
    processes outside the sample's tree raised it. The function starts it declares are the
    functions it matched its rules in. A row with no readable name is left
    out. ``None`` for an answer whose declaration names no rows, or whose rows
    are none of them named objects (the generic line then shows it).
    """
    from malspark.analysis.technique_ids import asserts_of_the_sample
    from malspark.reporting.tool_kinds import row_technique_ids

    facts = facts_of(entry)
    if facts is None or not facts.rows or entry.structured is None:
        return None
    raws = _object_rows(entry.structured, facts.rows)
    if raws is None:
        return None
    values = tuple(facts.values)
    place = _declared_key(facts.places, _ROW_PLACES)
    rows: list[dict[str, Any]] = []
    for row in raws:
        read = {name: first(row, path) for name, path in facts.values.items()}
        rule = _row_named(read, values)
        if not rule:
            # A row the declaration gives no readable name is no rule it
            # matched: neither counted nor shown as an empty one.
            continue
        rows.append(
            {
                # A third-party matcher's row may be named by its text, the sample's words.
                "rule": _sample(rule),
                "addresses": _flat(select(row, facts.places[place])) if place else [],
                "attck": (
                    row_technique_ids(row, facts)
                    if facts.asserts_techniques and asserts_of_the_sample(row)
                    else []
                ),
            }
        )
    if raws and not rows:
        return None
    return {"capabilities": rows, "function_starts": _starts_of(facts, entry.structured)}


# The renderers that also read an answer through its declared facts
# (``core.pack_steps.DECLARED_FACT_RENDERERS``): each gives the answer in the
# shape the renderer reads, or ``None`` where the declaration names too little.
_DECLARED_SHAPES: dict[str, Callable[[LedgerEntry], dict[str, Any] | None]] = {
    RULES_RENDERER: _declared_rules,
}


def _shown(entry: LedgerEntry) -> tuple[str, dict[str, Any] | None]:
    """The renderer ``entry``'s line is shown by, and its answer in the shape that renderer reads.

    The answer as it is for the tool the renderer was shipped for. Any other
    tool's answer is read through its declared facts, by a renderer of
    ``_DECLARED_SHAPES``: the one its step declared, else the one of its
    declared kind. Otherwise ``("", None)``, the generic line: a renderer is
    never handed an answer it would read as something it does not say.
    """
    data = entry.structured if isinstance(entry.structured, dict) else None
    renderer = renderer_of(entry)
    if renderer and _written_for(entry, renderer):
        return renderer, data
    key = renderer or kind_of(entry)
    reader = _DECLARED_SHAPES.get(key)
    if reader is None or data is None or not entry.ok:
        return "", None
    shaped = reader(entry)
    return (key, shaped) if shaped is not None else ("", None)


def renderer_of(entry: LedgerEntry) -> str:
    """How the pack's line shows ``entry``'s answer: one of ``core.pack_steps.PACK_RENDERERS``.

    The renderer the step that wrote it declared (``LedgerEntry.pack_step``);
    an entry of a step as shipped, which is stamped with none, is read by its
    shipped step (``core.pack_steps.shipped_renderer``). ``""``: the generic line.
    """
    step = entry.pack_step if isinstance(entry.pack_step, dict) else None
    if step is not None:
        return str(step.get("renderer") or "")
    if entry.server not in (None, "", PIPELINE):
        return ""
    return shipped_renderer(entry.tool)


def _is_index(entry: LedgerEntry) -> bool:
    return renderer_of(entry) == "function_table"


def _is_extracted(entry: LedgerEntry) -> bool:
    """Whether an entry states what a sandbox extracted, whose line has a room of its own."""
    return bool(entry.ok) and renderer_of(entry) == extracted_items.RENDERER


def _is_pass(entry: LedgerEntry) -> bool:
    return renderer_of(entry) in PASS_RENDERERS


def _declared_rows(entry: LedgerEntry) -> str:
    """The generic line of an answer whose declaration names its rows: how many, and each one.

    Each row that is an object, named by :func:`_row_named`, at its first
    declared place, as many as the pack's detail shows; ``""`` for an answer
    whose declaration names no rows, or whose rows are none of them objects.
    """
    facts = facts_of(entry)
    data = entry.structured
    if facts is None or not facts.rows or data is None or not entry.ok:
        return ""
    rows = _object_rows(data, facts.rows)
    if rows is None:
        return ""
    values = tuple(facts.values)
    place = next(iter(facts.places), "")
    items: list[str] = []
    for row in rows:
        read = {name: first(row, path) for name, path in facts.values.items()}
        text = _row_named(read, values)
        held = first(row, facts.places[place]) if place else None
        # The declared place is the tool's answer too, which a sample's path can fill.
        where = _sample(" ".join(_flat([held])), path=True) if held is not None else ""
        # A row's text is the tool's answer, which can be the sample's own words.
        if text and where:
            items.append(f"{_sample(text)} @ {where}")
        elif text:
            items.append(_sample(text))
        elif where:
            items.append(f"@ {where}")
    kind = f" of kind {facts.kind}" if facts.kind else ""
    noun = "row" if len(rows) == 1 else "rows"
    listed = _names(items)
    return f"{_n(len(rows))} {noun}{kind}" + (f" ({listed})" if listed else "")


def _label_of(entry: LedgerEntry) -> str:
    """What the pack's line calls an entry's step.

    The label the step that wrote it declared (``LedgerEntry.pack_step``); an
    entry of a step as shipped by its shipped step's label
    (``core.pack_steps.shipped_label``); any other by its tool's declared
    display name. The anti-analysis pass names the provider that scans by its
    display name: the provider its arguments name, else the server its answer
    names.
    """
    step = entry.pack_step if isinstance(entry.pack_step, dict) else None
    if step is not None:
        label = str(step.get("label") or "") or display_name(entry)
    elif entry.server in (None, "", PIPELINE):
        label = shipped_label(entry.tool, kind_of(entry))
    else:
        label = display_name(entry)
    if kind_of(entry) != SCAN_KIND:
        return label
    args = entry.args if isinstance(entry.args, dict) else {}
    data = entry.structured if isinstance(entry.structured, dict) else {}
    provider = str(args.get("provider") or data.get("server") or "")
    # A provider no longer registered is named by the id its answer gave.
    return f"{label} ({_sample(_scanner(provider)[0])})" if provider else label


# Each renderer of ``core.pack_steps.PACK_RENDERERS`` that reads the answer's data.
_RENDERERS: dict[str, Callable[[dict[str, Any]], str]] = {
    "identity": _identity,
    "digests": _hashes,
    "code_signing": _signature,
    "pe_header": _pe,
    "elf_header": _elf,
    "macho_header": _macho,
    "apk_manifest": _apk,
    "document_facts": _document,
    "archive_listing": _archive,
    "string_runs": _strings,
    "file_iocs": _iocs,
    "signature_rules": _yara,
    RULES_RENDERER: _capa,
    "event_rules": _sigma,
    "api_catalogue": _api_capability,
    "command_match": _lolbin,
    "sandbox_processes": _where_given(
        _by_task(_sandbox_processes, "processes", "processes"), "processes"
    ),
    "sandbox_network": _where_given(
        _by_task(_sandbox_network, "tcp and udp flows", "tcp", "udp"),
        *sandbox_tools.NETWORK_VIEW_KINDS,
    ),
    "sandbox_signatures": _where_given(_sandbox_signatures, "signatures"),
    "sandbox_dropped_files": _where_given(_sandbox_dropped, "dropped", "files"),
    "sandbox_channels": _where_given(_sandbox_channels, "channels"),
    "sandbox_sections": _sandbox_sections,
    extracted_items.RENDERER: _sandbox_extracted,
    "sandbox_status": lambda data: str(data.get("statement") or ""),
    "capture_summary": lambda data: _pcap(data, facts=_ADDRESS_FACTS.get()),
    "function_matches": _function_matches,
    "emulated_strings": _decoded_strings,
    "api_hash_resolution": _resolved_hashes,
    "decoded_blobs": _decoded_blobs,
    "crypto_constants": _constant_sets,
    "anti_analysis_scan": _anti_analysis,
    "unpacked_image": _unpacked,
    directed_text.RENDERER: _directed_text,
    "behaviour_code": _behaviour_code,
}

# The lines that can say less and still say something, each given the room it
# has: the decoded strings keep their first strings, the capture its counts and
# its heaviest conversations.
_SHORTER_RENDERERS: dict[str, Callable[[dict[str, Any], int], str]] = {
    "emulated_strings": lambda data, room: _decoded_strings(data, max_chars=room),
    "capture_summary": lambda data, room: _pcap(data, max_chars=room, facts=_ADDRESS_FACTS.get()),
    "api_hash_resolution": lambda data, room: _resolved_hashes(data, max_chars=room),
    "decoded_blobs": lambda data, room: _decoded_blobs(data, max_chars=room),
    "crypto_constants": lambda data, room: _constant_sets(data, max_chars=room),
    "anti_analysis_scan": lambda data, room: _anti_analysis(data, max_chars=room),
    "unpacked_image": lambda data, room: _unpacked(data, max_chars=room),
    directed_text.RENDERER: lambda data, room: _directed_text(data, max_chars=room),
    "behaviour_code": lambda data, room: _behaviour_code(data, max_chars=room),
    extracted_items.RENDERER: lambda data, room: _sandbox_extracted(data, max_chars=room),
}


# The detail a pack row's head is rendered at: no item of any list, every text
# whole. What a line says besides its items (its counts, what was and was not
# shown, the platform's sentences on reading it) is what remains.
_HEAD_DETAIL = PackDetail(list_head=0, strings_shown=0, labels_shown=0)


def pack_row_heads(
    rows: Any, *, normalised_by: Sequence[str] | None | _Unstated = UNSTATED
) -> dict[str, str]:
    """Each pack entry's line with none of its listed items, by lower-cased id.

    The line's own renderer decides what an item is, so the head keeps every
    sentence the renderer writes besides them. A question that shows the
    entry's whole output elsewhere shows this head in the pack in place of the
    full line (``judge_agent.pack_rows_shown_below``). Rendered with the
    entries of the pack as the full pack is, so a line naming another tool
    names it the same way, and with the run's reader ``normalised_by`` as
    :func:`pack_block` is. Linear in the entries.
    """
    entries = pack_entries(rows)
    if not entries:
        return {}
    with _viewing(entries), _addresses_read(entries, normalised_by):
        lines = _render_lines(list(entries), _HEAD_DETAIL)
    if _by_detonation(entries)[1]:
        lines = [_own_counts_said(line, [e], 0) for e, line in zip(entries, lines, strict=True)]
    # A later detonation's line says so, its ids qualified, as in the pack.
    return {
        str(entry.id).lower(): _marked_line(line, entry)
        for entry, line in zip(entries, lines, strict=True)
    }
