"""Which agents are handed the sandbox report in short form, decided once for a job.

An agent whose input is the whole sandbox report (``sandbox.full``) gets it in
every request of its loop, its retries and its revisions. A document within the
room goes as it stands; a longer one goes in short form
(``analysis.sandbox_short_form``), and its agent then holds the job's sandbox
tools, so whatever the short form leaves out is one call away.

Both halves ask :func:`handed_short`: the tools are bound when the agent is
built (``composition._sandbox_tools``), the text is written when its input is
loaded (``container._sandbox_slice``). The answer rests on what is settled
before the first of them: the report the container holds, the settings and the
window. The text is written once a job and kept on its container, so a retry
and a revision read what the first analysis read.

The document goes whole where the tools could not read it back: no job holds
the report, no sandbox produced it, or the profile withholds the sandbox tools.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from malspark.analysis.sandbox_short_form import ANSWER_CHARS, ShortForm, compact, short_form
from malspark.core.config import PROMPT_ROLES
from malspark.core.logger import logger

__all__ = [
    "READING_CHARS",
    "WHOLE_REPORT",
    "for_the_input",
    "handed_short",
    "note_handed",
    "only_for_the_input",
    "reads_whole_report",
    "sandbox_document_room",
]

# The source that is the whole document.
WHOLE_REPORT = "sandbox.full"
# What a person would still read through: a document this long always goes
# whole, whatever the window, and a short form is never longer.
READING_CHARS = 100_000
# The roles that bind the job's sandbox tools (``ToolRef(kind="sandbox")``):
# the ones built from their definition, and the analysts that attach their own.
_BINDING_ROLES = frozenset({*PROMPT_ROLES, "static", "dynamic", "network"})


def reads_whole_report(definition: Any) -> bool:
    """Whether the agent of ``definition`` is handed the whole sandbox report as its input."""
    sources = getattr(definition, "data_sources", None)
    role = getattr(definition, "role", None)
    if role not in _BINDING_ROLES:
        return False
    if isinstance(sources, list | tuple) and sources:
        return WHOLE_REPORT in sources
    return role in PROMPT_ROLES


def _configured(container: Any) -> int | None:
    """``chunking.max_sandbox_document_chars``: a number as set, ``None`` where it is derived."""
    chunking = getattr(getattr(container, "config", None), "chunking", None)
    value = getattr(chunking, "max_sandbox_document_chars", None)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def sandbox_document_room(container: Any) -> tuple[int, int]:
    """``(whole, short)``: the longest document that goes whole, and the most a short form takes.

    The operator's number is both. Derived, a document goes whole within the
    room the triage pack's text has (``context_window.upstream_block_chars``),
    and always within :data:`READING_CHARS`, which is what a short form takes.
    """
    from malspark.llm.context_window import upstream_block_chars

    configured = _configured(container)
    if configured is not None:
        return configured, configured
    try:
        budget = container.get_context_budget()
    except Exception as exc:  # noqa: BLE001 — no window is the documented fallback
        logger.debug("sandbox document: no context budget (%s)", exc)
        budget = None
    upstream = getattr(container.config.reporting, "upstream_findings_max_chars", 0)
    pack, _how = upstream_block_chars(upstream if isinstance(upstream, int) else 0, budget)
    return max(pack, READING_CHARS), READING_CHARS


def _answer_chars(container: Any) -> int:
    """How much text a call the short form writes asks for: half of what one answer may hold.

    Half, since the room for an answer shrinks as the agent reads. Read without
    reserving any of it (``ContextBudget.cap_without_recording``).
    """
    from malspark.llm.context_window import UNKNOWN_WINDOW_TOOL_OUTPUT_CHARS, ContextBudget

    preprocessing = getattr(container.config, "preprocessing", None)
    limit = getattr(preprocessing, "max_tool_output_chars", 0)
    if not isinstance(limit, int) or limit <= 0:
        try:
            budget = container.get_context_budget()
        except Exception as exc:  # noqa: BLE001 — no window is the documented fallback
            logger.debug("sandbox document: no context budget (%s)", exc)
            budget = None
        limit = (
            budget.cap_without_recording()
            if isinstance(budget, ContextBudget)
            else UNKNOWN_WINDOW_TOOL_OUTPUT_CHARS
        )
    return min(ANSWER_CHARS, limit // 2)


def _written(container: Any) -> ShortForm | None:
    """The job's report in short form, or ``None`` where it goes whole; written once a job."""
    from malspark.pipeline.sandbox_status import observed_report
    from malspark.providers.sandbox_tools import normalised_by_of

    report = getattr(container, "sandbox_report", None)
    if not isinstance(report, dict) or not report:
        return None
    held = getattr(container, "_sandbox_short_form", None)
    if isinstance(held, tuple) and held[0] is report:
        kept: ShortForm | None = held[1]
        return kept
    written: ShortForm | None = None
    configured = _configured(container)
    if configured != 0 and observed_report(report) is not None:
        chars = len(compact(report))
        # No window is asked for a document that goes whole on every one.
        if chars > (READING_CHARS if configured is None else configured):
            whole, short = sandbox_document_room(container)
            if chars > whole:
                written = short_form(
                    report, normalised_by_of(container), short, _answer_chars(container)
                )
                logger.info(
                    "The sandbox report of %d characters is handed in short form, %d characters.",
                    chars,
                    len(written.text),
                )
    container._sandbox_short_form = (report, written)
    return written


def handed_short(container: Any, definition: Any) -> ShortForm | None:
    """The short form the agent of ``definition`` is handed, or ``None``: it reads the whole."""
    from malspark.agents.composition import active_profile

    if not isinstance(getattr(container, "sandbox_report", None), dict):
        return None
    if not reads_whole_report(definition) or active_profile(container.config).exclude_sandbox_tools:
        return None
    return _written(container)


# The mark of a sandbox tool an agent holds for nothing but the rest of its input.
_FOR_THE_INPUT = "malspark_for_the_input"


def for_the_input(tools: Sequence[Any]) -> list[Any]:
    """``tools`` marked as held to read the rest of an input handed in short form.

    Who is handed the whole report is no reader of the sandbox by that: a
    further detonation owes it no further turn, and carries out nothing on
    entry of its step. The mark keeps it so where the report goes in short form.
    """
    return [
        tool.model_copy(update={"metadata": {**(tool.metadata or {}), _FOR_THE_INPUT: True}})
        for tool in tools
    ]


def only_for_the_input(tool: Any) -> bool:
    """Whether ``tool`` carries the mark of :func:`for_the_input`."""
    return (getattr(tool, "metadata", None) or {}).get(_FOR_THE_INPUT) is True


def handed_text(container: Any, agent: str, report: Mapping[str, Any]) -> str:
    """The sandbox document as agent ``agent`` is handed it, noted in the run's record.

    Short only where ``report`` is the one the container holds: the tools the
    agent was given read that one.
    """
    definitions = getattr(getattr(container.config, "agents", None), "definitions", None)
    definition = definitions.get(agent) if isinstance(definitions, Mapping) else None
    short = handed_short(container, definition) if definition is not None else None
    if short is not None and report is not container.sandbox_report:
        short = short if report == container.sandbox_report else None
    text = short.text if short is not None else compact(report)
    note_handed(container, agent, text, short)
    return text


def note_handed(container: Any, agent: str, text: str, short: ShortForm | None) -> None:
    """Keep how long the document is, how much of it was handed and the parts shortened."""
    record = getattr(
        getattr(container, "_truncation_ledger", None), "record_sandbox_document", None
    )
    if not callable(record):
        return
    record(
        agent=agent,
        document_chars=short.document_chars if short is not None else len(text),
        handed_chars=len(text),
        shortened=[dict(part) for part in short.parts] if short is not None else [],
    )
