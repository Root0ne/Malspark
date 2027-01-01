"""The run-state block: what this run is, has done and has left, in a dozen lines.

A long tool loop on one local model server grows its transcript with every
step, and the facts that matter — what the sample is, what has already been
established, what failed, how much budget is left — end up buried under tool
output or dropped when the conversation is cut. This block is the answer to
that: derived from the ledger and the stage results, never written by a model,
rendered fresh on every turn and put between two markers.

Where it goes is decided by what a provider caches. A tool loop's block
changes on every turn — its budget line counts down — and a byte that changes
early in a request voids every byte after it in a provider's prefix cache, and
makes a local server read the whole conversation again. So the block a loop
regenerates rides at the end of the request's last message
(:func:`with_run_state_tail`) — the task on the first turn, the latest tool
answer after a tool call — and comes off that message again, leaving its bytes
exactly as they were, once the message is no longer last
(:func:`without_run_state_tail`). Each turn's request is then the previous one
without its block, plus the new turns and the new block, and no request has a
turn that holds only the block. Regenerating it is what keeps it from
accumulating: a prompt carries one block, the current one.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import suppress
from typing import Any

from pydantic import ValidationError

from malspark.agents.own_code import (
    Listed,
    functions_listed,
    of_the_sample,
    own_code_line,
    own_code_of_ledger,
)
from malspark.analysis.program_map import answer_map
from malspark.core.declared_reading import kind_of, reads_as, recorded
from malspark.core.reputation import is_lookup_entry, reputation_of
from malspark.core.settings_catalog import names_a_credential_value
from malspark.core.settings_masking import masked_args, masked_text
from malspark.core.undeclared_tools import entry_code_kind
from malspark.pipeline.triage_pack import (
    LOOKUP_NOT_MADE_NOTE,
    NOT_RUN_PREFIX,
    PIPELINE,
    pack_entries,
    render_pack,
    renderer_of,
)
from malspark.schemas.evidence import ENTRY_ID_RE, LedgerEntry, is_guard_answer
from malspark.tools.artefact_index import SERVED_BY
from malspark.tools.index_answer import left_out_of
from malspark.utils.written_forms import pack_escaped

__all__ = [
    "NO_LIMIT",
    "RUN_STATE_BEGIN",
    "RUN_STATE_END",
    "NoLimit",
    "budget_line",
    "index_read_again",
    "index_read_line",
    "index_sentence",
    "is_run_state_block",
    "render_run_state",
    "run_state_block",
    "with_run_state",
    "with_run_state_tail",
    "without_run_state_tail",
]

# The pack lines the block carries about the sample itself, by the renderer
# their step declared (``core.pack_steps``): its identity, its digests and its
# code signature, in that order; and the function index's.
_IDENTITY_RENDERERS: tuple[str, ...] = ("identity", "digests", "code_signing")
INDEX_RENDERER = "function_table"
# A call to a tool nobody declared that was given the sample's SHA-256: the
# platform's own facts about it, never its answer (read the entry by its id).
SHA256_GIVEN = "sample sha256 given to: [{id}] {tool} ({agent}), answered"
# A declared lookup of the sample whose engine counts its declaration could not
# read: stated by the platform's facts, never by the service's own text.
LOOKUP_UNREAD = (
    "sample sha256 looked up by: [{id}] {tool} ({agent}), answered; "
    "its declaration read no engine counts from the answer"
)

# How an agent read the function index itself, where the pack's own entry keeps no rows.
AGENT_READ_IT = "{whose} was {how}"

RUN_STATE_BEGIN = "=== RUN STATE (derived from the ledger; regenerated each turn) ==="
RUN_STATE_END = "=== END RUN STATE ==="


class NoLimit:
    """A budget dimension with no limit, as the run-state block is handed it.

    A value of its own rather than ``None``: a caller outside a tool loop
    passes ``None`` and the budget line is left out, while a loop with no step
    or time limit says so in words — never as a number standing in for
    infinity, which a model would read as a count to plan against.
    """

    _instance: NoLimit | None = None

    def __new__(cls) -> NoLimit:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "NO_LIMIT"


NO_LIMIT = NoLimit()

NO_STEP_LIMIT = "no step limit"
NO_TIME_LIMIT = "no time limit"


def budget_line(steps_left: int | NoLimit | None, seconds_left: float | NoLimit | None) -> str:
    """``budget remaining: …`` for a loop's remaining budget, or ``""`` with none given.

    A count where the loop has a limit, the words ``no step limit`` / ``no
    time limit`` where it has none, and nothing for a dimension the caller did
    not pass.
    """
    parts: list[str] = []
    if isinstance(steps_left, NoLimit):
        parts.append(NO_STEP_LIMIT)
    elif steps_left is not None:
        parts.append(f"{max(0, int(steps_left))} model turns")
    if isinstance(seconds_left, NoLimit):
        parts.append(NO_TIME_LIMIT)
    elif seconds_left is not None:
        parts.append(f"{max(0, int(seconds_left))} s")
    return f"budget remaining: {', '.join(parts)}" if parts else ""


_BLOCK_RE = re.compile(re.escape(RUN_STATE_BEGIN) + r".*?" + re.escape(RUN_STATE_END), re.DOTALL)

# How many characters of a pack line the identity and reputation lines keep.
# The pack renders a line whole; this block repeats four of them on every
# turn of every loop, so here they are cut.
_LINE_CHARS = 240


def render_run_state(
    state: Mapping[str, Any],
    *,
    steps_left: int | NoLimit | None = None,
    seconds_left: float | NoLimit | None = None,
    listings: Iterable[Any] = (),
) -> str:
    """The block for ``state``, without its markers. Never raises.

    ``steps_left`` and ``seconds_left`` are the caller's budget when it has
    one; a caller outside a tool loop leaves them out and the line is absent
    rather than invented. ``listings`` are code listings of the job the state's
    ledger does not hold yet: the line on the program's own functions counts
    them, no other line does.
    """
    try:
        return "\n".join(_lines(state, steps_left, seconds_left, listings))
    except Exception:  # noqa: BLE001 — a block that cannot be built is left out
        return ""


def with_run_state(system_text: str, body: str) -> str:
    """``system_text`` carrying exactly one run-state block, the one in ``body``.

    A block already there is replaced in place; none is appended. An empty
    ``body`` removes the block, so a caller with nothing to say leaves the
    system turn exactly as its author wrote it.
    """
    text = system_text or ""
    block = f"{RUN_STATE_BEGIN}\n{body}\n{RUN_STATE_END}" if body else ""
    if _BLOCK_RE.search(text):
        replaced = _BLOCK_RE.sub(lambda _m: block, text, count=1)
        return replaced.rstrip() if not block else replaced
    if not block:
        return text
    return f"{text.rstrip()}\n\n{block}" if text.strip() else block


def run_state_block(body: str) -> str:
    """``body`` between its markers, or ``""`` for an empty ``body``."""
    return with_run_state("", body)


# What separates the block from the text it is added to.
_TAIL_SEPARATOR = "\n\n"


def with_run_state_tail(text: str, body: str) -> str:
    """``text`` with the block for ``body`` at its end; ``text`` itself for an empty ``body``.

    The text's own bytes are kept as they are, so
    :func:`without_run_state_tail` gives them back exactly.
    """
    block = run_state_block(body)
    if not block:
        return text
    return f"{text}{_TAIL_SEPARATOR}{block}" if text else block


def without_run_state_tail(text: str, attached: str | None = None) -> str:
    """``text`` without the block :func:`with_run_state_tail` put at its end.

    Exactly the bytes it had before; a text that does not end on a block, or
    whose block was not put there by that function, is returned unchanged.

    ``attached`` is the exact block the platform noted it attached
    (``anthropic_history.RUN_STATE_ATTACHED``). Given, only that block comes
    off, so a text that ends on markers a sample or a tool wrote keeps them:
    its own tail is never taken for the platform's. ``""`` says nothing was
    attached, and the text is returned as it is.
    """
    if attached is not None:
        if not isinstance(text, str) or not attached or not text.endswith(attached):
            return text
        head = text[: -len(attached)]
        if not head:
            return ""
        return head[: -len(_TAIL_SEPARATOR)] if head.endswith(_TAIL_SEPARATOR) else text
    if not isinstance(text, str) or not text.endswith(RUN_STATE_END):
        return text
    start = text.rfind(RUN_STATE_BEGIN)
    if start < 0:
        return text
    head = text[:start]
    if not head:
        return ""
    if head.endswith(_TAIL_SEPARATOR):
        return head[: -len(_TAIL_SEPARATOR)]
    return text


def is_run_state_block(text: object, attached: str | None = None) -> bool:
    """Whether ``text`` is a whole run-state block and nothing else.

    Whole, not containing: a prompt that leads with the block and goes on to
    its task is a task, and taking it out would take the task with it.
    ``attached``, given, is the exact block the platform noted it attached:
    only that text is the block, and a part a sample or a tool wrote in its
    shape is not.
    """
    if not isinstance(text, str):
        return False
    if attached is not None:
        return bool(attached) and text == attached
    stripped = text.strip()
    return (
        stripped.startswith(RUN_STATE_BEGIN)
        and stripped.endswith(RUN_STATE_END)
        and stripped.count(RUN_STATE_BEGIN) == 1
    )


def _lines(
    state: Mapping[str, Any],
    steps_left: int | NoLimit | None,
    seconds_left: float | NoLimit | None,
    listings: Iterable[Any] = (),
) -> list[str]:
    lines: list[str] = []
    sha256 = str(state.get("file_hash") or "")
    identity = " ".join(
        p
        for p in (
            str(state.get("file_type") or ""),
            str(state.get("platform") or ""),
        )
        if p and p != "unknown"
    )
    name = str(state.get("file_name") or "")
    # The submitted name is the submitter's text: quoted as the pack quotes a
    # sample's own strings, so it reads as one value on one line.
    submitted = f'submitted as "{pack_escaped(name)}"' if name else ""
    sample = ", ".join(p for p in (sha256, identity, submitted) if p)
    if sample:
        lines.append(f"sample: {sample}")

    rows = list(state.get("evidence_ledger") or [])
    pack = pack_entries(rows)
    # Each pack line by the renderer its step declared (``renderer_of``), never
    # by a tool name a step running an operator's tool could take.
    by_renderer = {renderer_of(entry): entry for entry in pack if entry.ok}
    for renderer in _IDENTITY_RENDERERS:
        entry = by_renderer.get(renderer)
        if entry is not None:
            lines.append(_cut(render_pack([entry], 0)))
    # A call to any server's reputation lookup, by its declared kind, and the
    # pack's own entry for a lookup that did not happen (``reputation_not_asked``):
    # the block wants that too, because why there is no reputation answer is
    # worth as much to a model as the answer.
    reputation = [e for e in pack if reads_as(e, "run_state.reputation")]
    if reputation:
        lines.append(_cut(render_pack([reputation[-1]], 0), LOOKUP_NOT_MADE_NOTE))
    # Where the pack holds no answered lookup, a declared lookup an agent made
    # itself is shown beside the pack's own line, read through its declaration;
    # a call to a tool nobody declared that was given the sample's SHA-256 is
    # stated by the platform's own facts alone, never by what it answered.
    if not any(_answered_lookup(e) for e in pack):
        declared, undeclared = _agents_lookups(rows, sha256)
        if declared is not None and _counts_read(declared):
            lines.append(_cut(render_pack([declared], 0)))
        elif declared is not None:
            lines.append(
                _cut(
                    LOOKUP_UNREAD.format(
                        id=declared.id,
                        tool=pack_escaped(declared.tool),
                        agent=pack_escaped(declared.agent),
                    )
                )
            )
        if undeclared is not None:
            lines.append(
                _cut(
                    SHA256_GIVEN.format(
                        id=undeclared.id,
                        tool=pack_escaped(undeclared.tool),
                        agent=pack_escaped(undeclared.agent),
                    )
                )
            )

    stages = state.get("stage_results") or {}
    if isinstance(stages, Mapping) and stages:
        parts = []
        for key, record in stages.items():
            if not isinstance(record, Mapping):
                continue
            if record.get("ran"):
                parts.append(f"{key} ran")
            else:
                reason = str(record.get("reason") or "").strip()
                parts.append(f"{key} skipped ({reason})" if reason else f"{key} skipped")
        if parts:
            lines.append("stages: " + "; ".join(parts))

    total = len(rows)
    if total:
        ids = [str(_get(row, "id") or "") for row in rows]
        # The rows stand in the order they were filed, which is not the order
        # the ids were handed out in: the span is the lowest and the highest.
        issued = sorted((i for i in ids if ENTRY_ID_RE.fullmatch(i)), key=lambda i: int(i[3:]))
        first, last = (issued[0], issued[-1]) if issued else (ids[0], ids[-1])
        span = f"{first}–{last}" if first != last else first
        lines.append(f"ledger: {total} entries ({span}), {len(pack)} from the triage pack")
    # What was read of the program's own code, where the index states it and a
    # part is unread: who decides on the code reads what no listing holds.
    unread_code, read_code = code_lines([*rows, *listings], pack)
    index = by_renderer.get(INDEX_RENDERER)
    if index is not None:
        lines.append(
            index_sentence(
                index.id,
                index.structured,
                dropped=index.truncated,
                read_again="" if _index_rows_held(index) else index_read_again(rows, pack, index),
                own_counted=not unread_code,
            )
        )
    if unread_code:
        lines.append(unread_code)
    if read_code:
        lines.append(read_code)
    # A call that was never made — a skipped lookup, a step after the budget,
    # a call a guard answered with no tool run — is not a failed tool; the
    # pack line says "not done" for it, and so does this one by leaving it out.
    failed = [
        row
        for row in rows
        if _get(row, "ok") is False and not _was_not_made(row) and not is_guard_answer(row)
    ]
    failed = _not_answered_later(failed, rows)
    if failed:
        lines.append(f"{FAILED_CALLS}: {_failed_calls(failed, sha256, name)}")

    line = budget_line(steps_left, seconds_left)
    if line:
        lines.append(line)
    return lines


def code_lines(rows: Iterable[Any], pack: Sequence[Any] | None = None) -> tuple[str, str]:
    """What is unread of the program's own functions, and every function the run holds code of.

    The second line is said for every file, its own functions stated or not. Either is ``""``
    where there is nothing to say.
    """
    rows = list(rows)
    pack = pack_entries(rows) if pack is None else pack
    code = own_code_of_ledger(rows, pack)
    listed = code.listed
    if not code:
        entries = []
        for row in rows:
            if entry_code_kind(row):
                # A row that is no ledger entry is logged and left out by ``pack_entries``.
                with suppress(ValidationError):
                    entries.append(
                        row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row)
                    )
        if entries:
            listed = functions_listed(code.index, of_the_sample(entries, pack))
    return own_code_line(code), _code_read_line(listed)


def _code_read_line(listed: Listed) -> str:
    """The functions whose code an answer of the run holds: by address where the line has room
    for all of them, else their numbers alone. ``""`` where none is held.
    """
    held = [(how, at) for how, at in (("whole", listed.whole), ("in part", listed.in_part)) if at]
    if not held:
        return ""
    line = "functions whose code this run holds, "
    named = "; ".join(f"{len(at)} {how}: {', '.join(map(hex, sorted(at)))}" for how, at in held)
    if len(line) + len(named) <= _CODE_READ_CHARS:
        return line + named
    return line + "; ".join(f"{len(at)} {how}" for how, at in held)


# The most characters of the line of the functions whose code is held: it is paid at every turn.
_CODE_READ_CHARS = 200
# What the failed calls are, said before them.
FAILED_CALLS = "failed calls (no answer)"
# The most failed calls told with what they asked for, and the characters of it.
_FAILED_TOLD = 4
_ASKED_CHARS = 60


def _entry_number(row: Any) -> int:
    """The number in a row's entry id, by which an entry is later than another; ``-1`` for none."""
    entry_id = str(_get(row, "id") or "")
    return int(entry_id[3:]) if ENTRY_ID_RE.fullmatch(entry_id) else -1


def _not_answered_later(failed: Sequence[Any], rows: Iterable[Any]) -> list[Any]:
    """The failed calls but those whose equal call (tool and arguments) a later entry answers."""
    if not failed:
        return []

    def call(row: Any) -> tuple[str, str, str]:
        args = json.dumps(_get(row, "args") or {}, sort_keys=True, default=str)
        return str(_get(row, "server") or ""), str(_get(row, "tool")), args

    answered: dict[tuple[str, str, str], int] = {}
    for row in rows:
        if _get(row, "ok") is True and not is_guard_answer(row):
            answered[call(row)] = max(_entry_number(row), answered.get(call(row), -1))
    return [row for row in failed if answered.get(call(row), -1) <= _entry_number(row)]


def _failed_calls(rows: Iterable[Any], *sample: str) -> str:
    """Each failed call by its tool, what it asked for, its entry and its agent, newest first.

    Equal calls of one agent are one with its first entry and their number, and a tool is
    named once for an agent's different calls of it. At most :data:`_FAILED_TOLD` are told,
    the newest; the rest are named by their number and the first of their entries, so that no
    failure goes unsaid. Names and arguments are written as the pack writes a value, on one line.
    """
    calls: dict[tuple[str, str, str, tuple[str, ...]], list[Any]] = {}
    for row in sorted(rows, key=_entry_number):
        agent = pack_escaped(str(_get(row, "agent") or PIPELINE))
        args = _get(row, "args")
        tool, asked = pack_escaped(str(_get(row, "tool"))), _asked(args, sample)
        # Two calls written alike are two where the texts they were given differ.
        given = tuple(one for _key, held in _texts_asked(args) for one in held)
        calls.setdefault((agent, tool, asked, given), []).append(row)
    newest = sorted(calls, key=lambda call: -_entry_number(calls[call][-1]))
    told: dict[str, dict[str, list[str]]] = {}
    for call in newest[:_FAILED_TOLD]:
        (agent, tool, asked, _given), same = call, calls[call]
        times = f" ×{len(same)}" if len(same) > 1 else ""
        words = f"{asked} " if asked else ""
        told.setdefault(agent, {}).setdefault(tool, []).append(
            f"{words}[{_get(same[0], 'id') or ''}]{times}"
        )
    said = [
        f"{', '.join(f'{tool} {", ".join(asked)}' for tool, asked in tools.items())} ({agent})"
        for agent, tools in told.items()
    ]
    left = [row for call in newest[_FAILED_TOLD:] for row in calls[call]]
    if left:
        first = min(left, key=_entry_number)
        said.append(f"{len(left)} more, the first [{_get(first, 'id') or ''}]")
    return "; ".join(said)


def _texts_asked(args: Any) -> Iterator[tuple[str, list[str]]]:
    """Each argument of a call with the texts it was given, on one line each."""
    for key, value in args.items() if isinstance(args, Mapping) else ():
        held = value if isinstance(value, list) else [value]
        yield str(key), [" ".join(one.split()) for one in held if isinstance(one, str)]


def _asked(args: Any, sample: Iterable[str]) -> str:
    """A call's own arguments on one line, cut: the texts, without those that name the sample.

    A number bounds an answer and is none of what was asked for. A path stands by its file
    name, an argument whose name says a credential is left out and one written in a text is
    masked, one behind a flag in a command line too: the line is repeated at every turn.
    """
    names = [one.lower() for one in sample if one]
    said = []
    for key, held in _texts_asked(args):
        if names_a_credential_value(key):
            continue
        for one in masked_args(held):
            words = " ".join(masked_args(masked_text(one).split()))
            # The folders go first: one named after the sample may hold any file carved from it.
            text = _paths_by_name(words)
            if text and not any(name in text.lower() for name in names):
                said.append(text)
    asked = ", ".join(said)
    return pack_escaped(asked if len(asked) <= _ASKED_CHARS else asked[: _ASKED_CHARS - 1] + "…")


# The folders of an absolute path: a text's first one, spaces and all, and a path's within a text.
# A backslash alone begins none: a pattern to search for does.
_ROOT = r"(?:(?:~|[A-Za-z]:)[\\/]|/)"
_FOLDERS = re.compile(_ROOT + r"(?:(?!\s" + _ROOT + r").)*[\\/](?=.)")
_FOLDERS_WITHIN = re.compile(r"(?<![^\s\"'=])" + _ROOT + r"[^\s\"']*[\\/](?=[^\s\"'\\/])")


def _paths_by_name(text: str) -> str:
    """``text`` with each absolute path in it by its last part, without the folders before it."""
    whole = _FOLDERS.match(text)
    return _FOLDERS_WITHIN.sub("", text[whole.end() :] if whole else text)


def _index_rows_held(entry: LedgerEntry) -> bool:
    """Whether the pack's index entry keeps its rows, whole."""
    data = entry.structured
    return isinstance(data, Mapping) and isinstance(data.get("rows"), list) and not entry.truncated


def index_read_again(rows: Any, pack: list[LedgerEntry], index: LedgerEntry) -> str:
    """How the run's agents read a function index of the sample themselves, ``""`` where
    none did: the entries, who read them, whole or in part, in what form and what that form
    lacks (``analysis.function_index_reads``). An index whole for their answers alone, where
    the pack's entry (``index``) states more routines or holds others, is said to be theirs."""
    from malspark.analysis.function_index_reads import ANSWERS_INDEX, INDEX_KIND, index_reads
    from malspark.reporting.ledger_entities import about_the_sample

    asked: list[LedgerEntry] = []
    for row in rows or ():
        if str(_get(row, "agent") or "") == PIPELINE or kind_of(row) != INDEX_KIND:
            continue
        # A row that is no ledger entry was logged and left out by ``pack_entries``.
        with suppress(ValidationError):
            asked.append(row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row))
    reads = index_reads(asked, about_the_sample(lambda: pack))
    how = reads.said()
    if not how:
        return ""
    held = index.structured if isinstance(index.structured, Mapping) else {}
    theirs = reads.complete() and not reads.covers(held.get("rows"), held.get("total"))
    return AGENT_READ_IT.format(whose=ANSWERS_INDEX if theirs else "the index", how=how)


def index_read_line(rows: Any, pack: list[LedgerEntry]) -> str:
    """The line telling the report's writer how agents read the function index, where the
    pack's own entry keeps no rows; ``""`` where it does, or none read it."""
    index = next((entry for entry in reversed(pack) if renderer_of(entry) == INDEX_RENDERER), None)
    if index is None or _index_rows_held(index):
        return ""
    how = index_read_again(rows, pack, index)
    return f"function index, beside [{index.id}]: {how}" if how else ""


def index_sentence(
    entry_id: str,
    data: Any,
    *,
    dropped: bool = False,
    read_again: str = "",
    own_counted: bool = True,
) -> str:
    """The one line saying the function index exists, how many rows it has and where it is.

    A count is stated only from a readable answer. An entry whose output the
    evidence byte budget dropped, or whose answer holds no readable rows, says
    ``no:`` and why, and still where the whole index is served. An entry that keeps
    a part of the rows says how many of them. How an agent read the
    index itself (``read_again``) is said wherever the entry does not keep its rows whole.
    ``own_counted`` is whether the line says how many functions are the program's
    own code, which the line on what was read of them says too.
    """
    again = f" {read_again};" if read_again else ""
    rows = data.get("rows") if isinstance(data, Mapping) else None
    if rows == [] and not dropped and not left_out_of(data).get("rows", 0):
        return (
            f"function index: [{entry_id}] lists no function: of those found before the analysis "
            f"none holds artefacts of its own;{again} {SERVED_BY}."
        )
    if dropped and not isinstance(rows, list):
        return (
            f"function index: [{entry_id}] no: its output was dropped (evidence byte budget);"
            f"{again} {SERVED_BY}."
        )
    if not isinstance(rows, list):
        return f"function index: [{entry_id}] no: it holds no readable rows;{again} {SERVED_BY}."
    whole = len(rows) + left_out_of(data).get("rows", 0)
    noun = "function" if whole == 1 else "functions"
    part = f"{len(rows)} of the " if whole > len(rows) else ""
    return (
        f"function index: [{entry_id}] lists {part or 'the '}{whole} {noun} holding artefacts of "
        f"their own, each with its imports called, resolved names, strings, {_index_rules(rows)}, "
        f"callers and callees{_own_said(entry_id, data) if own_counted else ''};{again} "
        f"{SERVED_BY}."
    )


def _own_said(entry_id: str, data: Mapping[str, Any]) -> str:
    """How many functions the index places in the program's own code. Which of them the pack
    shows follows its room, and the pack's own lines say it."""
    own = len(answer_map(entry_id, data).own())
    if not own:
        return ""
    verb = "is" if own == 1 else "are"
    return f"; {own} {verb} the program's own code"


def _index_rules(rows: list[Any]) -> str:
    """What the index's rule cells are called: by the shipped rule matcher where the rows
    hold them under its name or hold none, else neutrally (``artefact_index.rules_field``),
    so the line never names a matcher whose rules the rows do not hold."""
    from malspark.tools.artefact_index import RULES_FIELD_NEUTRAL, rules_field

    shipped = rules_field(shipped=True)
    neutral = shipped == RULES_FIELD_NEUTRAL or any(
        isinstance(row, Mapping) and RULES_FIELD_NEUTRAL in row for row in rows
    )
    return "rules" if neutral else f"{shipped} rules"


def _answered_lookup(entry: Any) -> bool:
    """Whether ``entry`` is a reputation lookup that answered."""
    return bool(getattr(entry, "ok", False)) and is_lookup_entry(entry)


def _counts_read(entry: LedgerEntry) -> bool:
    """Whether a lookup's line states engine counts its declaration read, never its text.

    The condition the pack's reputation line words its counts on
    (``triage_pack._reputation_facts``): a record with a total, read from a
    structured answer or one with no text.
    """
    answer = reputation_of(entry)
    if answer is None or answer.total is None:
        return False
    return isinstance(entry.structured, dict | list) or not entry.output


def _given_the_sample(row: Any, wanted: str) -> bool:
    """Whether one of the call's own top-level arguments is the sample's SHA-256."""
    args = _get(row, "args")
    return (
        bool(wanted)
        and isinstance(args, Mapping)
        and any(
            isinstance(value, str) and value.strip().lower() == wanted for value in args.values()
        )
    )


def _agents_lookups(rows: list[Any], sha256: str) -> tuple[LedgerEntry | None, LedgerEntry | None]:
    """An agent's latest declared lookup of the sample, and its latest undeclared call given it.

    Both were given the sample's own SHA-256 as an argument (``_given_the_sample``):
    a lookup of a dropped file, an address or a domain is about another subject
    and is never shown as the sample's. The first is a call to a tool declared a
    reputation lookup (``core.reputation.is_lookup_entry``) that answered. The
    second is a call to a tool its source declares nothing for that answered:
    only the platform's facts about it are ever stated. A tool declared of any
    other kind is neither.
    """
    wanted = sha256.strip().lower()
    declared: LedgerEntry | None = None
    undeclared: LedgerEntry | None = None
    for row in rows:
        if _get(row, "agent") == PIPELINE or _get(row, "ok") is not True:
            continue
        if is_guard_answer(row) or _get(row, "repeated_of"):
            continue
        if not _given_the_sample(row, wanted):
            continue
        lookup = is_lookup_entry(row)
        if not lookup and not (recorded(row) and not kind_of(row)):
            continue
        try:
            entry = row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row)
        except Exception:  # noqa: BLE001 — one unreadable row is not a lost block
            continue
        if lookup:
            declared = entry
        else:
            undeclared = entry
    return declared, undeclared


def _cut(line: str, closing: str = "") -> str:
    """``line`` cut to the block's room; the words it closes on, where it does, are kept."""
    if len(line) <= _LINE_CHARS:
        return line
    end = f"…){closing}" if closing and line.endswith(closing) else "…"
    return line[: _LINE_CHARS - len(end)] + end


def _get(row: Any, key: str) -> Any:
    if isinstance(row, Mapping):
        return row.get(key)
    return getattr(row, key, None)


def _was_not_made(row: Any) -> bool:
    text = str(_get(row, "error") or _get(row, "output") or "")
    return text.startswith(NOT_RUN_PREFIX)
