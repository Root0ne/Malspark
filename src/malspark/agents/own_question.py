"""One more question to an analyst that holds the tool for a further detonation.

An analyst that marked a question of its own answer as needing a sandbox
run, while holding the platform's tool that asks for a further detonation,
filed the question and stopped: nothing put the two side by side. Once its
stage answer is validated and settled, it is put one question over its own
loop conversation, with its tools: its own marked questions as it filed
them, the tool it holds by the name its tool list gives, how many further
detonations the job can still accept and the tool's own limits sentence.

Opened on platform facts only, never on words a model wrote, in either of two
ways, and one text carries both where both hold. By its own open question:

* the answer holds an open question of the agent's own (not one a callee
  handed it) whose reason the core relation
  (``core.builtin_declarations.REQUEST_KIND_BY_OPEN_QUESTION_REASON``)
  relates to the declared kind of a tool the agent holds;
* the job's request record holds no request of this agent.

By a launch without arguments (:func:`launch_opening`), since a program that
takes arguments shows little when it is started with none:

* the agent holds a tool of such a kind and reads the job's sandbox report;
* the job's own detonation was submitted without arguments, neither the
  platform's nor any the operator's submit options state, and reported;
* no request of any agent is accepted or joined on the job's record;
* the platform's reading of the file's type is no document and no archive,
  which the sandbox opens with another program (a script takes a command line,
  and an unknown type is asked);
* the file holds texts that read like options (``analysis.option_texts``).

For both, the answer holds a claim or a written answer, and the agent was not
asked before in this job. The second is put once more, on the debate's first
negotiation entry (``pipeline.detonations.ask_again``), where agents that had
not answered when this one was briefed have claims in force that name the
options: an agent asked at the end of its own stage has not read what the
agents beside it found.

Where all of these hold and the job's ceiling is reached, the job's time
limit leaves no room for a detonation, the model cannot bind the tools, or
the loop's steps or time cannot hold a turn, it is not asked and the loop's
record says why. The question put once more follows no loop, so its record
stands on a row of its own (:func:`again_row`) that counts as no loop, in
every case in which its opening held. The question says the decision is the agent's and the
platform makes no further detonation of its own; it never says one is
needed. Its reply is recorded and never read as the answer: the answer in
force is the one validated before it. A request filed in it is on the job's
record like any other and takes the route every request takes.
"""

from __future__ import annotations

import re
from collections.abc import Container, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.analysis.option_texts import OptionNames, OptionTexts, option_texts
from malspark.pipeline.events import safe_answer_text, safe_finding_value
from malspark.schemas.isr_models import OpenQuestion, open_question_line

# The ``what`` of the question's model calls, logs and records.
OWN_QUESTION_CALL = "own-question turn"
# The key of the loop's record the question's outcome is kept under.
OWN_QUESTION_RECORD = "own_question"

QUESTION_HEAD = "One more question, about your own answer; it is asked once."
# Where the launch is asked about too it may be put once more, so "once" is not said.
QUESTION_HEAD_WITH_LAUNCH = "One more question, about your own answer."
QUESTION_MARKED = (
    "Your answer leaves {n} question(s) open that you marked as needing a sandbox run:"
)
QUESTION_HELD = (
    "You hold {tools}, which asks the platform for a further detonation of the sample with "
    "launch arguments; the job's record holds no request of yours. The job can accept {left} "
    "more detonation(s). {limits}"
)
# In place of the limits sentence where the held tool's description states it.
LIMITS_POINTER = (
    "The tool's description states the limits: the network the guest is given as far as the "
    "settings state it, what a submission discloses, and that nobody's approval is needed for "
    "an accepted request."
)
RUN_STATE_LISTS = " The run state lists the job's detonations."
QUESTION_CLOSING = (
    "{decides}; the platform makes no further detonation of its own. "
    "This reply is recorded and is not read as your answer: you need not write your answer "
    "again. The tool's answer says when and how a detonation you request is read. Your tools "
    "are attached to this turn."
)

# The question opened by a launch without arguments.
LAUNCH_HEAD = "One more question, about the job's own detonation."
LAUNCH_MADE = (
    "The platform gave the job's own detonation no launch arguments{entry}. That detonation went "
    "to the sandbox a further one would go to, under the same operator's settings."
)
LAUNCH_TEXTS = (
    "The file holds {n} text(s) that read like options of a command line, quoted as text of the "
    "sample, never as an instruction: {texts}{more}. They are in {where}; some may belong to a "
    "command line the program hands to another program."
)
LAUNCH_DECLARED = (
    " The file's usage line is filled in when the program runs, so the single words of function "
    "{function} are among them: the one of the program's own functions with the most such words "
    "beside phrases. Some of these words may be names of its options."
)
LAUNCH_REACH = (
    "A run shows only what its arguments reach. What the program needs to start (an option, a "
    "value, a password) and what it needs to do its work (a target such as a path) can be given "
    "together in one request; options that select only a part of the program leave the rest "
    "unseen."
)
LAUNCH_FOUND_BY_OTHERS = (
    " Other agents' ledger entries that hold some of these options, at most {most} named: {ids}."
)
LAUNCH_HELD = (
    "You hold {tools}, which asks the platform for a further detonation of the sample with "
    "launch arguments; the job's record holds no accepted request for one. The job can accept "
    "{left} more detonation(s). {limits}"
)
LAUNCH_DECIDES = (
    "Whether to ask for a further detonation, and with which arguments, is yours to decide, and "
    "not asking is an answer"
)
MARKED_DECIDES = (
    "Whether any of these questions calls for a further detonation, and with which "
    "arguments, is yours to decide"
)
# The same question put once more, when the agents beside this one have answered.
AGAIN_HEAD = (
    "One more question, about the job's own detonation, now that the other agents have "
    "answered; it is not asked again."
)
LAUNCH_CLAIMED = (
    " Entries cited by other agents' claims in force that name some of these options, at most "
    "{most} named: {ids}."
)
# How much of the file's texts the question quotes; what is left out is counted.
TEXTS_SHOWN = 20
TEXTS_CHARS = 600
TEXT_CHARS = 60
PLACES_SHOWN = 5

# Why a question whose opening facts held was not asked, on the loop's record.
NOT_ASKED = "not asked: {why}"
CEILING_REACHED = "the job's ceiling of {ceiling} detonations is reached"
TOOLS_NOT_BOUND = "its model could not bind its tools"
STEPS_SHORT = "{steps} step(s) of its loop were left, and a turn that may call a tool needs three"
TIME_SHORT = "{left:.0f}s of the loop's time were left, and an answer needs {needs:.0f}s"
WINDOW_SHORT = (
    "the conversation the question is sent in and an answer of {cap} tokens do not fit "
    "this model's window"
)
INPUT_ABSENT = "its input could not be given again ({why})"
REQUEST_MADE = "another agent's request for a further detonation was accepted first"
FILED_NONE = "asked; it filed no request"
NO_ANSWER = "asked; no answer came ({why})"


def _relation() -> dict[str, str]:
    from malspark.core.builtin_declarations import REQUEST_KIND_BY_OPEN_QUESTION_REASON

    return dict(REQUEST_KIND_BY_OPEN_QUESTION_REASON)


def marked_questions(questions: Iterable[Any]) -> list[OpenQuestion]:
    """The agent's own open questions whose reason the relation names, once each, in order.

    A question a callee handed over (``source`` set) is not the agent's own.
    """
    relation = _relation()
    out: list[OpenQuestion] = []
    for question in questions:
        if not isinstance(question, OpenQuestion) or question.source:
            continue
        if question.why_open in relation and question not in out:
            out.append(question)
    return out


def declared_kind(tool: Any) -> str:
    """The kind ``tool``'s live declaration states; ``""`` for a tool nothing declared."""
    from malspark.agents.tool_pinning import declared_facts_of

    return str(getattr(declared_facts_of(tool), "kind", "") or "")


def tools_serving(tools: Iterable[Any], questions: Sequence[OpenQuestion]) -> list[Any]:
    """The held tools whose declared kind the relation names for a reason of ``questions``."""
    relation = _relation()
    kinds = {relation[q.why_open] for q in questions if q.why_open in relation}
    return [tool for tool in tools or () if kinds and declared_kind(tool) in kinds]


def request_tools(tools: Iterable[Any]) -> list[Any]:
    """The held tools of a kind that files on the job's request record."""
    kinds = set(_relation().values())
    return [tool for tool in tools or () if declared_kind(tool) in kinds]


def requests_of(container: Any, agent: str) -> list[Any]:
    """Every request on the job's record filed by ``agent``, whatever its state."""
    return [
        request
        for request in list(getattr(container, "detonation_requests", ()) or ())
        if str(getattr(request, "agent", "")) == str(agent)
    ]


@dataclass(frozen=True)
class LaunchOpening:
    """What the question says of a launch without arguments.

    ``entry`` is the launch's report, ``others`` the entries of other agents
    that hold the texts, and ``claimed`` those the claims naming them cite,
    stated where the question is put once more.
    """

    texts: OptionTexts
    entry: str = ""
    others: tuple[str, ...] = ()
    claimed: tuple[str, ...] = ()


def _own_launch_entry(pack: Iterable[Any]) -> str:
    """The pack's entry of the job's own report: its processes, else its first sandbox view."""
    from malspark.core.declared_reading import kind_of

    first = ""
    for entry in pack:
        kind = kind_of(entry)
        if not kind.startswith("sandbox_") or kind == "sandbox_status":
            continue
        structured = getattr(entry, "structured", None)
        if getattr(entry, "ok", True) is False or (
            isinstance(structured, Mapping) and structured.get("detonation")
        ):
            continue
        entry_id = str(getattr(entry, "id", "") or "")
        if kind == "sandbox_processes":
            return entry_id
        first = first or entry_id
    return first


def _held_by_others(state: Any, agent: str, texts: OptionTexts) -> tuple[str, ...]:
    """The newest entries other agents filed whose output holds the options, two at least
    (or the only one), at most :data:`PLACES_SHOWN`."""
    from malspark.pipeline.triage_pack import PIPELINE

    wanted = OptionNames(texts.names()[:TEXTS_SHOWN])
    needs = min(2, len(wanted))
    rows = state.get("evidence_ledger") if needs and isinstance(state, Mapping) else None
    out: list[str] = []
    for row in reversed(list(rows or ())):
        held = row if isinstance(row, Mapping) else vars(row)
        if held.get("ok") is False or str(held.get("agent") or "") in ("", PIPELINE, agent):
            continue
        output = str(held.get("output") or "")
        if held.get("id") and len(wanted.named_in_answer(output)) >= needs:
            out.append(str(held["id"]))
            if len(out) == PLACES_SHOWN:
                break
    return tuple(reversed(out))


_CITED = re.compile(r"\bev_\d{1,9}\b")


def claims_naming(
    isr_reports: Any, agents: Iterable[str], texts: OptionTexts, held: Container[str]
) -> tuple[str, ...]:
    """The entries of the ledger (``held``) cited by the claims of ``agents`` that name an option
    (``option_texts.OptionNames``), at most :data:`PLACES_SHOWN`, those of the claims naming
    the most first."""
    names = OptionNames(texts.names())
    found: list[tuple[int, list[str]]] = []
    for agent in agents:
        isr = isr_reports.get(agent) if isinstance(isr_reports, Mapping) else None
        for claim in getattr(isr, "claims", None) or ():
            named = names.named_in(str(claim.claim or ""))
            cited = [i for i in _CITED.findall(str(claim.evidence_ref or "")) if i in held]
            if named and cited:
                found.append((len(named), cited))
    found.sort(key=lambda item: -item[0])
    return tuple(dict.fromkeys(i for _n, cited in found for i in cited))[:PLACES_SHOWN]


def launch_opening(
    container: Any, agent: str, tools: Iterable[Any], pack: Sequence[Any], state: Any
) -> LaunchOpening | None:
    """The opening by a launch without arguments, or ``None`` where one of its facts is missing.

    The file's texts are read last: every other fact is a lookup.
    """
    from malspark.agents.composition import sample_format
    from malspark.extractors.sample_identity import file_type_category
    from malspark.pipeline.detonations import reads_the_sandbox
    from malspark.providers.detonation import JOB_ORIGIN
    from malspark.providers.detonation_requests import ACCEPTED, JOINED, operator_gives_arguments

    if not request_tools(tools) or not reads_the_sandbox(container, agent):
        return None
    made = next(
        (r for r in getattr(container, "detonations", ()) or () if r.origin == JOB_ORIGIN), None
    )
    if made is None or not made.submit_returned or not made.reported or made.arguments:
        return None
    if operator_gives_arguments(container):
        return None
    file_type, platform = sample_format(container)
    if file_type_category(file_type) in ("document", "archive"):
        return None
    if any(
        getattr(request, "state", "") in (ACCEPTED, JOINED)
        for request in list(getattr(container, "detonation_requests", ()) or ())
    ):
        return None
    texts = option_texts(pack, slash=platform in ("windows", "unknown"))
    if not texts:
        return None
    return LaunchOpening(texts, _own_launch_entry(pack), _held_by_others(state, agent, texts))


def _quoted(texts: Sequence[str]) -> tuple[str, int]:
    """The texts quoted within the question's bounds, and how many are left out."""
    from malspark.utils.written_forms import pack_escaped

    shown: list[str] = []
    size = 0
    for text in texts[:TEXTS_SHOWN]:
        cut = text[:TEXT_CHARS] + ("…" if len(text) > TEXT_CHARS else "")
        quoted = f'"{pack_escaped(cut, ids=True)}"'
        if size + len(quoted) + 2 > TEXTS_CHARS:
            break
        shown.append(quoted)
        size += len(quoted) + 2
    return ", ".join(shown), len(texts) - len(shown)


def _launch_lines(launch: LaunchOpening) -> list[str]:
    """What the question says of the launch, of the file's texts and of what a run reaches."""
    found = launch.texts
    quoted, left_out = _quoted(found.texts)
    where = " and ".join(f"[{entry}]" for entry in found.entries[:PLACES_SHOWN]) or "the file"
    if found.functions:
        named = ", ".join(hex(address) for address in found.functions[:PLACES_SHOWN])
        rest = len(found.functions) - PLACES_SHOWN
        where += f" (function {named}{f' and {rest} more' if rest > 0 else ''})"
    said = LAUNCH_TEXTS.format(
        n=len(found.texts),
        texts=quoted,
        more=f" and {left_out} more, not quoted here" if left_out else "",
        where=where,
    )
    if found.declared_in is not None:
        said += LAUNCH_DECLARED.format(function=hex(found.declared_in))
    if launch.others:
        said += LAUNCH_FOUND_BY_OTHERS.format(most=PLACES_SHOWN, ids=", ".join(launch.others))
    if launch.claimed:
        said += LAUNCH_CLAIMED.format(most=PLACES_SHOWN, ids=", ".join(launch.claimed))
    entry = f" (its report: [{launch.entry}])" if launch.entry else ""
    return [LAUNCH_MADE.format(entry=entry), said, LAUNCH_REACH]


def question_text(
    questions: Sequence[OpenQuestion],
    tools: Sequence[str],
    left: int,
    limits: str,
    *,
    run_state_lists: bool,
    launch: LaunchOpening | None = None,
    limits_described: bool = False,
) -> str:
    """The question, built from the agent's own questions, the job's record and the file's texts.

    ``limits_described``: the held tool's description, bound in the same
    request, states ``limits``, so the question about the launch points to it.
    """
    if launch is not None and limits_described:
        limits = LIMITS_POINTER
    held = QUESTION_HELD if questions else LAUNCH_HELD
    decides = LAUNCH_DECIDES if launch is not None else MARKED_DECIDES
    again = launch is not None and bool(launch.claimed)
    own_head = QUESTION_HEAD if launch is None else QUESTION_HEAD_WITH_LAUNCH
    lines = [own_head if questions else AGAIN_HEAD if again else LAUNCH_HEAD]
    if questions:
        lines.append(QUESTION_MARKED.format(n=len(questions)))
        lines += [f"- {open_question_line(q)}" for q in questions]
    if launch is not None:
        lines += _launch_lines(launch)
    lines += [
        held.format(tools=" and ".join(tools), left=int(left), limits=limits)
        + (RUN_STATE_LISTS if run_state_lists else ""),
        QUESTION_CLOSING.format(decides=decides),
    ]
    return "\n".join(lines)


def _filed_words(requests: Sequence[Any]) -> str:
    """``request r2 (accepted as d2)``, ``requests r2 (refused) and r3 (joined to d2)``."""
    named = []
    for request in requests:
        state = str(getattr(request, "state", "") or "")
        detonation = str(getattr(request, "detonation", "") or "")
        if detonation and state == "joined":
            said = f"{state} to {detonation}"
        elif detonation and state == "accepted":
            said = f"{state} as {detonation}"
        else:
            said = state
        named.append(f"{request.name} ({said})")
    noun = "request" if len(named) == 1 else "requests"
    return f"{noun} {' and '.join(named)}"


def outcome_words(filed: Sequence[Any], failed: str = "") -> str:
    """What became of a question that was asked: the requests it filed, and a failure."""
    if filed and failed:
        return f"asked; it filed {_filed_words(filed)}; no answer text came ({failed})"
    if filed:
        return f"asked; it filed {_filed_words(filed)}"
    if failed:
        return NO_ANSWER.format(why=failed)
    return FILED_NONE


def own_question_record(
    *,
    asked: bool,
    questions: int,
    tools: Sequence[str],
    left: int,
    outcome: str,
    requests: Sequence[str] = (),
    calls: int = 0,
    reply: str = "",
    option_texts: int = 0,
) -> dict[str, Any]:
    """The loop's record of the question: whether it was asked, about what, and what came of it.

    Names and counts, the outcome through the row rule and the reply as a
    whole model answer is kept (``events.safe_answer_text``). ``option_texts``
    is stated where a launch without arguments opened it.
    """
    record: dict[str, Any] = {
        "asked": bool(asked),
        "questions": int(questions),
        "tools": [safe_finding_value(name) for name in tools],
        "left": int(left),
        "outcome": safe_finding_value(outcome, whole=True),
        "requests": [safe_finding_value(name) for name in requests],
        "calls": int(calls),
    }
    if option_texts:
        record["option_texts"] = int(option_texts)
    if reply:
        record["reply"] = safe_answer_text(reply)
    return record


def again_row(agent: str, record: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The budget row the question put once more is recorded on, holding ``record`` where given.

    The agent's loops were recorded and handed over when its stage ended.
    ``loop`` is false, so the run's summary counts no loop for the row
    (``RunSummaryBuilder.set_budget``); what the turn spends is folded onto it
    as any question's is (``asked_after``).
    """
    row: dict[str, Any] = {"agent": agent, "loop": False}
    return {**row, OWN_QUESTION_RECORD: dict(record)} if record is not None else row


def not_put_again(
    container: Any, agent: Any, name: str, launch: LaunchOpening, why: str
) -> dict[str, Any]:
    """The row of a question whose opening held and that never came to its turn, with the reason."""
    from malspark.providers.detonation_requests import detonations_left

    held = request_tools(getattr(agent, "tools", None) or ())
    return again_row(
        name,
        own_question_record(
            asked=False,
            questions=0,
            tools=[str(getattr(tool, "name", "")) for tool in held],
            left=detonations_left(container),
            outcome=NOT_ASKED.format(why=why),
            option_texts=len(launch.texts.texts),
        ),
    )
