"""What a run amounts to when the evidence for it is thin or absent.

Two readings, and the difference between them is the whole module. A run with
some evidence and a judge that answered is an *analysis*, however degraded: the
verdict is the judge's and the degradation reasons say what it was missing. A
run with no evidence at all, or with no analyst and no judge, is not a thin
analysis — it is an absent one, and reporting it as an ordinary result is a
false negative dressed as a finding.

Both readings live here rather than in the node that happens to notice them,
because the report builder and the worker have to agree with the judge node
about what the run was.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from malspark.schemas.judgement import VERDICT_VALUES

# What the run summary and the report header say about a verdict drawn from an
# empty run. It is a degradation reason and not an override: the judge made no
# claim that this replaces, because there was nothing for it to claim.
INCONCLUSIVE_REASON = "inconclusive: no analysis was performed"

# The verdict such a run carries. Never "Benign": an empty findings set means
# nothing was looked at, and the two are indistinguishable from the bundle
# alone — which is how a run whose every analyst failed came to be reported as
# benign at 0.10 confidence.
INCONCLUSIVE_VERDICT = "Suspicious"

# The same verdict over a run that did record evidence after the judge read the
# ledger. The evidence-only static provider's passes are collected in the
# report stage, so a run whose only evidence is capa's reached the verdict with
# an empty ledger and was told nothing had been analysed — which the report it
# ships plainly contradicts. The verdict stays where the judge's own answer put
# it; only the sentence is corrected to what actually happened.
NO_CLAIMS_REASON = "inconclusive: no analyst claim was made"

# A Benign over a run in which no answer read the sample
# (:func:`nothing_read_the_sample`), whatever its analysts claimed: Benign says
# the sample was examined.
UNREAD_REASON = "inconclusive: nothing read the sample's code, its text or its behaviour"

# The same verdict where the report stage's own passes read the sample after
# it: the verdict stays, and the sentence says when it was given.
UNREAD_BEFORE_THE_VERDICT_REASON = (
    "inconclusive: nothing had read the sample when the verdict was given"
)

# Every reading of an inconclusive run, for the readers that treat them alike.
INCONCLUSIVE_REASONS: tuple[str, ...] = (
    INCONCLUSIVE_REASON,
    NO_CLAIMS_REASON,
    UNREAD_REASON,
    UNREAD_BEFORE_THE_VERDICT_REASON,
)


def corrected_reasons(reasons: Any, evidence_entries: Any, *, sandbox_report: Any) -> list[str]:
    """The run's degradation reasons, with the empty-run sentence made true.

    Called once the whole ledger is known. A reason claiming no analysis was
    performed, on a run that turns out to carry evidence entries, becomes the
    narrower claim that no analyst claimed anything -- which is what was
    actually observed and what the verdict was drawn from. One claiming that
    nothing read the sample, on a run whose later entries did, becomes the
    claim that nothing had when the verdict was given.
    """
    rows = [str(reason) for reason in (reasons or [])]
    entries = list(evidence_entries or [])
    if not entries:
        return rows
    truer = {INCONCLUSIVE_REASON: NO_CLAIMS_REASON}
    if UNREAD_REASON in rows and not nothing_read_the_sample(
        entries, sandbox_report=sandbox_report
    ):
        truer[UNREAD_REASON] = UNREAD_BEFORE_THE_VERDICT_REASON
    return [truer.get(reason, reason) for reason in rows]


# How ``judge_node`` records a judge that raised rather than answered.
JUDGE_FAILED_PREFIX = "[ERROR] Judge failed"

# How an analyst node records one that raised rather than answered.
ANALYST_FAILED_PREFIX = "[ERROR]"

# The exception class and, where the provider gave one, the HTTP status out of
# a recorded failure. Both are the provider's own words about what went wrong
# and neither can carry a credential.
_FAILURE_CLASS_RE = re.compile(r"\((?P<name>[A-Za-z_][A-Za-z0-9_.]*)\)")
_STATUS_RE = re.compile(r"\b(?:code|status)[: ]+(?P<status>\d{3})\b", re.IGNORECASE)

# A message that reaches a job row and a browser: one line, bounded.
_MESSAGE_LIMIT = 300


def _one_line(text: str, limit: int = _MESSAGE_LIMIT) -> str:
    """A provider's sentence, made safe to put in a log line or a job row."""
    from malspark.utils.marked_cut import marked_cut

    # Marked where it is cut: the job row's reader can tell a cut from an
    # ending, and the run's log holds the provider's sentence whole.
    return marked_cut(" ".join(str(text or "").split()), limit)


# What is taken off a written verdict before it is compared: the punctuation
# and the markdown emphasis a model wraps a word in. Every one of these says
# nothing about the word itself — ``**Benign**`` is Benign and ``"Suspicious"``
# is Suspicious.
#
# A question mark is deliberately not among them, and neither is a bracket or a
# comma. ``Malware?`` is not a decorated "Malware": it is doubt, and reading
# doubt as the confident word is the whole class of fault this rule exists to
# close. So is a bracket, which opens a qualifier.
_VERDICT_TRIM = " \t\r\n.\"'`*_"

_RECOGNISED_VERDICTS: dict[str, str] = {value.lower(): value for value in VERDICT_VALUES}


def normalise_verdict(written: Any) -> str | None:
    """One of :data:`VERDICT_VALUES` for what somebody wrote, or ``None``.

    The single reading of a verdict word, shared by the pipeline and by the
    report builder that renders it. The whole value has to *be* one of the
    three words once whitespace, case and the decoration above are taken off:
    ``"Malware."``, ``**Benign**`` and ``" suspicious\\n"`` are the words they
    are wrapped in, and anything more than a word is not one of them.

    This was a prefix match, which is the right rule for the builder — whose
    input the pipeline has already reduced to one of three words — and a
    dangerous one for free model text, because a prefix cannot see what comes
    after the stem. ``malware-free``, ``Malware (false positive)`` and
    ``malwarebytes detected nothing`` all read as Malware, and
    ``Benignware is unlikely; malware`` read as Benign: the published verdict
    was the inverse of what the judge wrote, with no code and no feedback turn.

    Nothing here interprets a qualifier. A value this cannot match is answered
    ``None`` — stated and unrecognised, which the caller publishes
    conservatively and the judge is asked about once.
    """
    if written is None:
        return None
    text = " ".join(str(written).split()).strip(_VERDICT_TRIM).lower()
    return _RECOGNISED_VERDICTS.get(text)


@dataclass(frozen=True)
class StatedVerdict:
    """What a bundle's assessment says about the verdict, in three answers.

    ``written`` is the judge's own word, kept exactly as written so the report
    can show it; ``recognised`` is what this pipeline reads it as. An empty
    ``written`` means the field is absent, which is the only case where the
    object set decides. A ``written`` that is not ``recognised`` is a statement
    this pipeline cannot act on — the judge said something, so the objects say
    nothing.
    """

    written: str = ""
    recognised: str | None = None

    @property
    def absent(self) -> bool:
        """Whether the judge wrote no verdict at all."""
        return not self.written

    @property
    def unrecognised(self) -> bool:
        """Whether the judge wrote a word this pipeline cannot read."""
        return bool(self.written) and self.recognised is None


# What a field with no answer in it is filled with, compared as a verdict word is.
_NO_WORD = frozenset({"", "null", "none", "nil", "n/a", "undefined"})


def written_verdict_text(raw: Any) -> str:
    """What the judge put in the field, as one line of text, or ``""``.

    The field takes anything, because a type is one wrong word by another
    spelling and losing the bundle over either is the failure this schema was
    shaped to avoid. A list, a number or an object is written back to the judge
    and shown in the report as its own compact JSON, which is what the judge
    wrote rather than a Python repr of it. An empty list or object and a
    null-like word ("null", "n/a") are a field left without an answer.
    """
    if raw is None or (isinstance(raw, (list, tuple, dict)) and not raw):
        return ""
    if isinstance(raw, str):
        text = " ".join(raw.split())
        return "" if text.strip(_VERDICT_TRIM).lower() in _NO_WORD else text
    try:
        return json.dumps(raw, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return " ".join(str(raw).split())


def read_stated_verdict(bundle: Any) -> StatedVerdict:
    """The verdict statement on a bundle, read once for every reader of it.

    The pipeline, the conflict check, the confidence and the export all take
    the judge at its word through this, so none of them can disagree about
    what the judge said.
    """
    assessment = getattr(bundle, "x_malspark_assessment", None)
    if assessment is None:
        return StatedVerdict()
    raw = getattr(assessment, "verdict", None)
    return StatedVerdict(written=written_verdict_text(raw), recognised=normalise_verdict(raw))


def read_verdict_beside(written: Any) -> StatedVerdict:
    """The verdict an answer states as its own top-level ``verdict``, beside the assessment.

    A word there is the judge's statement, written one level up. An object is
    read for its own ``verdict`` and otherwise states none: what else it holds
    is not known to be the judge's word on the sample.
    """
    if isinstance(written, Mapping):
        written = written.get("verdict")
    return StatedVerdict(
        written=written_verdict_text(written), recognised=normalise_verdict(written)
    )


def stated_confidence(bundle: Any) -> float | None:
    """The judge's confidence for a verdict it stated and this pipeline read.

    ``None`` whenever there is no such verdict: a number the judge put on an
    assessment whose verdict nobody can read, or on no verdict at all, does not
    belong to the verdict the run then publishes. That was how a signed utility
    came to be published as "Malware @ 1.00" — the number was the judge's, and
    the verdict beside it was the object set's.

    ``None`` too for a judge that stated a verdict and no number, which the
    report prints as "not assessed". Nothing stands in: a confidence averaged
    from the analysts belongs to the analysts' own claims.
    """
    if read_stated_verdict(bundle).recognised is None:
        return None
    assessment = getattr(bundle, "x_malspark_assessment", None)
    declared = getattr(assessment, "confidence", None) if assessment is not None else None
    if declared is None:
        return None
    try:
        return float(declared)
    except (TypeError, ValueError, OverflowError):
        return None


# How a run's verdict was arrived at, as one word. The degradation reasons
# already say it in a sentence, and a sentence is not something an API client
# or a console can branch on: ``Suspicious`` with no confidence is the judge's
# own conclusion on one run and "the judge's answer could not be read" on the
# next, and those are different facts about the sample.
VERDICT_READ_STATED = "stated"
VERDICT_READ_UNRECOGNISED = "unrecognised"
VERDICT_READ_UNSTATED = "unstated"
VERDICT_READ_FALLBACK = "fallback"


def verdict_reading(bundle: Any) -> str:
    """Which of the four ways :func:`decide_from_bundle` read this bundle.

    The same order it reads them in, so the answer cannot disagree with the
    verdict beside it. A stored run that predates the field carries none, and a
    reader that finds none draws nothing new.
    """
    if getattr(bundle, "x_malspark_fallback_verdict", None) is not None:
        return VERDICT_READ_FALLBACK
    stated = read_stated_verdict(bundle)
    if stated.recognised is not None:
        return VERDICT_READ_STATED
    return VERDICT_READ_UNRECOGNISED if stated.unrecognised else VERDICT_READ_UNSTATED


def unrecognised_verdict_reason(bundle: Any) -> str:
    """Why this run's verdict is the inconclusive one, or ``""``.

    The judge's own word, verbatim, beside the verdict the run publishes in its
    place. It joins the degradation reasons, which the report header prints
    directly under the verdict, so a reader who sees "Suspicious" over a run
    whose judge wrote "Malicious" is told that in the same breath.
    """
    from malspark.pipeline.events import safe_finding_value

    stated = read_stated_verdict(bundle)
    if not stated.unrecognised:
        return ""
    # The judge's own text, and it is the judge's own text that makes this
    # worth scrubbing: a model echoing a credentialled URL it was shown into
    # the verdict field would otherwise put the credential in the stored report
    # and on the analysis page, under the verdict, where the header prints it.
    return _one_line(
        f"the judge stated the verdict {safe_finding_value(stated.written)!r}, which is not one "
        f"of {', '.join(VERDICT_VALUES)}; the verdict reported is {INCONCLUSIVE_VERDICT} and no "
        "confidence is published for it"
    )


# How the reason for a verdict no judge stated opens, whatever stood in for it.
UNSTATED_VERDICT_OPENING = "the judge stated no verdict"


def unstated_verdict_reason(bundle: Any) -> str:
    """Why this run's verdict is one the judge never stated, or ``""``.

    Beside :func:`unrecognised_verdict_reason` among the degradation reasons:
    a reader who sees the verdict is told that the objects of the bundle
    decided it, or that nothing did and the inconclusive one is published.
    """
    if verdict_reading(bundle) != VERDICT_READ_UNSTATED:
        return ""
    decided = _decided_by_the_objects(bundle)
    if decided:
        return (
            f"{UNSTATED_VERDICT_OPENING}; the verdict reported, {decided}, is read from the "
            "objects of its bundle and no confidence is published for it"
        )
    return (
        f"{UNSTATED_VERDICT_OPENING} and the objects of its bundle decide none; the verdict "
        f"reported is {INCONCLUSIVE_VERDICT} and no confidence is published for it"
    )


# Why nobody gave a verdict, for a judge whose call a spend ceiling refused.
VERDICT_REFUSED_BY_CEILING = "a spend ceiling refused the judge's call"


def judge_did_not_answer(failure: str) -> str:
    """Why nobody gave a verdict, for a judge whose turn raised: the failure's class alone."""
    return f"the judge did not answer ({failure})"


def verdict_not_given(bundle: Any, *, refused: bool = False) -> str:
    """Why no judge gave the verdict this run publishes, or ``""`` where one did.

    The inconclusive word is then the platform's, published because a reader
    of the exports expects one of three. Two bundles hold no verdict at all:
    the one the platform built with no answer to read (a timeout, or a call a
    spend ceiling ``refused``), and one that states none and whose objects
    decide none. A word that could not be read, or a verdict read out of the
    judge's text or its objects, is the judge's in some measure, and
    :func:`verdict_reading` says in which.
    """
    from malspark.agents.judge_agent import VERDICT_TIMEOUT_REASON

    fallback = getattr(bundle, "x_malspark_fallback_verdict", None)
    if fallback is not None:
        if getattr(fallback, "source", "") != "pipeline":
            return ""
        return VERDICT_REFUSED_BY_CEILING if refused else VERDICT_TIMEOUT_REASON
    if verdict_reading(bundle) == VERDICT_READ_UNSTATED and not _decided_by_the_objects(bundle):
        return f"{UNSTATED_VERDICT_OPENING} and the objects of its bundle decide none"
    return ""


def verdict_as_published(verdict: str, not_given: str | None) -> str:
    """The verdict's word on one line, saying beside it that nobody gave it where nobody did.

    ``not_given`` is why (:func:`verdict_not_given`); a verdict given is its word alone.
    """
    if not not_given:
        return verdict
    why = " ".join(not_given.split())
    return f"{verdict} (no verdict was given: {why}; the word is published in its place)"


def _decided_by_the_objects(bundle: Any) -> str:
    """The verdict a bundle's object set decides where the judge stated none, or ``""``."""
    kinds = {getattr(obj, "type", "") for obj in getattr(bundle, "objects", None) or []}
    if "malware" in kinds:
        return "Malware"
    return "Suspicious" if kinds & {"indicator", "attack-pattern", "relationship"} else ""


def decide_from_bundle(bundle: Any) -> str:
    """The verdict a final STIX bundle carries.

    Four readings, in this order, and the order is the whole function.

    A bundle carrying ``x_malspark_fallback_verdict`` was built by this pipeline
    because the judge's answer was not a bundle, and it states its verdict
    rather than implying it through its objects. That statement is read first
    and nothing else is counted: the object set of such a bundle follows the
    decision, so reading it back would only be this function agreeing with
    itself — and when it did not, a judge that timed out produced "Malware".

    Then the judge's own statement, ``x_malspark_assessment.verdict``. A signed,
    clean PuTTY was published as "Malware @ 1.0" over a judge that had rated
    it Informational, categorised it ``legitimate-utility`` and written that
    the assessment confirms it is benign — because the bundle carried a
    ``malware`` object and the object set was read as the answer. The judge
    decides; the objects illustrate the decision.

    Then a statement this pipeline cannot read. The judge wrote something, so
    the objects have nothing to say: the answer is the inconclusive verdict
    this module already defines for a run whose outcome it cannot tell, the
    judge's own word travels to the report beside it
    (:func:`unrecognised_verdict_reason`), and ``pipeline.validation`` asks the
    judge once for a word it knows. Reading the objects here instead would
    publish Malware over a judge that wrote "Not malware" and Benign over one
    that wrote "Malicious", which is the defect this function exists to remove
    wearing one word of different phrasing.

    The object set is read only for a bundle whose field is truly absent — a
    stored run, or a model that omitted it, which ``pipeline.validation``
    records as ``verdict.unstated`` (:func:`unstated_verdict_reason` tells the
    report's reader):
      * a ``malware`` object marks the sample malicious.
      * an ``indicator``/``attack-pattern``/``relationship`` set with no
        ``malware`` object but suspicious confidence is "Suspicious".
      * a set holding none of these decides nothing, and the inconclusive
        verdict is published. Never "Benign": only a judge that says a sample
        is benign makes it so.

    Here rather than in the node that used to hold it, because the validator
    that asks whether the judge's own severity agrees with its verdict has to
    read the verdict the same way the pipeline does.
    """
    fallback = getattr(bundle, "x_malspark_fallback_verdict", None)
    if fallback is not None:
        decision = str(getattr(fallback, "decision", "") or "").strip()
        return decision or INCONCLUSIVE_VERDICT

    stated = read_stated_verdict(bundle)
    if stated.recognised is not None:
        return stated.recognised
    if stated.unrecognised:
        return INCONCLUSIVE_VERDICT

    return _decided_by_the_objects(bundle) or INCONCLUSIVE_VERDICT


def _an_agent_was_answered(entry: Any, holder: Any) -> bool:
    """Whether a ledger entry is the answer to a call an agent asked for.

    Not one the platform filed itself (the triage pack's steps, a further
    detonation it reads), a call that failed or whose answer only says it did,
    a step that was never run, or a guard's refusal, which holds no answer. An
    answer served again is one the agent asked for, and ``holder``, the entry
    that holds it (the entry itself for a call that ran), says whether it is
    a failure. It reads who asked and whether an answer came, not what was
    asked, so a catalogue look-up counts; whether an answer read the sample is
    :func:`nothing_read_the_sample`'s to say.
    """
    from malspark.core.platform_sources import PIPELINE_AGENT

    agent = str(getattr(entry, "agent", "") or "").strip()
    if not agent or agent == PIPELINE_AGENT or getattr(entry, "pack_step", None) is not None:
        return False
    return _was_answered(entry, holder)


def _was_answered(entry: Any, holder: Any) -> bool:
    """Whether an entry holds an answer: no failure, no step never run, no guard's refusal."""
    from malspark.pipeline.validation import _answer_failed
    from malspark.schemas.evidence import is_guard_answer

    return not (is_guard_answer(entry) or _answer_failed(entry) or _answer_failed(holder))


def _with_holders(entries: list[Any]) -> list[tuple[Any, Any]]:
    """Each entry with the one that holds its answer: itself, or the one it was served from."""
    from malspark.schemas.evidence import repeat_holders

    ids = [str(getattr(entry, "id", "") or "").strip().lower() for entry in entries]
    by_id = dict(zip(ids, entries, strict=True))
    holders = repeat_holders(entries)
    return [
        (entry, by_id.get(holders[own], entry) if own in holders else entry)
        for own, entry in zip(ids, entries, strict=True)
    ]


def _holds_its_text(entry: Any, kind: str) -> bool:
    """Whether an answer of an unread ``kind`` holds the sample's text beside what the kind says.

    By the parts the kind names (``builtin_declarations.SAMPLE_TEXT_PARTS_OF_KIND``).
    A part that says in words why it holds none is no text of the sample. An
    answer the byte budget took, which can no longer be asked, may have held it.
    """
    from malspark.core.builtin_declarations import SAMPLE_TEXT_PARTS_OF_KIND
    from malspark.schemas.evidence import parse_structured

    parts = SAMPLE_TEXT_PARTS_OF_KIND.get(kind)
    if not parts:
        return False
    answer = getattr(entry, "structured", None)
    if answer is None:
        answer = parse_structured(str(getattr(entry, "output", "") or ""))
    if answer is None:
        return bool(getattr(entry, "truncated", False))
    if not isinstance(answer, dict):
        return False
    return any(isinstance(answer.get(part), list | dict) and answer[part] for part in parts)


# The words of an argument that says which part or form of a whole list is asked for,
# and those that name the program or file the list is of.
_NARROWING_WORDS = frozenset(
    "count cursor end filter format length limit max min offset order page size sort start".split()
)
_WHOLE_WORDS = frozenset({"program", "binary", "file", "sample"})
_NAMING_WORDS = frozenset({"name", "id", "path"})
# A dump of bytes: eight pairs or groups of four hex digits in a row, or one run longer
# than any digest.
_BYTES_RE = re.compile(r"\b(?:(?:[0-9A-Fa-f]{2} ){8}|(?:[0-9A-Fa-f]{4} ){8}|[0-9A-Fa-f]{130})")
# Running text: four words in a row.
_RUNNING_TEXT_RE = re.compile(r"\b(?:[^\W\d_]+[ ,;]+){3}[^\W\d_]")


def _asks_about_a_part(name: str) -> bool:
    """Whether an argument's name asks about one thing in the program, not for a list of all."""
    from malspark.core.program_reading import name_words

    words = set(name_words(name))
    if words <= _NARROWING_WORDS:
        return False
    return not (words & _WHOLE_WORDS and words <= _WHOLE_WORDS | _NAMING_WORDS)


def _json_answer(entry: Any) -> Any:
    """An entry's answer read as JSON; ``None`` for one that is not."""
    from malspark.schemas.evidence import parse_structured

    answer = getattr(entry, "structured", None)
    return parse_structured(str(getattr(entry, "output", "") or "")) if answer is None else answer


def _texts(entry: Any) -> list[str] | None:
    """The texts an entry's answer holds, a JSON one's values; ``None`` if the budget took it."""
    output = str(getattr(entry, "output", "") or "")
    answer = _json_answer(entry)
    if answer is None:
        return None if getattr(entry, "truncated", False) and not output.strip() else [output]
    out: list[str] = []
    pending: list[Any] = [answer]
    while pending:
        held = pending.pop()
        if isinstance(held, str):
            out.append(held)
        elif isinstance(held, dict):
            pending.extend(held.values())
        elif isinstance(held, list):
            pending.extend(held)
    return out


def _lists_texts(answer: Any) -> bool:
    """Whether a JSON answer holds a list of two texts or more: the lines of a plain one."""
    pending: list[Any] = [answer]
    while pending:
        held = pending.pop()
        if isinstance(held, dict):
            pending.extend(held.values())
        elif isinstance(held, list):
            if sum(isinstance(each, str) for each in held) > 1:
                return True
            pending.extend(held)
    return False


def _facts_by_name(entry: Any) -> Any:
    """What the name of a tool that states no kind gives, with the arguments its call gave.

    Read as a program server's listing is (``core.program_reading.program_facts``),
    for the one question whether an answer read the sample: for every other the
    tool declares nothing. ``None`` where the names cannot be read.
    """
    from malspark.core.declared_reading import declared_name
    from malspark.core.program_reading import program_facts

    given: dict[str, Any] = {str(name): {} for name in getattr(entry, "args", None) or {}}
    try:
        return program_facts({"name": declared_name(entry), "inputSchema": {"properties": given}})
    except ValueError:
        return None


def _answered_beyond_its_name(entry: Any, kind: str, roles: Mapping[str, str]) -> bool:
    """Whether a call answered with more than the ``kind`` its tool's name gave says.

    Code or bytes in the answer are more, and so is an answer the byte budget
    took, which can no longer be asked. An act's answer is one statement: one of
    several lines, or a JSON list of texts, is more, and so is a call that names an
    address to read or one that opens and names nothing to open. A list of how the
    program is laid out, or of what its server holds, is asked for whole: a call that
    asks about one thing in it may be answered with that thing's code, and a JSON
    answer with running text in it holds more than names. (A plain list of names has
    words in a row too.) ``roles`` are the roles of the tool's arguments.
    """
    from malspark.core.builtin_declarations import ACT_KINDS, OPENING_KINDS
    from malspark.core.undeclared_tools import holds_code

    texts = _texts(entry)
    if texts is None or any(holds_code(text) or _BYTES_RE.search(text) for text in texts):
        return True
    args = getattr(entry, "args", None) or {}
    given = {str(n) for n, v in args.items() if v not in (None, "") and not isinstance(v, bool)}
    answer = _json_answer(entry)
    if kind in ACT_KINDS:
        lines = (sum(1 for line in text.splitlines() if line.strip()) for text in texts)
        if _lists_texts(answer) or any(count > 1 for count in lines):
            return True
        if kind in OPENING_KINDS and not {"path", "program"} & set(roles):
            return True
        return kind != "program_edit" and roles.get("address") in given
    if answer is not None and any(_RUNNING_TEXT_RE.search(text) for text in texts):
        return True
    return any(
        _asks_about_a_part(name) for name in given - {roles.get("path"), roles.get("program")}
    )


def _reads_the_sample(entry: Any) -> bool:
    """Whether the tool behind an entry reads the sample's code, its text or its behaviour.

    By its declared kind (``builtin_declarations.UNREAD_KINDS``, ``ACT_KINDS``
    and ``LAYOUT_KINDS`` hold those that do not); a tool that declares no kind
    does, unless its name says it is an act or lists a layout
    (:func:`_facts_by_name`), and so does one that says it answers the sample's
    strings, or an answer that holds its text (:func:`_holds_its_text`). A kind
    a name gave says so little of a tool that the call and its answer are read
    too (:func:`_answered_beyond_its_name`). What the platform serves in process for
    the run's own record, and a question put to the team, whose own calls are
    entries of their own, do not (``analysis.tool_effects.is_platform_internal``).
    """
    from malspark.analysis.tool_effects import is_platform_internal
    from malspark.core.builtin_declarations import ACT_KINDS, LAYOUT_KINDS, UNREAD_KINDS
    from malspark.core.declared_reading import (
        facts_of,
        kind_free_facts,
        kind_is_declared,
        kind_of,
    )
    from malspark.reporting.tool_kinds import stored_platform_kind

    if is_platform_internal(entry):
        return False
    facts = facts_of(entry)
    if facts is not None and facts.holds_strings:
        return True
    own = kind_of(entry)
    kind = own or stored_platform_kind(entry)
    stated = kind_is_declared(entry) if own else bool(kind)
    roles = kind_free_facts(entry).arguments
    if not kind:
        named = _facts_by_name(entry)
        if named is None or named.holds_strings:
            return True
        kind, roles = named.kind, named.arguments
    if kind in ACT_KINDS or kind in LAYOUT_KINDS:
        return not stated and _answered_beyond_its_name(entry, kind, roles)
    return kind not in UNREAD_KINDS or _holds_its_text(entry, kind)


def nothing_read_the_sample(evidence_entries: Any, *, sandbox_report: Any) -> bool:
    """Whether the run holds entries and no answer among them read the sample.

    Whoever asked for it: a step of the pack, the sandbox's record and an
    agent's call count alike, and an answer served again counts as the entry
    that holds it. A ``sandbox_report`` a sandbox produced
    (``sandbox_status.observed_report``) is the sample's behaviour read, with
    an entry or without: an analyst may be handed it in its prompt. An empty
    ledger is not told here: :func:`nothing_was_analysed` reads it with the
    analysts' claims.
    """
    from malspark.pipeline.sandbox_status import observed_report

    if observed_report(sandbox_report) is not None:
        return False
    entries = list(evidence_entries or [])
    return bool(entries) and not any(
        _was_answered(entry, holder) and _reads_the_sample(holder)
        for entry, holder in _with_holders(entries)
    )


def nothing_was_analysed(evidence_entries: Any, isr_reports: Any) -> bool:
    """Whether the run produced no answer an agent asked for and no analyst claim.

    The two together, because either alone has an innocent reading: an analyst
    can reach a claim from the pre-extracted profile without calling a tool,
    and a tool call can be made by an analyst that then declines to claim
    anything. Neither happening is a run in which nothing was examined: what
    the platform files on every run before an agent is asked is an opening
    step and no examination (:func:`_an_agent_was_answered`).
    """
    for entry, holder in _with_holders(list(evidence_entries or [])):
        if _an_agent_was_answered(entry, holder):
            return False
    values = isr_reports.values() if hasattr(isr_reports, "values") else (isr_reports or ())
    return not any(getattr(isr, "claims", None) for isr in values)


# What a degraded run's header says of a judge whose answer or turn went wrong:
# how the reason for it opens, and the clause for it. The reasons whose own
# words are the clause are told by ``agents.judge_agent``'s constants.
_ANSWER_FAULTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"judge failed \("), "the judge failed and the verdict is not its own"),
    (
        re.compile(r"the judge stated the verdict "),
        "the judge stated its verdict in a word that could not be read as one",
    ),
    (re.compile(re.escape(UNSTATED_VERDICT_OPENING)), UNSTATED_VERDICT_OPENING),
    (
        re.compile(r"The agent judge reached its "),
        "the judge was stopped at its own spend ceiling",
    ),
)


def answer_fault_clause(reason: str) -> str:
    """What ``reason`` says went wrong with the judge's answer, as one clause, or ``""``.

    Such a reason costs the run no evidence, so the header names the fault and
    does not say the run had less of it. Never a word of the judge's own text.
    """
    from malspark.agents.judge_agent import (
        VERDICT_FALLBACK_REASON,
        VERDICT_RETRY_FAILED_NOTHING_REASON,
        VERDICT_RETRY_FAILED_REASON,
        VERDICT_RETRY_FAILED_TEXT_REASON,
        VERDICT_RETRY_UNSENT_REASON,
        VERDICT_TIMEOUT_REASON,
    )
    from malspark.agents.judge_postprocess import ASSESSMENT_UNREADABLE_REASON

    said = str(reason or "")
    if said.startswith(VERDICT_FALLBACK_REASON):
        return "the judge's answer could not be read as the bundle it was asked for"
    if said.startswith(VERDICT_RETRY_UNSENT_REASON):
        return "the judge was not asked again about its first answer"
    if said.startswith(VERDICT_RETRY_FAILED_TEXT_REASON):
        # The verdict alone: what else that answer stated may not be published.
        return "the judge's retry failed and the verdict its first answer stated was kept"
    for own in (
        VERDICT_RETRY_FAILED_REASON,
        VERDICT_RETRY_FAILED_NOTHING_REASON,
        VERDICT_TIMEOUT_REASON,
        ASSESSMENT_UNREADABLE_REASON,
    ):
        if said.startswith(own):
            return own
    return next((clause for opening, clause in _ANSWER_FAULTS if opening.match(said)), "")


def verdict_for_run(
    decision: str,
    *,
    evidence_entries: Any,
    isr_reports: Any,
    sandbox_report: Any,
    bundle: Any = None,
) -> tuple[str, str]:
    """The verdict to report, and the reason if the run forced it.

    ``("Benign", "")`` for a run that established nothing is the shape this
    exists to prevent: the bundle is empty because nothing was examined, not
    because something was examined and found clean. A ``bundle`` that states no
    verdict and whose objects decide none gives the same reason over such a run.
    A Benign over a run in which nothing read the sample
    (:func:`nothing_read_the_sample`) has examined nothing either, whatever its
    analysts claimed, and gives a reason of its own. Every other verdict is the
    judge's and passes through untouched, reason empty.
    """
    undecided = (
        bundle is not None
        and verdict_reading(bundle) == VERDICT_READ_UNSTATED
        and not _decided_by_the_objects(bundle)
    )
    benign = str(decision).strip().lower().startswith("benign")
    if (undecided or benign) and nothing_was_analysed(evidence_entries, isr_reports):
        return INCONCLUSIVE_VERDICT, INCONCLUSIVE_REASON
    if benign and nothing_read_the_sample(evidence_entries, sandbox_report=sandbox_report):
        return INCONCLUSIVE_VERDICT, UNREAD_REASON
    return decision, ""


def _analyst_answered(state: Any) -> bool:
    """Whether any analyst produced a report or a claim in this run."""
    reports = (state or {}).get("revised_reports") or {}
    for source in (reports, (state or {}).get("reports") or {}):
        for text in source.values():
            if (
                isinstance(text, str)
                and text.strip()
                and not text.strip().startswith(ANALYST_FAILED_PREFIX)
            ):
                return True
    isrs = (state or {}).get("isr_reports") or {}
    values = isrs.values() if hasattr(isrs, "values") else ()
    return any(getattr(isr, "claims", None) for isr in values)


def _judge_failure(state: Any) -> str:
    """The judge's recorded failure, or ``""`` when the judge answered."""
    report = str((state or {}).get("judge_report") or "")
    return report if report.startswith(JUDGE_FAILED_PREFIX) else ""


def _judge_answered(state: Any) -> bool:
    """Whether a verdict stage ran and produced something.

    The question is whether there is a verdict, not whether a failure was
    recorded. A verdict stage carrying a ``when`` that declines never enters
    ``judge_node``, so nothing writes the failure string and nothing writes a
    decision either -- and a run with no analyst behind it would then take the
    ordinary completion path and publish a report for an analysis nobody
    performed.
    """
    state = state or {}
    if _judge_failure(state):
        return False
    return bool(str(state.get("judge_report") or "").strip()) or bool(
        str(state.get("final_decision") or "").strip()
    )


def absent_analysis_message(state: Any) -> str:
    """Why this run has nothing to report, or ``""`` when it has something.

    A run in which no analyst answered *and* the judge never answered has not
    produced a degraded analysis; it has produced none. A judge that raised and
    a judge that never ran are the same fact here, and only the first has a
    provider to name: the message then carries that provider's own error class
    and status so the operator reads "402" rather than a verdict, and nothing
    else from the provider's body — a key quoted back in an error message is
    the one way a credential reaches a job row.
    """
    if _judge_answered(state) or _analyst_answered(state):
        return ""
    if str((state or {}).get("report_error") or "").strip():
        # The report stage raised and said what raised. That run fails too,
        # through the check that owns the message: naming the absence here
        # would replace a diagnosis with a summary of it.
        return ""
    failure = _judge_failure(state)
    if not failure:
        return _one_line(
            "no analysis was produced: every analyst failed and no verdict was produced"
        )
    name = _FAILURE_CLASS_RE.search(failure)
    status = _STATUS_RE.search(failure)
    detail = name.group("name") if name else "unknown error"
    if status:
        detail = f"{detail} {status.group('status')}"
    return _one_line(
        f"no analysis was produced: every analyst failed and the judge did not answer ({detail})"
    )
