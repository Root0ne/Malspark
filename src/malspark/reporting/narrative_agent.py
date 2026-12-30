"""Single-round LLM narrative generation for ``MalwareReport``.

The deterministic ``MalwareReportBuilder`` produces every section of the
report except the prose:

  - ``executive_summary``        — one paragraph SOC-handover style summary
  - ``key_findings``             — bullets, each one finding with the
                                   evidence ids it stands on
  - ``defensive_recommendations``— P0/P1/P2 actions

The capability paragraphs this round used to write are the technical-analysis
subsections the composer writes, one subsection per call, each cited.

``NarrativeAgent.generate()`` runs **once** and falls back gracefully on
any LLM error. The caller (``report_node``) then dispatches between
``MalwareReportBuilder.apply_narrative`` (success) and
``apply_fallback_narrative`` (failure / mock).

The implementation deliberately mirrors the structured-output pattern in
``judge_agent.py:_extract_mediator_verdict`` so the operational behaviour is
familiar to anyone debugging existing agents.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, replace
from typing import Any, NamedTuple

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage
from pydantic import BaseModel, ConfigDict, Field

from malspark.agents.base_agent import retry_on_connection_error
from malspark.agents.ledger_reads import LedgerReads, StructuredReads, reading_model
from malspark.agents.tool_fence import QUOTED_VALUE_STATEMENT, quoted_value
from malspark.analysis.sandbox_sections import ItemIndex
from malspark.core.config import REPORTER_AGENT_KEY
from malspark.core.logger import logger
from malspark.core.spend import (
    SpendCeilingStop,
    admitted,
    spend_bound,
    spend_ceiling_set,
    spend_left_said,
    spend_preview,
    spend_release,
)
from malspark.core.token_ledger import read_structured_reply, say_structured_reply
from malspark.llm.answer_text import structured_answer_text
from malspark.llm.registry import schema_tool_worth_offering, structured_output_supported_for_llm
from malspark.llm.transient import fault_for_log
from malspark.pipeline.feedback_mode import feeds_back
from malspark.pipeline.outcome import INCONCLUSIVE_REASONS, normalise_verdict
from malspark.pipeline.validation import (
    KEPT_WITH_A_FINDING,
    NO_RECOMMENDATION_CODE,
    CapabilityGrounding,
    EntryTexts,
    ValidationTally,
    Violation,
    absence_holders_note,
    answer_of,
    citation_violations,
    declaring,
    echoed_argument_citations,
    key_finding_citation_violations,
    ledger_absence_contradictions,
    misstated_entry_contents,
    narrative_capability_violations,
    no_recommendation_violations,
    pack_line_ids,
    raised_only_in_retry,
    recommendation_indicator_violations,
    recommendation_technique_violations,
    record_flagged_statements,
    recorded_not_asked,
    retry_with_feedback,
    schema_violations,
    technique_name_violations,
    with_calls_said,
    wrong_entry_citations,
)
from malspark.reporting import tool_kinds
from malspark.reporting.dedupe import distinct_signatures, signature_identity_without_processes
from malspark.reporting.judge_decision import judge_stated_the_verdict
from malspark.reporting.models import (
    DefensiveRecommendation,
    KeyFinding,
    MalwareReport,
    confidence_text,
)
from malspark.reporting.publish_words import (
    NETWORK_INDICATOR_KINDS,
    NO_PUBLISHED_NETWORK,
    PUBLISHED_NETWORK_LABEL,
    PUBLISHED_STATE,
    UNPUBLISHED_STATE,
)
from malspark.reporting.round_clock import correction_held
from malspark.schemas.judgement import BENIGN_VERDICT, MALWARE_VERDICT, SUSPICIOUS_VERDICT
from malspark.utils.json_cleaner import safe_parse_json

# ---------------------------------------------------------------------------
# Structured output schema
# ---------------------------------------------------------------------------


class NarrativeOutput(BaseModel):
    """LLM output schema. ``DefensiveRecommendation`` is reused as-is."""

    # ``extra="ignore"`` so a chatty LLM that produces extra metadata fields
    # (e.g. "confidence_in_narrative") does not cause validation to crash.
    model_config = ConfigDict(extra="ignore")

    # Lower bounds only: an answer is as long as its evidence needs, and the
    # model decides that. A summary, findings and the list of recommendations
    # each have to be there; an empty list says that no action follows from this
    # run, and no upper bound cuts what the evidence supports.
    executive_summary: str = Field(min_length=120)
    key_findings: list[KeyFinding] = Field(min_length=2)
    defensive_recommendations: list[DefensiveRecommendation]


# The exact object the answer has to be, with an example of every field. A model
# shown the keys answers with them; a model shown a description of the keys
# answered with its own names on two unrelated models six times out of six.
EXPECTED_OBJECT = """{
  "executive_summary": "One paragraph of at least 120 characters.",
  "key_findings": [
    {"text": "One sentence stating one finding.", "evidence_ids": ["ev_0007"]}
  ],
  "defensive_recommendations": [
    {
      "category": "edr_hunting",
      "action": "The concrete step to take.",
      "rationale": "The finding of this run that is its reason.",
      "priority": "P1",
      "technique_id": "T1490",
      "detection": "The exact observable: API, registry key, event id or rule."
    }
  ]
}"""

EXAMPLE_OBJECT = """{
  "executive_summary": "The sample is a file-encrypting ransomware executable that we assess \
with moderate confidence belongs to a known ransomware family. It encrypts documents on local \
and mapped drives, appends one fixed extension to each file and leaves a note in every folder \
it touches [ev_0012, ev_0019]. Affected hosts should be isolated and restored \
from offline backups.",
  "key_findings": [
    {"text": "It enumerates fixed and mapped network drives before encrypting.",
     "evidence_ids": ["ev_0008"]},
    {"text": "It deletes volume shadow copies with vssadmin before encrypting.",
     "evidence_ids": ["ev_0014"]},
    {"text": "It likely uses a separate key for each file; no key material was recovered.",
     "evidence_ids": []}
  ],
  "defensive_recommendations": [
    {"category": "edr_hunting", "action": "Alert on vssadmin.exe deleting shadow copies.",
     "rationale": "The sample removes shadow copies before encrypting.", "priority": "P0",
     "technique_id": "T1490",
     "detection": "Sysmon event 1 for vssadmin.exe with delete shadows on its command line."},
    {"category": "other", "action": "Keep offline, versioned backups of file shares.",
     "rationale": "Encrypted files cannot be recovered without them.", "priority": "P1",
     "technique_id": "T1486",
     "detection": "Many renames to one new extension within minutes on a file server."},
    {"category": "user_awareness",
     "action": "Warn users not to open unexpected executables from shared folders.",
     "rationale": "The sample needs a user to start it.", "priority": "P2",
     "technique_id": "T1204.002",
     "detection": "Process creation of an unsigned executable from a user share."}
  ]
}"""


# The example a run whose verdict is Benign is shown: an invented tool, and no action.
BENIGN_EXAMPLE_OBJECT = """{
  "executive_summary": "The file is a command-line image converter, as its version resource \
and its usage text say [ev_0004, ev_0009]. Its code was read and one run without arguments was \
watched; the program printed its usage text and ended [ev_0012]. The digest of its signature \
was not verified, and no run with arguments was made.",
  "key_findings": [
    {"text": "It converts image files between formats named on its command line.",
     "evidence_ids": ["ev_0009"]},
    {"text": "No run with arguments was made, so the conversion was read and not watched.",
     "evidence_ids": ["ev_0012"]}
  ],
  "defensive_recommendations": []
}"""


# ---------------------------------------------------------------------------
# Prompt construction
# ---------------------------------------------------------------------------


# Where rule 5 names the rule tables a detection may point at (:func:`system_prompt`).
_RULE_POINTER = "\x00rule pointer\x00"
# Where the parts the verdict sets stand (:class:`_VerdictQuestions`).
_SUMMARY_ASKED = "\x00summary\x00"
_FINDINGS_ASKED = "\x00findings\x00"
_ACTIONS_ASKED = "\x00actions\x00"
_EXAMPLE_SHOWN = "\x00example\x00"
# Each rule-table kind's word when no tool of the kind is shipped or tabled.
_NEUTRAL_RULE_WORDS: dict[str, str] = {
    "event_rules": "event-rule",
    "signature_rules": "signature-rule",
}


def _shipped_rule_word(kind: str) -> str:
    """The shipped tool of ``kind``'s declared display name, lower-cased, else the kind's word."""
    from malspark.core.declared_reading import shipped_by_name

    named = next(
        (f.display_name for f in shipped_by_name().values() if f.kind == kind and f.display_name),
        "",
    )
    return str(named).lower() or _NEUTRAL_RULE_WORDS[kind]


def rule_pointer(report: Any = None) -> str:
    """The rule pointer rule 5 offers, read from the rule tables ``report`` holds.

    One word per tool of each rule-table kind (event rules, then signature
    rules): every tool the report's table of that kind holds rows of, by its
    display name lower-cased (``ledger_report.rule_table_tools``), so a tool
    swapped in for a shipped one, or added beside it, is named as itself; a
    kind the report holds no table of keeps the shipped tool's word
    ("sigma/yara" for a built-in run, as before).
    """
    from malspark.reporting.ledger_report import (
        RULE_MATCH_KINDS,
        RULE_MATCHES_TITLE,
        rule_table_tools,
        section_key_of_kind,
    )

    tables = {
        str(getattr(section, "key", "")): section
        for section in getattr(report, "sections", None) or ()
    }
    words: list[str] = []
    for kind in RULE_MATCH_KINDS:
        table = tables.get(section_key_of_kind(kind))
        named = rule_table_tools(table, RULE_MATCHES_TITLE) if table is not None else []
        words.extend([tool.lower() for tool in named] or [_shipped_rule_word(kind)])
    pointer = "/".join(dict.fromkeys(words))
    return f"{'an' if pointer[:1] in 'aeiou' else 'a'} {pointer} pointer"


@dataclass(frozen=True)
class _VerdictQuestions:
    """What the narrative is asked under one kind of verdict: the parts of the prompt it sets."""

    # What the summary says (rule 3), what the findings cover (rule 4) and when an action is
    # one of this run's (rule 5).
    summary: str
    findings: str
    actions: str
    example: str


_AS_A_THREAT = _VerdictQuestions(
    summary=(
        "This is a verdict/impact briefing ONLY — state the classification, the severity, "
        "the single most important risk, and the containment call to action."
    ),
    findings=(
        "Cover what the sample is, what it does, how it persists, how it talks "
        "to its C2, how it is detected and what is uncertain."
    ),
    actions="one entry per action a finding of this run gives a reason for",
    example=EXAMPLE_OBJECT,
)
_AS_A_BENIGN_PROGRAM = _VerdictQuestions(
    summary=(
        "Say what the program is, what was examined and with what result, then, as plain "
        "facts, what this run did not check. Name no risk, containment or malicious cause "
        "that nothing above points to."
    ),
    findings="Cover what the program is, what it does and what was not checked.",
    actions="[], unless the evidence above itself gives a reason for an action",
    example=BENIGN_EXAMPLE_OBJECT,
)
_AS_AN_OPEN_QUESTION = _VerdictQuestions(
    summary=(
        "No verdict was reached: say what was examined and with what result, and what would "
        "settle it."
    ),
    findings="Cover what the file is, what it does and what would settle the verdict.",
    actions=(
        "one entry per action that would settle the verdict or that a finding of this run "
        "gives a reason for, or []"
    ),
    example=EXAMPLE_OBJECT,
)


def _questions_for(report: Any) -> _VerdictQuestions:
    """The questions the verdict that stands puts, by the one reading of a verdict word.

    A report whose verdict nobody assessed, one of an inconclusive run
    (``outcome.INCONCLUSIVE_REASONS``) and one published as Suspicious where the judge
    stated no verdict (``judge_decision.judge_stated_the_verdict``) hold a word that stands
    in for one; with no report the questions are a threat's.
    """
    if report is None:
        return _AS_A_THREAT
    stands = normalise_verdict(report.verdict)
    inconclusive = any(reason in INCONCLUSIVE_REASONS for reason in report.degradation_reasons)
    stood_in = stands == SUSPICIOUS_VERDICT and not judge_stated_the_verdict(report)
    if stands is None or report.verdict_not_assessed or inconclusive or stood_in:
        return _AS_AN_OPEN_QUESTION
    return _AS_A_BENIGN_PROGRAM if stands == BENIGN_VERDICT else _AS_A_THREAT


def _asks_for_actions(report: Any) -> bool:
    """Whether an empty list of actions is asked for once more: the verdict is Malware."""
    return (
        _questions_for(report) is _AS_A_THREAT
        and normalise_verdict(report.verdict) == MALWARE_VERDICT
    )


def _prompt_of(questions: _VerdictQuestions, pointer: str) -> str:
    out = _SYSTEM_PROMPT_TEMPLATE
    for mark, said in (
        (_SUMMARY_ASKED, questions.summary),
        (_FINDINGS_ASKED, questions.findings),
        (_ACTIONS_ASKED, questions.actions),
        (_EXAMPLE_SHOWN, questions.example),
        (_RULE_POINTER, pointer),
    ):
        out = out.replace(mark, said)
    return out


def system_prompt(report: Any = None) -> str:
    """The narrative's system prompt: what it asks for follows ``report``'s verdict
    (:func:`_questions_for`), its rule pointer the report's rule tables."""
    return _prompt_of(_questions_for(report), rule_pointer(report))


def system_prompts() -> list[str]:
    """The prompt under each kind of verdict, with the shipped rule pointer."""
    return [
        _prompt_of(questions, rule_pointer())
        for questions in (_AS_A_THREAT, _AS_A_BENIGN_PROGRAM, _AS_AN_OPEN_QUESTION)
    ]


_SYSTEM_PROMPT_TEMPLATE = (
    "You are a senior malware reverse engineer producing a CTI analyst report. "
    "Write in calm, technical prose suitable for a SOC handover. "
    "STRICT RULES:\n"
    "1. DO NOT invent capabilities, families, or TTPs. Only describe what the "
    "evidence below supports. A sandbox answer with nothing in it is "
    "not an execution: describe sandbox behaviour, seen or absent, only where a "
    "sandbox entry above records some. " + QUOTED_VALUE_STATEMENT + "\n"
    "2. Every MITRE ATT&CK technique you cite must appear in parentheses with "
    "its ID, e.g. 'inhibit system recovery (T1490)'.\n"
    "3. executive_summary: one paragraph of at least 120 characters, no headings. "
    + _SUMMARY_ASKED
    + " Do NOT enumerate individual techniques here.\n"
    '4. key_findings: a JSON ARRAY of at least two objects, each {"text": one finding, '
    '"evidence_ids": [the ev_ ids it stands on]}. Emit the key ONCE with a list '
    "value. " + _FINDINGS_ASKED + " Cite only ev_ ids that "
    "appear in the evidence above; leave evidence_ids empty rather than invent one. "
    "A finding may only summarise what the evidence above holds: never introduce a "
    "fact nothing above states.\n"
    "5. defensive_recommendations: " + _ACTIONS_ASKED + ". Each entry "
    "is a JSON object "
    "with EXACTLY these six fields, and the first four are REQUIRED:\n"
    "   - `category`: one of firewall, edr_hunting, registry_hardening, gpo, "
    "patching, user_awareness, other\n"
    "   - `action`: the concrete step to take\n"
    "   - `rationale`: the finding of this run that is its reason\n"
    "   - `priority`: P0, P1 or P2 — P0 only for active C2 / exfiltration / "
    "wiper-grade prevention, P1 for hardening, P2 for hunt / telemetry tasks\n"
    "   - `technique_id`: the ATT&CK technique it defends against, chosen from "
    "the 'Published ATT&CK techniques' list above (null only if none applies)\n"
    "   - `detection`: CONCRETE technical detection guidance — name the "
    "specific API call, registry key, telemetry source (e.g. Sysmon EventID 3 "
    "for network, EventID 13 for registry), or " + _RULE_POINTER + ". Do NOT "
    "write generic advice like 'monitor for suspicious activity'; cite the "
    "exact observable.\n"
    "   Each entry is a distinct, non-overlapping action; do not duplicate an "
    "action already implied by the narrative prose.\n"
    "   A recommendation names only values this run publishes: the 'Published network "
    "indicators' line above lists them.\n"
    "6. The three fields must NOT restate one another — a reader should be able "
    "to read all three with no repeated sentences.\n"
    "7. State facts plainly and write inferences with estimative words ('likely', "
    "'we assess'); name a confidence level only for attribution. Cite ev_ ids in "
    "square brackets where a sentence rests on an entry, e.g. [ev_0007]. No second "
    "person and no marketing tone.\n"
    "8. Answer with exactly this JSON object, these keys and no others:\n"
    + EXPECTED_OBJECT
    + "\nFor example (the shape only; write what this run's evidence supports):\n"
    + _EXAMPLE_SHOWN
)
# The prompt with the shipped rule pointer: a report holding no rule table.
_SYSTEM_PROMPT = system_prompt()


_LIST_FIELDS = ("key_findings", "defensive_recommendations")

# The calls the manual path may make: the answer and the one retry the
# validation loop gives an answer it finds fault with.
NARRATIVE_ATTEMPTS = 2

# Why no summary was written, where the model's answer is the reason.
_UNFIT_ANSWER = "the report model's answer did not fit its schema"


def support_note(mapping: Any) -> str:
    """Beside a published technique no source of which is behaviour: what its sources are.

    ``published as capability, not observed: 3 sources: …; no sandbox
    observation, code listing or rule match stands behind it`` (or ``as not
    observed``, or, with a source placed nowhere, ``with its support not settled:
    …; what such a citation shows is not counted``), from
    ``corroboration.support_sentence``; ``""`` for any other. An entry whose rows of the
    processes the sample started hold a value a statement names is named with that.
    """
    from malspark.analysis.corroboration import support_sentence, support_unsettled

    sentence = support_sentence(
        str(getattr(mapping, "support", "") or ""),
        getattr(mapping, "source_kinds", None),
        len(getattr(mapping, "sources", None) or []),
        unsettled=support_unsettled(mapping),
        shown=[str(entry) for entry in getattr(mapping, "shown_in", None) or []],
    )
    if not sentence:
        return ""
    how = "with its" if sentence.startswith("support") else "as"
    return f"published {how} {sentence}"


def _parse_keeping_duplicate_keys(text: str) -> dict[str, Any] | None:
    """Parse the model's JSON without letting a repeated key overwrite the earlier one.

    Measured on a local model: asked for a list of paragraphs, it emitted the
    list's key **three times as separate keys of one object** rather than once
    with an array. JSON says the last duplicate wins, so ``json.loads`` silently
    reduced three items to one, which then failed list validation — and with
    structured output disabled for local servers there was nothing left to
    catch it.

    Collecting duplicates recovers exactly what the model meant to say. Returns
    ``None`` when the text is not parseable JSON at all, leaving the ordinary
    fence-stripping parser to try.
    """
    import json as _json

    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key not in out:
                out[key] = value
                continue
            existing = out[key]
            if isinstance(existing, list):
                existing.append(value)
            else:
                out[key] = [existing, value]
        return out

    candidate = text.strip()
    if candidate.startswith("```"):
        candidate = candidate.split("```", 2)[1] if candidate.count("```") >= 2 else candidate
        candidate = candidate.removeprefix("json").strip()
    start, end = candidate.find("{"), candidate.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        parsed = _json.loads(candidate[start : end + 1], object_pairs_hook=_pairs)
    except Exception:  # noqa: BLE001 — an unparseable body is the other path's problem
        return None
    return parsed if isinstance(parsed, dict) else None


def _narrative_payload(answer: Any) -> dict[str, Any] | None:
    """The model's answer as the dict ``NarrativeOutput`` is validated against.

    Returns ``None`` when there is no JSON in it at all, which
    ``schema_violations`` reports as its own violation rather than treating as
    an empty answer.
    """
    text = structured_answer_text(answer, _message_text)
    payload = _parse_keeping_duplicate_keys(text) or safe_parse_json(text)
    if not isinstance(payload, dict):
        return None
    return _coerce_narrative_payload(payload)


def _coerce_narrative_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalise shapes the schema accepts but the model reaches for differently.

    Deliberately narrow. It repairs *shape*, never content: a single string
    where a list is declared becomes a one-item list, and nothing invents a
    field the model did not supply — a recommendation missing ``action`` still
    fails validation, because a report that ships an invented remediation step
    is worse than one that ships none.
    """
    out = dict(payload)
    for field in _LIST_FIELDS:
        value = out.get(field)
        if isinstance(value, str):
            out[field] = [value]
        elif isinstance(value, dict):
            out[field] = [value]
    return out


# The heading of the narrative round's list of the analysts' claims in force.
CLAIMS_IN_FORCE_HEADING = (
    "Analyst claims in force (each under its analyst and claim number; the body may cite "
    "a claim by that label):"
)


def claims_in_force_lines(isr_reports: Any, entries: EntryTexts | None = None) -> list[str]:
    """Every claim in force, whole, under its label, for the narrative round's prompt.

    With ``entries``, a claim that says something is absent which an answered
    entry holds carries the platform's note of what holds it
    (``validation.absence_holders_note``).
    """
    from malspark.pipeline.detonation_scope import list_mark
    from malspark.reporting.claim_coverage import claims_in_force
    from malspark.schemas.isr_models import with_beside_note

    claims = claims_in_force(isr_reports)
    if not claims:
        return []
    lines = [CLAIMS_IN_FORCE_HEADING]
    if mark := list_mark((c.agent, c.number, c.written_before) for c in claims):
        lines.append(f"  {mark}")
    for claim in claims:
        # Another model's words, which may carry the sample's text: each
        # quoted and escaped, one value on one line.
        # The note of an earlier wording of a claim stands with its evidence.
        ref = with_beside_note(claim.evidence_ref, claim)
        evidence = f" — {quoted_value(ref)}" if ref.strip() else ""
        held = absence_holders_note(f"{claim.claim} — {claim.evidence_ref}", entries)
        lines.append(f"  - [{claim.label}] {quoted_value(claim.claim)}{evidence}{held}")
    lines.append("")
    return lines


# Said under a list a sandbox fills when this run has no sandbox observation.
NO_SANDBOX_OBSERVATION = "not observed: this run has no sandbox observation"
# Said where the sandbox was read and no tool recorded a persistence mechanism: a technique
# or a claim of the run may still state one.
NO_MECHANISM_RECORDED = (
    "no mechanism recorded by a tool; the techniques and the analysts' claims say what the run "
    "states of it"
)


# Handed to a prompt builder for "read the IOC table here": a caller that has
# read it for the round hands its answers (``None`` for a table it could not
# read) instead.
_UNREAD: Any = object()


def _seen_where(source: str | None) -> str:
    """What a network row's line says of its value: ``observed`` where a sandbox or a
    capture recorded it, else where it was read, in the network figure's words."""
    from malspark.reporting.figures import _source_word

    return "observed" if source == "sandbox" else _source_word(source)


def build_prompt_text(
    report: MalwareReport,
    isr_reports: Any = None,
    entries: EntryTexts | None = None,
    answers: Any = _UNREAD,
) -> str:
    """Return the human-readable prompt body (used by ``_build_prompt`` and tests).

    Every published technique, signature, indicator and persistence entry,
    each whole: the model reads all of what the run established. With
    ``isr_reports``, every analyst claim in force too, each whole under its
    label, so the summary and the key findings are written over every claim
    the run holds. ``answers`` is the round's read of the IOC table, read
    here where none is handed.
    """
    lines = findings_lines(report, isr_reports, entries, answers)
    lines.extend(
        [
            "TASK",
            "----",
            "Write the three narrative fields described in the system prompt. "
            "Return ONLY the JSON object shown there, with those keys.",
        ]
    )
    return "\n".join(lines)


# Whose each block of the prompt is: the verdict and what is stated with it are the judge's, a
# model's; what follows is what the run's tools recorded and the platform's code made of it.
JUDGE_STATEMENTS_HEADING = "STATED BY THE JUDGE"
RECORDED_HEADING = "RECORDED BY THE TOOLS AND THE CODE"


def findings_lines(
    report: MalwareReport,
    isr_reports: Any = None,
    entries: EntryTexts | None = None,
    answers: Any = _UNREAD,
) -> list[str]:
    """The prompt body's lines before its task: what the run established, each fact whole.

    The narrative round's (:func:`build_prompt_text`) and the question
    round's (``reporting.question_round``), so both are written over the
    same facts. ``answers`` is the round's read of the IOC table
    (:func:`_published_or_none`), read here where none is handed.
    """
    family = (
        "Attribution family: "
        + (quoted_value(report.attribution.family) if report.attribution.family else "unknown")
        + " "
        + (
            "(confidence not assessed)"
            if report.attribution.family_confidence is None
            else f"(confidence {report.attribution.family_confidence:.2f})"
        )
    )
    # A family the sandbox named, where the judge named none, is no statement of the judge's.
    of_the_sandbox = report.attribution.family_source == "sandbox"
    verdict = [
        (
            f"Verdict: not assessed ({report.verdict_not_assessed})"
            if report.verdict_not_assessed
            else f"Verdict: {report.verdict_as_published()}"
        ),
        (
            "Overall confidence: not assessed"
            if report.overall_confidence is None
            else f"Overall confidence: {report.overall_confidence:.2f}"
        ),
    ]
    # Nor is a verdict the run published without one of the judge's.
    of_the_judge = judge_stated_the_verdict(report)
    lines: list[str] = [
        JUDGE_STATEMENTS_HEADING,
        "-" * len(JUDGE_STATEMENTS_HEADING),
        *(verdict if of_the_judge else []),
        (f"Severity: {report.severity.rating}" if report.severity else "Severity: not assessed"),
        # The category is a model's word: quoted as any value from outside.
        "Malware category: "
        + (quoted_value(report.malware_category) if report.malware_category else "unknown"),
        *([] if of_the_sandbox else [family]),
        "",
        RECORDED_HEADING,
        "-" * len(RECORDED_HEADING),
        *([] if of_the_judge else [*verdict, ""]),
        *([family, ""] if of_the_sandbox else []),
    ]

    # Every published fact below is shown whole: no count and no character cut
    # decides what the model may read. The stage's window accounts for the
    # prompt (``NarrativeAgent.prompt_chars`` and ``_call_bound``), and a
    # prompt that does not fit is recorded, not trimmed here.

    # --- TTPs ----------------------------------------------------------
    lines.append("Published ATT&CK techniques:")
    if not report.ttp_mappings:
        lines.append("  (none mapped)")
    else:
        from malspark.analysis.corroboration import rule_match_only
        from malspark.reporting.composer import RULE_ONLY_NOTE

        rule_only = rule_match_only(report)
        for mapping in report.ttp_mappings:
            # Each quote is the evidence's own text: quoted and escaped.
            quote = " | ".join(quoted_value(q) for q in mapping.evidence_quotes if q)
            layers = ",".join(mapping.contributing_layers) or "-"
            # The layers that said something of their own: copies count once.
            independent = (
                f", independent={','.join(mapping.independent_layers)}"
                if mapping.independent_layers
                else ""
            )
            rule_note = (
                f" — {rule_only[mapping.technique_id]}" if mapping.technique_id in rule_only else ""
            )
            # Published as a capability: every source is an artefact of the
            # file, so the report model is told it was not seen done.
            support_said = support_note(mapping)
            capability_note = f" — {support_said}" if support_said else ""
            lines.append(
                f"  - {mapping.technique_id} {mapping.technique_name} "
                f"(conf={confidence_text(mapping.confidence)}, layers={layers}{independent})"
                f"{rule_note}{capability_note}: "
                f"{quote}"
            )
        if any(m.technique_id in rule_only for m in report.ttp_mappings):
            lines.append(f"  {RULE_ONLY_NOTE}")
    lines.append("")

    # --- Sandbox signatures ---------------------------------------------
    lines.append("Sandbox signatures:")
    if report.dynamic and report.dynamic.sandbox_signatures:
        # One line a signature: the processes it was seen in are not printed,
        # so two rows that differ only in them are one line here.
        for sig in distinct_signatures(
            report.dynamic.sandbox_signatures, signature_identity_without_processes
        ):
            ttps = ",".join(sig.technique_ids) or "-"
            severity = "unknown" if sig.severity is None else sig.severity
            lines.append(f"  - {quoted_value(sig.name)} (severity {severity}, ATT&CK={ttps})")
    elif report.dynamic is None:
        # No sandbox observation: nothing was watched, so nothing is absent.
        lines.append(f"  ({NO_SANDBOX_OBSERVATION})")
    else:
        # A row the platform moved to another channel is not in this list.
        lines.append("  (none listed as the sample's)")
    lines.append("")

    # --- Import capability profile (the pack's api_capability entry) --------
    lines.append("Import capability profile (as the knowledge table states it):")
    if report.static:
        ordered = sorted(report.static.api_capabilities.items(), key=lambda kv: -kv[1])
        if ordered:
            cited = ", ".join(report.static.api_capabilities_evidence_ids)
            lines.append(
                "  "
                # A category name is the knowledge tool's text: quoted.
                + ", ".join(f"{quoted_value(str(cat))} x{count}" for cat, count in ordered)
                + (f" [{cited}]" if cited else "")
            )
        else:
            lines.append("  (none stated)")
        rule_hits = [
            h
            for h in report.static.api_technique_hits
            if tool_kinds.hit_of_kind(h, "api_catalogue")
        ]
        from malspark.tools.knowledge import NOT_LISTED, RESOLVED_AT_RUNTIME

        if report.static.api_capabilities_resolved:
            ordered_resolved = sorted(
                report.static.api_capabilities_resolved.items(), key=lambda kv: -kv[1]
            )
            cited_resolved = ", ".join(report.static.api_capabilities_resolved_evidence_ids)
            lines.append(
                f"  Names {RESOLVED_AT_RUNTIME}, not imports: "
                + ", ".join(f"{quoted_value(str(cat))} x{count}" for cat, count in ordered_resolved)
                + (f" [{cited_resolved}]" if cited_resolved else "")
            )
        if report.static.api_capabilities_unlisted:
            ordered_unlisted = sorted(
                report.static.api_capabilities_unlisted.items(), key=lambda kv: -kv[1]
            )
            cited_unlisted = ", ".join(report.static.api_capabilities_unlisted_evidence_ids)
            lines.append(
                f"  Names {NOT_LISTED}, asked of the catalogue: "
                + ", ".join(f"{quoted_value(str(cat))} x{count}" for cat, count in ordered_unlisted)
                + (f" [{cited_unlisted}]" if cited_unlisted else "")
            )
        for hit in rule_hits:
            # What a matched name is, where it is no import.
            stands = {str(a): NOT_LISTED for a in (hit.get("unlisted_apis") or [])}
            stands.update({str(a): RESOLVED_AT_RUNTIME for a in (hit.get("resolved_apis") or [])})
            # An API name is the sample's text or an agent's: quoted.
            apis = ", ".join(
                f"{quoted_value(str(a))} ({stands[str(a)]})"
                if str(a) in stands
                else quoted_value(str(a))
                for a in (hit.get("matched_apis") or [])
            )
            cite = f" [{hit['evidence_id']}]" if hit.get("evidence_id") else ""
            # The rule's own label, because a row is a rule: two rules for one
            # technique carry the catalogue's name twice and rendered as two
            # lines the model could only read as a duplicate.
            # The rule's label and the technique's name are the tool's text:
            # quoted. The id is shape-checked where the hit is read.
            rule = f" ({quoted_value(str(hit['rule']))})" if hit.get("rule") else ""
            name = f" {quoted_value(str(hit['name']))}" if hit.get("name") else " "
            lines.append(f"  - {hit.get('technique_id', '?')}{name}{rule}: {apis}{cite}")
    else:
        lines.append("  (no static analysis)")
    lines.append("")

    # --- Network IOCs (the suspicious ones first) ----------------------
    # Each value with its publish state from the IOC table, then the network
    # values the run publishes: what a recommendation is written over.
    if answers is _UNREAD:
        answers = _published_or_none(report)

    def _state(kind: str, value: str) -> str:
        if answers is None:
            return ""
        from malspark.reporting.renderers.stix_renderer import publishes

        return f"; {PUBLISHED_STATE if publishes(answers(kind, value)) else UNPUBLISHED_STATE}"

    lines.append("Network IOCs:")
    if report.network:
        domains = [d for d in report.network.domains if d.is_suspicious] + [
            d for d in report.network.domains if not d.is_suspicious
        ]
        # A domain and a persistence target are the sample's own text: each
        # is shown quoted and escaped, one value on one line.
        for dom in domains:
            reason = dom.reason or _seen_where(dom.source)
            state = _state("domain", str(dom.fqdn))
            lines.append(f"  - domain: {quoted_value(str(dom.fqdn))} ({reason}{state})")
        for ip in report.network.ips:
            note = ip.reputation.get("_heuristic_reason") if ip.reputation else None
            tag = note or ("suspicious" if ip.is_suspicious else _seen_where(ip.source))
            lines.append(f"  - ip: {ip.address} ({tag}{_state('ip', str(ip.address))})")
    else:
        lines.append("  (no network data)")
    if answers is not None:
        published = ", ".join(quoted_value(value) for value in answers.network)
        lines.append(
            f"{PUBLISHED_NETWORK_LABEL}: {published}"
            if published
            else f"{PUBLISHED_NETWORK_LABEL}: none; {NO_PUBLISHED_NETWORK}."
        )
    lines.append("")

    # --- The place the sandbox started the submitted file from ----------
    from malspark.reporting.evidence_bundles import sandbox_start_line

    started = sandbox_start_line(report)
    if started:
        lines.append(f"Sandbox start path: {started}")
        lines.append("")

    # --- Persistence ---------------------------------------------------
    lines.append("Persistence:")
    if report.persistence:
        for mech in report.persistence:
            lines.append(
                f"  - {mech.kind}: {quoted_value(str(mech.target or ''))} "
                f"({mech.technique_id or 'no-ATT&CK-id'})"
            )
    elif report.dynamic is None:
        # Persistence is read from what a sandbox recorded; with no sandbox
        # observation none was looked for, which is not "none detected".
        lines.append(f"  ({NO_SANDBOX_OBSERVATION})")
    else:
        lines.append(f"  ({NO_MECHANISM_RECORDED})")
    lines.append("")

    # --- Static hints --------------------------------------------------
    if report.static:
        if report.static.packer_hint:
            lines.append(f"Packer hint: {quoted_value(report.static.packer_hint)}")
        if report.static.obfuscation_indicators:
            ind = ", ".join(quoted_value(i) for i in report.static.obfuscation_indicators)
            lines.append(f"Obfuscation indicators: {ind}")
        lines.append("")

    # --- The analysts' claims in force -----------------------------------
    lines.extend(claims_in_force_lines(isr_reports, entries))
    return lines


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------


# The narrative's prose fields: the only ones a citation is looked for in.
NARRATIVE_PROSE = ("executive_summary", "key_findings")

# What a finding first raised by the answer to the summary's retry says of
# itself: the retry was spent on the first answer's findings, all asked
# together, and none was left for this one.
ONLY_IN_THE_RETRY = (
    "Not asked: it first appeared in the answer to the summary's retry, which had asked "
    "about the first answer's findings, and no retry was left."
)


def published_technique_ids(report: MalwareReport) -> list[str]:
    """The technique ids the report's ATT&CK table publishes, in its order."""
    return list(
        dict.fromkeys(
            str(m.technique_id).strip().upper()
            for m in (getattr(report, "ttp_mappings", None) or [])
            if str(getattr(m, "technique_id", "") or "").strip()
        )
    )


def published_answers(report: MalwareReport, *, rows: list[Any] | None = None) -> PublishedAnswers:
    """``(kind, value) -> the IOC table's answer`` for a value, ``""`` when no row holds it.

    The table the report's §9 prints and ``/iocs`` serves, by their one
    reader (``builder.ioc_table``), or ``rows`` when the caller has already
    read it: what a recommendation is checked against, so it acts on the
    indicators the run publishes, and what a cell's state note says, so it
    words an answer as §9 does. A table that cannot be read raises. The
    composer (``composer._published_answers``) and the renderer's cell
    states then refuse every value for that reason; the narrative round's
    own call is not guarded, so the round ends and the report node writes
    the fallback narrative.
    """
    from malspark.reporting.builder import ioc_table
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import publishes

    if rows is None:
        rows = ioc_table(report, raise_unread=True)
    table: dict[tuple[str, str], str] = {}
    network: dict[str, PublishedValue] = {}
    held = 0
    for row in rows:
        kind = str(row.kind or "")
        # The answer as the table gave it, a refused row's parts kept
        # (``publish_parts.PublishAnswer``): every reader composes from them.
        answer = row.published or ""
        key = (kind, value_key(kind, row.value))
        # A value with two rows is published when either publishes it.
        if key not in table or answer.startswith("yes"):
            table[key] = answer
        if kind in NETWORK_INDICATOR_KINDS:
            held += 1
            if publishes(answer):
                value = str(row.value)
                why = str(answer).partition(":")[2].strip()
                entries = tuple(getattr(row, "evidence_ids", None) or ())
                network.setdefault(value, PublishedValue(kind, value, why, entries))
    return PublishedAnswers(
        table=table,
        network=tuple(network),
        network_rows=tuple(network.values()),
        network_values=held,
    )


class PublishedValue(NamedTuple):
    """One network value the IOC table publishes: its kind, the reason and its entries."""

    kind: str
    value: str
    why: str
    entries: tuple[str, ...]


@dataclass(frozen=True, eq=False)
class PublishedAnswers:
    """``(kind, value) -> the IOC table's answer`` (:func:`published_answers`).

    ``network`` is the network values the table publishes, in its order, as
    the report counts them (``publish_words.NETWORK_INDICATOR_KINDS``): the
    list a recommendation is to act on. ``network_rows`` are those values as
    their rows state them, and ``network_values`` counts the rows of a
    network kind the table holds, published or not.
    """

    table: Mapping[tuple[str, str], str]
    network: tuple[str, ...] = ()
    network_rows: tuple[PublishedValue, ...] = ()
    network_values: int = 0

    def __call__(self, kind: str, value: str) -> str:
        from malspark.reporting.ledger_projection import value_key

        return self.table.get((kind, value_key(kind, value)), "")


def _published_or_none(report: MalwareReport) -> PublishedAnswers | None:
    """:func:`published_answers` for the prompt's network block, ``None`` where the table is unread.

    The block then prints each value as it did, with no state and no list:
    the round's own check reads the table again and ends the round there.
    """
    try:
        return published_answers(report)
    except Exception as exc:  # noqa: BLE001
        logger.warning("narrative prompt: the IOC table could not be read (%s)", fault_for_log(exc))
        return None


class NarrativeAgent:
    """One LLM round producing ``NarrativeOutput``. Async, no retry."""

    def __init__(
        self,
        llm: BaseChatModel,
        token_ledger: Any | None = None,
        model_label: str = "",
        *,
        output_cap: int = 0,
        budget_note: str = "",
        generation_rates: Any | None = None,
        window_tokens: int = 0,
    ) -> None:
        self.llm = llm
        # The window the reporter's model serves, 0 when nothing reported one:
        # a call whose budget would not fit beside its prompt is held to what
        # the window leaves (:meth:`_call_bound`).
        self.window_tokens = int(window_tokens or 0)
        # What one answer of this round may run to and how it was reached
        # (``container.report_stage_budget``), and the job's measured rates:
        # together they size the round's wait (:meth:`round_timeout`).
        self.output_cap = int(output_cap or 0)
        self.budget_note = budget_note
        self.generation_rates = generation_rates
        # The run's sandbox section index, set per ``generate`` call.
        self._items: ItemIndex | None = None
        # The narrative round is a real LLM call and counts toward the run's
        # token total on both paths: the structured one asks for the raw turn
        # beside the parsed answer, because the parser hides the usage.
        self.token_ledger = token_ledger
        # The label of the model the round calls first, so a call is recorded
        # under a model even when the answer does not name one.
        self.model_label = model_label
        # The job's event sink, set by the container, so a switch of the
        # reporter's model list is said in the conversation like any agent's.
        self.event_sink: Any | None = None
        # What this round was told was wrong with its answer, by code. The
        # narrative runs after the run summary is built, so the report node
        # reads this and folds it in rather than the builder collecting it.
        self.validation_tally = ValidationTally()
        # What this round's prompt could not hold, in the report's own words;
        # the report node adds each to the report's degradation reasons.
        self.degradations: list[str] = []
        # Why the last round returned no narrative, "" where it returned one: the
        # report node prints it where the summary would have been.
        self.unwritten = ""
        # ``read_evidence`` over the run's ledger, offered from the first turn
        # of every call of the report stage this agent makes; set by the
        # report node (``agents.ledger_reads``), ``None`` offers none.
        self.ledger_reads: Any = None
        # The report and its IOC table's answers as the round's size read them
        # (:meth:`prompt_chars`), taken by the round's own prompt and check
        # (:meth:`generate`), so one round builds the table once.
        self._answers_read: tuple[Any, PublishedAnswers | None] | None = None

    def attempts(self) -> int:
        """The calls this round may make: its answer and one validation retry,
        plus the structured attempt first where the endpoint supports one.

        The structured attempt is counted even for a round whose calls are held
        to the window and so go by the manual path: the wait is then one call
        longer than needed, which errs on the side of waiting.
        """
        return NARRATIVE_ATTEMPTS + (1 if self._structured_path() else 0)

    def _structured_path(self) -> bool:
        """Whether the round is asked on the structured path first.

        Not where ``read_evidence`` is offered beside the schema on a model
        that writes such a schema as text (``registry.schema_tool_worth_offering``):
        the round is then asked for its JSON in text from its first call.
        """
        if not structured_output_supported_for_llm(self.llm):
            return False
        reads = isinstance(getattr(self, "ledger_reads", None), LedgerReads)
        return not reads or schema_tool_worth_offering(self.llm)

    def round_timeout(self, configured: float | None, prompt_chars: int = 0) -> float | None:
        """This round's wait: configured, or what its calls need at the model's pace.

        The composer section's rule (``ReportComposer._section_timeout``):
        where the model's rate is measured, each call is given the time its
        output cap takes at that pace (``GenerationRates.call_timeout``, with
        the prompt read at the reading rate where one is measured), and the
        round holds :meth:`attempts` such calls; where it is not, or the round
        has no output cap, the configured wait stands. ``None`` configured is
        a round with no wait of its own: ``None`` whether or not a pace is
        measured (the paced time is still recorded). Recorded in the run summary as
        ``narrative:round``.
        """
        rates = getattr(self, "generation_rates", None)
        if rates is None:
            return None if configured is None else float(configured)
        from malspark.llm.context_window import tokens_for_chars
        from malspark.llm.generation_rate import model_name_of

        per_call = rates.call_timeout(
            "narrative:round",
            model_name_of(self.llm),
            None if configured is None else float(configured),
            int(getattr(self, "output_cap", 0) or 0),
            budget=str(getattr(self, "budget_note", "") or ""),
            prompt_tokens=tokens_for_chars(prompt_chars),
        )
        if configured is None or per_call is None:
            # Nothing configured: no outer cut. The paced time is recorded
            # (above) and each call is bound by its own deadline, which grows
            # with the progress it shows, so a slow model is never cut to the
            # template by a wait shorter than its calls'.
            return None
        if float(per_call) <= float(configured):
            return float(configured)
        return float(per_call) * self.attempts()

    def _call_bound(self, turns: Sequence[BaseMessage]) -> int | None:
        """The ``max_tokens`` one call of this round is held to, or ``None``.

        The composer's rule (``context_window.call_output_bound``): where the
        window is known and the budget would not fit beside the prompt, the
        call may write what the window leaves after it. The spend ceiling is
        asked without anything being reserved (:meth:`_call_limit` reserves).
        """
        return self._call_limit(turns, preview=True)[0]

    def _call_limit(
        self,
        turns: Sequence[BaseMessage],
        *,
        slot: Any = None,
        preview: bool = False,
        what: str = "narrative round's",
        call: str = "",
    ) -> tuple[int | None, str]:
        """The ``max_tokens`` one call of this round is held to, and the limit that set it.

        As the composer's section (``ReportComposer._call_limit``): the
        round's output budget, what the window leaves after the prompt, or the
        spend ceiling's hold, whichever is smallest, named as it applied.
        """
        from malspark.llm.context_window import (
            accepts_output_bound,
            call_output_bound,
            prompt_overflow_sentence,
        )

        cap = int(getattr(self, "output_cap", 0) or 0)
        chars = sum(len(str(getattr(message, "content", "") or "")) for message in turns)
        window = int(getattr(self, "window_tokens", 0) or 0)
        overflow = prompt_overflow_sentence(what, chars, window)
        if overflow is not None and overflow not in self.degradations:
            self.degradations.append(overflow)
        why = f"its output budget of {cap} tokens"
        bound = call_output_bound(cap, window, chars)
        if bound is not None:
            why = f"what its {window}-token window leaves after the prompt"
        ledger = getattr(self, "token_ledger", None)
        if preview:
            held = spend_preview(ledger, self.llm, chars, cap)
        else:
            held = spend_bound(ledger, self.llm, chars, cap, slot=slot, call=call)
        if held is not None and (bound is None or held < bound):
            bound = held
            why = f"the spend ceiling's hold: what {spend_left_said(ledger)} pays for"
        if bound is None or not accepts_output_bound(self.llm):
            return None, why
        return bound, why

    def _note_room(self, prompt_chars: int) -> None:
        """Record, once, a prompt larger than what the window leaves after the budget.

        Every published fact enters the prompt whole; a prompt that does not
        fit is said, and its calls are held to what the window leaves
        (:meth:`_call_bound`), rather than a fact being left out.
        """
        from malspark.llm.context_window import chars_for_tokens

        window = int(getattr(self, "window_tokens", 0) or 0)
        if window <= 0:
            return
        room = max(0, chars_for_tokens(window - int(getattr(self, "output_cap", 0) or 0)))
        if int(prompt_chars) <= room:
            return
        reason = (
            f"The narrative round's prompt ({int(prompt_chars)} characters) exceeds the "
            f"{room} its model's context window leaves after the reply; its answer was "
            "held to what the window leaves."
        )
        if reason not in self.degradations:
            self.degradations.append(reason)
            logger.warning("NarrativeAgent: %s", reason)

    def prompt_chars(
        self,
        report: MalwareReport,
        facts_block: str = "",
        run_state: str = "",
        isr_reports: Any = None,
        evidence: EntryTexts | None = None,
    ) -> int:
        """The characters of this round's first prompt, as :meth:`generate` builds it.

        The IOC table's answers it reads are kept for that round's
        :meth:`generate` of the same report.
        """
        try:
            answers = _published_or_none(report)
            self._answers_read = (report, answers)
            messages = self._build_prompt(
                report, facts_block, run_state, isr_reports, evidence, answers
            )
            return sum(len(str(message.content)) for message in messages)
        except Exception:  # noqa: BLE001 — a size is never worth a lost round
            return len(_SYSTEM_PROMPT) + len(facts_block) + len(run_state)

    async def generate(
        self,
        report: MalwareReport,
        isr_reports: Any = None,
        facts_block: str = "",
        run_state: str = "",
        citable_ids: Sequence[str] | None = None,
        evidence: EntryTexts | None = None,
        items: ItemIndex | None = None,
    ) -> NarrativeOutput | None:
        """Return a ``NarrativeOutput`` or ``None`` if both paths fail.

        Path 1 — ``with_structured_output(NarrativeOutput).ainvoke(messages)``
        Path 2 — raw chat → ``safe_parse_json`` → ``model_validate``
        Both surfaces are wrapped in broad ``except`` so the report node can
        always rely on the fallback narrative.
        """
        self.unwritten = ""
        # The IOC table's answers this round's size read, where it read them
        # for this report; else read here. Taken once: a later round reads again.
        held, self._answers_read = self._answers_read, None
        table = held[1] if held is not None and held[0] is report else _published_or_none(report)
        messages = self._build_prompt(report, facts_block, run_state, isr_reports, evidence, table)
        self._note_room(sum(len(str(message.content)) for message in messages))
        # Where the sentences a check leaves standing are recorded, to be
        # marked where they stand.
        self._report = report

        # What this run actually established, so a summary cannot be the first
        # place "command-and-control" or "data exfiltration" appears. Run 3's
        # did exactly that, over one technique and no network data at all.
        #
        # The analysts' own words are one of the three grounding sources, and
        # this round is graded on the same grounding the composer is: without
        # the ISRs, a capability an analyst stated in a claim would be a
        # violation here and a pass there, on one run.
        grounding = CapabilityGrounding.from_report(report, isr_reports, ledger=evidence)
        if grounding.unread:
            unread = (
                "the report's capability claims were not checked against the run's evidence: "
                f"the evidence could not be read ({grounding.unread})"
            )
            if unread not in self.degradations:
                self.degradations.append(unread)
        # What the run publishes, which is what a recommendation may act on:
        # its indicators and its techniques.
        # A table the prompt could not read is read again here, which raises.
        answers = table if table is not None else published_answers(report)
        published = published_technique_ids(report)
        # The entries a key finding may cite: the ledger's, which the pack's
        # own entries are part of.
        known_ids = [row.id for row in report.evidence_index]
        # The run's sandbox section index: an item id is cited as an entry is.
        self._items = items
        # The ids a bracketed citation in the prose may name: the ones the
        # run's ledger issued, or, handed none, the report's evidence index
        # and the pack's own line ids — never ids read out of prompt text,
        # where a sample's decoded string can carry any.
        citable = (
            list(citable_ids)
            if citable_ids is not None
            else list(dict.fromkeys([*known_ids, *pack_line_ids(facts_block)]))
        )

        # Skip the structured path entirely on endpoints where it does not
        # work. Measured live 2026-08-07: against llama-server this call hung
        # for the full 1800s ``request_timeout`` and was about to retry twice
        # more, producing 90 minutes of a silent report node. The manual-parse
        # path below is what actually serves local servers, and it is reached
        # in seconds instead of an hour and a half.
        # A call that has to be held under its budget goes by the manual path,
        # where the hold can be passed with the call.
        # A structured answer that parsed to nothing but holds text or a tool
        # call's arguments is the round's first answer below, not asked again;
        # ``structured`` then sends the round's retry, so the retry's request
        # only appends to the one answered.
        kept: Any = None
        structured: Any = None
        # The first answer that fits, whichever path gave it: it stands where a question
        # asked about it, its empty list of actions included, brings no answer that fits.
        fits: NarrativeOutput | None = None
        actions_wanted = _asks_for_actions(report)
        if (
            self._structured_path()
            and not spend_ceiling_set(getattr(self, "token_ledger", None))
            and self._call_bound(messages) is None
        ):
            try:
                # ``read_evidence`` beside the schema from the first turn, where
                # the model binds it (``agents.ledger_reads``).
                reading = reading_model(self, [NarrativeOutput])
                structured = (
                    StructuredReads(
                        self.ledger_reads,
                        reading,
                        NarrativeOutput,
                        on_read=lambda reply: self._record_read_turn(reply, "narrative"),
                        admit=self._admit_read_turn,
                        what="NarrativeAgent narrative",
                        call="narrative",
                    )
                    if reading is not None
                    else self.llm.with_structured_output(NarrativeOutput, include_raw=True)
                )
                # Taken only with no spend ceiling set, and admitted like every
                # model call: at its whole cap, the structured path taking none.
                with admitted(
                    self.token_ledger,
                    kind="report",
                    llm=self.llm,
                    model=self.model_label,
                    prompt_chars=sum(len(str(message.content)) for message in messages),
                    cap_tokens=int(getattr(self, "output_cap", 0) or 0),
                    holdable=False,
                ):
                    # Recorded and announced here, once, whatever becomes of
                    # the answer; a parser's dict is read through the schema.
                    read = read_structured_reply(
                        await retry_on_connection_error(
                            lambda: structured.ainvoke(messages),
                            what="NarrativeAgent structured",
                        ),
                        self.token_ledger,
                        agent=REPORTER_AGENT_KEY,
                        model=self.model_label,
                        call="narrative",
                        schema=NarrativeOutput,
                        announce=self._announce_fallback,
                    )
                result = read.parsed
                if isinstance(result, NarrativeOutput):
                    if (
                        result.defensive_recommendations
                        or not (actions_wanted and feeds_back())
                        or _narrative_payload(read.raw) is None
                    ):
                        return self._kept_with_ungrounded_recorded(
                            result, grounding, known_ids, citable, evidence, answers, published
                        )
                    kept, fits = read.raw, result
                else:
                    kept = read.kept
                    say_structured_reply("NarrativeAgent", read)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "NarrativeAgent: structured_output path failed (%s); trying manual JSON parse.",
                    fault_for_log(exc),
                )

        # Manual-parse fallback, through the validation loop. Useful for local
        # llama.cpp servers that occasionally return text wrapped in ```json
        # fences. ``NarrativeOutput`` carries real constraints — at least two
        # key findings, six fields per recommendation — and
        # those are what a model gets wrong; before the loop the first breach
        # discarded the whole answer and the report shipped the deterministic
        # template with nothing saying which rule was broken. A dropped socket
        # is still retried separately (``retry_on_connection_error``).

        from malspark.llm.context_window import output_bound_kwargs

        # The kept structured answer stands for the round's first call, which
        # is then never sent; its usage is already on the ledger.
        pending = [kept] if kept is not None else []

        async def _run(turns: list[BaseMessage]) -> Any:
            if pending:
                return pending.pop()
            slot = object()
            bound, why = self._call_limit(turns, slot=slot)
            if bound is not None:
                logger.info("NarrativeAgent: output limit on this call: %d — %s.", bound, why)
            try:
                # The retry of a kept structured answer goes as that answer
                # went, so its request only appends to the one answered; held
                # under an output bound it goes by the plain model. The plain
                # model is offered no tool, so a call in its turns is said as
                # text, once. One call is chosen, and made once.
                # With ``read_evidence`` bound (``agents.ledger_reads``), the
                # plain call offers it and is asked until it reads no more.
                as_kept = kept is not None and bound is None
                plain = turns if as_kept else with_calls_said(turns)
                reading = None if as_kept else reading_model(self)
                reply = await retry_on_connection_error(
                    (lambda: structured.ainvoke(turns))
                    if as_kept
                    else (lambda: self._reading_call(reading, plain, bound, slot, call="narrative"))
                    if reading is not None
                    else (lambda: self.llm.ainvoke(plain, **output_bound_kwargs(self.llm, bound)))
                    if bound is not None
                    else (lambda: self.llm.ainvoke(plain)),
                    what="NarrativeAgent structured" if as_kept else "NarrativeAgent raw",
                )
                raw = reply.get("raw") if isinstance(reply, dict) and "raw" in reply else reply
                # On the ledger before the reservation goes.
                if self.token_ledger is not None:
                    try:
                        from malspark.core.token_ledger import record_response_usage

                        record_response_usage(
                            self.token_ledger,
                            raw,
                            agent=REPORTER_AGENT_KEY,
                            model=self.model_label,
                            call="narrative",
                        )
                        self._announce_fallback(raw)
                    except Exception as exc:  # noqa: BLE001
                        # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure — record_response_usage() swallows its own exceptions, so exc here is only an import/attribute error  # noqa: E501
                        logger.debug("NarrativeAgent: token usage not recorded (%s).", exc)
            finally:
                spend_release(getattr(self, "token_ledger", None), slot)
            return raw

        # The text the latest answer was read from: an answer that gives the
        # reader nothing is told why (``schema_violations``' ``answer``).
        answer_read = [""]

        def _parse(answer: Any) -> dict[str, Any] | None:
            nonlocal fits
            answer_read[0] = structured_answer_text(answer, _message_text)
            payload = _narrative_payload(answer)
            if fits is None and not schema_violations(
                NarrativeOutput, payload, code="narrative.schema"
            ):
                fits = NarrativeOutput.model_validate(payload)
            return payload

        # Every finding the summary was shown: one first raised by the retry's
        # answer was never put to the model, and is recorded as not asked.
        shown: list[Violation] = []

        def _on_feedback(found: Sequence[Violation]) -> None:
            shown.extend(found)
            self.validation_tally.count(found)

        # Why the summary's correction brought no answer, where it brought none.
        uncorrected: list[str] = []

        def _first_that_fits(answer: NarrativeOutput) -> NarrativeOutput:
            return self._kept_with_ungrounded_recorded(
                answer, grounding, known_ids, citable, evidence, answers, published, shown
            )

        try:
            payload, violations, retries = await retry_with_feedback(
                correction_held(_run),
                list(messages),
                [
                    declaring(NarrativeOutput, check)
                    for check in [
                        lambda p: schema_violations(
                            NarrativeOutput, p, code="narrative.schema", answer=answer_read[0]
                        ),
                        lambda p: narrative_capability_violations(p, grounding),
                        lambda p: key_finding_citation_violations(p, known_ids, self._items),
                        lambda p: citation_violations(
                            p, citable, prose=NARRATIVE_PROSE, items=self._items
                        ),
                        lambda p: wrong_entry_citations(p, evidence, prose=NARRATIVE_PROSE),
                        lambda p: echoed_argument_citations(p, evidence, prose=NARRATIVE_PROSE),
                        lambda p: misstated_entry_contents(p, evidence, prose=NARRATIVE_PROSE),
                        lambda p: ledger_absence_contradictions(p, evidence),
                        technique_name_violations,
                        lambda p: recommendation_indicator_violations(p, answers),
                        lambda p: recommendation_technique_violations(p, published),
                        # Once: the same answer given again is an answer.
                        lambda p: (
                            no_recommendation_violations(p)
                            if actions_wanted
                            and not any(v.code == NO_RECOMMENDATION_CODE for v in shown)
                            else []
                        ),
                    ]
                ],
                parse=_parse,
                on_feedback=_on_feedback,
                # Only a kept structured answer's retry offers the schema's tool again.
                reply_to_calls=kept is not None,
                on_uncorrected=uncorrected.append,
            )
        except SpendCeilingStop as stop:
            if fits is not None:
                self._say_degraded(
                    f"The narrative round's answer stands with its findings, not corrected: {stop}."
                )
                return _first_that_fits(fits)
            logger.warning("NarrativeAgent: the round is not written: %s.", stop)
            self.unwritten = str(stop)
            return None
        except Exception as exc:  # noqa: BLE001
            if fits is not None:
                self._say_degraded(
                    "The narrative round's answer stands with its findings, its correction "
                    f"failed ({type(exc).__name__})."
                )
                return _first_that_fits(fits)
            logger.error(
                "NarrativeAgent: manual-parse fallback failed (%s); NO NARRATIVE.",
                fault_for_log(exc),
            )
            self.unwritten = f"the narrative round failed ({type(exc).__name__})"
            return None

        self.validation_tally.retries += retries
        self.validation_tally.count(violations)

        # A broken shape and an over-claim are not the same failure. The first
        # leaves nothing usable, so the report falls back to the deterministic
        # template. The second leaves a summary that says more than the run
        # found, and dropping it would replace one wrong summary with none —
        # so it is kept and the terms are recorded, which is what a reader can
        # act on. A citation that is not an evidence id is kept the same way.
        # Nothing rewrites the prose.
        broken = [v for v in violations if v.code not in KEPT_WITH_A_FINDING]
        ungrounded = [v for v in violations if v.code in KEPT_WITH_A_FINDING]
        if broken and fits is not None:
            return _first_that_fits(fits)
        if broken:
            # ``error``: reaching here means the report ships with no narrative
            # at all, which is a visible hole rather than a degraded detail.
            logger.error(
                "NarrativeAgent: the answer still breaks the schema after %d retr%s (%s); "
                "NO NARRATIVE.",
                retries,
                "y" if retries == 1 else "ies",
                "; ".join(f"{v.path}: {v.message}" for v in broken),
            )
            after = " after its retry" if retries else ""
            self.unwritten = _UNFIT_ANSWER + (f", and {uncorrected[0]}" if uncorrected else after)
            return None
        if uncorrected:
            # The answer was made and charged; only its correction brought none.
            self._say_degraded(
                f"The narrative round's answer stands with its findings, {uncorrected[0]}."
            )
        # Only where every finding is asked: in ``record_only``
        # (``validation.feedback``) a retry asks only about an answer that
        # could not be read, a finding beside that was not asked whichever
        # answer it stood in, and its row is already marked not asked.
        late = (
            [v for v in ungrounded if retries and raised_only_in_retry(v, shown)]
            if feeds_back()
            else []
        )
        self._record_ungrounded([v for v in ungrounded if v not in late])
        self._record_ungrounded(
            [replace(v, message=f"{v.message} {ONLY_IN_THE_RETRY}", sentence="") for v in late],
            asked=False,
        )
        try:
            return NarrativeOutput.model_validate(payload)
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "NarrativeAgent: the validated payload would not build (%s).", fault_for_log(exc)
            )
            self.unwritten = _UNFIT_ANSWER + (" after its retry" if retries else "")
            return None

    def _say_degraded(self, said: str) -> None:
        """What the round could not do and why, once, where the run summary reads it."""
        if said not in self.degradations:
            self.degradations.append(said)
        logger.warning("NarrativeAgent: %s", said)

    async def ask(self, turns: list[BaseMessage], *, call: str, what: str) -> Any:
        """One plain call of the reporter's model for another round of the report stage.

        Held and recorded as this round's manual calls are: to the output
        budget, what the window leaves after the prompt or the spend
        ceiling's hold (:meth:`_call_limit`, its overflow sentence naming
        ``what``), its usage on the ledger under ``call``, and the slot it
        reserved released whatever becomes of it. A call in the turns is said
        as text, since the plain model is offered no tool.
        """

        from malspark.llm.context_window import output_bound_kwargs

        slot = object()
        bound, why = self._call_limit(turns, slot=slot, what=what, call=call)
        if bound is not None:
            logger.info("NarrativeAgent: output limit on this %s call: %d — %s.", call, bound, why)
        try:
            plain = with_calls_said(turns)
            # With ``read_evidence`` bound (``agents.ledger_reads``), the call
            # offers it and is asked until it reads no more.
            reading = reading_model(self)
            reply = await retry_on_connection_error(
                (lambda: self._reading_call(reading, plain, bound, slot, call=call, what=what))
                if reading is not None
                else (lambda: self.llm.ainvoke(plain, **output_bound_kwargs(self.llm, bound)))
                if bound is not None
                else (lambda: self.llm.ainvoke(plain)),
                what=f"NarrativeAgent {call}",
            )
            if self.token_ledger is not None:
                try:
                    from malspark.core.token_ledger import record_response_usage

                    record_response_usage(
                        self.token_ledger,
                        reply,
                        agent=REPORTER_AGENT_KEY,
                        model=self.model_label,
                        call=call,
                    )
                    self._announce_fallback(reply)
                except Exception as exc:  # noqa: BLE001
                    # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure — record_response_usage() swallows its own exceptions, so exc here is only an import/attribute error  # noqa: E501
                    logger.debug("NarrativeAgent: token usage not recorded (%s).", exc)
        finally:
            spend_release(getattr(self, "token_ledger", None), slot)
        return reply

    async def _reading_call(
        self,
        reading: Any,
        turns: list[BaseMessage],
        bound: int | None,
        slot: Any,
        *,
        call: str,
        what: str = "narrative round's",
    ) -> Any:
        """A plain call through ``reading`` (the model bound with ``read_evidence``).

        Asked until a reply reads no more. The first turn is the call its
        caller admitted and held to ``bound``; a turn after a read is held as
        a call of the round is (:meth:`_call_limit`, under the same
        reservation) and recorded under ``call``. The reply that reads no more
        is the caller's to record.
        """
        from malspark.llm.context_window import output_bound_kwargs

        sent = [0]

        async def _turn(conversation: list[Any]) -> Any:
            held = bound
            if sent[0]:
                held, _why = self._call_limit(conversation, slot=slot, what=what, call=call)
            sent[0] += 1
            kwargs = output_bound_kwargs(self.llm, held) if held is not None else {}
            return await reading.ainvoke(conversation, **kwargs)

        return await self.ledger_reads.answer(
            _turn,
            turns,
            on_read=lambda reply: self._record_read_turn(reply, call),
            what=f"NarrativeAgent {call}",
            call=call,
        )

    def _admit_read_turn(self, conversation: list[Any], first: bool) -> Any:
        """The spend ceiling's word on a structured narrative turn: a turn after a read is admitted.

        The first turn is the call :meth:`generate` admitted.
        """
        if first:
            return nullcontext()
        return admitted(
            self.token_ledger,
            kind="report",
            llm=self.llm,
            model=self.model_label,
            prompt_chars=sum(len(str(message.content)) for message in conversation),
            cap_tokens=int(getattr(self, "output_cap", 0) or 0),
            holdable=False,
        )

    def _record_read_turn(self, reply: Any, call: str) -> None:
        """A turn that read, on the token ledger under ``call``, as the call's answer is."""
        if self.token_ledger is None:
            return
        try:
            from malspark.core.token_ledger import record_response_usage

            record_response_usage(
                self.token_ledger,
                reply,
                agent=REPORTER_AGENT_KEY,
                model=self.model_label,
                call=call,
            )
            self._announce_fallback(reply)
        except Exception as exc:  # noqa: BLE001
            # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure — record_response_usage() swallows its own exceptions, so exc here is only an import/attribute error  # noqa: E501
            logger.debug("NarrativeAgent: token usage not recorded (%s).", exc)

    def _announce_fallback(self, answer: Any) -> None:
        """Publish ``model_fallback`` when ``answer`` is the one the model list moved on for."""
        from malspark.pipeline.events import announce_model_fallback

        announce_model_fallback(
            getattr(self, "event_sink", None), answer, agent="reporter", stage="report"
        )

    def _record_ungrounded(self, violations: list[Violation], *, asked: bool = True) -> None:
        """Keep the over-claims and stray citations on the record, without touching the prose."""
        if not violations:
            return
        logger.warning(
            "NarrativeAgent: %d finding(s) on the summary survived the retry and are "
            "recorded unresolved (%s).",
            len(violations),
            ", ".join(v.path for v in violations),
        )
        self.validation_tally.record_unresolved("narrative", violations, asked=asked)
        record_flagged_statements(getattr(self, "_report", None), violations, asked=asked)

    def _kept_with_ungrounded_recorded(
        self,
        output: NarrativeOutput,
        grounding: CapabilityGrounding,
        known_ids: list[str] | None = None,
        citable: Sequence[str] = (),
        evidence: EntryTexts | None = None,
        answers: Any = None,
        published: list[str] | None = None,
        shown: Sequence[Violation] = (),
    ) -> NarrativeOutput:
        """An answer kept as it is, with its over-claims and stray citations recorded.

        No retry here: ``with_structured_output`` owns the conversation and
        there is no turn to add one to, or the retry brought no answer that
        fits. The answer is still checked, because a report that over-claims
        is no better for having been produced by the path that usually works.
        ``shown`` is what the model was asked about this answer: those rows say
        so, and a question about its empty list of actions stands as one.
        """
        answer = output.model_dump()
        with answer_of(NarrativeOutput):
            found = [
                *narrative_capability_violations(answer, grounding),
                *key_finding_citation_violations(answer, known_ids or [], self._items),
                *citation_violations(answer, citable, prose=NARRATIVE_PROSE, items=self._items),
                *wrong_entry_citations(answer, evidence, prose=NARRATIVE_PROSE),
                *echoed_argument_citations(answer, evidence, prose=NARRATIVE_PROSE),
                *misstated_entry_contents(answer, evidence, prose=NARRATIVE_PROSE),
                *ledger_absence_contradictions(answer, evidence),
                *technique_name_violations(answer),
                *(recommendation_indicator_violations(answer, answers) if answers else []),
                *recommendation_technique_violations(answer, published),
                *(v for v in shown if v.code == NO_RECOMMENDATION_CODE),
            ]
        self.validation_tally.count(found)
        self._record_ungrounded(recorded_not_asked(found, shown))
        return output

    def _build_prompt(
        self,
        report: MalwareReport,
        facts_block: str = "",
        run_state: str = "",
        isr_reports: Any = None,
        evidence: EntryTexts | None = None,
        answers: Any = _UNREAD,
    ) -> list[BaseMessage]:
        """The system turn and the human turn, the two standing blocks leading the human turn.

        ``facts_block`` is the triage pack as the analysts and the judge saw
        it and ``run_state`` the run's state block; the summary is written
        over the same facts, with their ids, and knows which stages ran.
        ``answers`` is the round's read of the IOC table.
        """
        from malspark.pipeline.run_state import with_run_state

        body = build_prompt_text(report, isr_reports, evidence, answers)
        if facts_block:
            body = f"{facts_block}\n\n{body}"
        if run_state:
            body = f"{with_run_state('', run_state)}\n\n{body}"
        return [
            SystemMessage(content=system_prompt(report)),
            HumanMessage(content=body),
        ]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _message_text(message: Any) -> str:
    """Extract a string from a LangChain message-like object."""
    if message is None:
        return ""
    content = getattr(message, "content", message)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        # Handle multi-part content (rare for chat LLMs but possible)
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text") or item.get("content")
                if text:
                    parts.append(str(text))
        return "".join(parts)
    return str(content)
