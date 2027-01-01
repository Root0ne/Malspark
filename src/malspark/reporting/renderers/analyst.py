"""The analyst report: what the sample is and does, in the order a reader acts on it.

The single-file report prints every measured table, every tool's answer, the
run's own bookkeeping and the model's prose side by side, and a reader looking
for what the sample does reads past all of it. This layout prints the same
report's findings in a fixed order — title block, executive summary,
introduction and scope, sample metadata, execution flow, functionality,
command and control, conclusion, detection, recommendations, the ATT&CK
table, limitations, and an appendix — and leaves the rest to the evidence
bundle (``renderers/bundle.py``), which prints every section of the
single-file report and links each citation to its entry.

What decides where a block goes is its kind, never a tool or a family: the
report model's prose, its configuration, command and channel tables, the
persistence and payload rows and the published techniques are findings and
print here; a tool's own table, a rule's hits, the process tree, the static
properties, the run's validation and coverage records, claims set aside and
every number a model put on its confidence print in the bundle.

A citation is not printed in the prose. Each group of evidence ids becomes a
numbered note (``[3]``) linking to the bundle's note of that number, which
lists the ids, each linked to its entry in the bundle's evidence index; each
section ends with a link to the bundle's sections behind it. The words of the
prose are printed as written, defanged, with only the citations moved.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import partial
from typing import TYPE_CHECKING, Any

from malspark.agents._indicator_denylists import inside_a_longer_token
from malspark.core.logger import logger
from malspark.pipeline.validation import (
    CITATION_WRONG_ENTRY_CODE,
    NUMERIC_CONFIDENCE_CODE,
    UNPUBLISHED_VALUE_CODE,
    refanged_with_places,
)
from malspark.reporting import report_shape as shapes
from malspark.reporting.composer_pro import (
    _NUMERIC_CONFIDENCE,
    ValueReader,
    agent_names,
    carrying_form,
    sentences,
    values_not_carried,
)
from malspark.reporting.defang import defang
from malspark.reporting.detection_signatures import (
    analyst_print_gate,
    not_drafted_sentence,
    rule_standing,
)
from malspark.reporting.extracted_record import table_rows
from malspark.reporting.judge_reasons import judge_reasons_shown, reason_marks
from malspark.reporting.ledger_projection import (
    ACTED_ON_BY_THE_SAMPLE,
    FIRST_DETONATION,
    marks_of,
)
from malspark.reporting.ledger_report import SHAPE_RULE_SECTION
from malspark.reporting.models import (
    DefensiveRecommendation,
    DetectionRule,
    LimitationInventory,
    MalwareReport,
    NetworkDomain,
    NetworkIP,
    NetworkURL,
    TechnicalAnalysis,
    TechnicalSubsection,
    outcome_words,
)
from malspark.reporting.publish_words import UNPUBLISHED_STATE
from malspark.reporting.renderers.layout import BUNDLE_HTML, BUNDLE_JSON
from malspark.reporting.renderers.markdown import (
    _EV_RE,
    _NETWORK_KINDS,
    _NOTE_LIMIT,
    _PARAGRAPH_BREAK_RE,
    _PIPE,
    ANALYST_LIMITATIONS_TITLE,
    BEFORE_RULE,
    EXTRACTED_NOTE,
    EXTRACTED_TITLE,
    NO_ACTION_RECOMMENDED,
    STATE_UNKNOWN,
    STEP_CITES,
    SUMMARY_SUBJECTS,
    TLS_MAKER_UNSTATED,
    _code_span,
    _degraded_sentence,
    _divider,
    _dropped_left_out,
    _emphasis_escaped,
    _encryption_table,
    _encrypts_files,
    _endpoint,
    _escape_block,
    _extracted_rows,
    _extracted_unread,
    _fenced,
    _finding_text,
    _header_facts,
    _inline_safe,
    _item,
    _left_out,
    _link_target,
    _named_value,
    _no_verdict_given,
    _observed_cell,
    _observed_requests,
    _one_line,
    _paragraph_line,
    _placed,
    _prose_item,
    _prose_step,
    _quote_written,
    _ransomware_block,
    _reputation_line,
    _row,
    _sample_check_line,
    _shown_by,
    _states_ransomware,
    _technique_mark_cell,
    _title_heading,
    _titled_format,
    _value_parts,
    _whole,
    analysts_words,
    commands_entries,
    commands_started_rows,
    confidence_word,
    dropped_by,
    dropped_size_cell,
    entries_of_the_step,
    facts_entries,
    heading_under,
    in_the_first,
    is_carve_note,
    judge_cut_note,
    lost_tools_sentence,
    names_apart,
    one_source,
    opened_by_an_agent,
    recommends_nothing,
    report_title,
    requests_source,
    rules_on_no_import,
    signed_words,
    stored_report_id,
)
from malspark.reporting.renderers.moved_parts import MOVED_TITLE
from malspark.reporting.renderers.prose_forms import section_reference
from malspark.reporting.report_shape import WHOLE, Shape, shape_of
from malspark.reporting.sentence_ends import FACT_AFTER, SENTENCE_CLOSE, close_end, ends_sentence
from malspark.reporting.signals_explained import (
    Explained,
    questioned,
    rule_signals,
    rules_beside,
    signature_signals,
    signatures_left,
)
from malspark.reporting.technique_evidence import (
    NO_LEDGER_ENTRY,
    NOT_RECORDED,
    evidence_words,
    technique_evidence_ids,
    technique_sandbox_items,
)
from malspark.reporting.technique_limits import limits_of
from malspark.reporting.verdict_grounds import (
    LISTED_TITLE as GROUNDS_LISTED_TITLE,
)
from malspark.reporting.verdict_grounds import (
    MEANING,
    POINTS_WORDS,
    against_left_out,
    no_ground_sentence,
)
from malspark.reporting.verdict_grounds import (
    TITLE as GROUNDS_TITLE,
)
from malspark.reporting.verdict_grounds import (
    printed as printed_grounds,
)
from malspark.schemas.evidence import entry_ids_in
from malspark.schemas.isr_models import judge_kept_note
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY
from malspark.utils.sentence_cut import left_out_span

if TYPE_CHECKING:
    from malspark.reporting.renderers.markdown import MarkdownRenderer, _Context

# Said under the requests of a run whose every observed request is known to be another's.
NO_CHANNEL_OF_THE_SAMPLE = (
    "No command-and-control channel of the sample was recorded in this run: no record places a "
    "request above in the sample's process tree."
)

# Where a pattern that opens with spaces may start: at the first space of a run,
# never at a later one. A match from a later space is one from the first with
# fewer spaces taken, so trying each would read the run once per space (T-590).
# A pattern built on it is read from the start of its text only, never from a
# later position (``search``, ``match`` or ``finditer`` with a ``pos``): there the
# lookbehind would see the character before that position and miss a match.
_RUN_START = r"(?<!\s)"
# A run of citations written into prose: ``[ev_0004]``, ``[ev_0024][ev_0008]``,
# ``(ev_0021; ev_0025)``, each group with the space before it.
_CITATION_RUN = re.compile(
    _RUN_START + r"(?:\s*[\[(]\s*ev_\d+(?:\s*[,;]\s*ev_\d+)*\s*[\])])+",
)
# A list of ids written bare beside other words: ``get_file_report, ev_0018, ev_0030``.
_BARE_IDS = re.compile(r"\bev_\d+(?:\s*,\s*ev_\d+)*\b")
# The numbering a model writes in front of a claim it quotes ("5. Routine …").
_CLAIM_NUMBER = re.compile(r"^\s*\d{1,3}\.\s+")
# Where a procedure's first sentence ends: not before the platform's own fact on it.
_SENTENCE_END = re.compile(rf"(?<=[.!?])(?!{FACT_AFTER})\s+(?=[A-Z0-9(\"'])")

# A value a statement names: an address, or a name with a capital, a digit or an
# underscore inside it (an API, a symbol, a token the sample compares). An
# evidence id is a citation, not a value.
_VALUE = re.compile(
    r"\b0x[0-9a-fA-F]+\b" + _PIPE + r"\b(?!ev_\d)[A-Za-z_][A-Za-z0-9_]*[A-Z0-9_][A-Za-z0-9_]*\b"
)
# The recorders of an indicator row that only observed it (``ConsolidatedIOC.source``):
# a capture or a strings pass. An unexported row of theirs, bound to no code and
# named by no model, is the bundle's; every other row stays in the table.
_OBSERVED_ONLY = frozenset({"sandbox", "strings", "extracted"})
# What an identifier row the rule's answer could not be read for says.
_IDENTIFIER_NOT_EXPORTED = "not exported: the publish rule's answer for it could not be read"


def _left_out_marks(
    printed: str,
    spans: Sequence[tuple[int, int, int]],
    left: Iterable[str],
    marks: Iterable[int],
) -> tuple[str, int, int]:
    """``printed`` without each of ``left``, the sentences the agreement question left out, in
    each of the judge's reasons ``spans`` gives (``judge_reasons.judge_reason_spans``), a
    bracket every word of which is left out going whole; how many were left out; and how many
    of ``marks``, where each cut mark the platform set in ``printed`` starts, the text it
    returns still holds. Every character it keeps is followed from where it stood in
    ``printed``, so a mark is counted only where it still prints, whatever a sentence left out
    or a bracket that goes takes with it: the one place a cut recorded becomes a cut counted on
    the analyst report's ATT&CK section (T-613, T-780)."""
    from malspark.reporting.section_agreement import left_out_where

    left = tuple(left)
    out, cut = printed, 0
    # Where each character of ``out`` stood in ``printed``.
    stood = list(range(len(printed)))
    for start, end, close in reversed(spans) if left else ():
        kept, count, where = left_out_where(out[start:end], left)
        cut += count
        if not count:
            continue
        if kept.strip():
            out = out[:start] + kept + out[end:]
            stood = stood[:start] + [stood[start + at] for at in where] + stood[end:]
        else:
            head = out[: out.rfind("(", 0, start)].rstrip()
            out = head + out[close:]
            stood = stood[: len(head)] + stood[close:]
    printing = set(stood)
    return out, cut, sum(1 for mark in marks if mark in printing)


def _identifier_answers(report: Any) -> list[str]:
    """The rule's answer for each identifier row (``stated_host_values``), or none when unread."""
    from malspark.reporting.stated_host_values import identifier_answers

    try:
        return [answer for _stated, answer in identifier_answers(report)]
    except Exception as exc:  # noqa: BLE001 — each row then says its answer is unread
        logger.debug("analyst: the identifier rows' answers were not read (%s).", exc)
        return []


# Where a reader of this report finds every process the sandbox recorded.
_BUNDLE_TREE = "the evidence bundle's process tree"
# The heading of what each further detonation ran.
_FURTHER_TITLE = "Observed in further detonations"
NO_C2_CHANNEL = "No command-and-control channel was described or observed in this run."
# How many rows of what the sandbox extracted the report prints; the bundle prints all.
_EXTRACTED_ROWS = 25
# The bundle's section that prints the category with the export's malware types.
_VERDICT_SECTION = "Verdict and assessment"
# The entropy above which the single-file report flags a section [HIGH].
_HIGH_ENTROPY = 7.0
# Up to how many imports the metadata names one by one.
_IMPORTS_NAMED = 10
# How many values a statement must name that the report prints nowhere else.
_NEW_VALUES = 1
# The analyst layer a statement is labelled with ("static: …").
_LAYER_LABEL = re.compile(r"^\s*[\w.-]+:\s+")
# The outcome an analyst writes of a claim it checked again: how a statement
# was made, never a fact of the sample.
_OUTCOME = "(?:" + _PIPE.join(("CONFIRMED", "REFINED", "REJECTED", "REFUTED")) + ")"
# That outcome labelled as a verdict where a sentence opens ("Verdict: CONFIRMED.",
# "VERDICT: refined", "Verdict: CONFIRMED API hashing …"): the label alone goes, so
# what follows it stays, and a quoted string the sample holds is never one.
_VERDICT_LEAD = re.compile(rf"(?i:verdict)\s*:\s*(?i:{_OUTCOME})\b\s*[,:;.]?\s*")
# The outcome in capitals opening a sentence as a label before what it says
# ("CONFIRMED, command dispatch in 0x3cf4 …"): the label goes, the sentence stays.
# A colon before lower-case words reads as a string the sample prints ("REFUTED:
# access denied"), and is left as written.
_OUTCOME_LABEL = re.compile(rf"{_OUTCOME}\s*(?:[,;.]" + _PIPE + r":(?!\s*[a-z]))\s*")
# ... or as the head of a sentence about the claim itself ("CONFIRMED in structure."),
# left out only where the sentence names no value: one that does is the sample's.
_OUTCOME_HEAD = re.compile(rf"{_OUTCOME}\s+[a-z]")
_OUTCOME_WORD = re.compile(rf"\b{_OUTCOME}\b")
# The outcome closing a bracketed heading the analyst wrote ("[Command dispatch —
# CONFIRMED]") or standing in brackets of its own ("(REFINED)", "[CONFIRMED]").
_OUTCOME_BRACKETED = (
    # A run of dashes, as a run of spaces, is entered at its first dash only.
    re.compile(_RUN_START + rf"(?!(?<=[—–:-])[—–:-])\s*[—–:-]+\s*{_OUTCOME}\s*(?=\])"),
    # ... never a tag a word follows, which is the sample's ("writes a [CONFIRMED] tag").
    re.compile(_RUN_START + rf"\s*[\[(]\s*{_OUTCOME}\s*[\])](?!\s*\w)"),
)
# The outcome that takes a claim back, where it is a label: it opens a sentence or a line,
# stands in brackets, follows a dash or a colon, or is said of a claim or a verdict
# ("claim 4 is REFUTED"), and a mark, its reason or the end follows it; after "Verdict:" in
# any case and whatever follows. Nothing says for sure which sentence of a statement one is
# of, so a statement that holds one keeps every sentence and every label. In any other place
# the word is the sample's ("answers REJECTED on the pipe").
_BACK = "(?:REJECTED" + _PIPE + r"REFUTED)(?!_?[A-Za-z0-9])"
_LABEL_ENDS = (
    r"(?=[*_]*+[^\S\n]*+(?:"
    + _PIPE.join((r"[.,;:)\]—–\n]", r"-\s", r"\Z", ""))
    + "(?:"
    + _PIPE.join(("by", "because", "since", "as", "in", "for"))
    + r")\b))"
)
_TAKEN_BACK = re.compile(
    _PIPE.join(
        (
            r"(?:"
            + _PIPE.join((r"\A", r"[.!?]\s", r"\n"))
            + rf")[\s*_>\[(-]*+{_BACK}{_LABEL_ENDS}",
            rf"[\[(]\s*+{_BACK}\s*+[\])](?!\s*\w)",
            r"(?:" + _PIPE.join(("[:—–]", r"\s-(?=\s)")) + rf")[\s*_]*+{_BACK}{_LABEL_ENDS}",
            r"\b(?i:claim"
            + _PIPE
            + r"verdict)(?:\s++\d++)?+\s++(?:is"
            + _PIPE
            + rf"was)\s++[*_]*+{_BACK}{_LABEL_ENDS}",
            r"(?i:\bverdict[*_]*+\s*+:[\s*_]*+(?:rejected" + _PIPE + r"refuted))(?!_?[A-Za-z0-9])",
        )
    )
)
# An analyst's claim named by its number: "claim 72", "CLAIM 43", "claims 12 and 13".
_CLAIM_REF = (
    r"\bclaims?\s+(?:no\.?\s*"
    + _PIPE
    + r"#)?\d+(?:\s*(?:"
    + _PIPE.join((",", "and", "to"))
    + r")\s*#?\d+)*\b"
)
_CLAIM = re.compile(_CLAIM_REF, re.IGNORECASE)
# A quantity after the number, which makes it the sample's: "claims 4 and 8 GB",
# "Claim 1 BTC is the demand".
_CLAIM_QUANTITY = re.compile(
    r"\s*(?:(?:"
    + _PIPE.join((r"[KMGT]i?B", r"bytes?", r"days?", r"hours?", r"minutes?", r"seconds?"))
    + _PIPE
    + _PIPE.join(("times", "USD", "EUR", "BTC", r"prizes?"))
    + r")\b"
    + _PIPE
    + "%)"
)


class _NextOf:
    """Where the first character a pattern matches stands at or after a position, for
    positions asked in an order that never goes back: each answer holds until a later
    position passes it, so each part of the text is read once however many openers
    ask (an opener with no closer after it would otherwise read to the end)."""

    def __init__(self, text: str, chars: str) -> None:
        self._text = text
        self._search = re.compile(chars).search
        self._at = -1

    def __call__(self, start: int) -> int:
        """The first place at or after ``start``, or the text's length where none is."""
        if start > self._at:
            found = self._search(self._text, start)
            self._at = found.start() if found else len(self._text)
        return self._at


# What opens a quoted string, and what closes each.
_QUOTE_OPENS = re.compile('["\u201c`]')
_QUOTE_CLOSES = {'"': '"', "\u201c": "\u201d", "`": "`"}


def _quoted_spans(text: str) -> list[tuple[int, int]]:
    """The quoted strings of ``text``, whose words are the sample's: "…", “…”, `…`, each
    from its opening mark to the first closing one after it, read from left to right.
    A straight quote right after a digit (a 5" drive) is an inch mark, and opens none;
    one after a prefix (L"…", b"…") opens a literal. A mark nothing closes opens none."""
    closes = {mark: _NextOf(text, re.escape(close)) for mark, close in _QUOTE_CLOSES.items()}
    spans: list[tuple[int, int]] = []
    at = 0
    while found := _QUOTE_OPENS.search(text, at):
        start, mark = found.start(), found.group()
        at = start + 1
        if mark == '"' and start and text[start - 1].isdecimal():
            continue
        close = closes[mark](start + 1)
        if close < len(text):
            spans.append((start, close + 1))
            at = close + 1
    return spans


# ... and a prefix ending in a digit (id2"…", u8"…") may open one too, from quotes
# the reading above leaves unpaired: it starts a token, never with a digit, and
# never right after a quote (the x3 of 5"x3" closes an inch mark).
_PREFIXED = re.compile(r'(?<![\w"])[A-Za-z_]\w*(?<=\d)("[^"]*")')
# A claim number in brackets of its own, or at a bracket's edge, pointed to or
# not: "(claim 11)", "(see claim 8)", "(0x3a24, claim 43)", "(claim 3, the decoder)".
_CLAIM_POINTER = r"(?:(?:" + _PIPE.join(("see", "per", "in", r"cf\.")) + r")\s+)?"
_CLAIM_BRACKETED = (
    re.compile(_RUN_START + r"\s*\(\s*" + _CLAIM_POINTER + _CLAIM_REF + r"\s*\)", re.IGNORECASE),
    re.compile(
        _RUN_START + r"\s*[,;]\s*" + _CLAIM_POINTER + _CLAIM_REF + r"\s*(?=\))", re.IGNORECASE
    ),
    re.compile(r"(?<=\()\s*" + _CLAIM_POINTER + _CLAIM_REF + r"\s*[,;]\s*", re.IGNORECASE),
)
# A word right after a claim number.
_WORD_NEXT = re.compile(r"\s*\w")


def _word_before(text: str, end: int) -> str:
    """The word before ``end`` in ``text`` with the spaces after it, read back from
    ``end`` so that each claim number costs only its own neighbourhood."""
    start = end
    while start and text[start - 1].isspace():
        start -= 1
    while start and (text[start - 1].isalnum() or text[start - 1] in "_-"):
        start -= 1
    return text[start:end]


# The words before a claim number that make it one claim of the debate.
_CLAIM_OWNER = re.compile(
    r"(?:\b(?:"
    + _PIPE.join(("the", "this", "that", "these", "those", "my", "our", "its", "their", "peer"))
    + r")"
    + _PIPE
    + r"\bround-?\d+)\s+$",
    re.IGNORECASE,
)
# A claim number closing a phrase it qualifies: "the channel of CLAIM 26.", "in
# claim 5, and"; never one inside a phrase that goes on ("named in claims 3 to 5 of
# the config").
_CLAIM_CLAUSE = re.compile(
    r"("
    + _RUN_START
    + r"\s*\b\w+)\s+(?:"
    + _PIPE.join(("in", "of", "see", "per", "from", "by", "under"))
    + r")\s+"
    + _CLAIM_REF
    + r"(?=\s*(?:[,;:.)]"
    + _PIPE
    + "$))",
    re.IGNORECASE,
)
# The words before such a phrase that leave nothing standing without it: "the
# routines are in CLAIM 43", "as described in claim 5".
_CLAIM_CARRIES = frozenset(
    "is are was were be been being see described listed given shown covered stated noted "
    "discussed detailed established explained argued made as".split()
)

# The anchor of a heading in the evidence bundle's HTML: its title without its
# number and voice tag, as the HTML renderer slugs it.
_SLUG = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class _Shield:
    """The quoted strings of one text, each read as the sample's or as unsure.

    A string :func:`_quoted_spans` finds is the sample's. One that only a prefix ending
    in a digit opens (:data:`_PREFIXED`) is quoted under one reading of its
    quotes and not under the other (``model3" plate`` or ``id2"…"``), so a marker
    inside it is neither the sample's nor the analyst's for sure.
    """

    starts: list[int]
    ends: list[int]
    sure: list[bool]

    @classmethod
    def of(cls, text: str) -> _Shield:
        plain = _quoted_spans(text)
        paired = {at for a, b in plain for at in (a, b - 1)}
        spans = [(a, b, True) for a, b in plain]
        for found in _PREFIXED.finditer(text):
            a, b = found.span(1)
            if a not in paired and b - 1 not in paired:
                spans.append((a, b, False))
        spans.sort()
        return cls([a for a, _, _ in spans], [b for _, b, _ in spans], [k for _, _, k in spans])

    def at(self, position: int) -> bool | None:
        """``True`` where ``position`` stands in the sample's quoted string, ``None`` in
        one only a reading of its quotes makes, ``False`` outside every string."""
        index = bisect_right(self.starts, position) - 1
        if index < 0 or position >= self.ends[index]:
            return False
        return True if self.sure[index] else None


def _sub_unquoted(
    pattern: re.Pattern[str], repl: Callable[[re.Match[str]], str], text: str
) -> tuple[str, bool]:
    """``text`` with each match of ``pattern`` outside a quoted string replaced by
    ``repl``, and whether none stood in a string only one reading quotes."""
    shield = _Shield.of(text)
    sure = True

    def one(found: re.Match[str]) -> str:
        nonlocal sure
        quoted = shield.at(found.start())
        if quoted is None:
            sure = False
        return repl(found) if quoted is False else found.group(0)

    return pattern.sub(one, text), sure


# What follows a bracket: a stop stays only before the next sentence or the end.
_AFTER = re.compile(r"\s*(.?)")


def _stop(found: re.Match[str]) -> str:
    """The stop a bracket ``found`` held where it reads as the sentence's: never at
    the sentence's head or before another stop, and ``.``, ``!``, ``?`` only
    before the end or a new sentence (a capital or a digit)."""
    stop = found.group("stop")
    after = _AFTER.match(found.string, found.end())
    follows = after.group(1) if after else ""
    if not stop or found.start() == 0 or (follows and follows in ".,;:!?"):
        return ""
    if stop in ".!?" and follows and not (follows.isupper() or follows.isdigit()):
        return ""
    return stop


def bundle_anchor(title: str) -> str:
    """The id the evidence bundle's HTML gives the heading titled ``title``."""
    slug = _SLUG.sub("-", title.lower()).strip("-")
    return f"sec-{slug or 'section'}"


def unique_anchor(anchor: str, taken: set[str]) -> str:
    """``anchor``, or the first of ``anchor-2``, ``anchor-3``… not in ``taken``; then taken.

    The one counter the bundle's HTML and its JSON number a repeated title by,
    so a section's anchor is the same in both.
    """
    unique, n = anchor, 2
    while unique in taken:
        unique, n = f"{anchor}-{n}", n + 1
    taken.add(unique)
    return unique


# Each section of this report, the sections of the evidence bundle that hold
# what it rests on, by the bundle heading's title.
_BEHIND: dict[str, tuple[str, ...]] = {
    "summary": ("Key findings", "Questions asked of this run"),
    "scope": ("Methodology", "Background"),
    "metadata": ("Sample overview", "Static properties"),
    "flow": ("Execution flow", "Observed behaviour"),
    "signals": ("Detection", "Observed behaviour"),
    "functionality": ("Technical analysis",),
    "c2": ("Command and control", "Configuration", "Commands and capabilities"),
    "conclusion": ("Verdict and assessment", "Attribution and related activity"),
    "detection": ("Indicators of compromise", "Detection"),
    "recommendations": ("Recommendations",),
    "attack": ("MITRE ATT&CK mapping",),
    "limitations": ("Limitations and analysis notes", "Run summary"),
    "appendix": ("Evidence index", "References"),
}

# The section a Benign report adds, and how many rules and techniques, and how many of the
# signatures the sample's own processes did not raise, one line of that report names.
SIGNALS_TITLE = "What looked suspicious and what it is"
_RULES_NAMED = 20
_SIGNATURES_NAMED = 8
# From how many further versions of files the report names them in one line, no row each,
# and how many that line names.
_VERSIONS_IN_ROWS = 10
_VERSIONS_NAMED = 40

# An option as a command line names it: a dash or two, then its name.
_OPTION = re.compile(r"(?<![\w-])--?[A-Za-z][\w-]*")

# The figures whose section this report prints; every other figure is drawn
# in the bundle, beside the section it illustrates there.
FIGURE_KINDS: frozenset[str] = frozenset(
    {"execution_flow", "infection_chain", "network_graph", "attack_matrix"}
)


@dataclass(frozen=True)
class CitationNote:
    """One numbered note: the evidence ids a passage of the analyst report rests on."""

    number: int
    evidence_ids: tuple[str, ...]
    section: str


@dataclass
class CitationNotes:
    """The notes of one render, numbered in the order the report cites them.

    The same set of ids cited twice is one note, cited twice.
    """

    ctx: _Context
    section: str = ""
    notes: list[CitationNote] = field(default_factory=list)
    _by_ids: dict[tuple[str, ...], CitationNote] = field(default_factory=dict)

    def marker(self, ids: Iterable[Any]) -> str:
        """The note marker for ``ids`` (``[3]``, linked), or ``""`` when there are none."""
        note = self._note(ids)
        if note is None:
            return ""
        # Set aside from the closing pass: a file name is no host to defang.
        return self.ctx.keep(f"[[{note.number}]]({BUNDLE_HTML}#cite-{note.number})")

    def linked(self, evidence_id: str) -> str:
        """One id the prose names as a word, kept, as a link to its note in the bundle."""
        note = self._note([evidence_id])
        if note is None:
            return evidence_id
        return self.ctx.keep(f"[{evidence_id}]({BUNDLE_HTML}#cite-{note.number})")

    def _note(self, ids: Iterable[Any]) -> CitationNote | None:
        key = tuple(dict.fromkeys(_one_line(i).strip() for i in ids if str(i).strip()))
        if not key:
            return None
        note = self._by_ids.get(key)
        if note is None:
            note = CitationNote(len(self.notes) + 1, key, self.section)
            self.notes.append(note)
            self._by_ids[key] = note
        return note

    def moved(self, text: str, ids: Iterable[Any] = ()) -> str:
        """``text`` with each citation written into it a note marker, and ``ids`` it does not
        cite as one more marker at its end."""
        cited: list[str] = []

        def note(found: re.Match[str]) -> str:
            group = _EV_RE.findall(found.group(0))
            cited.extend(group)
            return self.marker(group)

        text = _CITATION_RUN.sub(note, str(text or ""))

        def bare(found: re.Match[str]) -> str:
            group = _EV_RE.findall(found.group(0))
            cited.extend(group)
            if len(group) == 1:
                return self.linked(group[0])
            return self.marker(group)

        text = _BARE_IDS.sub(bare, text)
        rest = [i for i in ids if str(i).strip() and _one_line(i).strip() not in cited]
        if rest:
            text = text.rstrip() + self.marker(rest)
        return text


class EntryCitations(CitationNotes):
    """The same citations as the evidence bundle writes them: each group its entry ids."""

    def marker(self, ids: Iterable[Any]) -> str:
        key = dict.fromkeys(_one_line(i).strip() for i in ids if str(i).strip())
        return f" [{', '.join(key)}]" if key else ""

    def linked(self, evidence_id: str) -> str:
        return evidence_id


# Who wrote a text the analyst report prints in its writer's own words (``VerbatimText``).
ANALYST_WRITER = "analyst"
JUDGE_WRITER = "judge"


@dataclass(frozen=True)
class VerbatimText:
    """A text the analyst report prints in its writer's own words, under the id the
    agreement round shows it by (``section_agreement.passages_of``): an analyst's statement
    or claim sentence, the judge's note, reason or sentences. ``writer`` is
    :data:`ANALYST_WRITER` or :data:`JUDGE_WRITER`; ``cites`` the ids printed with it;
    ``subject`` what its place stands under, each a choice (the technique's id and name, the
    judge's field), which a quote keeping a sentence of it with no subject of its own names.
    ``whole`` is its writer's whole text where this place prints part of it (a claim's first
    sentence, a reason cut to its width, the judge's sentences section 7 keeps), ``""`` where
    it prints the whole: what of it the report prints nowhere the round is shown as a source
    only. ``text`` is ``""`` where the place prints none of it. ``stored`` is the text as its
    place stores it and the bundle prints it (a claim with its citations, a note with the
    platform's words), ``""`` where that is ``text``: a sentence of it is recorded as it
    stands there (:func:`as_stored`, T-613). ``readings`` pairs each sentence ``text`` prints
    with the sentence of ``stored`` it is printed from, where the place prints it with more
    taken out than its citations and a claim's numbering (an analyst's statement without what
    the debate wrote of a claim)."""

    id: str
    label: str
    text: str
    writer: str
    cites: tuple[str, ...] = ()
    subject: tuple[str, ...] = ()
    whole: str = ""
    stored: str = ""
    readings: tuple[tuple[str, str], ...] = ()


def as_stored(sentence: str, stored: str, readings: Iterable[tuple[str, str]] = ()) -> str:
    """The sentence of ``stored``, a text as its place stores it, that ``sentence`` of the
    text the analyst report prints from it reads as: the one ``readings`` pairs with it
    (``VerbatimText.readings``), the same words, or those words with the citations and the
    claim number the report takes out, whatever the white space between them; ``sentence``
    where none does (T-613)."""
    from malspark.reporting.section_agreement import _sentences_of

    words = " ".join(sentence.split())
    for printed, said in readings:
        if " ".join(printed.split()) == words:
            return said.strip()
    for found in _sentences_of(stored):
        said = found.strip()
        if " ".join(said.split()) == words or (
            " ".join(_CLAIM_NUMBER.sub("", _one_line(_CITATION_RUN.sub("", said))).split()) == words
        ):
            return said
    return sentence


# The layouts of the renders :func:`verbatim_texts` reads, while it reads them.
_READING: ContextVar[list[_Analyst] | None] = ContextVar("analyst_verbatim_reading", default=None)


def verbatim_texts(report: MalwareReport) -> list[VerbatimText]:
    """Every text the analyst report of ``report`` prints in its writer's own words, in the
    order it prints them, as its last writing of each section prints them. Read off a render
    of a copy of the report, so nothing of the report changes."""
    from malspark.reporting.renderers.layout import ANALYST
    from malspark.reporting.renderers.markdown import MarkdownRenderer

    read: list[_Analyst] = []
    token = _READING.set(read)
    try:
        MarkdownRenderer(layout=ANALYST).render(report.model_copy(deep=True))
    finally:
        _READING.reset(token)
    if not read:
        return []
    return [text for section in read[-1].shown.values() for text in section.values()]


def _whole_answer_printed(ctx: _Context) -> Callable[[str, str, str], bool]:
    """Whether the analyst report's indicator table prints a value's whole answer.

    It prints each row it does not export with the publish rule's whole answer,
    except a row only the sandbox or the string sweep recorded, which it counts
    (:meth:`_Analyst._indicators`); a cell beside a value whose answer no
    printed row carries prints the whole answer itself (``_Context.publish_state``).
    """
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import publishes

    printed: dict[tuple[str, str], set[str]] = {}
    for ioc in ctx.iocs:
        if publishes(ioc.published) or str(ioc.source or "") in _OBSERVED_ONLY:
            continue
        kind = str(ioc.kind or "")
        printed.setdefault((kind, value_key(kind, ioc.value)), set()).add(str(ioc.published or ""))

    def held(kind: str, value: str, answer: str) -> bool:
        return str(answer) in printed.get((kind, value_key(kind, value)), set())

    return held


def analyst_sections(
    renderer: MarkdownRenderer, report: MalwareReport, ctx: _Context
) -> tuple[list[str], list[CitationNote]]:
    """The analyst report's sections in their fixed order, and the notes they cite.

    What the verdict's shape (``report_shape``) leaves to the bundle is not among them. A
    render :func:`verbatim_texts` or :func:`printed_procedures` reads is the whole report's:
    a text the bundle holds is read and checked as one the report prints.
    """
    shape = shape_of(report)
    if shape == WHOLE or _READING.get() is not None:
        sections, layout = _whole_report(renderer, report, ctx)
        return sections, list(layout.notes.notes)
    layout = _shaped(renderer, report, ctx, shape)
    return layout.shaped_sections(renderer), list(layout.notes.notes)


def left_to_the_bundle(
    renderer: MarkdownRenderer, report: MalwareReport, ctx: _Context
) -> list[str]:
    """What the analyst report of this verdict does not print, written as it would print it,
    each citation as the bundle writes one; nothing for a verdict that prints every part."""
    shape = shape_of(report)
    if shape == WHOLE:
        return []
    layout = _shaped(renderer, report, ctx, shape)
    layout.notes = EntryCitations(ctx)
    layout.moved = []
    layout.flow_drawn = renderer.flow_drawn
    ctx.cell_citations = layout.notes.moved
    try:
        layout.shaped_sections(renderer)
    finally:
        ctx.cell_citations = None
    return layout.moved


def _shaped(
    renderer: MarkdownRenderer, report: MalwareReport, ctx: _Context, shape: Shape
) -> _Analyst:
    """A layout of ``shape`` that knows what the whole report prints: a replaced text stays,
    and a statement adds a value, as in the whole report."""
    _, whole = _whole_report(renderer, report, type(ctx).of(report))
    layout = _Analyst(report, ctx, shape)
    ctx.whole_answer_printed = _whole_answer_printed(ctx)
    layout.elsewhere = whole.elsewhere
    layout.before = whole.described(whole.written[:-1])
    return layout


def _whole_report(
    renderer: MarkdownRenderer, report: MalwareReport, ctx: _Context
) -> tuple[list[str], _Analyst]:
    """The sections of the report that leaves no part out, and the layout that wrote them."""
    layout = _Analyst(report, ctx)
    ctx.whole_answer_printed = _whole_answer_printed(ctx)
    reading = _READING.get()
    if reading is not None:
        reading.append(layout)
    plan = layout.plan()
    sections: list[str] = []
    for key, build in plan:
        layout.notes.section = key
        layout.shown[key] = {}
        sections.append(layout.counted(key, renderer._safe_section(f"analyst_{key}", build)))
        layout.written.append(sections[-1])
    if layout.composed():
        # The sections where composed prose replaces the platform's text are
        # written again, now that the whole report is known: the replaced text
        # that names a value printed nowhere else in it stays (``_keeps``). A
        # value only a sentence the analyst report leaves out names is printed
        # in the bundle beside it, so it brings no replaced text back.
        flagged = "\n".join(sentence for sentence, _mark in ctx.flagged)
        layout.elsewhere = carrying_form("\n".join([*layout.described(sections), flagged]))
        for index, (key, build) in enumerate(plan):
            if key in _REPLACING:
                layout.notes.section = key
                layout.shown[key] = {}
                sections[index] = layout.counted(
                    key, renderer._safe_section(f"analyst_{key}", build)
                )
    return sections, layout


def printed_procedures(report: MalwareReport) -> dict[str, str]:
    """The text the analyst report's ATT&CK table prints as each published technique's
    procedure, by the technique id its row prints, as the last writing of that section prints
    it; ``""`` where the row prints ``-``, and none where the section did not return.

    Plain text as the cell holds it: the sentences the cell keeps after the agreement
    question's left-out step and the flagged-statement gate, without the note markers its
    citations become and with the mark of a claim written before a further detonation, before
    the defang and the Markdown escapes the page applies, and with
    each pack spelling of a recorded text read as the text (``prose_forms.unspelled``). No
    consumer may render it as Markdown or HTML. Where the page's defang pass leaves the
    cell with a spelling it no longer matches (a host inside a path), these words hold the
    recorded text and are the truer of the two. So too where the cell shortens the clause on
    a routine with no listed code to its first callers and a count: these words list every
    caller; and where the cell prints a group of bare entry ids as a note marker: these words
    keep the group as written. Read off a render of a copy of the report,
    as :func:`verbatim_texts` is, so nothing of the report changes (T-727)."""
    from malspark.reporting.renderers.layout import ANALYST
    from malspark.reporting.renderers.markdown import MarkdownRenderer
    from malspark.reporting.renderers.prose_forms import unspelled

    read: list[_Analyst] = []
    token = _READING.set(read)
    try:
        MarkdownRenderer(layout=ANALYST).render(report.model_copy(deep=True))
    finally:
        _READING.reset(token)
    if not read:
        return {}
    return {tid: unspelled(words, report) for tid, words in read[-1].procedure_words.items()}


# What a closing section says when every sentence the report model wrote of it
# was left out (T-555).
_LEFT_OUT_WHOLE = (
    "The {what} the report model wrote {verb} left out; the bundle prints each of its "
    "sentences with the reason."
)
# The sections in which a composed section replaces the platform's own text.
_REPLACING = frozenset({"summary", "conclusion", "attack"})


def _heading(number: int, title: str) -> str:
    return f"## {number}. {_one_line(title)}"


def _subheading(number: str, title: str) -> str:
    return f"### {number} {_one_line(title)}"


def _behind(
    key: str,
    keep: Callable[[str], str],
    *,
    absent: tuple[str, ...] = (),
    titled: Callable[[str], str] = str,
) -> str:
    """The line a section ends with: the bundle's sections behind it, linked.

    Each title is one the bundle always prints (a numbered section or
    subsection prints a line when it has nothing); ``absent`` names one it
    does not print for this report, and ``titled`` gives a title as this
    report's verdict words it. Each link is set aside from the closing
    pass by ``keep``, as a note marker is.
    """
    links = ", ".join(
        keep(f"[{title}]({BUNDLE_HTML}#{bundle_anchor(title)})")
        for title in map(titled, _BEHIND.get(key, ()))
        if title not in absent
    )
    return f"_In the evidence bundle: {links}._" if links else ""


def _first_sentence(text: str) -> str:
    """A claim's first sentence, without the number a model wrote in front of it."""
    body = _CLAIM_NUMBER.sub("", _one_line(text).strip())
    return _SENTENCE_END.split(body, maxsplit=1)[0].strip()


def _confidence_words(value: float | None) -> str:
    return confidence_word(value) if value is not None else ""


# How long a step's label in the execution-flow diagram may be, and from how
# many steps the diagram is drawn: one step is no flow.
_LABEL_CHARS = 72
_DIAGRAM_STEPS = 2


def flow_steps(report: MalwareReport) -> list[tuple[str, str, str]]:
    """Each execution-flow step as the diagram draws it: its label, its mark, its sentence.

    The label is the step's first sentence, its citations out, shortened at
    the last word that fits :data:`_LABEL_CHARS` with a mark (never inside a
    word); the sentence is the whole first sentence, which the HTML figure
    carries as each box's title and the numbered steps under the diagram
    print whole. ``observed`` or ``assessed`` as the step is marked. Read by
    the Markdown's diagram and by the HTML's figure
    (``figures.build_execution_flow``), so both draw the same boxes.
    """
    ta = report.technical_analysis
    steps = sorted(ta.execution_flow, key=lambda s: s.order) if ta is not None else []
    out: list[tuple[str, str, str]] = []
    for index, step in enumerate(steps, start=1):
        sentence = _first_sentence(_CITATION_RUN.sub("", str(step.action or "")))
        mark = "observed" if step.voice == "observed" else "assessed"
        out.append((f"{index}. {_word_cut(sentence, _LABEL_CHARS)}", mark, f"{index}. {sentence}"))
    return out if len(out) >= _DIAGRAM_STEPS else []


def flow_step_labels(report: MalwareReport) -> list[tuple[str, str]]:
    """Each execution-flow step's label and mark (:func:`flow_steps`)."""
    return [(label, mark) for label, mark, _sentence in flow_steps(report)]


def _word_cut(text: str, limit: int) -> str:
    """``text`` whole when it fits ``limit``, else cut after its last whole word that fits,
    with a mark; a first word longer than the limit is cut where the limit falls."""
    if len(text) <= limit:
        return text
    head = text[: limit - 1]
    after, beyond = text[limit - 1], text[limit : limit + 1]
    # A mark ends the word only where a space or the text's end follows it: the
    # dot in "a.example" is inside a token.
    ends = after in _WORD_ENDS and (not beyond or beyond.isspace())
    if not (after.isspace() or (_word_char(head[-1]) and ends)):
        # The cut falls inside a word or a token: back to the space before it.
        # A cut before a space, or before a mark that ends a whole word, keeps
        # the word.
        space = head.rfind(" ")
        if space > 0:
            head = head[:space]
    return head.rstrip(" ,;:([{") + "\u2026"


# The marks that end a whole word in a sentence.
_WORD_ENDS = frozenset(",;:.!?)")


def _word_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _mermaid_label(text: str) -> str:
    """A label inside a Mermaid node's quotes: its quotes and entity marks written as entities."""
    return text.replace("#", "#35;").replace('"', "#quot;")


# The words a C2 message layout's field is annotated with, by the conversion
# its recorded format string gives the field's value. The flags, the width and
# the length share characters (``0``, the digits), so each run is taken whole and
# never handed back: no conversion ends inside one, and a long run is read once
# rather than once per way of splitting it (T-590).
_FORMAT_WORDS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"%[-+ 0#]*+\d*+[hlLqjztI0-9]*+[xX]"), "a hexadecimal number"),
    (re.compile(r"%[-+ 0#]*+\d*+[hlLqjztI0-9]*+[diu]"), "a decimal number"),
    (re.compile(r"%[-+ 0#]*+\d*+l?[sS]"), "a text"),
    (re.compile(r"%[-+ 0#]*+\d*+c"), "a character"),
    (re.compile(r"%[-+ 0#]*+\d*+(?:\.\d+)?[fg]"), "a decimal fraction"),
)
# A recorded message format: ``name=value`` fields joined by ``&``, at least two.
_QUERY_FORMAT = re.compile(r"^[\w.\[\]-]+=[^&\s]*(?:&[\w.\[\]-]+=[^&\s]*)+$")


def message_fields(fmt: str) -> list[tuple[str, str, str]]:
    """The fields of a recorded ``name=value&...`` message format: name, value, annotation.

    The annotation is the conversion's own meaning (``%d`` a decimal number,
    ``%s`` a text); a value with no conversion is the value as recorded. A
    format of any other shape has no fields here.
    """
    text = _CITATION_RUN.sub("", str(fmt or "")).strip()
    if not _QUERY_FORMAT.match(text):
        return []
    out: list[tuple[str, str, str]] = []
    for part in text.split("&"):
        name, _, value = part.partition("=")
        out.append((name, value, _value_words(value)))
    return out


# One conversion of a format string, any of :data:`_FORMAT_WORDS`.
_CONVERSION = re.compile(_PIPE.join(f"(?:{pattern.pattern})" for pattern, _ in _FORMAT_WORDS))


def _value_words(value: str) -> str:
    """What a field's recorded value holds: each conversion in words, each literal quoted."""
    if not value:
        return "empty"
    if not _CONVERSION.search(value):
        return "the value as recorded" if "%" not in value else "as recorded"
    said: list[str] = []
    at = 0
    for match in _CONVERSION.finditer(value):
        if match.start() > at:
            said.append(f'"{value[at : match.start()]}"')
        said.append(next(w for pattern, w in _FORMAT_WORDS if pattern.fullmatch(match.group(0))))
        at = match.end()
    if at < len(value):
        said.append(f'"{value[at:]}"')
    return ", then ".join(said)


# What a row's label names in brackets: "Service name (ExampleSvc)".
_NAMED_IN_BRACKETS = re.compile(r"[(\[]([^()\[\]]+)[)\]]")
# The shortest text whose place inside a longer one says anything: of a string the row's own
# label names, and of another row's value, which says nothing of this one.
_NAMED_FLOOR, _OTHER_FLOOR = 4, 8


def _runs_over_a_string(label: str, value: str, others: Iterable[str]) -> bool:
    """Whether a table row's value runs on, by letters or digits, over a string of its own report.

    The string is one the row's ``label`` names in brackets, or the whole value of
    another row (``others``), written in the same case: the value may then be
    several strings stored without a gap. A sign and no proof, so such a row is left
    to the bundle and called nothing. Over a name in the label only a letter counts:
    a digit writes a size or a version of what is named (``AES256``). Another row's
    value counts from eight characters on, since a shorter one is a word that longer
    names hold (``admin``), and only where the text
    runs into its first letter or digit: a value that begins with another's is as
    often a longer name of the same kind (a key ``Run`` and a key ``RunOnce``), and
    one that opens with a separator stands behind a name by its own form (``.exe``).
    """
    text = str(value or "").strip()
    lowered = text.lower()

    def _inside(string: str, floor: int) -> bool:
        return len(string) >= floor and inside_a_longer_token(string, lowered)

    for named in {found.strip() for found in _NAMED_IN_BRACKETS.findall(str(label or ""))}:
        if _inside(named, _NAMED_FLOOR) and any(
            before.isalpha() or after.isalpha() for before, after in _beside_each(named, text)
        ):
            return True
    return any(
        other[:1].isalnum()
        and _inside(other, _OTHER_FLOOR)
        and any(before.isalnum() for before, _after in _beside_each(other, text))
        for other in {str(other or "").strip() for other in others}
    )


def _beside_each(string: str, text: str) -> Iterator[tuple[str, str]]:
    """The characters before and after each place ``text`` holds ``string``, ``""`` at an end."""
    at = text.find(string)
    while at != -1:
        end = at + len(string)
        yield text[at - 1 : at] if at else "", text[end : end + 1]
        at = text.find(string, at + 1)


def _left_out_lines(carried: int, matched: int, several: int, what: str) -> list[str]:
    """:func:`_left_out_rows`, and the rows left out by :func:`_runs_over_a_string`, one line
    each; none where no row is."""
    lines = [_left_out_rows(carried, matched, what)] if carried or matched else []
    if several:
        one = several == 1
        lines.append(
            f"{several} further {what}{'' if one else 's'} {'is' if one else 'are'} not printed "
            f"here: {'its value' if one else 'the value of each'} runs on past the string its "
            f"label or another row names, into the text beside it in the file; the bundle lists "
            f"{'it' if one else 'each'}."
        )
    # A line of its own each, as Markdown reads one.
    return [lines[0], "", lines[1]] if len(lines) == 2 else lines


def _left_out_rows(carried: int, matched: int, what: str) -> str:
    """The line under a table some of whose rows only the bundle prints (T-555, T-844).

    ``carried`` counts the rows left out that carry a finding, which the bundle prints with
    its mark; ``matched`` the rows left out only because their text is the text of a sentence
    a check left a finding on, which carry none themselves and which the bundle prints with
    no mark. A finding is said only of a row that carries one."""
    count = carried + matched
    one = count == 1
    head = f"{count} further {what}{'' if one else 's'} {'is' if one else 'are'} not printed here"
    if not matched:
        return (
            f"{head}: a check left a finding on {'it' if one else 'each'}; the bundle lists "
            f"{'it' if one else 'each'} with the reason."
        )
    if not carried:
        if one:
            return (
                f"{head}: its text is that of a statement a check left a finding on, and the "
                "row itself carries none; the bundle lists it."
            )
        return (
            f"{head}: the text of each is that of a statement a check left a finding on, and "
            "none of these rows carries one itself; the bundle lists each."
        )
    found = (
        f"A check left a finding on {carried} of them, and the bundle lists "
        f"{'it' if carried == 1 else 'each'} with the reason."
    )
    if matched == 1:
        rest = (
            "The other one's text is that of a statement a check left a finding on, and that "
            "row carries none itself; the bundle lists it."
        )
    else:
        rest = (
            f"The text of each of the other {matched} is that of a statement a check left a "
            "finding on, and none of those rows carries one itself; the bundle lists each."
        )
    return f"{head}. {found} {rest}"


# Citation brackets right after a flagged text, read past to its end.
_CITED_AFTER = re.compile(r"(?:[ \t]*\[[^\]\n]*\])*")
# What may stand on a line before the sentence that opens it: a list item's or a quoted
# block's marker, or nothing. A marker is one sign or a number with its mark, never both: the
# number is read only where no sign stands right before it.
_LINE_OPEN = re.compile(r"[ \t]*[-*+>]?(?:(?<![-*+>])\d+[.)])?[ \t]*")
# Whether the mark at ``text[at]`` ends a sentence: the one rule the agreement round's cut
# reads too (``sentence_ends``, T-719), so a text it answers as one sentence is one here.
_ends_sentence = ends_sentence


def _mark_before(text: str, end: int) -> int:
    """The end mark the closing marks before ``end`` follow, where they reach ``end`` as the
    rule reads them (``sentence_ends.close_end``), else -1."""
    mark = end - 1
    while mark >= 0 and text[mark] in SENTENCE_CLOSE:
        mark -= 1
    if mark >= 0 and text[mark] in ".!?" and close_end(text, mark) >= end:
        return mark
    return -1


def _stands_whole(text: str, start: int, end: int) -> bool:
    """Whether ``text[start:end]`` stands whole in ``text``: a sentence of it, or all of it
    (a table cell's text). It starts the text, a line or a list item, or follows a sentence's
    end (:func:`_ends_sentence`), any emphasis opening it read past; and it ends the text or a
    line, ends a sentence itself, or is followed by one's end mark, citation brackets read
    past. A text of white space alone stands nowhere whole (T-706)."""
    said = text[start:end]
    if not said.strip():
        return False
    head = text[:start].rstrip(" \t*_")
    if not _LINE_OPEN.fullmatch(head[head.rfind("\n") + 1 :]):
        mark = _mark_before(text, len(head))
        if mark < 0 or not _ends_sentence(text, mark):
            return False
    mark = _mark_before(text, start + len(said.rstrip()))
    if mark >= start:
        return _ends_sentence(text, mark)
    cited = _CITED_AFTER.match(text, end)
    after = cited.end() if cited else end
    rest = text[after:].lstrip(" \t")
    return not rest or rest[0] == "\n" or _ends_sentence(text, len(text) - len(rest))


# The findings a flagged sentence stands with in this report, each put right or said beside it.
_STANDING_CODES = frozenset(
    {UNPUBLISHED_VALUE_CODE, NUMERIC_CONFIDENCE_CODE, CITATION_WRONG_ENTRY_CODE}
)
# What is said beside a sentence whose cited entries do not hold a value it names, where no one
# entry is known to.
_NOT_IN_ITS_ENTRIES = "(an entry it cites was not found to hold a value it names)"


def _with_right_entry(sentence: str, right: Sequence[str]) -> str:
    """``sentence`` citing ``right`` beside the entries it names, or, where none is known,
    with the remark that those were not found to hold a value of it; as written where it names
    ``right`` itself."""
    if right and all(entry in sentence for entry in right):
        return sentence
    head = sentence.rstrip()
    end = head[-1:] if head[-1:] in {".", "!", "?"} else ""
    said = f"[{', '.join(right)}]" if right else _NOT_IN_ITS_ENTRIES
    return f"{head.removesuffix(end)} {said}{end}"


def _left_out_sentences(count: int) -> str:
    """The line a section ends with where sentences of it only the bundle prints (T-555)."""
    one = count == 1
    return (
        f"_{count} sentence{'' if one else 's'} of this section {'was' if one else 'were'} "
        "left out; the bundle prints each with the reason._"
    )


def _stands_as_written(count: int) -> str:
    """The line a section ends with where it prints sentences the agreement round kept as
    written on a quote its check did not confirm (``LEGACY_KEPT_ON_ITS_QUOTE_CODE``)."""
    if count == 1:
        return (
            "_1 sentence of this section that denies something stands as the report model wrote "
            "it: the quote given for it names too little of what it denies; the bundle lists it "
            "with its quote._"
        )
    return (
        f"_{count} sentences of this section that deny something stand as the report model wrote "
        "them: the quote given for each names too little of what it denies; the bundle lists "
        "each with its quote._"
    )


# A link the section writes for a citation, and an entry id in a text.
_CITATION_LINK = re.compile(r"\[(?:\[\d+\]" + _PIPE + r"ev_\d+)\]\([^()\s]*\)")
_CITED_ENTRY = re.compile(r"\bev_\d+\b")
# How many words at either end of a sentence tell it from the others of its section.
_ENDS_TOLD_BY = 8


def _bare_words(text: str) -> str:
    """The words and numbers of ``text``, its citations and the links written for them aside, one
    space around each: a value the section defangs or a citation it links changes none beside it."""
    plain = _CITED_ENTRY.sub(" ", _CITATION_LINK.sub(" ", text))
    return f" {' '.join(re.findall(r'[^\W_]+', plain.lower()))} "


def _printed_of(section: str, stood: Sequence[str]) -> list[str]:
    """The sentences of ``stood`` that ``section`` prints, known by the words they open or end
    with: another rule may leave one out, or write a value inside one otherwise."""
    if not stood:
        return []
    printed = _bare_words(section)
    out = []
    for sentence in stood:
        words = _bare_words(sentence).split()
        ends = (words[:_ENDS_TOLD_BY], words[-_ENDS_TOLD_BY:])
        if words and any(f" {' '.join(end)} " in printed for end in ends):
            out.append(sentence)
    return out


def _stands_unaccepted(count: int) -> str:
    """The line a section ends with where it prints sentences a source was shown as speaking
    against, which stand though a check refused the agreement round's answer for them
    (``HELD_KEPT_CODE`` with ``against``). "May": the source can agree with a true sentence."""
    if count == 1:
        return (
            "_1 sentence of this section stands as written although a check found something in "
            "the record or the report that may speak against it, and the report model's answer "
            "did not settle it; the bundle prints it with the reason._"
        )
    return (
        f"_{count} sentences of this section stand as written although a check found something "
        "in the record or the report that may speak against them, and the report model's answers "
        "did not settle it; the bundle prints each with the reason._"
    )


# The number a written confidence holds, a percentage read as its fraction.
_CONFIDENCE_NUMBER = re.compile(
    r"(\d{1,3}(?:\.\d+)?)\s?%" + _PIPE + r"(\d?\.\d{1,3}" + _PIPE + r"1\.0{1,3})"
)


# A bracket that speaks of publication: what the model wrote of a value's publish
# state, which the platform's own state replaces. Any other bracket ("(UDP 53)")
# is the model's description of the value, and stays.
_ABOUT_PUBLICATION = re.compile(
    r"publish" + _PIPE + r"indicator" + _PIPE + r"\bIOCs?\b" + _PIPE + r"export" + _PIPE + r"STIX",
    re.IGNORECASE,
)


def _whole_value(value: str) -> re.Pattern[str]:
    """``value`` as a whole token, in any case: never part of a longer address, host, path
    or URL ("8.8.8.8" in "18.8.8.81", "evil.example.com" in "notevil.example.com" or in
    "https://evil.example.com/gate.php")."""
    return re.compile(
        r"(?<![\w.\-/:@])" + re.escape(value) + r"(?![\w\-]" + _PIPE + r"\.\w" + _PIPE + r"/)",
        re.IGNORECASE,
    )


def _url_host(value: str) -> re.Pattern[str]:
    """``value`` as the host of a URL or a path, in any case: after ``://`` or at the start
    of its token, and before ``/``, ``:`` or the end of its token
    ("https://evil.example.com/gate.php", "evil.example.com/gate"); never part of a longer
    host."""
    return re.compile(
        r"(?:(?<=://)"
        + _PIPE
        + r"(?<![^\s`'\"(\[<\u2018\u201c]))"
        + re.escape(value)
        + r"(?![\w\-]"
        + _PIPE
        + r"\.\w)",
        re.IGNORECASE,
    )


def _markdown_links(text: str) -> list[tuple[int, int]]:
    """The Markdown links of ``text``, its text and its target: a value in either is
    written in the link, and the state goes after it. A link is ``[``, its text up to
    the first ``]`` with no line break in it, then ``(`` and its target up to the first
    ``)`` with no space in it; read from left to right, a link taking what it spans."""
    text_ends, target_ends = _NextOf(text, r"[\]\n]"), _NextOf(text, r"[)\s]")
    spans: list[tuple[int, int]] = []
    at = 0
    while (start := text.find("[", at)) != -1:
        at = start + 1
        close = text_ends(start + 1)
        if text.startswith("](", close):
            stop = target_ends(close + 2)
            if text.startswith(")", stop):
                spans.append((start, stop + 1))
                at = stop + 1
    return spans


# What may follow a closing single quote: a space, a clause's or a sentence's
# punctuation, a bracket, or the end.
_AFTER_CLOSING_QUOTE = frozenset(".,;:!?)]")


def _single_quoted_close(sentence: str, start: int) -> int:
    """Where the single quotation ``start`` stands in closes, or ``-1``: an opening ``'``
    after a space or at the start, a closing one before a space, punctuation or the end
    and not after a space. An apostrophe ("the sample's", "it's") is neither."""
    opened = -1
    for at, char in enumerate(sentence):
        if char != "'":
            continue
        opening = at == 0 or sentence[at - 1].isspace()
        closing = (
            at > 0
            and not sentence[at - 1].isspace()
            and (
                at + 1 == len(sentence)
                or sentence[at + 1].isspace()
                or sentence[at + 1] in _AFTER_CLOSING_QUOTE
            )
        )
        if at < start:
            if opened != -1 and closing:
                opened = -1
            elif opening:
                opened = at
        elif opened != -1 and closing:
            return at
    return -1


def _past_open_span(sentence: str, start: int, end: int) -> int:
    """``end``, or just past the close of what ``start`` stands inside: a code span or a
    double quotation, straight or curly, open before it and closed after it (an odd
    count of its marks on each side, so a stray mark moves nothing); a single
    quotation that is no apostrophe (:func:`_single_quoted_close`); a Markdown link,
    text or target. The state is never written inside one."""
    before, after = sentence[:start], sentence[start:]
    for mark in ("`", '"'):
        if before.count(mark) % 2 == 1 and after.count(mark) % 2 == 1:
            return max(end, sentence.find(mark, start) + 1)
    if before.rfind("\u201c") > before.rfind("\u201d"):
        close = sentence.find("\u201d", start)
        if close != -1:
            return max(end, close + 1)
    close = _single_quoted_close(sentence, start)
    if close != -1:
        return max(end, close + 1)
    for link_start, link_end in _markdown_links(sentence):
        if link_start < start < link_end:
            return max(end, link_end)
    return end


# What a token ends with that the state is written before: a sentence's or a
# clause's punctuation, and a closing bracket.
_TOKEN_TAIL = ".,;:)"


def _token_end(sentence: str, end: int) -> int:
    """Where the token a value ends at ``end`` ends: up to the next space, then back over
    trailing punctuation, so the state lands past a closing backtick or quote and never
    inside a code span, a quotation or a URL."""
    stop = end
    while stop < len(sentence) and not sentence[stop].isspace():
        stop += 1
    while stop > end and sentence[stop - 1] in _TOKEN_TAIL:
        stop -= 1
    return stop


def _user_parts(sentence: str) -> list[tuple[int, int]]:
    """Where ``sentence`` writes a user, and a password, before the ``@`` of a host: all of a
    URL behind its scheme, which a password may hold any sign of, or the word else."""
    spans: list[tuple[int, int]] = []
    for token in re.finditer(r"\S+", sentence):
        scheme = token[0].find("://")
        words = (
            [(token.start() + scheme + 3, token.end())]
            if scheme != -1
            else [
                (token.start() + word.start(), token.start() + word.end())
                for word in re.finditer(r"[^,;()<>\"'`]+", token[0])
            ]
        )
        for start, end in words:
            at = sentence.rfind("@", start, end)
            if at != -1:
                spans.append((start, at))
    return spans


def _named_at_the_end(
    sentence: str, values: Sequence[str], stated: Sequence[tuple[int, int]]
) -> list[str]:
    """Those of ``values`` the state at the end of ``sentence`` names: not one that stands
    only in tokens ``stated`` already, or in the user part of an address, which is not
    printed a second time."""
    if not values:
        return []
    passed = [*stated, *_user_parts(sentence)]
    out: list[str] = []
    for value in values:
        places = [m.span() for m in re.finditer(re.escape(value), sentence, re.IGNORECASE)]
        if not places or any(
            not any(a <= start and end <= b for a, b in passed) for start, end in places
        ):
            out.append(value)
    return out


def _with_unpublished_state(
    sentence: str, values: Iterable[str], said: frozenset[str] = frozenset()
) -> str:
    """``sentence`` with the platform's state written after the first place each value
    stands as a whole token (:func:`_whole_value`) that no earlier value's place
    overlaps, or else as a URL's or a path's host (:func:`_url_host`), at the end of
    its token and past a code span or a quotation it stands in: a bracket right after
    it that speaks of publication is replaced, any other is kept with the state after
    it. A value of ``said``, whose state its paragraph has given already, gets none
    again; a bracket of the model's on publication is replaced all the same.
    Deterministic: the words are fixed, whatever the model wrote. The sentence is read
    as the check read it, its defanging undone (``refanged_with_places``), and printed as
    written. A value with no such place is named with its state at the sentence's end
    (:func:`_named_at_the_end`): a state alone there reads as the last value's."""
    edits: list[tuple[int, int, str]] = []
    claimed: list[tuple[int, int]] = []
    written, (sentence, places) = sentence, refanged_with_places(sentence)
    unplaced: list[str] = []
    # The tokens given the state, each from its first character.
    stated: list[tuple[int, int]] = []
    for value in dict.fromkeys(v for v in values if v):
        found = None
        # A value standing alone first; else as a URL's or a path's host, the
        # state after the whole URL.
        for pattern in (_whole_value(value), _url_host(value)):
            for match in pattern.finditer(sentence):
                stop = _past_open_span(sentence, match.start(), _token_end(sentence, match.end()))
                if not any(a < stop and match.start() < b for a, b in claimed):
                    found = (match.start(), stop)
                    break
            if found is not None:
                break
        if found is None:
            if value not in said:
                unplaced.append(value)
            continue
        begin, end = found
        token = begin - len(re.split(r"\s", sentence[:begin])[-1]), _token_end(sentence, begin)
        bracket = re.match(r"\s*\(", sentence[end:])
        if bracket is not None:
            depth, close = 1, end + bracket.end()
            while close < len(sentence) and depth:
                depth += {"(": 1, ")": -1}.get(sentence[close], 0)
                close += 1
            claimed.append((begin, close))
            if _ABOUT_PUBLICATION.search(sentence[end + bracket.end() : close]):
                edits.append((end, close, f" ({UNPUBLISHED_STATE})"))
                stated.append(token)
                continue
            end = close
        else:
            claimed.append((begin, end))
        if value not in said:
            edits.append((end, end, f" ({UNPUBLISHED_STATE})"))
            stated.append(token)
    if named := _named_at_the_end(sentence, unplaced, stated):
        # Before the sentence's own end mark, and behind a state that stands there already.
        end = max([len(sentence.rstrip().rstrip(".!?")), *(stop for _begin, stop, _put in edits)])
        # A name or an address: ``defang`` writes either by the one kind.
        states = "; ".join(f"{defang(value, 'ip')}: {UNPUBLISHED_STATE}" for value in named)
        written = f"{written[: places[end]]} ({states}){written[places[end] :]}"
    for begin, stop, put in sorted(edits, reverse=True):
        written = written[: places[begin]] + put + written[places[stop] :]
    return written


def _worded_confidence(sentence: str) -> str:
    """``sentence`` with each confidence written as a number written as its word
    (``composer_pro._NUMERIC_CONFIDENCE``, ``confidence_word``)."""

    def _word(match: re.Match[str]) -> str:
        said = match.group(0)
        found = _CONFIDENCE_NUMBER.search(said)
        if found is None:
            return said
        value = float(found.group(1)) / 100 if found.group(1) else float(found.group(2))
        return confidence_word(min(max(value, 0.0), 1.0))

    out: list[str] = []
    at = 0
    for match in _NUMERIC_CONFIDENCE.finditer(sentence):
        end = match.end()
        # An opening bracket the match took is closed by the one after it.
        if "(" in match.group(0) and sentence[end : end + 1] == ")":
            end += 1
        start = match.start()
        out.extend([sentence[at:start], _word(match)])
        at = end
    out.append(sentence[at:])
    return "".join(out)


class _Analyst:
    """The sections of one analyst report, over one render's context."""

    def __init__(self, report: MalwareReport, ctx: _Context, shape: Shape = WHOLE) -> None:
        self.report = report
        self.ctx = ctx
        self.shape = shape
        # What the shape leaves to the bundle, collected where the bundle asks for it
        # (:func:`left_to_the_bundle`); ``None`` where only the report is written.
        self.moved: list[str] | None = None
        # Whether the document the bundle becomes draws the execution flow as a figure.
        self.flow_drawn = False
        # The number of the last section written, where the shape leaves whole ones out.
        self.numbered = 0
        self._signals: list[tuple[Explained, str]] | None = None
        # What the whole report prints before its appendix, where this one prints less.
        self.before: list[str] | None = None
        # The rows it takes out of a table it prints, by part, for the bundle.
        self.rows_left: dict[str, list[str]] = {}
        # The reasons among them this page shortens to fit.
        self.notes_shortened = 0
        self.notes = CitationNotes(ctx)
        # A model-written cell cites as this report's prose does: each bracketed
        # group of evidence ids a note marker (``CitationNotes.moved``).
        ctx.cell_citations = self.notes.moved
        self.ta = report.technical_analysis
        # The composer's procedure of each published technique, by id (``attack``).
        self._procedures: dict[str, Any] = {}
        self._procedures_left: set[str] = set()
        # Every section as first written, once known and in ``carrying_form``:
        # what a replaced text's values are looked for in (``_keeps``). ``None``
        # on the first writing.
        self.elsewhere: str | None = None
        # What counts as a value of the sample's own here (``composer_pro.ValueReader``).
        self.values = ValueReader.of(report)
        # What the sections before the one being written printed.
        self.written: list[str] = []
        # The lines of section 11's measured list, once written (``_measured_limitations``).
        self.measured_list: list[str] = []
        # The lines on the further detonations, once written (``_further_detonations``).
        self.command_lines: list[str] = []
        # How many sentences the section being written left out (``counted``).
        self.left = 0
        # The sentences it prints that the agreement round kept as written on their quote
        # (``_Context.kept_here``): counted at its end, none marked where it stands.
        self.ctx.kept_here = {}
        # The passages of the agreement question the section being written prints, by id or
        # by the id before a ``.N`` or ``.field`` (:meth:`_prints`): the sentences the question
        # left out of them are counted there (T-706).
        self.printing: set[str] = set()
        # The texts printed in their writer's own words, by section, then by id, as each
        # section last wrote them (:meth:`_as_said`).
        self.shown: dict[str, dict[str, VerbatimText]] = {}
        # The words each published technique's procedure cell prints, by its id, as the
        # ATT&CK table last wrote them; set only when that writing returned
        # (:func:`printed_procedures`).
        self.procedure_words: dict[str, str] = {}
        self._words_writing: dict[str, str] = {}
        # Whether a row of that table marks its claim as older than a further detonation.
        self._claim_dated = False

    # -- the parts a verdict leaves to the bundle ---------------------------

    def plan(self) -> list[tuple[str, Callable[[], str]]]:
        """Every section of the report, by its key, in its order."""
        return [
            ("title", self.title),
            ("summary", self.summary),
            ("scope", self.scope),
            ("metadata", self.metadata),
            ("flow", self.flow),
            ("functionality", self.functionality),
            ("c2", self.c2),
            ("conclusion", self.conclusion),
            ("detection", self.detection),
            ("recommendations", self.recommendations),
            ("attack", self.attack),
            ("limitations", self.limitations),
            ("appendix", self.appendix),
        ]

    def shaped_sections(self, renderer: MarkdownRenderer) -> list[str]:
        """The sections this shape prints; each it leaves out whole goes to :attr:`moved`."""
        whole_ones = {
            "functionality": shapes.FUNCTIONALITY,
            "c2": shapes.C2,
            "detection": shapes.DETECTION,
        }
        out: list[str] = []

        def write(key: str, build: Callable[[], str]) -> str:
            self.notes.section = key
            self.shown[key] = {}
            section = renderer._safe_section(f"analyst_{key}", build)
            return self.counted(key, section) if section else ""

        for key, build in self.plan():
            part = whole_ones.get(key, "")
            if part and self.leaves(part):
                self._move(lambda key=key, build=build: [write(key, build)])  # type: ignore[misc]
                continue
            if key == "attack" and self.leaves(shapes.TECHNIQUE_ROWS):
                self._move(lambda build=build: [write("attack", build)])  # type: ignore[misc]
                build = self._attack_in_one_line
            if key == "limitations" and shapes.SIGNALS in self.shape.added:
                build = self._limitations_and_open_signals
            out.append(write(key, build))
            if key == "flow" and shapes.SIGNALS in self.shape.added:
                out.append(write("signals", self.signals))
        self._rows_for_the_bundle()
        return [section for section in out if section]

    def leaves(self, part: str) -> bool:
        """Whether this report leaves ``part`` to the evidence bundle."""
        return part in self.shape.left

    def _move(self, build: Callable[[], list[str]]) -> None:
        """Collect what ``build`` writes for the bundle, where the bundle asks for it. The
        section being written keeps its own counts."""
        if self.moved is None:
            return
        section, left, printing = self.notes.section, self.left, self.printing
        self.left, self.printing = 0, set()
        self.moved.append("\n".join(build()))
        self.notes.section, self.left, self.printing = section, left, printing

    def _leave_row(self, part: str, *cells: Any) -> None:
        """Take one row, or what a cell of it says, out of this report for the bundle."""
        self.rows_left.setdefault(part, []).append(_row(*cells))

    def _rows_for_the_bundle(self) -> None:
        """Hand the bundle the rows taken out of the tables this report prints."""
        heads = {
            shapes.FURTHER_FILE_ROWS: (
                "Payloads and dropped files",
                ("Name/offset", "Size", "SHA-256", "How found"),
            ),
            shapes.REPEATED_OPTIONS: ("Command-line flags", ("Flag", "Meaning")),
            shapes.EXPORT_REASONS: ("Values not exported", ("Value", "Why")),
            shapes.TECHNIQUE_NOTES: ("MITRE ATT&CK mapping", ("ID", "How it was decided")),
        }
        for part, (title, columns) in heads.items():
            if rows := list(dict.fromkeys(self.rows_left.get(part, ()))):
                table = [_row(*columns), _divider(len(columns)), *rows]
                if part == shapes.TECHNIQUE_NOTES:
                    noted = judge_cut_note(self.notes_shortened, self.report)
                    table.extend(["", noted] if noted else [])
                self._move(lambda title=title, table=table: [f"### {title}", "", *table])  # type: ignore[misc]

    def _no(self, number: int) -> int:
        """The number of the section being written: ``number``, or the next one where the
        shape leaves whole sections out."""
        if shapes.FUNCTIONALITY not in self.shape.left:
            return number
        self.numbered += 1
        return self.numbered

    def _in_the_bundle(self, title: str) -> str:
        return self.ctx.keep(f"[{title}]({BUNDLE_HTML}#{bundle_anchor(title)})")

    def _state(self, value: Any) -> str:
        """The publish state beside a value; the state alone where the reasons are the
        bundle's (:data:`report_shape.EXPORT_REASONS`)."""
        said = self.ctx.publish_state(value)
        if not said or not self.leaves(shapes.EXPORT_REASONS) or STATE_UNKNOWN in said:
            return said
        self._leave_row(
            shapes.EXPORT_REASONS, _code_span(self.ctx.plain(_one_line(value))), said.strip()
        )
        unstated = self.ctx._unstated(value)
        names = ", ".join(_inline_safe(v, plain=self.ctx.plain) for _kind, v, _state in unstated)
        return f" ({UNPUBLISHED_STATE}{f': {names}' if len(unstated) > 1 else ''})"

    # -- shared writing ---------------------------------------------------

    def _unflagged(self, text: str, *, count: bool = True) -> str:
        """``text`` as the analyst report prints each sentence a check left standing (T-555).

        The single-file report, which the bundle prints whole, prints each
        such sentence with its mark (``_Context.marked``); the analyst report
        prints no mark. A sentence flagged only for a value the run does not
        publish stands with the platform's fixed state after each such value,
        in place of any bracket of the model's on publication, and at the
        sentence's end where such a value stands nowhere as a whole token; the
        state is written once a value and paragraph, at the first of its
        sentences. One flagged
        for a confidence written as
        a number stands with the confidence in words, and one that cites an entry
        not holding a value it names with the one entry that does, or the remark that
        its own do not (:func:`_with_right_entry`), a table row's value aside; any other is
        left out,
        with the spaces ``left_out_span`` takes, and counted where ``count``.
        A sentence is found as written and with its citations taken out, as
        a procedure's first sentence is printed, wherever it stands
        (``_Context.places``), and left out only where it stands whole
        (:func:`_stands_whole`): a flagged text inside a longer sentence, a
        table row's value it names, leaves that sentence as written (T-706).
        One pass over the flagged sentences, the longest first.
        """
        edits: list[tuple[int, int, str | None]] = []
        stated: dict[int, tuple[str, list[str]]] = {}
        for sentence, _mark in self.ctx.flagged:
            if not sentence:
                continue
            codes = self.ctx.flag_codes.get(sentence, [])
            for form in dict.fromkeys((sentence, _CITATION_RUN.sub("", sentence).strip())):
                for start, end in self.ctx.places(form, text, sentence) if form else []:
                    if any(a < end and start < b for a, b, _ in edits):
                        continue
                    whole = _stands_whole(text, start, end)
                    said = codes if whole else [c for c in codes if c != CITATION_WRONG_ENTRY_CODE]
                    rewrite = self._flag_rewrite(form, said)
                    if rewrite is None and not whole:
                        continue
                    edits.append((start, end, rewrite))
                    if rewrite is not None and UNPUBLISHED_VALUE_CODE in codes:
                        stated[start] = (form, codes)
        edits = self._stated_once(text, edits, stated)
        for start, end, rewrite in sorted(edits, reverse=True):
            if rewrite is None:
                start, end = left_out_span(text, start, end)
                rewrite = ""
                if count:
                    self.left += 1
            text = text[:start] + rewrite + text[end:]
        return text

    def _stated_once(
        self,
        text: str,
        edits: list[tuple[int, int, str | None]],
        stated: dict[int, tuple[str, list[str]]],
    ) -> list[tuple[int, int, str | None]]:
        """``edits`` with each unpublished value's state written once a paragraph of
        ``text``: ``stated`` gives the sentence and codes of each edit that writes one, by
        where it starts."""
        if len(stated) < 2:
            return edits
        breaks = [found.start() for found in _PARAGRAPH_BREAK_RE.finditer(text)]
        out: list[tuple[int, int, str | None]] = []
        paragraph, said = -1, frozenset[str]()
        for start, end, rewrite in sorted(edits, key=lambda edit: edit[0]):
            if start in stated:
                if (here := bisect_left(breaks, end)) != paragraph:
                    paragraph, said = here, frozenset()
                form, codes = stated[start]
                rewrite = self._flag_rewrite(form, codes, said)
                said |= {value for _kind, value, _state in self.ctx._read_again(form) or []}
            out.append((start, end, rewrite))
        return out

    def _right_entries(self, sentence: str) -> list[str]:
        """The entry that holds each value ``sentence`` cites to entries that do not
        (``FlaggedStatement.right_entry``); ``[]`` where code found no one entry for one."""
        found = [
            row.right_entry
            for row in self.report.flagged_statements
            if row.code == CITATION_WRONG_ENTRY_CODE
            and sentence in (row.sentence, _CITATION_RUN.sub("", row.sentence).strip())
        ]
        return list(dict.fromkeys(found)) if all(found) else []

    def _flag_rewrite(
        self, sentence: str, codes: list[str], said: frozenset[str] = frozenset()
    ) -> str | None:
        """What the analyst report prints for one flagged sentence, or ``None`` to leave
        it out (:meth:`_unflagged`): a value the run does not publish given the
        platform's own state, but one ``said`` in its paragraph already, and a confidence
        written as a number worded, and a value its cited entries do not hold given the entry
        that does, or the remark that they do not."""
        if not codes or not {*codes} <= _STANDING_CODES:
            return None
        flagged = sentence
        if NUMERIC_CONFIDENCE_CODE in codes:
            sentence = _worded_confidence(sentence)
        if UNPUBLISHED_VALUE_CODE in codes:
            # The sentence stands with the platform's own state after each value
            # the run does not publish, in place of what the model wrote of it;
            # the mark, with the table's reason, is the bundle's.
            unstated = self.ctx._read_again(sentence)
            if unstated is None:
                # A sentence not read is left out.
                return None
            sentence = _with_unpublished_state(
                sentence, (value for _kind, value, _ in unstated), said
            )
        if CITATION_WRONG_ENTRY_CODE in codes:
            if not _CITATION_RUN.sub("", flagged).rstrip().endswith((".", "!", "?")):
                # A table row's value, whose row carries its own entries: the row is left out.
                return None
            sentence = _with_right_entry(sentence, self._right_entries(flagged))
        return sentence

    def _as_said(
        self,
        pid: str,
        label: str,
        text: str,
        writer: str,
        cites: Iterable[Any] = (),
        subject: Iterable[str] = (),
        whole: str = "",
        stored: str = "",
        readings: Iterable[tuple[str, str]] = (),
    ) -> tuple[str, int]:
        """``text``, which this report prints in its writer's own words under ``pid``, without
        each sentence of it the agreement question left out (``_Context.verbatim_left``), and
        how many were; recorded as shown (:class:`VerbatimText`), with its writer's ``whole``
        text where it is part of one, the text as its place ``stored`` it and the ``readings``
        of its sentences printed with more taken out. Never reworded:
        a sentence stands as written or is left out, and the bundle prints it whole (T-613)."""
        from malspark.reporting.section_agreement import left_out_of

        self.shown.setdefault(self.notes.section, {})[pid] = VerbatimText(
            pid,
            label,
            text,
            writer,
            tuple(str(i) for i in cites),
            tuple(subject),
            whole,
            stored,
            tuple(readings),
        )
        return left_out_of(text, self.ctx.verbatim_left.get(pid, ()))

    def _technique(self, technique_id: str) -> tuple[str, ...]:
        """What a text printed under ``technique_id`` stands under: its id and its name."""
        name = next(
            (
                str(cell.technique_name or "").strip()
                for cell in self.report.capability_matrix
                if cell.technique_id == technique_id
            ),
            "",
        )
        return tuple(word for word in (technique_id.strip(), name) if word)

    def _judge_words(
        self,
        pid: str,
        label: str,
        printed: str,
        technique_id: str,
        written: str,
        marks: Sequence[int] = (),
    ) -> tuple[str, int, int]:
        """``printed``, a status or a note the platform writes around the judge's reasons
        (``judge_reasons.judge_reason_spans``), without each sentence of those reasons the
        agreement question left out, how many were, and how many of the cut marks the platform
        set in ``printed`` (``marks``, where each starts) it still prints
        (:func:`_left_out_marks`). Only the judge's own words are its passage: the platform's
        words around them are none, and a bracket every word of which is left out goes with
        them. ``written`` is the status or note as stored, whose reasons are the judge's whole
        words (T-613, T-780)."""
        from malspark.reporting.judge_reasons import judge_reason_spans

        spans = judge_reason_spans(printed)
        if not spans:
            return _left_out_marks(printed, spans, (), marks)
        words = " ".join(printed[start:end] for start, end, _close in spans)
        whole = " ".join(
            " ".join(written[start:end].split())
            for start, end, _close in judge_reason_spans(written)
        )
        self._as_said(
            pid,
            label,
            words,
            JUDGE_WRITER,
            sorted(entry_ids_in(words)),
            self._technique(technique_id),
            whole if whole != words else "",
            written,
        )
        return _left_out_marks(printed, spans, self.ctx.verbatim_left.get(pid, ()), marks)

    def _prints(self, *passages: str) -> None:
        """Say that the section being written prints the agreement question's ``passages``: an
        id (``key_findings.2``), or what stands before every ``.N`` or ``.field`` of a list or
        a record's ids (``capability_summary``, ``communications``) (T-706)."""
        self.printing.update(passages)

    def counted(self, key: str, section: str) -> str:
        """``section`` with the line saying how many of its sentences were left out, and the
        one saying how many stand as written on a quote the agreement round's check did not
        confirm (:func:`_stands_as_written`) or though a source was shown against them and the
        answer refused (:func:`_stands_unaccepted`), before the line linking the bundle; the
        counts start over for the next section.

        It also counts the sentences the agreement question left out of the passages the
        section prints (``section_agreement.LEFT_OUT_CODES``, :meth:`_prints`): the conclusion's
        and the limitations', a capability bullet's, a value cell's, a section 5 passage's, a
        step's or a procedure's, wherever the section prints them, a bullet left with no
        sentence among them; nothing else (T-706).
        """
        from malspark.reporting.section_agreement import HELD_KEPT_CODE, LEFT_OUT_CODES

        printing = {key, *self.printing}
        here = [
            row
            for row in self.ctx.unresolved
            if any(
                (subject := str(row.get("subject") or "")) == p or subject.startswith(f"{p}.")
                for p in printing
            )
        ]
        left = self.left + sum(row.get("code") in LEFT_OUT_CODES for row in here)
        stood = [
            str(row.get("stood") or "")
            for row in here
            if row.get("code") == HELD_KEPT_CODE and row.get("against")
        ]
        unaccepted = len(_printed_of(section, [one for one in stood if one]))
        self.left = 0
        self.printing = set()
        standing = self.ctx.kept_counted()
        if not left and not standing and not unaccepted:
            return section
        said = " ".join(
            [
                *([_left_out_sentences(left)] if left else []),
                *([_stands_as_written(standing)] if standing else []),
                *([_stands_unaccepted(unaccepted)] if unaccepted else []),
            ]
        )
        head, sep, tail = section.rpartition("\n_In the evidence bundle: ")
        if sep:
            return f"{head}\n{said}\n{sep.lstrip(chr(10))}{tail}"
        return f"{section}\n\n{said}"

    def composed(self) -> bool:
        """Whether the composer wrote any section that replaces the platform's text."""
        ta = self.ta
        return ta is not None and bool(
            ta.capability_summary or ta.analyst_conclusion or ta.technique_procedures
        )

    def described(self, sections: list[str]) -> list[str]:
        """``sections`` with section 11's measured list and the further detonations' command
        lines taken out: an address or a value only they name is named, not described, so
        replaced text naming it stays."""
        named = [*self.measured_list, *self.command_lines]
        if not named:
            return sections
        out = []
        for section in sections:
            for line in named:
                section = section.replace(line, "")
            out.append(section)
        return out

    def _keeps(self, text: str) -> bool:
        """Whether replaced text stays: it names a value printed nowhere else in the
        report (``composer_pro.carried_values``)."""
        if self.elsewhere is None or not str(text or "").strip():
            return False
        return bool(values_not_carried(self.values(text), self.elsewhere, formed=True))

    def _kept_sentences(self, text: str) -> list[str]:
        """The sentences of replaced text that stay (:meth:`_keeps`), as written, in order."""
        return [sentence for sentence in sentences(text) if self._keeps(sentence)]

    def _carries_finding(self, row: Any, *cells: Any) -> bool:
        """Whether the bundle prints a finding's mark on a table row it prints and this report
        leaves out (T-844): a finding recorded under the row's own citations
        (``_Context.cited_row_mark``), or a flagged sentence standing in one of ``cells``,
        the cells the bundle writes with ``_Context.cell`` (``_Context.cell_marks``)."""
        return bool(self.ctx.cited_row_mark(row)) or any(self.ctx.cell_marks(c) for c in cells)

    def _flagged_whole(self, text: Any) -> bool:
        """Whether nothing of ``text`` is left once its flagged sentences are left out."""
        return (
            bool(str(text or "").strip())
            and not self._unflagged(_one_line(text), count=False).strip()
        )

    def _prose(self, text: str, ids: Iterable[Any] = (), *, passage: str = "") -> str:
        """Model prose as a paragraph: its flagged sentences left out, defanged, its
        citations moved to note markers. Each sentence of the agreement round's ``passage``
        it kept as written on its quote is counted (:meth:`_passage_prose`, T-881)."""
        return self._passage_prose([text], [ids], passage)[0]

    def _passage_prose(
        self, texts: Sequence[str], ids: Sequence[Iterable[Any]], passage: str
    ) -> list[str]:
        """The paragraphs of one passage (``texts``, each citing its ``ids``) as
        :meth:`_prose` writes one. Each sentence of the agreement round's ``passage`` it kept
        as written on its quote is counted for the line the section ends with
        (``_Context.note_kept``, T-881)."""
        kept = [self._unflagged(str(text or "").strip()) for text in texts]
        self.ctx.note_kept(passage, kept)
        return [
            _escape_block(self.notes.moved(self.ctx.plain(self.ctx.commands_unescaped(body)), refs))
            for body, refs in zip(kept, ids, strict=True)
        ]

    def _line(
        self, text: Any, ids: Iterable[Any] = (), *, passage: str = "", cell: Iterable[str] = ()
    ) -> str:
        """Model prose on one line, for an item, a step or a cell; ``-`` where every
        sentence of it was flagged. A sentence of ``passage``, or of a value cell ``cell``
        names, that the agreement round kept as written on its quote is counted for the line
        the section ends with (``_Context.note_kept``, ``_Context.kept_cell_mark``, T-881)."""
        kept = self._unflagged(_one_line(text))
        if not kept.strip():
            return "-"
        self.ctx.kept_cell_mark(cell, kept)
        self.ctx.note_kept(passage, [kept])
        said = self.ctx.plain(self.ctx.commands_unescaped(kept))
        return _one_line(self.notes.moved(said, ids))

    def _as_written[T](self, build: Callable[[], T]) -> T:
        """What ``build`` writes with the shared writers, each cell's citations as written.

        For a block whose notes this report numbers in one pass afterwards
        (:meth:`CitationNotes.moved`), so they follow reading order: a cell's
        note is never numbered before a note printed above it.
        """
        cite, self.ctx.cell_citations = self.ctx.cell_citations, None
        try:
            return build()
        finally:
            self.ctx.cell_citations = cite

    def _findings(self, rows: list[dict[str, str]]) -> list[str]:
        """The platform's unresolved findings on a section, one item each."""
        return [
            _item(f"_Unresolved:_ {_code_span(row['code'])}: {_finding_text(row, self.ctx.plain)}")
            for row in rows
        ]

    def _cell(self, text: Any, *, cell: Iterable[str] = ()) -> str:
        return self._line(text, cell=cell) if str(text or "").strip() else "-"

    def _answered_cell(self, text: Any, cell: tuple[str, ...]) -> str:
        """:meth:`_cell` for a value cell the agreement round answers, by its passage ``cell``:
        an empty one says where the round left out what it said (``_Context.or_left_out``)."""
        if str(text or "").strip():
            return self._line(text, cell=cell)
        return self.ctx.or_left_out("", *cell)

    def _verdict(self) -> str:
        report = self.report
        if report.verdict_not_assessed:
            return f"not assessed ({_one_line(report.verdict_not_assessed)})"
        if report.verdict_not_given:
            return _one_line(report.verdict_as_published())
        said = _confidence_words(report.overall_confidence)
        return f"{_one_line(report.verdict)}" + (f" ({said})" if said else "")

    def _family(self) -> str:
        attr = self.report.attribution
        family = _one_line(attr.family)
        if not family or family.lower() == "unknown":
            return "none attributed"
        if attr.family_source == "sandbox":
            # What the sandbox judged, where it was not the sample alone.
            note = f"; {_one_line(attr.family_note)}" if attr.family_note else ""
            return f"{family} (named by the sandbox's classification{note})"
        said = _confidence_words(attr.family_confidence)
        family += f" ({said})" if said else ""
        # Grounded as the single-file report grounds it (``_family_words``):
        # the entries the judge cited, or that it cited none.
        if attr.family_evidence_ids:
            family += self.notes.marker(attr.family_evidence_ids)
        elif not attr.family_grounded:
            family += " (no evidence cited)"
        return family

    def _category(self) -> str:
        from malspark.reporting.category_words import category_shown

        return category_shown(self.report.malware_category)

    def _subsection(
        self,
        number: str,
        title: str,
        prose: list[TechnicalSubsection | None],
        body: list[str] | Callable[[], list[str]] | None,
    ) -> list[str]:
        """A subsection: its prose, then its body; a body given as a function is written
        after the prose, so its notes are numbered in reading order."""
        parts = [sub for sub in prose if sub is not None and sub.body.strip()]
        if not parts and not body:
            return []
        lines = [_subheading(number, title), ""]
        for sub in parts:
            lines.extend([self._prose(sub.body, sub.evidence_refs), ""])
        lines.extend(body() if callable(body) else body or [])
        return [*lines, ""]

    # -- title block ------------------------------------------------------

    def title(self) -> str:
        report, ctx = self.report, self.ctx
        lines = [_title_heading(report_title(report, _titled_format(ctx.plain))), ""]
        fm = report.front_matter
        if fm is not None:
            parts = [f"**TLP:{fm.tlp}**"]
            # The operator's configuration, by the inline rule.
            if fm.report_number:
                parts.append(f"Report {ctx.value(fm.report_number, pipes=True)}")
            parts.append(
                ctx.value(fm.report_date, pipes=True) or report.generated_at.date().isoformat()
            )
            parts.append(
                f"{ctx.value(fm.publisher, pipes=True)} {ctx.value(fm.product_type, pipes=True)}"
            )
            lines.append(" · ".join(parts) + "  ")
        else:
            lines.append(f"{report.generated_at.date().isoformat()}  ")
        severity = report.severity.rating if report.severity else "not assessed"
        facts = [f"**Verdict:** {self._verdict()}", f"**Severity:** {_one_line(severity)}"]
        facts.append(f"**Family:** {self._family()}")
        if self._category():
            # The check of the category against the export's malware types is a
            # mark the single-file report prints on its category lines, which
            # the bundle prints whole; the analyst report prints no mark (T-555),
            # only a line under the header saying where both are stated.
            facts.append(f"**Category:** {self._category()}")
        lines.append(" · ".join(facts) + "  ")
        if self._category() and ctx.category_mark:
            where = _VERDICT_SECTION
            link = ctx.keep(f"[{where}]({BUNDLE_HTML}#{bundle_anchor(where)})")
            lines.append(
                "_The STIX export's malware types differ from this category; the evidence "
                f"bundle states both ({link})._  "
            )
        ident = report.identity
        lines.append(
            f"**Sample:** {_code_span(ident.hashes.sha256 or 'unknown')} "
            f"({_inline_safe(ident.file_type, plain=ctx.plain)}, "
            f"{ident.file_size_bytes:,} bytes)"
        )
        for row in ctx.verdict_findings:
            lines.append(
                f"  \n_Unresolved on the verdict: {_code_span(row['code'])}: "
                f"{_one_line(_finding_text(row, ctx.plain))}_"
            )
        if report.verdict_not_assessed:
            lines.append(
                "\n> **[NO VERDICT]** No verdict was assessed: "
                f"{_one_line(report.verdict_not_assessed)}, so no judge stated one."
            )
        elif report.verdict_not_given:
            lines.append(_no_verdict_given(report))
        elif report.overall_confidence is None:
            lines.append(
                "\n> **[NO CONFIDENCE ASSESSED]** The judge assessed no confidence for this "
                "verdict, and none is substituted for one."
            )
        if report.degraded_mode:
            lines.append("\n> **[DEGRADED RUN]** " + _degraded_sentence(report, ctx))
        return "\n".join(lines)

    # -- 1. executive summary ----------------------------------------------

    def summary(self) -> str:
        report = self.report
        lines = [_heading(self._no(1), "Executive summary"), ""]
        # A bullet the agreement question left every sentence of out is not printed (T-600).
        bullets = (
            [b for b in self.ta.capability_summary if b.text.strip()] if self.ta is not None else []
        )
        # The composer's capability bullets where it wrote them; the key
        # findings and the summary paragraph are then the bundle's, but for a
        # finding naming a value printed nowhere else. A bullet or finding a
        # check flagged whole is the bundle's alone (T-555), and one the agreement question
        # left its only sentence out of is printed nowhere: its record is the bundle's (T-600).
        findings = [
            f for f in report.key_findings if f.text.strip() and not self._flagged_whole(f.text)
        ]
        if self.ta is not None and self.ta.capability_summary:
            # Every bullet is the section's, one the question emptied too (T-706).
            self._prints("capability_summary")
        if bullets:
            findings = [f for f in findings if self._keeps(f.text)]
            # A key finding the summary prints beside the bullets is the section's; the rest
            # are the bundle's.
            self._prints(
                *(
                    f"key_findings.{index}"
                    for index, f in enumerate(report.key_findings, 1)
                    if any(f is kept for kept in findings)
                )
            )
        else:
            # One left with no sentence is counted by its record.
            written = sum(1 for f in report.key_findings if f.text.strip())
            self.left += written - len(findings)
            self._prints("key_findings", "executive_summary")
        # Each bullet by its place in the list, as the agreement question names it (T-881).
        listed = self.ta.capability_summary if self.ta is not None and bullets else []
        for index, bullet in enumerate(listed, 1):
            if not bullet.text.strip():
                continue
            if self._flagged_whole(bullet.text):
                self.left += 1
            else:
                said = self._line(
                    bullet.text, bullet.evidence_refs, passage=f"capability_summary.{index}"
                )
                lines.append(_prose_item(said))
        for finding in findings:
            lines.append(_prose_item(self._line(finding.text, finding.evidence_ids)))
        summary = report.executive_summary.strip()
        if bullets:
            summary = " ".join(self._kept_sentences(summary))
        if summary:
            if findings or bullets:
                lines.append("")
            lines.append(self._prose(summary))
        if not summary and not findings and not bullets:
            left = self.ctx.left_out_clause(*SUMMARY_SUBJECTS)
            lines.append(
                (
                    f"No summary is printed in this run: {left}"
                    if left
                    else "No summary was written in this run"
                )
                + "; the findings below are the platform's own record of what the run established."
            )
        if self.ctx.narrative_findings:
            lines.extend(["", *self._findings(self.ctx.narrative_findings)])
        verdict = [f"the verdict is {self._verdict()}"]
        family = self._family()
        verdict.append(
            f"the family is {family}" if family != "none attributed" else "no family is attributed"
        )
        if report.severity is not None:
            verdict.append(f"the severity is {_one_line(report.severity.rating).lower()}")
        lines.extend(["", f"**Assessment:** {'; '.join(verdict)}.{self._rules_questioned()}"])
        lines.extend(self._rests_on())
        answers = list(getattr(report, "question_answers", None) or [])
        if answers:
            lines.extend(["", "### Questions asked of this run", ""])
            self._prints("question_answers")
            for number, answer in enumerate(answers, 1):
                asked = re.sub(r"(?=#)", "\\\\", self.ctx.value(answer.question, pipes=True))
                said = f"**Q{number}. {asked}** — {outcome_words(answer.outcome)}"
                if answer.answer.strip():
                    said += ": " + self._line(answer.answer, answer.evidence_ids)
                lines.append(_item(said))
        # The questions section is printed only for a run asked some.
        absent = () if answers else ("Questions asked of this run",)
        return "\n".join([*lines, "", _behind("summary", self.ctx.keep, absent=absent)])

    def _rests_on(self) -> list[str]:
        """The grounds the judge named for the verdict and the record bears out, each with what
        it points to and its note, or the sentence that says none bears it out; nothing where
        the judge was not asked or did not answer (``reporting.verdict_grounds``)."""
        grounds = self.report.verdict_grounds
        if grounds is None:
            return []
        lines = ["", f"### {GROUNDS_TITLE}", ""]
        shown = printed_grounds(grounds)
        lines.extend(
            _prose_item(
                f"**{POINTS_WORDS.get(ground.points_to, '')}:** "
                + self._line(ground.sentence, ground.evidence_ids)
                + _shown_by(ground, self.ctx)
            )
            for ground in shown
        )
        if shown:
            lines.extend(["", f"_{MEANING}_"])
        said = " ".join(filter(None, (no_ground_sentence(grounds), against_left_out(grounds))))
        if said:
            lines.extend([*([""] if shown else []), said])
        if more := len(grounds.standing) - len(shown):
            link = self._in_the_bundle(GROUNDS_LISTED_TITLE)
            lines.extend(["", f"_{more} more in the evidence bundle ({link})._"])
        return lines

    # -- 2. introduction and scope -----------------------------------------

    def scope(self) -> str:
        report, ctx = self.report, self.ctx
        self._prints("introduction")
        ident = report.identity
        name = _code_span(ctx.plain(ident.file_name or ident.hashes.sha256 or "unknown"))
        summary = report.run_summary or {}
        profile = summary.get("profile") or {}
        analysts = [str(a) for a in profile.get("analysts") or []]
        team = f" ({len(analysts)} analysts)" if len(analysts) > 1 else ""
        kind = _inline_safe(ident.file_type, plain=ctx.plain)
        # Said as it happened: a run stopped before its verdict stage had no judge and no
        # report model write (``verdict_not_assessed``).
        who = (
            f"it is partial: {_one_line(report.verdict_not_assessed)}, so no judge stated a "
            "verdict. "
            if report.verdict_not_assessed
            else f"no judge gave a verdict ({_one_line(report.verdict_not_given)}) and a report "
            "model wrote the assessed prose. "
            if report.verdict_not_given
            else "a judge stated the verdict and a report model wrote the assessed prose. "
        )
        said = (
            f"This report covers one file, {name} ({kind}, {ident.file_size_bytes:,} bytes), "
            f"submitted for analysis and examined by {analysts_words(report)}"
            f"{team} working over tool servers; {who}" + ctx.sandbox_sentence() + self._marks_said()
        )
        lost = lost_tools_sentence(report, ctx)
        if lost:
            said += " " + lost
        lines = [_heading(self._no(2), "Introduction and scope"), "", _paragraph_line(said)]
        background = report.intro_background.strip()
        if background and self.leaves(shapes.CONTEXT):
            self._move(lambda: ["### Context", "", self._prose(background)])
        elif background:
            lines.extend(["", "### Context", "", self._prose(background)])
        return "\n".join([*lines, "", _behind("scope", self.ctx.keep)])

    # -- 3. sample metadata ------------------------------------------------

    def metadata(self) -> str:
        report, ctx = self.report, self.ctx
        ident = report.identity
        header = _header_facts(report)
        lines = [_heading(self._no(3), "Sample metadata"), "", _row("Field", "Value"), _divider(2)]
        lines.append(_row("File name", _code_span(ctx.plain(ident.file_name or "unknown"))))

        def given(*facts: str) -> str:
            return self.notes.marker(facts_entries(report, *facts))

        lines.append(_row("Size", f"{ident.file_size_bytes:,} bytes{given('size')}"))
        kind = ctx.value(ident.file_type)
        if header["architecture"]:
            kind += f", {ctx.value(header['architecture'])}"
        if header["is_dll"] is not None:
            kind += ", DLL" if header["is_dll"] else ", executable"
        lines.append(_row("Type", kind + given("file_type", "architecture", "is_dll")))
        if header["is_dll"] and (ident.file_name or "").lower().endswith(".exe"):
            lines.append(_row("Name and type", "a DLL submitted under an .exe name"))
        if header["compile_timestamp"]:
            stamped = f"{header['compile_timestamp']} (header value)"
            lines.append(_row("Compile timestamp", stamped + given("compile_timestamp")))
        if header["export_name"]:
            exported = _code_span(ctx.plain(str(header["export_name"])))
            lines.append(_row("Export name", exported + given("export_name")))
        if ident.internal_name:
            internal = _code_span(ctx.plain(str(ident.internal_name)))
            lines.append(_row("Internal name", internal + given("internal_name")))
        signing = ident.signing
        signed = signed_words(signing, ctx.value)
        if signing.signer_subject:
            signed += f", {ctx.value(signing.signer_subject)}"
        lines.append(_row("Signed", signed + self.notes.marker([signing.evidence_id or ""])))
        reputation = _reputation_line(report)
        if reputation:
            lines.append(_row("Reputation", self.notes.moved(ctx.plain(reputation))))
        static = report.static
        if static is not None and (static.packer_matches or static.packer_hint):
            names = ", ".join(str(m.get("name") or "not recorded") for m in static.packer_matches)
            packers = ctx.value(names or static.packer_hint) + self._read_from("packer")
            lines.append(_row("Packer signatures", packers))
        for algo, value in (
            ("MD5", ident.hashes.md5),
            ("SHA-1", ident.hashes.sha1),
            ("SHA-256", ident.hashes.sha256),
            ("imphash", ident.hashes.imphash),
            ("ssdeep", ident.hashes.ssdeep),
            ("TLSH", ident.hashes.tlsh),
        ):
            if value:
                fact = algo.lower().replace("sha-", "sha")
                lines.append(_row(algo, _code_span(str(value)) + given(fact)))
        listed = [
            *self._sections(),
            *self._imports(),
            *self._exports(),
            *self._own_functions(),
        ]
        if listed:
            lines.extend(["", *listed])
        return "\n".join([*lines, "", _behind("metadata", self.ctx.keep)])

    def _read_from(self, table: str) -> str:
        """The note marker of the entries a static table was read from, or ``""``."""
        static = self.report.static
        return self.notes.marker(static.rows_from.get(table, ()) if static is not None else ())

    def _sections(self) -> list[str]:
        """The file's sections on one line, each with its entropy; the table is the bundle's."""
        static = self.report.static
        if static is None or not static.sections:
            return []
        rows = list(
            dict.fromkeys(
                (s.name, s.virtual_address, s.raw_offset, s.entropy) for s in static.sections
            )
        )
        shown = ", ".join(
            f"{_code_span(self.ctx.plain(str(name)))} {entropy:.2f}"
            + (" (high entropy)" if entropy > _HIGH_ENTROPY else "")
            for name, _, _, entropy in rows
        )
        return [f"Sections ({len(rows)}), with entropy: {shown}{self._read_from('sections')}."]

    def _imports(self) -> list[str]:
        """How many functions the file imports from how many libraries; their names when few."""
        static = self.report.static
        if static is None or not static.imports:
            return []
        rows = list(dict.fromkeys((row.dll, row.function) for row in static.imports))
        libraries = {str(dll).lower() for dll, _ in rows if dll}
        said = (
            f"Imports: {len(rows)} function{'s' if len(rows) != 1 else ''} from "
            f"{len(libraries)} librar{'y' if len(libraries) == 1 else 'ies'}"
        )
        if len(rows) <= _IMPORTS_NAMED:
            said += ": " + ", ".join(
                _code_span(self.ctx.plain(f"{dll}!{function}" if dll else str(function)))
                for dll, function in rows
            )
        return [f"{said}{self._read_from('imports')}."]

    def _own_functions(self) -> list[str]:
        """How many functions of the program's own code the file states, and where they stand."""
        own = self.report.own_functions
        if own is None:
            return []
        title = "Static properties"
        link = self.ctx.keep(f"[{title}]({BUNDLE_HTML}#{bundle_anchor(title)})")
        one = own.total == 1
        return [
            f"Functions of the program's own code, read from the file: {own.total:,}"
            f"{self.notes.marker([own.entry])}{opened_by_an_agent(own)}; "
            f"the evidence bundle lists {'it' if one else 'them'} with "
            f"{'its' if one else 'their'} texts under {link}."
        ]

    def _exports(self) -> list[str]:
        static = self.report.static
        if static is None:
            return []
        rows = list(dict.fromkeys((e.name, e.ordinal, e.rva) for e in static.export_rows))
        names = [str(name or "(unnamed)") for name, _, _ in rows] or list(
            dict.fromkeys(str(n) for n in static.exports)
        )
        if not names:
            return []
        shown = ", ".join(_code_span(self.ctx.plain(n)) for n in names[:12])
        more = f" and {len(names) - 12} more" if len(names) > 12 else ""
        said = f"Exports ({len(names)}): {shown}{more}{self._read_from('exports')}."
        rvas = [rva for _, _, rva in rows if rva]
        if len(rvas) > 1 and len(set(rvas)) == 1:
            said += f" All {len(rvas)} exports share one address, {_one_line(rvas[0])}."
        return [said]

    # -- 4. execution flow -------------------------------------------------

    def _step_observed(self, step: Any) -> bool:
        """Whether a step of the execution flow is printed as observed.

        A step called observed that the voice check left standing, or that no sandbox
        observation stands behind, is printed as assessed; the single-file report, which the
        bundle prints, keeps the finding (T-555).
        """
        return (
            step.voice == "observed"
            and str(step.order) not in self.ctx.flow_findings
            and self.ctx.sandbox_observed
        )

    def _marks_said(self) -> str:
        """How the steps of the execution flow are marked, counted from the steps printed."""
        steps = list(self.ta.execution_flow) if self.ta is not None else []
        if not steps:
            return ""
        observed = sum(1 for step in steps if self._step_observed(step))
        marks = [
            f"{n} {'is' if n == 1 else 'are'} marked {words}"
            for n, words in (
                (observed, "observed in the sandbox"),
                (len(steps) - observed, "assessed, the report model's reading of the evidence"),
            )
            if n
        ]
        whole = f"the {len(steps)} steps" if len(steps) > 1 else "the one step"
        return f" Of {whole} of the execution flow, {' and '.join(marks)}."

    def flow(self) -> str:
        steps = list(self.ta.execution_flow) if self.ta is not None else []
        self._prints("execution_flow")
        lines = [_heading(self._no(4), "Execution flow"), ""]
        if not steps:
            lines.append("The report model wrote no execution flow in this run.")
        labels = flow_step_labels(self.report)
        if labels:
            # A label cut at a word stands for its step, printed whole in the
            # numbered list under the diagram.
            # The steps as a diagram (the HTML draws it as a figure); its words
            # are defanged as the steps' are.
            nodes = [
                f'    s{n}["{_mermaid_label(self.ctx.plain(label))} ({mark})"]'
                for n, (label, mark) in enumerate(labels, 1)
            ]
            edges = [f"    s{n} --> s{n + 1}" for n in range(1, len(labels))]
            diagram = _fenced("\n".join(["flowchart TD", *nodes, *edges]), "mermaid")
            if self.leaves(shapes.DIAGRAMS) and not self.flow_drawn:
                self._move(lambda: [f"### {shapes.FLOW_DIAGRAM_TITLE}", "", *diagram])
            elif not self.leaves(shapes.DIAGRAMS):
                lines.extend([*diagram, ""])
        for index, step in enumerate(sorted(steps, key=lambda s: s.order), start=1):
            mark = "observed" if self._step_observed(step) else "assessed"
            whole = entries_of_the_step(step.action, step.evidence_refs)
            said = self._line(step.action, () if whole else step.evidence_refs)
            if whole and said != "-":
                mark = f"{mark}; {STEP_CITES}: {self.notes.marker(whole)}"
            said = f"{said} _({mark})_"
            lines.append(_prose_step(index, said))
        return "\n".join([*lines, "", _behind("flow", self.ctx.keep)])

    # -- what looked suspicious, under a verdict that explains it ------------

    def _explained(self) -> list[tuple[Explained, str]]:
        """Each signal with a row, with what is said of it as this report prints it."""
        if self._signals is not None:
            return self._signals
        named = self._named()

        def printed(claim: str) -> tuple[str, int]:
            text, dropped = self._without_markers(claim, named)
            # Counted beside the row, not among the sentences the section leaves out.
            before, self.left = self.left, 0
            said = _one_line(self._unflagged(_one_line(_CITATION_RUN.sub("", text))))
            dropped, self.left = dropped + self.left, before
            return said, dropped

        out = [
            (signal, _one_line(self.ctx.plain(signal.finding)).strip())
            for signal in rule_signals(self.report, printed)
        ]
        out.extend(
            (signal, "Raised by processes outside the sample's process tree, none by the sample")
            for signal in signature_signals(self.report)
        )
        self._signals = out
        return out

    def signals(self) -> str:
        """What looked suspicious and what the run says of it: a table of the signals a claim
        or the sandbox's record speaks to, each on its entries; ``""`` where there is none."""
        rows = self._explained()
        if not rows:
            return ""
        ctx = self.ctx
        lines = [_heading(self._no(5), SIGNALS_TITLE), ""]
        lines.extend([_row("Signal", "Place", "What is said of it", "Evidence"), _divider(4)])
        for signal, finding in rows:
            names = ", ".join(_code_span(ctx.plain(name)) for name in signal.names)
            if signal.detonation:
                what = "Sandbox signature" + ("s " if len(signal.names) > 1 else " ") + names
                first = signal.detonation == FIRST_DETONATION
                number = signal.detonation.removeprefix("d")
                further = bool(in_the_first(self.report))
                place = f"detonation {ctx.value(number)}"
                if first:
                    place = "the first detonation" if further else "the sandbox"
            else:
                what = f"{ctx.value(signal.engine)} rule {names}".strip()
                if signal.techniques:
                    what += f" ({', '.join(map(ctx.value, signal.techniques))})"
                place = ctx.value(signal.place) or "not stated"
            lines.append(_row(what, place, finding, self.notes.marker(signal.entries)))
        if any(not signal.detonation for signal, _finding in rows):
            lines.extend(
                [
                    "",
                    "_What is said of a matched rule is in the words of the analyst who looked, "
                    "the sentences on that rule; the evidence bundle prints each claim in force "
                    "whole._",
                ]
            )
        return "\n".join([*lines, "", _behind("signals", ctx.keep)])

    def _names(self, names: Sequence[str], most: int = _RULES_NAMED) -> str:
        """``names`` as code, ``most`` of them, the rest counted."""
        shown = ", ".join(_code_span(self.ctx.plain(name)) for name in names[:most])
        more = len(names) - most
        return f"{shown} and {more} more" if more > 0 else shown

    def _open_signals(self) -> list[str]:
        """What no row clears: the matched rules an analyst holds right, those the claims
        disagree on and those a row leaves open, by name; the others counted; and the sandbox
        signatures without a row, those of the sample's own processes first."""
        ctx = self.ctx
        told = [signal for signal, _finding in self._explained()]
        rows = f" without a row in {section_reference(SIGNALS_TITLE)}" if told else ""
        beside = rules_beside(self.report, [(s.engine, s.names[0]) for s in told if s.engine])
        out = []
        right = [rule for engine in beside for rule in engine.right]
        if right:
            by_denial = [
                (words, [rule for rule, denied in right if denied is of])
                for of, words in ((False, ""), (True, "; its technique denied by another claim: "))
            ]
            out.append(
                "Matched rules an analyst holds right: "
                + "".join(f"{words}{self._names(names)}" for words, names in by_denial if names)
                + "."
            )
            if not by_denial[0][1]:
                out[-1] = (
                    "Matched rules an analyst holds right, their technique denied by a claim: "
                    f"{self._names(by_denial[1][1])}."
                )
        if disputed := [rule for engine in beside for rule in engine.disputed]:
            out.append(f"Matched rules on which the claims disagree: {self._names(disputed)}.")
        for by_name, words in (
            (False, "this report rests on beyond the match"),
            (True, "a finding or a published technique names"),
        ):
            if rested := [r for e in beside if e.by_name is by_name for r in e.rested]:
                out.append(f"Matched rules {words}: {self._names(rested)}.")
        if left_open := [signal for signal in told if signal.open]:
            each = [
                f"{_code_span(ctx.plain(signal.names[0]))} ({'; '.join(signal.open)})"
                for signal in left_open[:_RULES_NAMED]
            ]
            more = len(left_open) - len(each)
            out.append(
                f"Matched rules that stay open beside their row in "
                f"{section_reference(SIGNALS_TITLE)}: {', '.join(each)}"
                f"{f' and {more} more' if more > 0 else ''}."
            )
        others = [engine for engine in beside if engine.others]
        if others:
            counts = [
                f"{engine.others} of {ctx.value(engine.engine, pipes=True)}"
                + (f" (of {engine.unopened} no agent opened the code)" if engine.unopened else "")
                for engine in others
            ]
            further = "Further matched rules" if out else "Matched rules"
            tables = [] if all(engine.by_shape for engine in others) else ["Detection"]
            if any(engine.by_shape for engine in others):
                tables.extend(s.title for s in self.report.sections if s.key == SHAPE_RULE_SECTION)
            where = f" ({', '.join(map(self._in_the_bundle, tables))})" if tables else ""
            out.append(
                f"{further}{rows or ', counted and not named here'}: {', '.join(counts)}. The "
                f"evidence bundle lists each{where}."
            )
        if left := signatures_left(self.report, told):
            sides = []
            room = _SIGNATURES_NAMED
            for side, words in (
                (True, "raised in the sample's process tree"),
                (None, "with no process tree stated"),
                (False, "raised outside the sample's process tree"),
            ):
                names = [signature.name for signature in left if signature.in_tree is side]
                if names:
                    # What the sample itself raised is never cut for the others' sake.
                    most = _RULES_NAMED if side else max(room, 0)
                    room -= len(names)
                    sides.append(
                        f"{words}: {self._names(names, most)}" if most else f"{len(names)} {words}"
                    )
            out.append(
                f"Sandbox signatures{rows or ' of this run'}, {'; '.join(sides)}. The evidence "
                f"bundle lists each ({self._in_the_bundle('Observed behaviour')})."
            )
        return out

    def _limitations_and_open_signals(self) -> str:
        """Section 11 with what no row of the signals table clears, and the count of the
        claims not discussed said of the report and of what it leaves to the bundle."""
        return self.limitations(
            undiscussed_as="discussed neither in this report nor in the parts it leaves to the "
            "evidence bundle",
            further=self._open_signals(),
        )

    def _rules_questioned(self) -> str:
        """The clause of the assessment on the matched rules that speak against it."""
        if shapes.SIGNALS not in self.shape.added:
            return ""
        held, disputed = questioned(self.report)
        said = []
        if held:
            said.append(f"an analyst holds {held} matched rule{'' if held == 1 else 's'} right")
        if disputed:
            said.append(
                f"the claims disagree on {disputed} matched rule{'' if disputed == 1 else 's'}"
            )
        if not said:
            return ""
        where = section_reference(ANALYST_LIMITATIONS_TITLE)
        text = " and ".join(said)
        return f" {text[0].upper()}{text[1:]}: see {where}."

    # -- 5. functionality --------------------------------------------------

    def functionality(self) -> str:
        report, ctx, ta = self.report, self.ctx, self.ta
        blocks: list[str] = []
        self._prints(
            "packing_obfuscation",
            "evasion_antiforensics",
            "string_resolution",
            "persistence_detail",
            "discovery",
            "lateral_movement",
            "payloads",
            "impact",
            "encryption_scheme",
            "capabilities_narrative",
            "service_process_kill",
            "shadow_copy_destruction",
            "ransom_note",
        )
        number = iter(range(1, 100))

        def numbered() -> str:
            return f"5.{next(number)}"

        titled = partial(heading_under, report=report)

        def owned(title: str, sub: TechnicalSubsection | None) -> None:
            """A subsection printed only where it has a text."""
            if sub is not None and sub.body.strip():
                blocks.extend(self._subsection(numbered(), titled(title), [sub], []))

        if report.capabilities_narrative:
            body = [self._prose(p) + "\n" for p in report.capabilities_narrative if p.strip()]
            blocks.extend(self._subsection(numbered(), "Overview", [], body))
        cipher: Callable[[], list[str]] | None = None
        enc = ta.encryption_scheme if ta is not None else None
        if enc is not None and not _encrypts_files(enc):
            cipher = self._encryption(enc)
        prose = [ta.packing_obfuscation, ta.evasion_antiforensics] if ta else []
        if any(sub is not None and sub.body.strip() for sub in prose) or cipher:
            blocks.extend(
                self._subsection(
                    numbered(), titled("Packing, obfuscation and anti-analysis"), prose, cipher
                )
            )
        if ta is not None and ta.string_resolution is not None:
            blocks.extend(
                self._subsection(
                    numbered(), "API and string resolution", [ta.string_resolution], []
                )
            )
        persistence = self._persistence()
        prose = [ta.persistence_detail] if ta else []
        if any(sub is not None and sub.body.strip() for sub in prose) or persistence:
            blocks.extend(self._subsection(numbered(), titled("Persistence"), prose, persistence))
        commands = self._commands_started()
        prose = [ta.discovery] if ta else []
        if any(sub is not None and sub.body.strip() for sub in prose) or commands:
            blocks.extend(self._subsection(numbered(), titled("Discovery"), prose, commands))
        owned("Lateral movement", ta.lateral_movement if ta else None)
        payloads = self._payloads()
        prose = [ta.payloads] if ta else []
        if any(sub is not None and sub.body.strip() for sub in prose) or payloads:
            blocks.extend(
                self._subsection(numbered(), titled("Payloads and dropped files"), prose, payloads)
            )
        owned("Impact", ta.impact if ta else None)
        if ta is not None or report.extracted:
            ransomware = _states_ransomware(report)
            told = ta or TechnicalAnalysis()
            family = self._as_written(
                lambda: _ransomware_block(told, ctx, ransomware=ransomware, note_limit=_NOTE_LIMIT)
            )
            if family:
                head, _, rest = family.partition("\n")
                title = head.split(" · ", 1)[0].removeprefix("### 5.9 ")
                blocks.extend([_subheading(numbered(), title), self.notes.moved(rest), ""])
        further = self._further_detonations()
        if further:
            blocks.extend([_subheading(numbered(), _FURTHER_TITLE), "", *further])
        lines = [_heading(5, "Functionality"), ""]
        lines.extend(blocks or ["The report model described no capability in this run.", ""])
        return "\n".join([*lines, _behind("functionality", self.ctx.keep)])

    def _encryption(self, enc: Any) -> Callable[[], list[str]] | None:
        """The scheme's table, written when its place is reached (:meth:`_subsection`), or
        ``None`` where the model filled no field of it."""
        table = self._as_written(lambda: _encryption_table(enc, self.ctx))
        if not table:
            return None

        def lines() -> list[str]:
            # The table's own evidence row is its last; the citation is the note,
            # numbered after the prose above the table and before its cells.
            cited = self.notes.marker([enc.evidence_ref or ""])
            rows = [self.notes.moved(row) for row in table[2:-1]]
            return ["Encryption scheme" + cited + ":", "", *rows, ""]

        return lines

    def _persistence(self) -> list[str]:
        report, ctx = self.report, self.ctx
        if not report.persistence:
            return []
        lines = [_row("Kind", "Target", "Payload", "Technique"), _divider(4)]
        for mech in report.persistence[:40]:
            lines.append(
                _row(
                    mech.kind,
                    _code_span(_whole(ctx.plain(mech.target)))
                    + _named_value(mech, ctx.plain)
                    + self.notes.marker([mech.evidence_ref or ""]),
                    _code_span(_whole(ctx.plain(mech.payload))) if mech.payload else "-",
                    mech.technique_id or "-",
                )
            )
        lines.extend(_left_out(len(report.persistence), 40, "persistence mechanisms"))
        return [*lines, ""]

    def _commands_started(self) -> list[str]:
        # Only the sample's own processes, by the export's lineage rule; the ones
        # left out are said under a table that has rows.
        further = f'"{_FURTHER_TITLE}" below' if self._further_detonations() else ""
        once = self.notes.marker(one_source(commands_entries(self.report)))
        rows = commands_started_rows(
            self.report, self.ctx.plain, _BUNDLE_TREE, further, self.notes.marker
        )
        if not rows:
            return []
        title = f"Commands the sample started{in_the_first(self.report)} _(observed)_{once}:"
        return [title, "", *rows, ""]

    def _further_detonations(self) -> list[str]:
        """What each further detonation ran, by kind of command; nothing for one detonation."""
        dynamic = self.report.dynamic
        if dynamic is None or not dynamic.detonation_trees or not self.ctx.sandbox_observed:
            return []
        from malspark.reporting.renderers.detonation_parts import actions_lines

        title = "Observed behaviour"
        link = self.ctx.keep(f"[{title}]({BUNDLE_HTML}#{bundle_anchor(title)})")
        lines = actions_lines(self.report, self.ctx, f"the evidence bundle's section {link}")
        # A command line is recorded there, not discussed: a finding on a value of it stays.
        self.command_lines = [line for line in lines if line]
        return lines

    def _detonation_of(self, row: Mapping[str, Any]) -> str:
        """`` of the first detonation and detonation 2``: where the report holds several, the
        ones the row was observed in; ``""`` for one."""
        if not in_the_first(self.report):
            return ""
        names = [mark.detonation for mark in marks_of(row)]
        said = [
            "the first detonation"
            if name == FIRST_DETONATION
            else f"detonation {self.ctx.value(name.removeprefix('d'))}"
            for name in names
        ]
        return f" of {' and '.join(said)}"

    def _payloads(self) -> list[str]:
        report, ctx = self.report, self.ctx
        static, dynamic = report.static, report.dynamic
        carved = [r for r in (static.embedded_resources if static else []) if r.get("carved")]
        dropped = [
            op
            for op in (dynamic.file_operations if dynamic else [])
            if isinstance(op, dict) and op.get("operation") == "write"
        ]
        if not carved and not dropped:
            return []
        further: list[str] = []
        if self.leaves(shapes.FURTHER_FILE_ROWS):
            dropped, further = self._files_to_act_on(dropped)
        # One source of every row is said once, beside the column's name.
        listed = [op.get("evidence_ids") or () for op in dropped[:20]]
        once = "" if carved else self.notes.marker(one_source(listed))
        lines = [_row("Name/offset", "Size", "SHA-256", f"How found{once}"), _divider(4)]
        for res in carved[:10]:
            lines.append(
                _row(
                    _code_span(ctx.plain(str(res.get("id") or "not recorded"))),
                    dropped_size_cell(res),
                    _code_span(str(res.get("sha256")).lower()) if res.get("sha256") else "-",
                    "carved from the file",
                )
            )
        lines.extend(_row(*self._dropped_cells(op, cited=bool(once))) for op in dropped[:20])
        if len(lines) == 2:
            lines = []
        lines.extend(_left_out(len(carved), 10, "carved payloads"))
        lines.extend(_dropped_left_out(dropped, 20))
        lines.extend(further)
        notes = [r for r in (static.embedded_resources if static else []) if is_carve_note(r)]
        if notes:
            lines.extend(
                ["", *(_item(_inline_safe(str(r["type"]), plain=ctx.plain)) for r in notes)]
            )
        return [*lines, ""]

    def _dropped_cells(self, op: Mapping[str, Any], *, cited: bool) -> tuple[str, str, str, str]:
        """One dropped file as its row prints it; ``cited``: its entries stand in the head."""
        named = str(op.get("path") or op.get("name") or "not recorded")
        return (
            _code_span(_whole(self.ctx.plain(named))),
            dropped_size_cell(op),
            _code_span(str(op.get("sha256")).lower()) if op.get("sha256") else "-",
            "; ".join(
                part
                for part in (
                    "in the sandbox's dropped-files list"
                    + self._detonation_of(op)
                    + ("" if cited else self.notes.marker(op.get("evidence_ids") or ())),
                    dropped_by(op),
                )
                if part
            ),
        )

    def _leave_file(self, op: Mapping[str, Any]) -> None:
        """Leave one dropped file's row to the bundle, which names its entries; this report
        prints no note for a row it does not have."""
        cells = self._dropped_cells(op, cited=self.moved is None)
        self._leave_row(shapes.FURTHER_FILE_ROWS, *cells)

    def _files_to_act_on(
        self, dropped: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """The dropped files a reader acts on, and the lines on the others.

        A file every record of which places its writer outside the sample's process tree is
        no act of the sample. Two records of one path are one file where they state one
        digest; another digest is another file, and stays: in a row of its own or, of many,
        by its digest in the line under the table. The rows left out are the bundle's.
        """
        by_path: dict[str, list[dict[str, Any]]] = {}
        for index, op in enumerate(dropped):
            path = str(op.get("path") or "").strip().lower()
            by_path.setdefault(path or f"\x00{index}", []).append(op)

        def size(op: Mapping[str, Any]) -> int:
            held = op.get("size")
            return held if isinstance(held, int) else 0

        kept: list[dict[str, Any]] = []
        versions: list[tuple[str, dict[str, Any]]] = []
        outside = repeated = 0
        for path, ops in by_path.items():
            if all(op.get(SAMPLE_TREE_KEY) is False for op in ops):
                outside += 1
                left = ops
            else:
                files: dict[Any, dict[str, Any]] = {}
                for op in sorted(ops, key=size, reverse=True):
                    # A record without a digest is told apart by its size alone.
                    digest = str(op.get("sha256") or "").lower()
                    files.setdefault(digest or ("no digest", str(op.get("size"))), op)
                largest, *others = files.values()
                kept.append(largest)
                versions.extend((path, op) for op in others)
                shown = {id(op) for op in files.values()}
                left = [op for op in ops if id(op) not in shown]
                repeated += len(left)
            for op in left:
                self._leave_file(op)
        lines: list[str] = []
        if len(versions) <= _VERSIONS_IN_ROWS:
            further: dict[str, list[dict[str, Any]]] = {}
            for path, op in versions:
                further.setdefault(path, []).append(op)
            kept = [
                op
                for first in kept
                for op in (
                    first,
                    *further.get(str(first.get("path") or "").strip().lower(), ()),
                )
            ]
        else:
            for _path, op in versions:
                self._leave_file(op)
            lines.extend(["", self._versions_line(versions)])
        said = [
            f"{count} {one if count == 1 else many}"
            for count, one, many in (
                (repeated, "further record of a file listed", "further records of files listed"),
                (
                    outside,
                    "file written by a process outside the sample's process tree",
                    "files written by processes outside the sample's process tree",
                ),
            )
            if count
        ]
        if said:
            lines.extend(["", f"_In the evidence bundle: {' and '.join(said)}._"])
        return kept, lines

    def _versions_line(self, versions: Sequence[tuple[str, dict[str, Any]]]) -> str:
        """The further versions of files the table lists, each path with their digests."""
        plain = self.ctx.plain
        by_path: dict[str, list[str]] = {}
        for _path, op in versions[:_VERSIONS_NAMED]:
            digest = str(op.get("sha256") or "").lower()
            by_path.setdefault(str(op.get("path")), []).append(
                _code_span(digest) if digest else f"{dropped_size_cell(op)}, no digest recorded"
            )
        each = "; ".join(
            f"{_code_span(_whole(plain(path)))}: {', '.join(held)}"
            for path, held in by_path.items()
        )
        more = len(versions) - _VERSIONS_NAMED
        return _paragraph_line(
            f"{len(versions)} further versions of these files, by SHA-256: {each}"
            + (f"; and {more} more in the evidence bundle" if more > 0 else "")
            + "."
        )

    # -- 6. command and control --------------------------------------------

    def _not_borne_out(self, parts: Sequence[str]) -> str:
        """The mark beside a row some of whose values no cited entry holds, naming them;
        ``""`` for a row with none."""
        if not parts:
            return ""
        named = ", ".join(_code_span(self.ctx.plain(_one_line(part))) for part in parts)
        return f" (not borne out by the entries this row cites: {named})"

    def c2(self) -> str:
        ctx, ta = self.ctx, self.ta
        blocks: list[str] = []
        self._prints(
            "command_and_control",
            "message_packet_structure",
            "communications",
            "configuration",
            "commands",
            "cli_flags",
        )
        prose = [ta.command_and_control, ta.message_packet_structure] if ta else []
        protocol = self._channels() + self._message_examples() + self._requests()
        if any(sub is not None and sub.body.strip() for sub in prose) or protocol:
            blocks.extend(self._subsection("6.1", "Protocol and endpoints", prose, protocol))
        if ta is not None and ta.configuration:
            body = [_row("Key", "Value", "How obtained"), _divider(3)]
            carried = matched = several = 0
            others = self._table_values()
            for index, item in enumerate(ta.configuration, start=1):
                # A row that cites nothing, or whose value none of its cited
                # entries holds whole, is the bundle's, which prints it with the
                # finding (T-555); one a cited entry holds inside a longer run is
                # printed as any other. The IOC table's state of each value stays. A
                # row whose text is a
                # flagged sentence's is the bundle's too, and is counted by whether
                # it carries the finding itself (T-844).
                # One a cited entry holds some of the values of is printed, the others
                # named beside its value.
                partly = ctx.config_partly.get(index, ())
                numbered = index in ctx.config_findings or (
                    index in ctx.config_unheld and not partly
                )
                if numbered or self._flagged_whole(item.key) or self._flagged_whole(item.value):
                    if numbered or self._carries_finding(item, item.key, item.value):
                        carried += 1
                    else:
                        matched += 1
                    continue
                if _runs_over_a_string(item.key, item.value, others):
                    several += 1
                    continue
                body.append(
                    _row(
                        self._cell(item.key),
                        self._line(item.value, item.evidence_refs)
                        + self._state(item.value)
                        + self._not_borne_out(partly),
                        item.how_obtained,
                    )
                )
            said = _left_out_lines(carried, matched, several, "configuration row")
            if said:
                # Every row the bundle's: the lines alone, with no empty table.
                body = [*body, "", *said] if len(body) > 2 else said
            blocks.extend([_subheading("6.2", "Configuration"), "", *body, ""])
        extracted = self._extracted()
        if extracted:
            if not blocks:
                blocks.extend([NO_C2_CHANNEL, ""])
            if ta is None or not ta.configuration:
                blocks.extend([_subheading("6.2", "Configuration"), ""])
            blocks.extend(extracted)
        if ta is not None and (ta.commands or ta.cli_flags):
            body = []
            # A row whose value a check left standing whole is the bundle's,
            # counted under its table (T-555).
            commands = [
                cmd
                for cmd in ta.commands
                if not (self._flagged_whole(cmd.id) or self._flagged_whole(cmd.name))
            ]
            if commands:
                body.extend([_row("ID", "Command", "Description"), _divider(3)])
                for cmd in commands:
                    body.append(
                        _row(
                            self._cell(cmd.id or "-"),
                            self._cell(cmd.name),
                            self._line(cmd.description or "-", cmd.evidence_refs),
                        )
                    )
                body.append("")
            if len(commands) < len(ta.commands):
                kept = {id(cmd) for cmd in commands}
                out = [cmd for cmd in ta.commands if id(cmd) not in kept]
                carried = sum(
                    1
                    for cmd in out
                    if self._carries_finding(cmd, cmd.id or "-", cmd.name, cmd.description or "-")
                )
                body.extend([_left_out_rows(carried, len(out) - carried, "command row"), ""])
            flags = [flag for flag in ta.cli_flags if not self._flagged_whole(flag.flag)]
            standing = len(flags)
            repeated = 0
            if self.leaves(shapes.REPEATED_OPTIONS):
                flags, repeated = self._options_once(commands, flags)
            if flags:
                body.extend(["Command-line flags:", "", _row("Flag", "Meaning"), _divider(2)])
                for flag in flags:
                    body.append(
                        _row(
                            _code_span(ctx.plain(flag.flag)),
                            self._line(flag.description or "-", [flag.evidence_ref or ""]),
                        )
                    )
                body.append("")
            if repeated:
                body.extend(
                    [
                        f"_{repeated} flag{'' if repeated == 1 else 's'} the command table above "
                        f"states {'is' if repeated == 1 else 'are'} not repeated; the evidence "
                        "bundle prints both tables._",
                        "",
                    ]
                )
            if standing < len(ta.cli_flags):
                out_flags = [flag for flag in ta.cli_flags if self._flagged_whole(flag.flag)]
                carried = sum(
                    1 for flag in out_flags if self._carries_finding(flag, flag.description or "-")
                )
                body.extend([_left_out_rows(carried, len(out_flags) - carried, "flag row"), ""])
            blocks.extend([_subheading("6.3", "Commands"), "", *body])

        titled = partial(heading_under, report=self.ctx.report)
        lines = [_heading(6, titled("Command and control")), ""]
        lines.extend(
            blocks
            or [
                NO_C2_CHANNEL,
                "",
            ]
        )
        return "\n".join([*lines, _behind("c2", self.ctx.keep, titled=titled)])

    def _options_once(self, commands: Sequence[Any], flags: list[Any]) -> tuple[list[Any], int]:
        """The flags the command table does not state, and how many it does: each option of
        such a flag stands there as the row's ID or name."""
        stated = {
            option
            for cmd in commands
            for option in _OPTION.findall(f"{cmd.id or ''} {cmd.name or ''}")
        }
        kept = []
        for flag in flags:
            options = _OPTION.findall(str(flag.flag))
            if options and stated.issuperset(options):
                self._leave_row(
                    shapes.REPEATED_OPTIONS,
                    _code_span(self.ctx.plain(flag.flag)),
                    self._line(flag.description or "-", [flag.evidence_ref or ""])
                    if self.moved is not None
                    else "",
                )
            else:
                kept.append(flag)
        return kept, len(flags) - len(kept)

    def _extracted(self) -> list[str]:
        """What the sandbox extracted by itself, a short table: its texts are the bundle's.

        So are an address only a text of it names and the rows past
        :data:`_EXTRACTED_ROWS`, all counted under the table.
        """
        if not self.report.extracted and not self.report.extracted_left_out:
            return []
        rows = table_rows(self.report)
        shown = [row for row in rows if not row.in_text][:_EXTRACTED_ROWS]
        lines = [f"{EXTRACTED_TITLE} _(observed)_:", "", EXTRACTED_NOTE, ""]
        if shown:
            table = self._as_written(lambda: _extracted_rows(shown, self.ctx))
            lines.extend([*(self.notes.moved(row) for row in table), ""])
        in_text = sum(row.in_text for row in rows)
        past = len(rows) - in_text - len(shown)
        rest = [
            f"{count:,} {what if count == 1 else many}"
            for count, what, many in (
                (past, "more row", "more rows"),
                (in_text, "address only a text names", "addresses only a text names"),
            )
            if count
        ]
        if rest:
            lines.extend([f"_In the evidence bundle: {' and '.join(rest)}._", ""])
        return [*lines, *_extracted_unread(self.report)]

    def _channels(self) -> list[str]:
        channels = self.report.c2_channels
        if not channels:
            return []
        lines = [
            _row("Channel", "Protocol", "Endpoint(s)", "Encryption", "Message format"),
            _divider(5),
        ]
        from malspark.reporting.section_agreement import channel_cells

        for index, ch in enumerate(channels, 1):
            fmt = " / ".join(part for part in (ch.beacon_format, ch.packet_layout) if part)
            refs = list(ch.evidence_refs) + ([ch.evidence_ref] if ch.evidence_ref else [])
            # A value cell the agreement question answers, by its id (T-881).
            cells = channel_cells(index)
            lines.append(
                _row(
                    self._cell(ch.name) + self.notes.marker(refs),
                    self._answered_cell(ch.protocol, cells["protocol"]),
                    "; ".join(_endpoint(e) for e in ch.endpoints) or "-",
                    self._answered_cell(ch.encryption, cells["encryption"]),
                    self._answered_cell(fmt, cells["packet_layout"]),
                )
            )
        return [*lines, ""]

    def _message_examples(self) -> list[str]:
        """An annotated example of each message the recorded protocol facts lay out.

        A channel whose recorded message format is ``name=value`` fields gets
        each field on its line with what its conversion holds, and the value of
        a configuration item of the same name. Nothing is added that the record
        does not hold; with no such format there is no example. An observed
        request is the requests table's row, printed once.
        """
        ctx = self.ctx
        config = {
            str(item.key).strip().lower(): item
            for item in (self.ta.configuration if self.ta is not None else [])
            if str(item.key).strip()
        }
        lines: list[str] = []
        for ch in self.report.c2_channels:
            for source in (ch.beacon_format, ch.packet_layout):
                fields = message_fields(source or "")
                if not fields:
                    continue
                width = max(len(f"{name}={value}") for name, value, _ in fields)
                rows = []
                for name, value, words in fields:
                    said = words
                    item = config.get(name.lower())
                    if item is not None:
                        said += (
                            f"; a configuration item of the same name holds {_one_line(item.value)}"
                        )
                    rows.append(f"{name}={value}".ljust(width + 2) + said)
                lines.extend(
                    [
                        f"Message example, {self._line(ch.name)}, as its recorded format lays it "
                        "out:",
                        "",
                        *_fenced(ctx.plain("\n".join(rows)), "text"),
                        "",
                    ]
                )
                break
        return lines

    def _no_channel_of_the_sample(self) -> bool:
        """Whether every observed request is known to be another's and no traffic is the sample's.

        A process the sandbox records the sample's tree acting on may act for it, and one whose
        lineage is disputed, or that a part of a view alone names, is not known to be another's.
        Nor is an observed address whose maker the record does not state.
        """
        net = self.report.network
        if net is None or self.report.c2_channels:
            return False
        rows: list[NetworkURL | NetworkDomain | NetworkIP] = [*net.urls, *net.domains, *net.ips]
        observed = [row for row in rows if row.source == "sandbox"]
        if any(row.sample_process_tree for row in observed) or any(
            ACTED_ON_BY_THE_SAMPLE in held.model_dump_json()
            for held in (*observed, *net.named_beside.values())
        ):
            return False
        if any(
            row.sample_process_tree is None and not row.unlisted_processes
            for row in observed
            if isinstance(row, NetworkIP)
        ):
            return False
        requests = [row for row in observed if isinstance(row, NetworkURL)]
        return bool(requests) and all(
            row.sample_process_tree is False
            and row.made_by is not None
            and not (row.made_by.disputed or row.made_by.more)
            for row in requests
        )

    def _requests(self) -> list[str]:
        net = self.report.network
        once = self.notes.marker(requests_source(self.report))
        whose, table = _observed_requests(
            self.report, self.ctx.plain, status=False, cite=self.notes.marker
        )
        lines: list[str] = []
        if table:
            said = " ".join(filter(None, ("Requests", whose, f"_(observed)_{once}:")))
            lines.extend([said, "", *table, ""])
        if self._no_channel_of_the_sample():
            lines.extend([NO_CHANNEL_OF_THE_SAMPLE, ""])
        if net is not None and (net.ja3_fingerprints or net.ja3s_fingerprints):
            prints = [f"JA3 {_code_span(_one_line(j))}" for j in net.ja3_fingerprints]
            prints += [f"JA3S {_code_span(_one_line(j))}" for j in net.ja3s_fingerprints]
            said = f"TLS fingerprints {TLS_MAKER_UNSTATED} _(observed)_: "
            lines.extend([said + ", ".join(prints) + ".", ""])
        return lines

    # -- 7. conclusion -----------------------------------------------------

    def conclusion(self) -> str:
        report = self.report
        lines = [_heading(self._no(7), "Conclusion"), ""]
        from malspark.reporting.category_words import stated_none

        said = f"The sample is assessed as {self._verdict()}"
        category = self._category()
        if stated_none(category):
            # A category the judge states as none takes no article: printed as stated (T-719).
            said += f", category: {category}"
        elif category:
            said += f", a {category}"
        family = self._family()
        said += (
            f", attributed to the family {family}"
            if family != "none attributed"
            else ", with no family attributed"
        )
        severity = report.severity
        if severity is not None:
            said += f", at {_one_line(severity.rating).lower()} severity"
        lines.append(_paragraph_line(said + "."))
        composed = self.ta.analyst_conclusion if self.ta is not None else None
        if composed is not None:
            # The platform's verdict sentence, then the composer's paragraphs in
            # place of the judge's words, which are the bundle's; the platform's
            # findings on the verdict stay. A conclusion every sentence of which
            # was left out says so, and the judge's words stay the bundle's (T-555).
            lines.append("")
            paragraphs = [p for p in re.split(r"\n\s*\n", composed.body.strip()) if p.strip()]
            written = self._passage_prose(
                paragraphs,
                [
                    composed.evidence_refs if index == len(paragraphs) - 1 else ()
                    for index in range(len(paragraphs))
                ],
                "conclusion",
            )
            written = [paragraph for paragraph in written if paragraph.strip()]
            if not written:
                written = [_LEFT_OUT_WHOLE.format(what="conclusion", verb="was")]
            for paragraph in written:
                lines.extend([paragraph, ""])
            # A sentence of the words it replaces that a check left a mark on, or
            # that names a value printed nowhere else.
            severity, stored = report.severity, report.conclusion
            replaced = " ".join(
                text
                for text in (
                    severity.business_impact if severity is not None else "",
                    stored.text if stored is not None else "",
                )
                if text and text.strip()
            )
            kept = self._judge_kept(self._kept_sentences(replaced), severity, stored)
            if kept:
                lines.extend([self._prose(kept), ""])
            # The platform's own fields stay beside them.
            if severity is not None and severity.likely_targets:
                targets = ", ".join(_one_line(t) for t in severity.likely_targets)
                lines.extend([f"Likely targets: {targets}.", ""])
            if stored is not None and stored.sophistication_rating:
                lines.extend([f"Sophistication: {_one_line(stored.sophistication_rating)}.", ""])
            if self.ctx.verdict_findings:
                lines.extend([*self._findings(self.ctx.verdict_findings), ""])
            return "\n".join([*lines, _behind("conclusion", self.ctx.keep)])
        if severity is not None and severity.business_impact.strip():
            impact = self._judge_said("business_impact", severity.business_impact)
            if impact.strip():
                lines.extend(["", self._prose(impact)])
        if severity is not None and severity.likely_targets:
            targets = ", ".join(_one_line(t) for t in severity.likely_targets)
            lines.extend(["", f"Likely targets: {targets}."])
        stored = report.conclusion
        if stored is not None and stored.sophistication_rating:
            lines.extend(["", f"Sophistication: {_one_line(stored.sophistication_rating)}."])
        if stored is not None and stored.text.strip():
            text = self._judge_said("conclusion", stored.text)
            if text.strip():
                lines.extend(["", self._prose(text)])
        if self.ctx.verdict_findings:
            lines.extend(["", *self._findings(self.ctx.verdict_findings)])
        return "\n".join([*lines, "", _behind("conclusion", self.ctx.keep)])

    # The judge's texts section 7 prints, by field, as the agreement round labels them, and
    # the field's own name, which a text of it stands under.
    _JUDGE_TEXTS = {
        "business_impact": ("7. Conclusion, the judge's severity rationale", "business impact"),
        "conclusion": ("7. Conclusion, the judge's conclusion", "conclusion"),
    }

    def _judge_said(self, name: str, text: str, whole: str = "") -> str:
        """``text``, the judge's field ``name`` as section 7 prints it, without each sentence
        the agreement question left out, each counted; ``whole`` the field where section 7
        prints part of it (T-613)."""
        label, field_name = self._JUDGE_TEXTS[name]
        said, cut = self._as_said(
            f"judge.{name}",
            label,
            text,
            JUDGE_WRITER,
            sorted(entry_ids_in(text)),
            (field_name,),
            whole,
        )
        self.left += cut
        return said

    def _judge_kept(self, kept: list[str], severity: Any, stored: Any) -> str:
        """The judge's sentences section 7 keeps beside a composed conclusion, in their order,
        each under the field it stands in (:meth:`_judge_said`, the field its writer's whole
        text), without each one the agreement question left out."""
        fields = {
            "business_impact": severity.business_impact if severity is not None else "",
            "conclusion": stored.text if stored is not None else "",
        }
        impact = fields["business_impact"]
        by_field = {"business_impact": [s for s in kept if impact and s in impact]}
        by_field["conclusion"] = [s for s in kept if s not in by_field["business_impact"]]
        standing: set[str] = set()
        for name, found in by_field.items():
            if str(fields[name] or "").strip():
                said = self._judge_said(name, " ".join(found), str(fields[name]))
                standing.update(sentence for sentence in found if sentence in said)
        return " ".join(sentence for sentence in kept if sentence in standing)

    # -- 8. detection ------------------------------------------------------

    def detection(self) -> str:
        lines = [_heading(8, "Detection"), ""]
        self._prints("host_identifiers")
        lines.extend(self._indicators())
        lines.extend(self._rules())
        from malspark.reporting.detection_signatures import hunting_query

        hunting = [rec for rec in self.report.defensive_recommendations if rec.detection]
        query = hunting_query(self.report)
        if hunting or query:
            lines.extend(["### 8.3 Hunting guidance", ""])
            lines.extend(
                _prose_item(
                    self._line(rec.detection)
                    + (f" ({_one_line(rec.technique_id)})" if rec.technique_id else "")
                )
                for rec in hunting
            )
            if hunting:
                lines.append("")
        if query:
            lines.extend(
                [
                    "Hunting query: the requests the sample's code sends, to any host but the "
                    "ones published above; a match is a candidate for more of its "
                    "infrastructure. Built from the published user agents and URL paths, in "
                    "neutral field names to map to a web proxy's log, and not run against any "
                    "log.",
                    "",
                ]
            )
            fenced = _fenced("\n".join(query), "text")
            fenced[1] = self.ctx.keep(fenced[1])
            lines.extend([*fenced, ""])
        return "\n".join([*lines, _behind("detection", self.ctx.keep)])

    def _indicators(self) -> list[str]:
        """The indicator table: every row of the IOC table but an unexported observation.

        A value the run does not export that only an observation pass recorded
        — a name or an address a capture or a strings pass saw, bound to no
        code and named by no model — is counted here and listed in the
        bundle's indicator section with the reason. Every other row is printed,
        with what recovered it and the publish rule's answer where it does not
        export the value.
        """
        from malspark.reporting.renderers.stix_renderer import publishes
        from malspark.reporting.stated_host_values import (
            created_in_code_alone,
            ends_not_marked,
            identifier_values,
        )

        report, ctx = self.report, self.ctx
        rows: list[tuple[str, str, str]] = []
        seen: set[str] = set()
        recorded: dict[str, int] = {}
        for ioc in ctx.iocs:
            exported = publishes(ioc.published)
            if not exported and str(ioc.source or "") in _OBSERVED_ONLY:
                recorded[str(ioc.source)] = recorded.get(str(ioc.source), 0) + 1
                continue
            seen.add(ioc.value.strip().lower())
            value = (
                defang(ioc.value, ioc.kind or "")
                if ioc.kind in _NETWORK_KINDS
                else ctx.plain(ioc.value)
            )
            # A value the code passes to an API argument: where the code
            # decoded and loaded it, which its context (the call) does not say.
            # The whole chain is the bundle's.
            origin = self._bound_origin(ioc) if exported else ""
            role = "; ".join(
                part
                for part in (
                    ctx.context(ioc),
                    origin,
                    ends_not_marked(ioc.published),
                    created_in_code_alone(ioc.published),
                    f"recovered by {ctx.recovered(ioc)}" if ioc.recovered_by else "",
                    _observed_cell(ioc.observed_in, ctx),
                )
                if part
            )
            cited = _EV_RE.findall(f"{ioc.context} {origin} {ioc.recovered_by}")
            ids = [i for i in ioc.evidence_ids or ctx.holders_of(ioc) if i not in cited]
            role += self.notes.marker(ids)
            if not exported:
                answer = ctx.plain(_one_line(ioc.published or "")).strip() or "not exported"
                role += self._why_not_exported(value, answer)
            rows.append((ctx.value(ioc.type), value, role or "-"))
        identifiers = list(self.ta.host_identifiers) if self.ta is not None else []
        answers = _identifier_answers(report)
        carried = matched = several = 0
        others = self._table_values()
        values = identifier_values(identifiers, report)
        for index, item in enumerate(identifiers, start=1):
            answer = answers[index - 1] if index <= len(answers) else ""
            stated = values[index - 1]
            # A row the rule publishes is the IOC table's row above.
            if stated.strip().lower() in seen or publishes(answer):
                continue
            # A row that cites nothing, or whose value none of its cited entries
            # holds whole, is the bundle's, which prints it with the finding (T-555);
            # one a cited entry holds inside a longer run is printed as any other. A
            # row whose value is a flagged
            # sentence's text is the bundle's too, and is counted by whether it
            # carries the finding itself (T-844).
            # One a cited entry holds some of the values of is printed, the others named.
            partly = ctx.identifier_partly.get(index, ())
            numbered = index in ctx.identifier_findings or (
                index in ctx.identifier_unheld and not partly
            )
            if numbered or self._flagged_whole(item.value):
                if numbered or self._carries_finding(
                    item, item.kind, *([item.purpose] if item.purpose.strip() else [])
                ):
                    carried += 1
                else:
                    matched += 1
                continue
            if _runs_over_a_string(item.kind, stated, others):
                several += 1
                continue
            seen.add(stated.strip().lower())
            role = (
                self._line(item.purpose, item.evidence_refs)
                if item.purpose.strip()
                else self.notes.marker(item.evidence_refs) or "-"
            )
            state = ctx.publish_state(stated).strip()
            said = ctx.plain(_one_line(answer)).strip() or _IDENTIFIER_NOT_EXPORTED
            role += self._why_not_exported(
                ctx.plain(_one_line(stated)), said, f"; {state[1:-1]}" if state else ""
            ) + self._not_borne_out(partly)
            rows.append((self._cell(item.kind), ctx.plain(_one_line(stated)), role))
        lines = ["### 8.1 Indicators of compromise", ""]
        if not rows:
            lines.extend(["No indicator was extracted in this run.", ""])
        else:
            lines.extend([_row("Type", "Value", "Role"), _divider(3)])
            for kind, value, role in rows:
                lines.append(_row(kind, _code_span(value), role))
            lines.append("")
        said_out = _left_out_lines(carried, matched, several, "host identifier row")
        if said_out:
            lines.extend([*said_out, ""])
        if recorded:
            # Named by the source the indicator table records for each (T-780).
            count = sum(recorded.values())
            sources = sorted(recorded)
            named = (
                f"the source {sources[0]}"
                if len(sources) == 1
                else "the source "
                + " or ".join(f"{source} ({recorded[source]})" for source in sources)
            )
            lines.extend(
                [
                    f"{count} further value{'s' if count != 1 else ''}, recorded with {named}, "
                    f"{'are' if count != 1 else 'is'} not exported; the bundle lists each with "
                    "the reason.",
                    "",
                ]
            )
        if self.rows_left.get(shapes.EXPORT_REASONS):
            title = "Indicators of compromise"
            lines.extend(
                [
                    f'Why a value is marked "{UNPUBLISHED_STATE}" is in the evidence bundle '
                    f"({self._in_the_bundle(title)}; where that section does not hold one, the "
                    f"appendix “{MOVED_TITLE}” does).",
                    "",
                ]
            )
        rid = _one_line(stored_report_id(report) or "{report_id}")
        lines.extend(
            [
                "Network values are defanged for reading. The machine-readable outputs carry "
                "the exported values live: the STIX 2.1 "
                f"bundle ({_code_span(f'/reports/{rid}/stix')}), the indicator list "
                f"({_code_span(f'/reports/{rid}/iocs')}) and the MISP attributes of the JSON "
                f"report ({_code_span(f'/reports/{rid}/full')}).{self._not_in_stix()}",
                "",
            ]
        )
        return lines

    def _not_in_stix(self) -> str:
        """The exported values the STIX bundle carries no object for, by type; ``""`` for none."""
        from malspark.reporting.renderers.stix_renderer import INDICATOR_ROLE, publishes

        kinds = Counter(
            _one_line(self.ctx.value(ioc.type))
            for ioc in self.ctx.iocs
            if ioc.source != "identity" and publishes(ioc.published) and ioc.role != INDICATOR_ROLE
        )
        if not kinds:
            return ""
        named = ", ".join(f"{kind} ({count})" for kind, count in sorted(kinds.items()))
        return f" The STIX bundle leaves out {sum(kinds.values())} of them: {named}."

    def _why_not_exported(self, value: str, answer: str, state: str = "") -> str:
        """The publish rule's answer beside a value it does not export, and the ``state`` of
        a value inside it; the state alone where the reasons are the bundle's."""
        said = f"{_inline_safe(answer, pipes=False, plain=self.ctx.plain)}{state}"
        if not self.leaves(shapes.EXPORT_REASONS) or not answer.startswith("no"):
            return f" _({said})_"
        self._leave_row(shapes.EXPORT_REASONS, _code_span(value), said)
        return f" _({UNPUBLISHED_STATE})_"

    def _table_values(self) -> list[str]:
        """The value of every configuration and identifier row, as the tables state it."""
        ta = self.ta
        if ta is None:
            return []
        return [
            *(str(row.value) for row in ta.configuration),
            *(str(row.value) for row in ta.host_identifiers),
        ]

    def _rules(self) -> list[str]:
        """Each drafted rule by name and what checking it against the sample found.

        A rule a file engine ran against the sample prints its body in the
        appendix only where its strings matched it; one no engine runs on a
        file (a behaviour or traffic rule) prints its body there too. Each
        printed rule carries a Precision line (``precision_line``). A rule that
        matched by its hash alone, was not checked, did not match or did not
        compile is named here with the reason (``analyst_print_gate``) and
        printed in the bundle. Either sentence is the one the rule's record
        carries (``rule_standing``). A format left without a draft says why
        (``drafts_not_built``).
        """
        from malspark.reporting.rule_matches_said import (
            WHAT_A_MATCH_IS,
            engine_matches,
            matches_sentence,
        )

        matched = engine_matches(self.report)
        rules = self.report.detection_signatures
        not_built = self.report.drafts_not_built
        if not rules and not matched and not not_built:
            return []
        lines = ["### 8.2 Detection rules", ""]
        # The matched rules the report rests on, by name, one line an engine;
        # the others are counted and their rows are the bundle's.
        if matched:
            lines.extend([WHAT_A_MATCH_IS, ""])
        for engine in matched:
            said = matches_sentence(
                self.ctx.value(engine.engine, pipes=True),
                [_code_span(self.ctx.plain(name)) for name in engine.named],
                engine.others,
                engine.unopened,
                by_name=engine.by_name,
                where="the bundle",
            )
            lines.append(_item(said + self.notes.marker(list(engine.evidence_ids))))
        if matched and (rules or not_built):
            lines.append("")
        for rule in rules:
            kind = _one_line(rule.kind).upper()
            status = "does not compile" if rule.compile_error else "compiles"
            said = f"**{kind}** {_code_span(_one_line(rule.name))} — {status}."
            checked = _sample_check_line(rule, self.ctx)
            if checked:
                said += f" {checked}"
            # A body printed here carries what it was measured on; one that is
            # not says why, and the bundle prints it. The sentence is the one
            # the rule's record carries (``rule_standing``).
            said += f" {rule_standing(rule)[1]}"
            if rule.kind == "yara":
                said += _stored_left_out(rule)
            lines.append(_item(said))
        lines.extend(
            _item(self.ctx.inline(_one_line(not_drafted_sentence(item)))) for item in not_built
        )
        printed = sum(1 for rule in rules if self._printed(rule))
        if rules and self.leaves(shapes.RULE_BODIES):
            lines.extend(
                [
                    "",
                    "The rules are drafted from templates over this report's own values and "
                    "reviewed by no analyst; their bodies are in the evidence bundle. Test a rule "
                    "before deploying it.",
                ]
            )
        elif printed:
            # Counted where the appendix prints some of the bodies only (T-780).
            where = (
                "The rule bodies are in the appendix."
                if printed == len(rules)
                else f"The bodies of {printed} of these {len(rules)} rules are in the appendix, "
                "the others' in the bundle."
            )
            lines.extend(["", f"{where} Test a rule before deploying it."])
        return [*lines, ""]

    def _bound_origin(self, ioc: Any) -> str:
        """Where the code decoded and loaded a value it passes to an API argument, or ``""``.

        Read from the report's binding record (``reporting.call_bindings``) on
        a row of the call-binding source: the blob's file offset, the place
        that loads it, the function it is in, the routine it is given to and
        the import or slot the call is made through, with a note for the
        decoder's entry. Any other row gives ``""``.
        """
        from malspark.reporting.call_bindings import BOUND_SOURCE, bound_value

        if str(getattr(ioc, "source", "") or "") != BOUND_SOURCE:
            return ""
        bound = bound_value(self.report, str(ioc.kind or ""), ioc.value)
        if bound is None or not bound.site:
            return ""
        # Each place and name the binding holds by the inline rule, set into
        # the platform's words.
        v = self.ctx.value
        said = "decoded" + (
            f" from the blob at file offset {v(bound.offset)}" if bound.offset else ""
        )
        said += f", loaded at {v(bound.site)}"
        said += f" in the function at {v(bound.function)}" if bound.function else ""
        said += (
            f" and given to the routine called at {v(bound.decoder_call)}"
            if bound.decoder_call
            else ""
        )
        # How the call is named, which the context's API name does not say.
        if bound.imported_as:
            said += f", the call made through the import {v(bound.imported_as)}"
        elif bound.slot:
            said += f", the call made through the slot {v(bound.slot)}"
        return said + self.notes.marker([bound.entry] if bound.entry else [])

    @staticmethod
    def _printed(rule: Any) -> bool:
        return analyst_print_gate(rule) is None

    # -- 9. recommendations ------------------------------------------------

    def recommendations(self) -> str:
        recs = self.report.defensive_recommendations
        if self.leaves(shapes.RECOMMENDATIONS_WITHOUT_AN_ENTRY):
            stand = [rec for rec in recs if self._has_a_reason(rec)]
            if len(stand) < len(recs):
                rest = [rec for rec in recs if rec not in stand]
                self._move(lambda: ["### Recommendations", "", *self._recommended(rest)])
            if recs and not stand and not recommends_nothing(self.report):
                return ""
            recs = stand
        lines = [_heading(self._no(9), "Recommendations"), ""]
        if not recs:
            lines.append(
                NO_ACTION_RECOMMENDED
                if recommends_nothing(self.report)
                else "The report model gave no recommendation in this run."
            )
        else:
            lines.extend(self._recommended(recs))
        return "\n".join([*lines, "", _behind("recommendations", self.ctx.keep)])

    def _recommended(self, recs: Sequence[DefensiveRecommendation]) -> list[str]:
        """The recommendations as a table, the most urgent first."""
        lines = [_row("Priority", "Category", "Action", "Rationale", "Technique")]
        lines.append(_divider(5))
        order = {"P0": 0, "P1": 1, "P2": 2}
        for rec in sorted(recs, key=lambda r: order.get(r.priority, 9)):
            lines.append(
                _row(
                    rec.priority,
                    rec.category.replace("_", " "),
                    self._line(rec.action),
                    self._line(rec.rationale),
                    rec.technique_id or "-",
                )
            )
        return lines

    def _has_a_reason(self, rec: DefensiveRecommendation) -> bool:
        """Whether a recommendation under this verdict rests on the run: it is no hunting
        guidance, and its words cite an entry the run's index holds."""
        cited = {i.lower() for i in entry_ids_in(f"{rec.action}\n{rec.rationale}")}
        return rec.category != "edr_hunting" and not cited.isdisjoint(
            {row.id.lower() for row in self.report.evidence_index}
        )

    # -- 10. ATT&CK --------------------------------------------------------

    def attack(self) -> str:
        from malspark.extractors.capability_matrix import tactic_names
        from malspark.reporting.renderers.markdown import _is_mbc_id, _tactic_key

        report = self.report
        lines = [_heading(10, "MITRE ATT&CK mapping"), ""]
        self._prints("procedures")
        # A writing that does not return leaves no procedure words.
        self.procedure_words = {}
        self._words_writing = {}
        self._claim_dated = False
        mappings = {m.technique_id: m for m in report.ttp_mappings}
        # The composer's one sentence per technique, where it wrote one.
        self._procedures = {
            p.technique_id.strip().upper(): p
            for p in (self.ta.technique_procedures if self.ta is not None else [])
            if p.procedure.strip()
        }
        # The techniques whose procedure the agreement question left out: their row prints
        # "-", never an analyst claim that did not pass the question (T-600).
        self._procedures_left = {
            p.technique_id.strip().upper()
            for index, p in enumerate(
                self.ta.technique_procedures if self.ta is not None else [], 1
            )
            if not p.procedure.strip() and self.ctx.left_out(f"procedures.{index}")
        }
        rows: list[str] = []
        seen: set[str] = set()
        held: list[str] = []
        names = tactic_names(report)
        # The reasons this page shortens to fit, counted as each is cut (``_held``, ``_status``).
        self.shortened = 0
        for cell in sorted(report.capability_matrix, key=_tactic_key):
            if _is_mbc_id(cell.technique_id) or cell.technique_id in seen:
                continue
            seen.add(cell.technique_id)
            if cell.not_published or not cell.technique_id_valid:
                held.append(self._held(cell))
                continue
            claim = str(cell.evidence[0]) if cell.evidence else ""
            tactic = names.get(cell.tactic) or cell.tactic_name or cell.tactic or "-"
            rows.append(
                _row(
                    _one_line(tactic),
                    cell.technique_id,
                    _one_line(cell.technique_name),
                    self._procedure(
                        claim,
                        _EV_RE.findall(" ".join(map(str, cell.evidence))),
                        cell.technique_id,
                    )
                    + self._status(cell.technique_id, cell.note),
                    self._evidence(cell),
                )
            )
        for tid, mapping in mappings.items():
            if tid in seen:
                continue
            seen.add(tid)
            claim = str(mapping.evidence_quotes[0]) if mapping.evidence_quotes else ""
            rows.append(
                _row(
                    _one_line(
                        names.get(mapping.tactic) or mapping.tactic_name or mapping.tactic or "-"
                    ),
                    tid,
                    _one_line(mapping.technique_name),
                    self._procedure(claim, _EV_RE.findall(" ".join(mapping.evidence_quotes)), tid)
                    + self._status(tid, ""),
                    self._evidence(mapping),
                )
            )
        if rows:
            lines.extend(
                [_row("Tactic", "ID", "Technique", "Procedure", "Evidence"), _divider(5), *rows]
            )
        else:
            lines.append("No ATT&CK technique is published in this run.")
        if held:
            lines.extend(
                [
                    "",
                    f"{len(held)} further technique{'s were' if len(held) != 1 else ' was'} named "
                    "and not published, each with the reason (the claims behind each are in the "
                    "bundle):",
                    "",
                    *held,
                ]
            )
        if self.rows_left.get(shapes.TECHNIQUE_NOTES):
            title = "MITRE ATT&CK mapping"
            lines.extend(
                [
                    "",
                    "How the run decided a technique, and which sandbox signatures tag it, is in "
                    f"the evidence bundle ({self._in_the_bundle(title)}).",
                ]
            )
        noted = judge_cut_note(self.shortened, report)
        if noted:
            lines.extend(["", noted])
        if self._claim_dated:
            lines.extend(["", f"_{BEFORE_RULE}_"])
        section = "\n".join([*lines, "", _behind("attack", self.ctx.keep)])
        self.procedure_words = self._words_writing
        return section

    def _attack_in_one_line(self) -> str:
        """What the run decided of the techniques, counted; the bundle lists each."""
        from malspark.reporting.renderers.markdown import _is_mbc_id

        report = self.report
        published = {row.technique_id: row.technique_name for row in report.ttp_mappings}
        held: set[str] = set()
        for cell in report.capability_matrix:
            if _is_mbc_id(cell.technique_id):
                continue
            if cell.technique_id_valid and not cell.not_published:
                published.setdefault(cell.technique_id, cell.technique_name)
            else:
                held.add(cell.technique_id)
        held -= published.keys()
        title = "MITRE ATT&CK mapping"
        n, k = len(held), len(published)
        # A published technique speaks against this verdict: named, never only counted.
        value = partial(self.ctx.value, pipes=True)
        names = [
            f"{value(tid)}{f' ({value(name)})' if name else ''}"
            for tid, name in sorted(published.items())[:_RULES_NAMED]
        ]
        if k > len(names):
            names.append(f"{k - len(names)} more")
        said = (
            f"{k} ATT&CK technique{' is' if k == 1 else 's are'} published in this run "
            f"({', '.join(names)})"
            if k
            else "No ATT&CK technique is published in this run"
        )
        if n:
            said += (
                f"; {n} {'further ' if k else ''}{'was' if n == 1 else 'were'} named and not "
                "published"
            )
        where = self._in_the_bundle(title)
        each = f": the evidence bundle lists {'it' if n + k == 1 else 'each'}" if n + k else ""
        why = f" with the reason ({where})" if n else (f" ({where})" if k else "")
        return "\n".join([_heading(self._no(10), title), "", f"{said}{each}{why}."])

    def _held(self, cell: Any) -> str:
        """A technique named and not published, with the status the single-file report gives it."""
        from malspark.reporting.judge_reasons import JUDGE_REASON_WIDTH, status_cuts, status_parts
        from malspark.schemas.isr_models import UNVERIFIED_TECHNIQUE_MARKER

        if not cell.technique_id_valid:
            status = f"unverified id ({UNVERIFIED_TECHNIQUE_MARKER})"
        else:
            # The judge's reason as printed: a sentence the agreement question left out is
            # counted, and the reason printed without it (T-613).
            raw = status_parts(cell.not_published, JUDGE_REASON_WIDTH, lambda text: [(text, False)])
            # Where each cut mark the platform sets in it starts: a reason's, and the cut
            # status's, the one piece the platform sets in it.
            at = [0]
            for piece, _set in raw:
                at.append(at[-1] + len(piece))
            reason, cut, printed = self._judge_words(
                f"attack_note.{cell.technique_id.strip().upper()}",
                f"ATT&CK table, the reason {cell.technique_id} is not published",
                "".join(piece for piece, _set in raw),
                cell.technique_id,
                cell.not_published,
                [
                    *reason_marks(cell.not_published),
                    *(at[index] for index, (_piece, set_) in enumerate(raw) if set_),
                ],
            )
            self.left += cut
            # A quote: the cut and its marks are made on the record's characters, and each
            # piece between them is written as text (``_quote_written``).
            if cut:
                after = raw[-1][0] if raw[-1][1] else ""
                words = (
                    reason[: len(reason) - len(after)]
                    if after and reason.endswith(after)
                    else reason
                )
                parts = _value_parts(words, self.ctx.plain)
                parts += [(after, True)] if words != reason else []
                # The cut marks the reason printed holds: none a bracket left out held.
                shortened = printed
            else:
                parts = status_parts(
                    cell.not_published,
                    JUDGE_REASON_WIDTH,
                    lambda text: _value_parts(text, self.ctx.plain),
                )
                shortened = status_cuts(
                    cell.not_published,
                    JUDGE_REASON_WIDTH,
                    lambda text: _value_parts(text, self.ctx.plain),
                )
            self.shortened += shortened
            shown = _quote_written(parts)
            status = "claimed, not published" + (f": {shown}" if shown.strip() else "")
        return _item(
            f"{cell.technique_id} {_one_line(cell.technique_name)}: {status}"
            + self._status(cell.technique_id, "")
            + self._evidence_bracket(cell)
        )

    def _evidence_bracket(self, row: Any) -> str:
        """`` (evidence: …)`` after a technique's row, or nothing where it has no evidence: no
        entry, no sandbox item, no source cited for an absence (T-719)."""
        words = self._evidence(row)
        return "" if words in (NOT_RECORDED, NO_LEDGER_ENTRY) else f" (evidence: {words})"

    def _evidence(self, row: Any) -> str:
        """A technique's evidence as this report cites: one note listing the
        entries its statements cite (``technique_evidence``), the sandbox items
        among its sources beside it, named apart, or that it has neither; ``-``
        for a row stored before the set was recorded that names neither."""
        ids = technique_evidence_ids(row)
        marker = self.notes.marker(ids) if ids else ""
        cited = [marker] if marker else (None if ids is None else [])
        return evidence_words(cited, technique_sandbox_items(row))

    def _status(self, technique_id: str, note: str) -> str:
        """What the single-file report says beside a published row's status, or ``""``.

        How little a rule match stands behind a technique only a rule matched,
        and the row's own note. The platform's unresolved findings about it are
        the bundle's, which prints the single-file report's status whole (T-555).
        """
        said: list[str] = []
        shortened = self.shortened
        rule_only = self.ctx.rule_only.get(technique_id)
        if rule_only:
            said.append(self.ctx.plain(_one_line(rule_only)))
        # The judge's answer when asked is how the row was decided, the
        # bundle's (T-555).
        if note and not note.lower().startswith(judge_kept_note("").lower()):
            # The judge's words: a sentence the agreement question left out is counted (T-613).
            shown, cut, printed = self._judge_words(
                f"attack_note.{technique_id.strip().upper()}",
                f"ATT&CK table, the judge's note on {technique_id}",
                judge_reasons_shown(note)[0],
                technique_id,
                note,
                reason_marks(note),
            )
            self.left += cut
            if shown.strip():
                said.append(_quote_written(_value_parts(shown, self.ctx.plain), pipes=False))
                # A reason the note prints in part is counted where it is cut, unless the
                # bracket that held its cut is left out.
                self.shortened += printed
        # Under which detonations a further detonation's signatures tag it.
        mapping = next(
            (m for m in self.report.ttp_mappings if m.technique_id == technique_id), None
        )
        observed = _technique_mark_cell(mapping, self.ctx) if mapping else ""
        if observed:
            said.append(observed)
        if self.leaves(shapes.TECHNIQUE_NOTES) and (said or note):
            if said:
                self._leave_row(shapes.TECHNIQUE_NOTES, technique_id, "; ".join(said))
            # What limits a row stays with it, in a few words.
            said = [self.ctx.plain(_one_line(rule_only))] if rule_only else []
            said += [
                _quote_written(_value_parts(part, self.ctx.plain), pipes=False)
                for part in limits_of(note, mapping)
            ]
            self.notes_shortened += self.shortened - shortened
            self.shortened = shortened
        return f" _({'; '.join(said)})_" if said else ""

    def _procedure(self, claim: str, ids: list[str], technique_id: str = "") -> str:
        """The composer's procedure for the technique, else its first claim's first sentence;
        the words the cell prints recorded by the technique's id, ``""`` where it prints
        ``-`` (:func:`printed_procedures`)."""
        words: list[str] = []
        cell = self._procedure_cell(claim, ids, technique_id, words)
        self._words_writing[technique_id] = words[0] if words else ""
        return cell

    def _procedure_line(self, text: Any, ids: Iterable[Any], words: list[str]) -> str:
        """:meth:`_line` for a procedure cell, the words it keeps put in ``words``: its
        sentences left standing, without their citations, white space folded."""
        kept = self._unflagged(_one_line(text))
        if not kept.strip():
            return "-"
        words.append(" ".join(_CITATION_RUN.sub("", kept).split()))
        return _one_line(self.notes.moved(self.ctx.plain(kept), ids))

    def _procedure_cell(
        self, claim: str, ids: list[str], technique_id: str, words: list[str]
    ) -> str:
        written = self._procedures.get(technique_id.strip().upper())
        if technique_id.strip().upper() in self._procedures_left:
            return "-"
        sentence = _first_sentence(_CITATION_RUN.sub("", claim))
        # A first sentence a check left standing is the bundle's: the written
        # procedure stands, or nothing (T-555).
        if self._flagged_whole(_first_sentence(claim)) or self._flagged_whole(sentence):
            if written is not None:
                return self._procedure_line(written.procedure, written.evidence_refs, words)
            return "-"
        # A first sentence naming a value printed nowhere else stays in place
        # of the written procedure.
        if written is not None and not self._keeps(sentence):
            return self._procedure_line(written.procedure, written.evidence_refs, words)
        if not sentence:
            return "-" + self.notes.marker(ids)
        said, cut = self._as_said(
            f"attack_claim.{technique_id.strip().upper()}",
            f"ATT&CK table, the claim sentence printed for {technique_id}",
            sentence,
            ANALYST_WRITER,
            ids,
            self._technique(technique_id),
            # The claim the table prints the first sentence of.
            _CLAIM_NUMBER.sub("", _one_line(_CITATION_RUN.sub("", claim)).strip()),
            claim,
        )
        if cut:
            # Left out by the agreement question: the written procedure stands, or nothing,
            # and the sentence is counted (T-613).
            self.left += cut
            if written is not None:
                return self._procedure_line(written.procedure, written.evidence_refs, words)
            return "-"
        line, mark = self._procedure_line(said, ids, words), self.ctx.before_mark(claim)
        if line == "-" or not mark:
            return line
        self._claim_dated = True
        words[-1] += mark
        return line + mark

    # -- 11. limitations ---------------------------------------------------

    def limitations(self, undiscussed_as: str = "", further: Sequence[str] = ()) -> str:
        """Section 11. ``undiscussed_as`` is what is said of the claims not discussed, where
        the report prints less than the whole one, and ``further`` its last items."""
        from malspark.reporting.claim_coverage import undiscussed_counted
        from malspark.reporting.limitation_inventory import NOT_DISCUSSED, undiscussed_sentence
        from malspark.reporting.unnamed_statements import findings_unnamed_sentence

        undiscussed_as = undiscussed_as or NOT_DISCUSSED
        last = [*(_item(line) for line in further), ""] if further else []
        report, ctx = self.report, self.ctx
        said: list[str] = []
        if report.verdict_not_assessed:
            said.append(f"No verdict was assessed: {_one_line(report.verdict_not_assessed)}.")
        if report.verdict_not_given:
            said.append(f"No verdict was given: {_one_line(report.verdict_not_given)}.")
        if report.degraded_mode:
            said.append(_degraded_sentence(report, ctx))
        if unnamed := findings_unnamed_sentence(report):
            said.append(unnamed)
        if report.limitation_inventory is not None:
            return self._measured_limitations(
                report.limitation_inventory, said, undiscussed_as, last
            )
        partial = ctx.partial_sentence().strip()
        if partial:
            said.append(partial)
        count = len(report.degradation_reasons)
        if count:
            said.append(
                f"The run recorded {count} limitation{'s' if count != 1 else ''}, each with its "
                "reason and remedy in the bundle."
            )
        if not ctx.sandbox_observed:
            said.append(
                "Without a sandbox observation, what the sample does is read from its code and "
                "was not watched running."
            )
        sent = self._left_the_machine()
        if sent:
            said.append(sent)
        undiscussed = list(getattr(report, "claims_not_discussed", None) or [])
        if undiscussed:
            said.append(
                undiscussed_sentence(len(undiscussed), undiscussed_counted(report), undiscussed_as)
            )
        composed = self.ta.analyst_limitations if self.ta is not None else None
        if composed is not None:
            # The composer's scoped paragraph, then every sentence of the
            # platform's own: its caveats, its counts and what the report leaves
            # to the bundle. A paragraph every sentence of which was left out
            # says so (T-555).
            kept = said
            paragraph = self._prose(
                " ".join(composed.body.split()), composed.evidence_refs, passage="limitations"
            )
            if not paragraph.strip():
                paragraph = _LEFT_OUT_WHOLE.format(what="limitations", verb="were")
            if kept:
                paragraph += " " + _paragraph_line(" ".join(kept))
            lines = [_heading(self._no(11), ANALYST_LIMITATIONS_TITLE), "", paragraph]
            return "\n".join([*lines, "", *last, _behind("limitations", self.ctx.keep)])
        if not said and not last:
            said.append("The run recorded no limitation.")
        lines = [_heading(self._no(11), ANALYST_LIMITATIONS_TITLE), ""]
        if said:
            lines.extend([_paragraph_line(" ".join(said)), ""])
        return "\n".join([*lines, *last, _behind("limitations", self.ctx.keep)])

    def _left_the_machine(self) -> str:
        """What left this machine, as the run's disclosure record states it, in the bundle
        block's own words (``disclosure.left_the_machine``), or ``""`` (T-719)."""
        from malspark.analysis.disclosure import left_the_machine

        record = (self.report.run_summary or {}).get("disclosure")
        ctx = self.ctx
        # Each host the sentence names is a code span set in after the rest of
        # it is written by the inline rule (:func:`_placed`).
        (said,) = _placed(
            lambda word: [left_the_machine(record, word)],
            lambda text: ctx.value(_one_line(text), pipes=True),
            lambda host: _emphasis_escaped(ctx.plain(ctx.host_kept(host))),
            record,
        )
        return said

    def _measured_limitations(
        self,
        inventory: LimitationInventory,
        said: list[str],
        undiscussed_as: str,
        last: Sequence[str],
    ) -> str:
        """Section 11 of a report that holds the limitations inventory: each row of it that
        states a limit, one line each from the inventory's own templates, then the
        composer's paragraph, the platform's verdict and degraded-run sentences, and
        ``last``."""
        from malspark.reporting.claim_coverage import undiscussed_counted
        from malspark.reporting.limitation_inventory import LIST_LABEL, printed_rows

        report = self.report
        ctx = self.ctx
        undiscussed = list(getattr(report, "claims_not_discussed", None) or [])
        # A tool's name, a sandbox's section name, a reason the run recorded and an
        # entry the row names are each written by the inline rule, as the bundle
        # writes them; the template's citations become notes.
        rows = printed_rows(
            inventory,
            quote=lambda text: f'"{ctx.value(" ".join(str(text).split()))}"',
            name=ctx.value,
            entry=lambda held: ctx.value(held, pipes=True),
            claims_not_discussed=len(undiscussed),
            claims_counted=undiscussed_counted(report),
            undiscussed_as=undiscussed_as,
        )
        lines = [_heading(self._no(11), ANALYST_LIMITATIONS_TITLE), ""]
        # What left this machine, from the run's own disclosure record: a row of the list,
        # after the inventory's, which no count cuts (T-719).
        sent = self._left_the_machine()
        if rows or sent:
            lines.extend([LIST_LABEL, ""])
            listed = [_item(self.notes.moved(_one_line(row.text))) for row in rows]
            listed += [_item(sent)] if sent else []
            lines.extend(listed)
            lines.append("")
            # The list names what it measured, it describes nothing: what it names is
            # not printed elsewhere for the keep rules (``_keeps``, ``_statements``).
            self.measured_list = listed
        composed = self.ta.analyst_limitations if self.ta is not None else None
        paragraph = ""
        if composed is not None:
            # The composer's paragraph: what the list does not state. A paragraph
            # every sentence of which was left out says so (T-555).
            paragraph = self._prose(
                " ".join(composed.body.split()), composed.evidence_refs, passage="limitations"
            )
            if not paragraph.strip():
                paragraph = _LEFT_OUT_WHOLE.format(what="limitations", verb="were")
        if said:
            paragraph = " ".join(p for p in (paragraph, _paragraph_line(" ".join(said))) if p)
        if not rows and not paragraph and not last:
            paragraph = "The run recorded no limitation."
        if paragraph:
            lines.extend([paragraph, ""])
        return "\n".join([*lines, *last, _behind("limitations", self.ctx.keep)])

    # -- appendix ----------------------------------------------------------

    def _named(self) -> re.Pattern[str] | None:
        """The run's analysts' identifier names (``composer_pro.agent_names``), or ``None``."""
        names = agent_names(self.report)
        if not names:
            return None
        # As written and as a whole token: "win32" names an analyst, "Win32 API" and
        # "win32.dll" do not.
        return re.compile(
            r"(?<![\w.-])(?:"
            + _PIPE.join(re.escape(name) for name in names)
            + r")(?![\w-]"
            + _PIPE
            + r"\.\w)"
        )

    @staticmethod
    def _claims_out(sentence: str) -> tuple[str, bool]:
        """``sentence`` without the claim numbers that stand apart from it, and whether it
        stands without the rest (:meth:`_without_markers`). A claim number inside a
        quoted string is the sample's, and read as none; one inside a string only
        one reading of its quotes makes leaves the sentence out (:class:`_Shield`)."""
        stands = True
        for bracketed in _CLAIM_BRACKETED:
            sentence, sure = _sub_unquoted(bracketed, lambda m: "", sentence)
            stands = stands and sure

        def clause(found: re.Match[str]) -> str:
            nonlocal stands
            if found.group(1).strip().lower() in _CLAIM_CARRIES:
                stands = False
                return found.group(0)
            return found.group(1)

        sentence, sure = _sub_unquoted(_CLAIM_CLAUSE, clause, sentence)
        stands = stands and sure
        shield = _Shield.of(sentence)
        for found in _CLAIM.finditer(sentence):
            ref = found.group(0)
            quoted = shield.at(found.start())
            if quoted is None:
                stands = False
            if quoted is not False or _CLAIM_QUANTITY.match(sentence, found.end()):
                continue
            # A claim number capitalised, opening the sentence, after a word that
            # makes it one claim of the debate ("the claim 17 path", "peer claim
            # 31", "my round-0 claims 20 and 51"), or singular with no word after
            # it is the analyst's; "claims 2 victims" is the sample's.
            if (
                ref[0] == "C"
                or found.start() == 0
                or _CLAIM_OWNER.search(_word_before(sentence, found.start()))
                or (
                    not ref.lower().startswith("claims")
                    and not _WORD_NEXT.match(sentence, found.end())
                )
            ):
                stands = False
        return sentence, stands

    @staticmethod
    def _holds_one_taken_back(text: str) -> bool:
        """Whether ``text`` says outside a quoted string that a claim was taken back."""
        shield = _Shield.of(text)
        return any(shield.at(m.end() - 1) is not True for m in _TAKEN_BACK.finditer(text))

    def _without_markers(
        self, text: str, named: re.Pattern[str] | None, *, as_written: bool | None = None
    ) -> tuple[str, int]:
        """``text`` as the appendix prints it, and how many of its sentences were left out.

        What the debate wrote of a claim is taken out where the sentence stands
        without it: an outcome label ("Verdict: CONFIRMED.", "CONFIRMED, …"), a
        claim number in brackets or closing a phrase ("the channel of CLAIM
        26"), an analyst's name in brackets. A sentence that does not stand
        without one ("the routines are in CLAIM 43", "CONFIRMED in structure.",
        "as static_r2 found") is left out and counted. Words of the sample are
        never read as markers: only claim numbers, the outcome words and the
        run's analysts' names are.

        A text that says REJECTED or REFUTED of a claim keeps every sentence and
        every outcome label as written, and is left out whole where one of its
        sentences does not stand without a claim number or a name.
        ``as_written`` says so of a sentence of such a text; read from ``text``
        where it is not given.
        """
        kept: list[str] = []
        left = 0
        said = sentences(text)
        if as_written is None:
            as_written = self._holds_one_taken_back(text)
        for sentence in said:
            label = None
            if not as_written:
                label = _VERDICT_LEAD.match(sentence) or _OUTCOME_LABEL.match(sentence)
            if label:
                sentence = sentence[label.end() :]
                if not sentence:
                    continue
                sentence = sentence[0].upper() + sentence[1:]
            elif (
                not as_written
                and _OUTCOME_HEAD.match(sentence)
                and not _VALUE.search(_OUTCOME_WORD.sub("", sentence))
            ):
                left += 1
                continue
            for bracketed in () if as_written else _OUTCOME_BRACKETED:
                sentence = bracketed.sub("", sentence)
            sentence, stands = self._claims_out(sentence)
            if named is not None:
                # The stop the bracket held stays where it stood: "FILE_Q (static_r2.)
                # Next" reads "FILE_Q. Next". A name inside a quoted string is the
                # sample's, as a claim number there is.
                sentence, sure = _sub_unquoted(
                    re.compile(
                        _RUN_START
                        + r"\s*\(\s*(?:"
                        + named.pattern
                        + r")\s*(?P<stop>[.,;:!?]?)\s*\)"
                    ),
                    _stop,
                    sentence,
                )
                sentence = sentence.strip()
                shield = _Shield.of(sentence)
                stands = (
                    stands
                    and sure
                    and all(shield.at(m.start()) is True for m in named.finditer(sentence))
                )
            if not stands:
                if as_written:
                    return "", len(said)
                left += 1
                continue
            kept.append(sentence)
        return " ".join(kept), left

    def _ruled_on_no_import(self) -> dict[str, list[dict[str, Any]]]:
        """The rules of each technique of the ATT&CK section whose rules all matched no import."""
        static = self.report.static
        ruled = rules_on_no_import(static.api_technique_hits if static else ())
        cells = {cell.technique_id for cell in self.report.capability_matrix}
        return {tid: rules for tid, rules in ruled.items() if tid in cells}

    def _statements(self) -> tuple[list[str], int]:
        """The analysts' statements of the ATT&CK section's rule-matched techniques that add a
        value: each fact once, so one whose values the report already prints is left out.

        A statement is printed without what the debate wrote of a claim
        (:meth:`_without_markers`), and adds a value only by what it prints;
        the second value counts the sentences left out of the statements whose
        facts add one. The bundle prints every statement whole.
        """
        from malspark.reporting.renderers.markdown import _is_mbc_id, _tactic_key

        report = self.report
        ruled = self._ruled_on_no_import()
        # A value section 11's measured list names is named there, not discussed (T-601).
        before = self.described(self.written) if self.before is None else self.before
        have = set(_VALUE.findall("\n".join(before)))
        named = self._named()
        # The values of refuted statements alone: no fact, so said nowhere yet.
        refuted: set[str] = set()
        out: list[str] = []
        left = 0
        for cell in sorted(report.capability_matrix, key=_tactic_key):
            # The statements the single-file report prints are these techniques'
            # only (``_no_import_lines``); every other cell's statements are
            # stored and printed nowhere, so the report gains no text here that
            # the single-file report did not print.
            if _is_mbc_id(cell.technique_id) or cell.technique_id not in ruled:
                continue
            for number, statement in enumerate(cell.statements, 1):
                written = _LAYER_LABEL.sub("", str(statement), count=1)
                # The statement's facts: a claim number, an outcome or a name is none.
                facts = _OUTCOME_WORD.sub("", _CLAIM.sub("", written))
                facts = named.sub("", facts) if named is not None else facts
                whole = self._holds_one_taken_back(written)
                known = have | refuted if whole else have
                if not [v for v in _VALUE.findall(facts) if v not in known]:
                    continue
                text, dropped = self._without_markers(written, named, as_written=whole)
                left += dropped
                new = [v for v in dict.fromkeys(_VALUE.findall(text)) if v not in known]
                if len(new) < _NEW_VALUES:
                    continue
                # Each sentence of it the agreement question left out is counted with the
                # rest (T-613).
                text, cut = self._as_said(
                    f"statements.{cell.technique_id}.{number}",
                    f"Appendix, an analyst's statement on {cell.technique_id}",
                    text,
                    ANALYST_WRITER,
                    (),
                    self._technique(cell.technique_id),
                    stored=str(statement),
                    # Each sentence as the appendix prints it, beside the sentence of the
                    # statement it is printed from.
                    readings=[
                        (printed, said)
                        for said in sentences(written)
                        if (printed := self._without_markers(said, named, as_written=whole)[0])
                        and printed != said
                    ],
                )
                left += cut
                # Only what prints counts as printed: a statement left out whole counts none.
                (refuted if whole else have).update(value for value in new if value in text)
                if not text.strip():
                    continue
                out.append(
                    _item(
                        f"{cell.technique_id} {_one_line(cell.technique_name)}: {self._line(text)}"
                    )
                )
        return out, left

    def _rule_bodies(self, printed: list[DetectionRule]) -> list[str]:
        """The body of each rule whose check lets it be printed (``analyst_print_gate``)."""
        if not printed:
            return []
        lines = ["### Detection rules", ""]
        # The bundle's own section on the rules opens with the same words.
        if not self.leaves(shapes.RULE_BODIES):
            lines.append(
                "_Drafted from templates over this report's own values and not reviewed by an "
                "analyst. Each body is printed as written, its network values not defanged, so "
                "it compiles as deployed._"
            )
            lines.append("")
        for rule in printed:
            kind = _one_line(rule.kind).upper()
            lines.extend([f"**{kind}** {_code_span(_one_line(rule.name))}", ""])
            fence = rule.kind if rule.kind in {"yara", "sigma"} else ""
            fenced = _fenced(rule.body.rstrip(), fence)
            fenced[1] = self.ctx.keep(fenced[1])
            lines.extend([*fenced, ""])
        return lines

    def _statement_lines(self) -> list[str]:
        """The analysts' statements that name a value the report prints nowhere else."""
        statements, left = self._statements()
        if not (statements or left):
            return []
        lines = ["### Analyst statements that add detail", ""]
        # A sentence left out is counted: the bundle prints every statement whole.
        said = (
            f"{left} sentence{'' if left == 1 else 's'} of them "
            f"{'was' if left == 1 else 'were'} left out; the bundle prints every statement "
            "whole."
            if left
            else "Every statement is in the bundle."
        )
        ruled = [hit for rules in self._ruled_on_no_import().values() for hit in rules]
        lines.append(
            "_What the analysts wrote naming a technique a rule matched only on "
            f"{names_apart(ruled, 'resolved at runtime')}, where a statement names a value "
            f"this report prints nowhere else. {said}_"
        )
        lines.extend(["", *statements, ""])
        return lines

    def appendix(self) -> str:
        report = self.report
        lines = ["## Appendix", ""]
        printed = [rule for rule in report.detection_signatures if self._printed(rule)]
        if self.leaves(shapes.RULE_BODIES):
            self._move(lambda: self._rule_bodies(printed))
        else:
            lines.extend(self._rule_bodies(printed))
        if self.leaves(shapes.STATEMENTS):
            self._move(self._statement_lines)
        else:
            lines.extend(self._statement_lines())
        if report.references:
            lines.extend(["### References", ""])
            for ref in report.references:
                note = f" — {self.ctx.value(ref.note, pipes=True)}" if ref.note else ""
                target = _link_target(ref.url)
                lines.append(_item(f"[{self.ctx.value(ref.source, pipes=True)}]({target}){note}"))
            lines.append("")
        bundle = self.ctx.keep(f"[{BUNDLE_HTML}]({BUNDLE_HTML}) and [{BUNDLE_JSON}]({BUNDLE_JSON})")
        # The bundle's index lists the calls, not their answers; the sentence
        # says what its rows mark (``Trimmed``), never that an answer is whole:
        # an entry can be served without a part and still not be marked trimmed.
        trimmed = sum(1 for row in report.evidence_index if row.truncated)
        marked = f"{trimmed:,}" if trimmed else "none"
        served = (
            "The evidence endpoint serves each answer as the ledger holds it; the index marks "
            f"{marked} of them trimmed."
        )
        left = (
            "This verdict's report is short: its functionality, network, indicator and detection "
            "sections, its ATT&CK table and each recommendation that cites no evidence entry "
            "stand in the evidence bundle. "
            if self.leaves(shapes.FUNCTIONALITY)
            else ""
        )
        lines.extend(
            [
                "### Evidence bundle",
                "",
                _paragraph_line(
                    f"{left}What this report does not print is in the evidence bundle beside it ("
                    + bundle
                    + "): the observed behaviour and the static properties, the full ATT&CK and "
                    "indicator tables, the analysts' statements, every tool call in its index with "
                    "the parts of the answers the report reads, the run's limitations and its "
                    f"summary. {served} Each numbered note above links to the evidence entries it "
                    "rests on there."
                ),
            ]
        )
        return "\n".join(lines)


def _stored_left_out(rule: DetectionRule) -> str:
    """`` N stored values … left out …``: the stored values the YARA draft does not match on.

    Read from the draft's own closing comment (``detection_signatures.stored_left_out``),
    so a stored report says what its stored draft did.
    """
    from malspark.reporting.detection_signatures import stored_left_out

    rest, reason = stored_left_out(rule)
    if not rest:
        return ""
    why = f" ({reason})" if reason else ""
    return (
        f" {rest} stored value{'s' if rest != 1 else ''} the run read "
        f"{'are' if rest != 1 else 'is'} left out of the draft{why}; the report's JSON lists "
        "every one."
    )
