"""The analyst report prints a sentence a check left standing as the platform decides (T-555).

A sentence flagged only for a value the run does not publish stands with the
platform's fixed state after each such value, in place of any bracket the model
wrote on its publication; one flagged only for a confidence
written as a number stands with the confidence in words; any other is left
out, and the section says how many it left out. A value only a left-out
sentence names brings no replaced text back; a closing section every sentence
of which was left out says so and never falls back to the words it replaced;
the judge's answer when asked is the bundle's. The bundle prints each sentence
with its mark. Every value is a neutral one.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial

import pytest

from malspark.reporting.defang import defang
from malspark.reporting.models import (
    CapabilityBullet,
    CapabilityCell,
    Conclusion,
    FileHashes,
    FlaggedStatement,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.renderers.analyst import UNPUBLISHED_STATE, _with_unpublished_state
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.schemas.isr_models import judge_kept_note
from tests.linear_cost import assert_scales, repeated

UNPUBLISHED = "The beacon also reaches 192.0.2.7 on port 80."
PROCESS = "The ledger holds no listing of 0x5030."
NUMERIC = "It is malware with confidence 0.95."


def _report(**ta: object) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="ef" * 32), file_name="sample.exe"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        technical_analysis=TechnicalAnalysis(**ta),
    )


def _analyst(report: MalwareReport) -> str:
    return MarkdownRenderer(layout=ANALYST).render(report)


def _section(markdown: str, heading: str) -> str:
    return markdown.split(heading, 1)[1].split("\n## ", 1)[0]


def _c2(sentence: str) -> str:
    report = _report(
        command_and_control=TechnicalSubsection(title="C2", body=f"It beacons. {sentence}")
    )
    report.flagged_statements = [
        FlaggedStatement(sentence=sentence, code="report.unpublished_value", label="x")
    ]
    c2 = _section(_analyst(report), "## 6. Command and control")
    assert "**[" not in c2 and "left out" not in c2
    # The bundle marks it, labelled with the state its own IOC table gives (T-782b).
    assert "**[not published by this run: " in MarkdownRenderer(layout=BUNDLE).render(report)
    return c2


# The model's brackets on a value's publication, each contradicting the IOC table
# somewhere; whatever they say, the platform's own state replaces them.
CONTRADICTING = [
    (
        "8.8.8.8",
        "(a published indicator; the sandbox report does say which process made the flows, "
        "no doubt)",
    ),
    (
        "8.8.8.8",
        "(published indicator, though the sandbox report does not say which process made the "
        "flows)",
    ),
    ("c.pki.goog", "(a row of this run's IOC table, no doubt)"),
    ("c.pki.goog", "(published: it is a row of this run's IOC table; not benign)"),
    ("8.8.8.8", "(a published indicator, not exported to STIX)"),
]


@pytest.mark.parametrize(("value", "bracket"), CONTRADICTING)
def test_the_model_s_bracket_on_publication_gives_way_to_the_platform_s_state(
    value: str, bracket: str
) -> None:
    c2 = _c2(f"The flow goes to {value} {bracket} at start.")
    shown = defang(value, "ip" if value[0].isdigit() else "domain")
    assert f"The flow goes to {shown} ({UNPUBLISHED_STATE}) at start." in c2
    # Nothing of the model's bracket is left: the state is the platform's alone.
    line = next(line for line in c2.splitlines() if "The flow goes to" in line)
    assert line == f"It beacons. The flow goes to {shown} ({UNPUBLISHED_STATE}) at start."


def test_a_bare_value_is_given_the_platform_s_state() -> None:
    c2 = _c2(UNPUBLISHED)
    assert f"192[.]0[.]2[.]7 ({UNPUBLISHED_STATE}) on port 80." in c2


def test_a_bracket_not_on_publication_stays_with_the_state_after_it() -> None:
    c2 = _c2("The beacon also reaches 192.0.2.7 (UDP 53) at start.")
    assert f"192[.]0[.]2[.]7 (UDP 53) ({UNPUBLISHED_STATE}) at start." in c2


STATE = f"({UNPUBLISHED_STATE})"


NAMED = f"(bad[.]example[.]net: {UNPUBLISHED_STATE})"


def test_a_paragraph_gives_a_value_the_state_once() -> None:
    first, second = "It reaches 192.0.2.7 first.", "Then 192.0.2.7 and 192.0.2.8 answer."
    third = "Last, 192.0.2.7 (a published indicator) closes."
    report = _report(
        command_and_control=TechnicalSubsection(
            title="C2", body=f"{first} {second} {third}\n\n{first}"
        )
    )
    report.flagged_statements = [
        FlaggedStatement(sentence=sentence, code="report.unpublished_value", label="x")
        for sentence in (first, second, third)
    ]

    c2 = _section(_analyst(report), "## 6. Command and control")

    a, b = "192[.]0[.]2[.]7", "192[.]0[.]2[.]8"
    # A bracket of the model's on publication gives way to the state all the same.
    assert (
        f"It reaches {a} {STATE} first. Then {a} and {b} {STATE} answer. Last, {a} {STATE} closes."
    ) in c2
    assert c2.count(f"It reaches {a} {STATE} first.") == 2


@pytest.mark.parametrize(
    ("sentence", "printed"),
    [
        ("It posts to bad[.]example[.]net for C2.", f"bad[.]example[.]net {STATE} for C2."),
        ("It posts to 198[.]51[.]100[.]7 for C2.", f"198[.]51[.]100[.]7 {STATE} for C2."),
        ("It posts to bad(.)example(.)net for C2.", f"net {STATE} for C2."),
        ("It asks hxxp://198[.]51[.]100[.]7/a/b.php first.", f"/a/b.php {STATE} first."),
    ],
)
def test_a_value_written_defanged_is_given_its_state(sentence: str, printed: str) -> None:
    report = _report(
        command_and_control=TechnicalSubsection(title="C2", body=f"It beacons. {sentence}")
    )
    report.flagged_statements = [
        FlaggedStatement(sentence=sentence, code="report.unpublished_value", label="x")
    ]

    c2 = _section(_analyst(report), "## 6. Command and control")

    assert printed in c2
    assert c2.count(STATE) == 1
    assert "left out" not in c2


@pytest.mark.parametrize(
    ("sentence", "printed"),
    [
        ("It posts to x-bad.example.net.", f"It posts to x-bad.example.net {NAMED}."),
        ("It posts to x-bad.example.net", f"It posts to x-bad.example.net {NAMED}"),
    ],
)
def test_a_value_with_no_place_of_its_own_has_its_state_at_the_end(
    sentence: str, printed: str
) -> None:
    assert _with_unpublished_state(sentence, ["bad.example.net"]) == printed
    assert _with_unpublished_state(
        sentence, ["bad.example.net"], frozenset({"bad.example.net"})
    ) == (sentence)


def _at_the_end(*values: str) -> str:
    return " (" + "; ".join(f"{value}: {UNPUBLISHED_STATE}" for value in values) + ")"


# 203.0.113.5 is published: no state may read as its own, wherever it stands.
@pytest.mark.parametrize(
    ("sentence", "printed"),
    [
        (
            "It opens tcp/192.0.2.7 through 203.0.113.5.",
            "It opens tcp/192[.]0[.]2[.]7 through 203[.]0[.]113[.]5"
            f"{_at_the_end('192[.]0[.]2[.]7')}.",
        ),
        (
            "From 203.0.113.5 it opens tcp/192.0.2.7.",
            f"From 203[.]0[.]113[.]5 it opens tcp/192[.]0[.]2[.]7{_at_the_end('192[.]0[.]2[.]7')}.",
        ),
        (
            "It opens tcp/192.0.2.7, 203.0.113.5 and tcp/192.0.2.9, then tcp/192.0.2.7.",
            "It opens tcp/192[.]0[.]2[.]7, 203[.]0[.]113[.]5 and tcp/192[.]0[.]2[.]9, "
            f"then tcp/192[.]0[.]2[.]7{_at_the_end('192[.]0[.]2[.]7', '192[.]0[.]2[.]9')}.",
        ),
        (
            "It asks dns:bad.example.net through 203.0.113.5.",
            "It asks dns:bad[.]example[.]net through 203[.]0[.]113[.]5"
            f"{_at_the_end('bad[.]example[.]net')}.",
        ),
        # The state of the address the other host stands in is there already.
        (
            "It asks https://a.example.net/r?u=b.example.net from 203.0.113.5.",
            f"It asks hxxps://a[.]example[.]net/r?u=b[.]example[.]net {STATE} "
            "from 203[.]0[.]113[.]5.",
        ),
        # Beside a value with its state in its place, at the end of the sentence.
        (
            "From 203.0.113.5 and tcp/192.0.2.7 it reaches 192.0.2.9.",
            "From 203[.]0[.]113[.]5 and tcp/192[.]0[.]2[.]7 it reaches 192[.]0[.]2[.]9 "
            f"{STATE}{_at_the_end('192[.]0[.]2[.]7')}.",
        ),
        (
            "It opens tcp/2001:db8::7 through 203.0.113.5.",
            f"It opens tcp/2001[:]db8::7 through 203[.]0[.]113[.]5{_at_the_end('2001[:]db8::7')}.",
        ),
    ],
)
def test_a_state_at_the_end_names_its_values_beside_a_published_one(
    sentence: str, printed: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "malspark.reporting.narrative_agent.published_answers",
        lambda report, rows=None: (
            lambda kind, value: "yes" if value == "203.0.113.5" else "no: only a string"
        ),
    )

    line = next(line for line in _c2(sentence).splitlines() if line.startswith("It beacons."))
    assert line == f"It beacons. {printed}"


def test_a_range_has_the_state_of_both_its_ends_at_the_sentence_s_end() -> None:
    sentence = "It scans 192.0.2.7-192.0.2.9 from 203.0.113.5"

    printed = _with_unpublished_state(f"{sentence}.", ["192.0.2.7", "192.0.2.9"])

    assert printed == f"{sentence}{_at_the_end('192[.]0[.]2[.]7', '192[.]0[.]2[.]9')}."


@pytest.mark.parametrize(
    "address",
    [
        "http://ann:pw.example.net@bad.example.net/x",
        "http://ann:p/pw.example.net@bad.example.net/x",
        "ftp-ann:pw.example.net@bad.example.net",
    ],
)
def test_the_user_part_of_an_address_is_not_printed_a_second_time(address: str) -> None:
    sentence = f"It logs in at {address} from 203.0.113.5."

    printed = _with_unpublished_state(sentence, ["pw.example.net", "bad.example.net"])

    assert printed == f"It logs in at {address} from 203.0.113.5 {NAMED}."


def test_a_sentence_with_a_numeric_confidence_too_is_written_with_both() -> None:
    sentence = "It reaches 192.0.2.7 with confidence 0.95."
    report = _report(
        command_and_control=TechnicalSubsection(title="C2", body=f"It beacons. {sentence}")
    )
    report.flagged_statements = [
        FlaggedStatement(sentence=sentence, code=code, label="x")
        for code in ("report.unpublished_value", "report.numeric_confidence")
    ]

    c2 = _section(_analyst(report), "## 6. Command and control")

    assert f"It beacons. It reaches 192[.]0[.]2[.]7 {STATE} with high confidence." in c2
    assert "left out" not in c2


# Each value is placed as a whole token, in any case, after its enclosing token.
@pytest.mark.parametrize(
    ("sentence", "printed"),
    [
        (
            "It contacts 18.8.8.81 and 8.8.8.8.",
            f"It contacts 18[.]8[.]8[.]81 {STATE} and 8[.]8[.]8[.]8 {STATE}.",
        ),
        (
            "It fetches https://evil.example.com/gate.php from evil.example.com.",
            f"It fetches hxxps://evil[.]example[.]com/gate.php from evil[.]example[.]com {STATE}.",
        ),
        (
            "It reaches notevil.example.com and evil.example.com.",
            f"It reaches notevil[.]example[.]com {STATE} and evil[.]example[.]com {STATE}.",
        ),
        (
            "It resolves `evil.example.com` at start.",
            f"It resolves `evil[.]example[.]com` {STATE} at start.",
        ),
        (
            "It resolves 'evil.example.com' at start.",
            f"It resolves 'evil[.]example[.]com' {STATE} at start.",
        ),
        (
            "It resolves EVIL.example.com at start.",
            f"It resolves EVIL[.]example[.]com {STATE} at start.",
        ),
        # A host standing only in a URL or a path: the state after the whole of it.
        (
            "It fetches https://evil.example.com/gate.php over HTTPS.",
            f"It fetches hxxps://evil[.]example[.]com/gate.php {STATE} over HTTPS.",
        ),
        (
            "After the wait it reaches evil.example.com/gate.",
            f"After the wait it reaches evil[.]example[.]com/gate {STATE}.",
        ),
        # Inside a code span or a quotation with spaces: the state after its close.
        (
            "It runs `curl evil.example.com -o x.bin` at start.",
            f"It runs `curl evil[.]example[.]com -o x.bin` {STATE} at start.",
        ),
        (
            'The string "connect to evil.example.com now" is decoded.',
            f'The string "connect to evil[.]example[.]com now" {STATE} is decoded.',
        ),
        # A stray mark opens no span: the state stays after the value.
        (
            "A stray ` mark, then 8.8.8.8 and `cmd /c x` run.",
            f"A stray ` mark, then 8[.]8[.]8[.]8 {STATE} and `cmd /c x` run.",
        ),
        (
            'A 3.5" disk then 8.8.8.8 and "quoted" text.',
            f'A 3.5" disk then 8[.]8[.]8[.]8 {STATE} and "quoted" text.',
        ),
        # A single quotation is a span; an apostrophe is none.
        (
            "It decodes 'connect to evil.example.com now' at start.",
            f"It decodes 'connect to evil[.]example[.]com now' {STATE} at start.",
        ),
        (
            "The sample's C2 is evil.example.com and it's polled.",
            f"The sample's C2 is evil[.]example[.]com {STATE} and it's polled.",
        ),
        # A Markdown link: the state after its target.
        (
            "It links [evil.example.com](https://evil.example.com) here.",
            f"It links [evil[.]example[.]com](hxxps://evil[.]example[.]com) {STATE} here.",
        ),
    ],
)
def test_the_state_is_written_after_the_whole_token(sentence: str, printed: str) -> None:
    line = next(line for line in _c2(sentence).splitlines() if line.startswith("It beacons."))
    assert line == f"It beacons. {printed}"


def test_a_value_inside_a_longer_address_has_its_state_at_the_end() -> None:
    # Inside a longer address, or not in the sentence at all.
    assert (
        _with_unpublished_state("It contacts 18.8.8.81.", ["8.8.8.8"])
        == f"It contacts 18.8.8.81{_at_the_end('8[.]8[.]8[.]8')}."
    )
    assert (
        _with_unpublished_state("It contacts notevil.example.com.", ["evil.example.com"])
        == f"It contacts notevil.example.com{_at_the_end('evil[.]example[.]com')}."
    )
    assert (
        _with_unpublished_state("It contacts 192.0.2.7.", ["evil.example.com"])
        == f"It contacts 192.0.2.7{_at_the_end('evil[.]example[.]com')}."
    )


@pytest.mark.parametrize(
    "tail",
    [
        # Link openers with no closing bracket, and many sharing one closing bracket
        # no target follows: each is read once, not each to its closing bracket.
        lambda size: "[" * size + ".",
        lambda size: "[a" * size + "] x.",
    ],
    ids=["unclosed", "shared-close"],
)
def test_link_openers_are_read_in_linear_time(tail: Callable[[int], str]) -> None:
    assert_scales(
        lambda size: repeated(
            partial(_with_unpublished_state, "It contacts 8.8.8.8 " + tail(size), ["8.8.8.8"]),
            48,
        ),
        1000,
    )


def test_a_numeric_confidence_is_worded_and_another_flag_leaves_its_sentence_out() -> None:
    report = _report(
        packing_obfuscation=TechnicalSubsection(
            title="Packing", body=f"It packs. {NUMERIC} {PROCESS}"
        )
    )
    report.flagged_statements = [
        FlaggedStatement(sentence=NUMERIC, code="report.numeric_confidence", label="0.95"),
        FlaggedStatement(sentence=PROCESS, code="report.process_words", label="ledger"),
    ]
    functionality = _section(_analyst(report), "## 5. Functionality")
    assert "It packs. It is malware with high confidence." in functionality
    assert "0.95" not in functionality and "0x5030" not in functionality
    assert "_1 sentence of this section was left out; the bundle prints each with the reason._" in (
        functionality
    )


def test_a_value_only_a_left_out_sentence_names_brings_no_finding_back() -> None:
    sentence = "The ledger shows it reaches 192.0.2.9."
    report = _report(
        capability_summary=[CapabilityBullet(text="The sample beacons.")],
        command_and_control=TechnicalSubsection(title="C2", body=f"It beacons. {sentence}"),
    )
    report.key_findings = [KeyFinding(text="It contacts 192.0.2.9.")]
    report.flagged_statements = [
        FlaggedStatement(sentence=sentence, code="report.process_words", label="ledger")
    ]
    summary = _section(_analyst(report), "## 1. Executive summary")
    assert "192[.]0[.]2[.]9" not in summary and "192.0.2.9" not in summary


def test_a_closing_section_left_out_whole_says_so_and_never_falls_back() -> None:
    report = _report(
        analyst_conclusion=TechnicalSubsection(title="Conclusion", body=PROCESS),
        analyst_limitations=TechnicalSubsection(title="Limitations", body=""),
    )
    report.conclusion = Conclusion(text="The judge's own unchecked words.")
    report.flagged_statements = [
        FlaggedStatement(sentence=PROCESS, code="report.process_words", label="ledger")
    ]
    report.run_summary = {
        "validation": {
            "unresolved": [
                {"code": "agreement.dropped", "message": "left out", "subject": "limitations"}
            ]
        }
    }
    markdown = _analyst(report)
    conclusion = _section(markdown, "## 7. Conclusion")
    assert "The conclusion the report model wrote was left out" in conclusion
    assert "unchecked words" not in conclusion
    assert "_1 sentence of this section was left out" in conclusion
    limitations = _section(markdown, "## 11. Limitations")
    assert "The limitations the report model wrote were left out" in limitations
    assert "The run recorded no limitation." not in limitations
    assert "_1 sentence of this section was left out" in limitations


def test_the_judge_s_answer_when_asked_is_the_bundle_s() -> None:
    report = _report()
    report.capability_matrix = [
        CapabilityCell(
            tactic="TA0005",
            tactic_name="Defense Evasion",
            technique_id="T1140",
            technique_name="Deobfuscate/Decode Files or Information",
            evidence=["Routine 0xae78 decodes the strings."],
            note=judge_kept_note("the listing shows the decoder"),
        )
    ]
    attack = _section(_analyst(report), "## 10. MITRE ATT&CK mapping")
    assert "| T1140 |" in attack and "kept by the judge" not in attack
    assert "kept by the judge when asked" in MarkdownRenderer(layout=BUNDLE).render(report)


def test_a_flagged_first_sentence_with_its_citations_is_found_and_left_out() -> None:
    claim = "Encrypts each file with ChaCha20 [ev_0002]."
    report = _report()
    report.capability_matrix = [
        CapabilityCell(
            tactic="TA0040",
            tactic_name="Impact",
            technique_id="T1486",
            technique_name="Data Encrypted for Impact",
            evidence=[claim],
        )
    ]
    report.flagged_statements = [
        FlaggedStatement(sentence=claim, code="report.process_words", label="x")
    ]
    row = next(line for line in _analyst(report).splitlines() if "| T1486 |" in line)
    # The Procedure cell; the Evidence cell after it cites the technique's entries.
    assert "ChaCha20" not in row and row.split(" | ")[3] == "-"
