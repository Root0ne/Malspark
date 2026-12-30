"""The verdict decides which parts the analyst report prints; the bundle holds the others whole.

What is held here, over one report that has something in every part:

* a Benign report prints what the file is, why it is benign, what looked suspicious and what
  it is, and what was not looked at, numbered without a gap;
* a Malware report prints every section, without the bodies of the rules, how a technique was
  decided, why a value is not exported, files others wrote and an option stated twice;
* a Suspicious report and one without a verdict print every part;
* whatever the verdict, the report and its bundle hold every sentence and row the whole
  report prints, and the agreement round and the ATT&CK route read the same words;
* a signal has a row only on an entry of the run, and what no row clears, whatever speaks
  against a Benign verdict, is named or counted in the report itself.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.reporting import report_shape
from malspark.reporting.models import (
    C2Channel,
    CapabilityCell,
    ClaimInForceRow,
    ClaimNotDiscussed,
    CliFlag,
    CommandRow,
    ConfigItem,
    DefensiveRecommendation,
    DetectionRule,
    DynamicBehavior,
    EvidenceIndexRow,
    EvidenceSection,
    FileHashes,
    FlowStep,
    HostIdentifier,
    KeyFinding,
    MalwareReport,
    ObservedIn,
    RuleStanding,
    SampleIdentity,
    SandboxSignature,
    TaggingSignature,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.renderers import HtmlRenderer, MarkdownRenderer
from malspark.reporting.renderers.analyst import printed_procedures, verbatim_texts
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, BUNDLE_HTML
from malspark.reporting.renderers.moved_parts import MOVED_TITLE, not_held
from malspark.reporting.signals_explained import (
    EXCERPT_WORDS,
    RESERVED,
    SHORTENED,
    excerpt,
    rule_signals,
)
from malspark.reporting.technique_limits import ONLY_OUTSIDE, limits_of
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY
from tests.linear_cost import assert_scales

VERDICTS = ["Benign", "Suspicious", "Malware"]
BODY = 'rule drafted_one { strings: $a = "unique body text" condition: $a }'
DENIAL = (
    "The matcher's `open remote shell` hit at 0x4010 is a lookup of message names, and no "
    "command text stands there."
)

_FILES = [
    {"operation": "write", "path": path, "size": size, "sha256": digest * 64, **side}
    for path, size, digest, side in (
        ("C:\\out\\note.txt", 10, "1", {SAMPLE_TREE_KEY: True}),
        ("C:\\out\\note.txt", 30, "2", {SAMPLE_TREE_KEY: True}),
        ("C:\\out\\note.txt", 31, "2", {SAMPLE_TREE_KEY: True}),
        ("C:\\out\\others.log", 20, "3", {SAMPLE_TREE_KEY: False}),
        ("C:\\out\\unsaid.log", 20, "4", {}),
    )
]


def _report(verdict: str = "Malware", **given: Any) -> MalwareReport:
    """A report with something in each part a verdict may leave to the bundle."""
    report = MalwareReport(
        identity=SampleIdentity(
            hashes=FileHashes(sha256="ab" * 32, md5="cd" * 16, sha1="ef" * 20),
            file_name="sample.exe",
        ),
        verdict=verdict,
        overall_confidence=0.85,
        generated_at=datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
        executive_summary="The file lists messages by name [ev_0002].",
        key_findings=[KeyFinding(text="It names its messages.", evidence_ids=["ev_0002"])],
        technical_analysis=TechnicalAnalysis(
            execution_flow=[
                FlowStep(order=1, action="It reads its options.", evidence_refs=["ev_0002"]),
                FlowStep(order=2, action="It opens a pipe.", evidence_refs=["ev_0003"]),
            ],
            configuration=[ConfigItem(key="sleep", value="450 s", evidence_refs=["ev_0003"])],
            packing_obfuscation=TechnicalSubsection(
                title="Packing",
                body="Routine 0xae78 decodes each string [ev_0002].",
                evidence_refs=["ev_0002"],
            ),
            commands=[
                CommandRow(name="--quiet", description="prints nothing", evidence_refs=["ev_0002"])
            ],
            cli_flags=[
                CliFlag(flag="--quiet", description="says no word"),
                CliFlag(flag="--only-a-flag", description="stands once"),
            ],
            host_identifiers=[
                HostIdentifier(kind="mutex", value="unique-mutex-name", purpose="a gate")
            ],
        ),
        dynamic=DynamicBehavior(file_operations=_FILES),
        c2_channels=[C2Channel(name="https", protocol="HTTPS", evidence_refs=["ev_0003"])],
        capability_matrix=[
            CapabilityCell(
                tactic="TA0005",
                tactic_name="Defense Evasion",
                technique_id="T1140",
                technique_name="Deobfuscate/Decode Files or Information",
                evidence=["Routine 0xae78 decodes the strings [ev_0002]."],
                note="carried forward: the further turn neither wrote it again nor withdrew it",
            ),
            CapabilityCell(
                tactic="TA0002",
                tactic_name="Execution",
                technique_id="T1055",
                technique_name="Process Injection",
                not_published="no producer claimed it",
            ),
        ],
        defensive_recommendations=[
            DefensiveRecommendation(
                priority="P1",
                category="firewall",
                action="Check the digest against the vendor's release.",
                rationale="The signature was not verified [ev_0002].",
            ),
            DefensiveRecommendation(
                priority="P2",
                category="edr_hunting",
                action="Hunt for the pipe name.",
                rationale="It is opened [ev_0003].",
            ),
            DefensiveRecommendation(
                priority="P2", category="firewall", action="Watch hosts.", rationale="In general."
            ),
        ],
        detection_signatures=[DetectionRule(kind="yara", name="drafted_one", body=BODY)],
        evidence_index=[
            EvidenceIndexRow(id=f"ev_000{n}", agent="static", tool="tool") for n in range(1, 6)
        ],
    )
    return report.model_copy(update=given)


def _with_signals(*claims: tuple[str, str], verdict: str = "Benign", **row: Any) -> MalwareReport:
    """``_report`` with one matched rule and the claims (words, entries) in force about it."""
    standing = {
        "places": 1,
        "opened": 1,
        "opened_in": ["ev_0003"],
        "techniques": ["T1059.003"],
        "where": "at 0x4010",
        "denied_by": "static claim 1",
        **row,
    }
    return _report(
        verdict,
        sections=[
            EvidenceSection(
                key="capa_capabilities",
                title="Matcher capabilities",
                kind="table",
                columns=["Namespace", "Rule", "ATT&CK", "MBC"],
                rows=[["", name, "", ""] for name in ("open remote shell", "contain loop")],
                evidence_ids=["ev_0004"],
            )
        ],
        rule_standings=[
            RuleStanding(
                table="capa_capabilities",
                tool="Matcher",
                rule="open remote shell",
                entries=["ev_0004"],
                **standing,
            ),
            RuleStanding(
                table="capa_capabilities",
                tool="Matcher",
                rule="contain loop",
                entries=["ev_0004"],
                places=1,
            ),
        ],
        claims_in_force=[
            ClaimInForceRow(agent="static", claim_number=n, claim=text, evidence_ref=ref)
            for n, (text, ref) in enumerate(claims, 1)
        ],
    )


def _undiscussed() -> ClaimNotDiscussed:
    return ClaimNotDiscussed(agent="static", claim_number=1, claim="It opens a pipe.")


def _analyst(report: MalwareReport) -> str:
    return MarkdownRenderer(layout=ANALYST).render(report)


def _bundle(report: MalwareReport) -> str:
    return MarkdownRenderer(layout=BUNDLE).render(report)


def _whole(report: MalwareReport, monkeypatch: pytest.MonkeyPatch) -> str:
    """The analyst report where no verdict leaves a part out."""
    with monkeypatch.context() as patch:
        patch.setattr(report_shape, "SHAPES", {})
        return _analyst(report)


def _headings(text: str) -> list[str]:
    return [line[3:] for line in text.splitlines() if line.startswith("## ")]


# -- a Benign report -----------------------------------------------------------


def test_a_benign_report_prints_its_parts_numbered_without_a_gap() -> None:
    text = _analyst(_with_signals((DENIAL, "ev_0003")))
    assert "rendering failed" not in text
    assert _headings(text) == [
        "1. Executive summary",
        "2. Introduction and scope",
        "3. Sample metadata",
        "4. Execution flow",
        "5. What looked suspicious and what it is",
        "6. Conclusion",
        "7. Recommendations",
        "8. MITRE ATT&CK mapping",
        "9. Limitations",
        "Appendix",
    ]
    for moved in (
        "mermaid",
        "unique-mutex-name",
        "0xae78",
        "unique body text",
        "Hunt for the pipe",
    ):
        assert moved not in text, moved
        assert moved in _bundle(_with_signals((DENIAL, "ev_0003"))), moved
    for kept in ("ab" * 32, "cd" * 16, "ef" * 20):
        assert kept in text


def test_a_benign_report_says_the_techniques_in_one_line() -> None:
    said = _analyst(_report("Benign")).split("MITRE ATT&CK mapping\n", 1)[1].split("\n## ", 1)[0]
    assert len([line for line in said.splitlines() if line.strip()]) == 1
    assert "1 " in said and "evidence bundle" in said and "| T1140 |" not in said


def test_a_recommendation_stands_under_benign_on_an_entry_alone() -> None:
    text = _analyst(_report("Benign"))
    assert "Check the digest against the vendor's release." in text
    assert "Watch hosts." not in text and "Hunt for the pipe name." not in text
    assert "Watch hosts." in _bundle(_report("Benign"))
    none = _report("Benign", defensive_recommendations=_report().defensive_recommendations[1:])
    assert "Recommendations" not in " ".join(_headings(_analyst(none)))


@pytest.mark.parametrize("verdict", ["Suspicious", "Malware"])
def test_no_other_verdict_prints_the_table_of_signals(verdict: str) -> None:
    assert "What looked suspicious" not in _analyst(
        _with_signals((DENIAL, "ev_0003"), verdict=verdict)
    )


# -- the signals ---------------------------------------------------------------


def _limits(report: MalwareReport) -> str:
    return _analyst(report).split("Limitations\n", 1)[1].split("\n## ", 1)[0]


def _signals(report: MalwareReport) -> str:
    text = _analyst(report)
    title = "What looked suspicious and what it is"
    return text.split(title, 1)[1].split("\n## ", 1)[0] if title in text else ""


def test_a_denied_match_has_a_row_with_its_place_finding_and_entry() -> None:
    row = next(
        line
        for line in _signals(_with_signals((DENIAL, "ev_0003"))).splitlines()
        if "open remote shell" in line
    )
    assert row.startswith("| Matcher rule `open remote shell` (T1059.003) | at 0x4010 |")
    assert "| Signal | Place | What is said of it | Evidence |" in _signals(
        _with_signals((DENIAL, "ev_0003"))
    )
    assert "is a lookup of message names" in row
    assert re.search(r"\[\[\d+\]\]", row)


@pytest.mark.parametrize(
    ("claim", "row"),
    [
        # No entry, an entry no index holds, and the rule's own answer alone.
        ((DENIAL, ""), {}),
        ((DENIAL, "ev_0099"), {}),
        ((DENIAL, "ev_0004"), {}),
        # The claims disagree, and nobody denies it.
        ((DENIAL, "ev_0003"), {"denied_by": "static claim 1 (disputed)"}),
        ((DENIAL, "ev_0003"), {"supported_by": ["code claim 2"]}),
        ((DENIAL, "ev_0003"), {"denied_by": ""}),
    ],
)
def test_a_signal_without_an_entry_has_no_row_and_is_counted(
    claim: tuple[str, str], row: dict[str, Any]
) -> None:
    report = _with_signals(claim, **row)
    assert _signals(report) == ""
    assert "What looked suspicious" not in _analyst(report)
    limits = _limits(report)
    if row.get("supported_by"):
        assert "Matched rules on which the claims disagree: `open remote shell`." in limits
        assert "Further matched rules, counted and not named here: 1 of Matcher" in limits
    elif row.get("denied_by"):
        assert "Matched rules on which the claims disagree: `open remote shell`." in limits
    else:
        assert "Matched rules, counted and not named here: 2 of Matcher" in limits


def test_the_limitations_count_only_what_has_no_row() -> None:
    limits = _limits(_with_signals((DENIAL, "ev_0003")))
    assert "atched rules without a row in §5: 1 of Matcher" in limits
    assert "does not explain" not in limits and "stay open" not in limits


def test_a_long_claim_is_cut_at_a_sentence_that_speaks_of_the_rule() -> None:
    long = " ".join([f"Item {n} says something else at length." for n in range(20)])
    said = _signals(_with_signals((f"{long} {DENIAL} {long}", "ev_0003")))
    row = next(line for line in said.splitlines() if "open remote shell" in line)
    finding = row.split(" | ")[2]
    assert finding.startswith("… The matcher's") and "Item 0" not in finding
    assert finding.endswith("… (40 sentences left out)")


@pytest.mark.parametrize(("sides", "explained"), [((False, False), True), ((False, True), False)])
def test_a_signature_is_explained_where_every_hit_is_outside_the_tree(
    sides: tuple[bool, bool], explained: bool
) -> None:
    report = _report(
        "Benign",
        dynamic=DynamicBehavior(
            sandbox_signatures=[
                SandboxSignature(name="Writes to another process", sample_process_tree=side)
                for side in sides
            ]
        ),
        sections=[
            EvidenceSection(
                key="sandbox_signatures",
                title="Sandbox signatures",
                kind="table",
                columns=["Signature"],
                rows=[["Writes to another process"]],
                evidence_ids=["ev_0005"],
            )
        ],
    )
    assert ("`Writes to another process`" in _signals(report)) is explained
    assert ("Raised by processes outside" in _signals(report)) is explained
    assert ("`Writes to another process`" in _limits(report)) is not explained


def test_a_match_an_analyst_holds_right_is_named_under_benign() -> None:
    said = "The match is right: the code starts cmd.exe with a socket."
    held = _with_signals((said, "ev_0003"), denied_by="", supported_by=["static claim 1"])
    assert "Matched rules an analyst holds right: `open remote shell`." in _limits(held)
    assert "1 of Matcher" in _limits(held)
    first = _analyst(held).split("## 2.", 1)[0]
    assert "An analyst holds 1 matched rule right: see §" in first
    disputed = _with_signals((DENIAL, "ev_0003"), denied_by="static claim 1 (disputed)")
    assert "The claims disagree on 1 matched rule: see §" in _analyst(disputed)
    assert "matched rule" not in _analyst(_with_signals((DENIAL, "ev_0003"))).split("## 2.")[0]


def test_a_rule_of_an_undeclared_tool_is_counted_under_benign() -> None:
    report = _with_signals((DENIAL, "ev_0003"))
    report.rule_standings.append(
        RuleStanding(table="rules_by_shape", tool="newcomer", rule="odd thing", entries=["ev_0005"])
    )
    assert "1 of Matcher (of 1 no agent opened the code), 1 of newcomer" in _limits(report)


def test_a_cut_claim_keeps_the_sentence_that_takes_its_denial_back() -> None:
    filler = " ".join(f"Item {n} says something else at length." for n in range(12))
    back = "However the routine also starts cmd.exe with a socket, which was not explained."
    report = _with_signals((f"{DENIAL} {filler} {back}", "ev_0003"))
    row = next(line for line in _signals(report).splitlines() if "open remote shell" in line)
    assert "lookup of message names" in row and back in row
    assert " … However" in row and "(12 sentences left out)" in row
    assert "stay open beside their row in §5: `open remote shell`" in _limits(report)


@pytest.mark.parametrize(
    "late",
    ["Who calls it stayed out of reach.", "I haven\u2019t decompiled the caller.", "The end."],
)
def test_a_row_that_leaves_a_sentence_out_leaves_its_rule_open(late: str) -> None:
    filler = " ".join(f"Item {n} says something else at length." for n in range(12))
    limits = _limits(_with_signals((f"{DENIAL} {filler} {late}", "ev_0003")))
    assert "stay open beside their row in §5: `open remote shell`" in limits
    assert "its row prints the claim in part" in limits


@pytest.mark.parametrize(
    "doubt",
    [
        "I haven\u2019t decompiled the caller.",
        "The caller wasn't read.",
        "It has not been fully analysed.",
        "It was not independently verified.",
        "A real shell is not ruled out.",
        "I am not sure of it.",
        "The question remains open.",
        "The evidence is insufficient.",
        "This rests on structure, so confidence is capped.",
        "This is not a full function analysis.",
        "I withdraw this denial.",
        "That was wrong: the match is right.",
    ],
)
def test_a_doubt_in_other_words_leaves_the_rule_open(doubt: str) -> None:
    limits = _limits(_with_signals((f"{DENIAL} {doubt}", "ev_0003")))
    assert "`open remote shell` (a claim on it holds a doubt or a reservation)" in limits


@pytest.mark.parametrize(
    "denial",
    [
        DENIAL,
        "The `open remote shell` label is refuted: the routine maps numbers to fixed names.",
        "The `open remote shell` hit doesn't start a command; it is a constant-pattern match.",
        "The `open remote shell` hit is a table: no command text appears in the file.",
    ],
)
def test_a_plain_denial_clears_the_rule(denial: str) -> None:
    assert "stay open" not in _limits(_with_signals((denial, "ev_0003")))


@pytest.mark.parametrize(
    ("other", "is_open"),
    [
        ("The `open remote shell` hit is unidentified and has to be looked at.", True),
        ("The `open remote shell` hit stands at 0x4010.", False),
        ("Whether the archive is whole is not known.", False),
    ],
)
def test_a_doubt_of_a_claim_that_only_names_the_rule_leaves_it_open(
    other: str, is_open: bool
) -> None:
    report = _with_signals((DENIAL, "ev_0003"), (other, "ev_0002"), named_by=["static claim 2"])
    why = "`open remote shell` (another claim on it holds a doubt or a reservation)"
    assert (why in _limits(report)) is is_open


@pytest.mark.parametrize("entry", ["", "ev_0004", "ev_0002"])
def test_a_doubt_of_a_second_denial_is_read_whatever_it_cites(entry: str) -> None:
    second = "The `open remote shell` hit is not supported, but the caller was not read."
    report = _with_signals(
        (DENIAL, "ev_0003"), (second, entry), denied_by="static claim 1, static claim 2"
    )
    assert "a claim on it holds a doubt or a reservation" in _limits(report)
    assert "(1 further claim on this rule)" in _signals(report)


def test_a_row_counts_the_further_claims_on_its_rule() -> None:
    other = "Nobody has looked at who reaches the `open remote shell` hit."
    given = [(DENIAL, "ev_0003"), (other, "ev_0002"), (other, "")]
    named = ["static claim 2", "static claim 3", "static claim 9"]
    assert "(2 further claims on this rule)" in _signals(_with_signals(*given, named_by=named))
    assert "further claim" not in _signals(_with_signals(*given))


def test_a_doubt_the_report_does_not_print_leaves_the_rule_open() -> None:
    doubt = "Who calls it is not known."
    report = _with_signals((f"{DENIAL} {doubt}", "ev_0003"))
    (signal,) = rule_signals(report, lambda claim: (claim.replace(f" {doubt}", ""), 1))
    assert doubt not in signal.finding and "(1 sentence left out)" in signal.finding
    assert signal.open == (RESERVED, SHORTENED)


def test_a_claim_past_the_bound_says_that_it_is_cut() -> None:
    each = " ".join(["The `open remote shell` hit is no shell, as its table of names shows."] * 40)
    row = _with_signals((each, "ev_0003")).rule_standings[0]
    said = excerpt(each, row)
    assert said is not None and said.left > 0
    assert len(said.text.split()) <= EXCERPT_WORDS + 1
    assert "its row prints the claim in part" in _limits(_with_signals((each, "ev_0003")))


@pytest.mark.parametrize(
    ("claim", "has_row"),
    [
        ("T1059.003 does not follow from the code read.", True),
        ("Nothing at FUN_140004010 runs a command.", True),
        ("The archive format is an old one.", False),
    ],
)
def test_a_row_stands_on_a_sentence_that_speaks_of_its_rule(claim: str, has_row: bool) -> None:
    report = _with_signals((claim, "ev_0003"))
    assert (claim in _signals(report)) is has_row
    assert ("2 of Matcher" in _limits(report)) is not has_row


@pytest.mark.parametrize(
    ("claim", "row", "why"),
    [
        (
            "The `open remote shell` hit may be a false positive; the code was not read far.",
            {},
            "a claim on it holds a doubt or a reservation",
        ),
        (
            DENIAL,
            {"denied_by": "static claim 1 (at 0x4010)", "places": 5},
            "denied at some of its 5 places",
        ),
        (
            DENIAL,
            {"denied_by": "", "technique_denied_by": "static claim 1"},
            "its technique is denied, not the match",
        ),
    ],
)
def test_a_match_not_denied_whole_stays_open_beside_its_row(
    claim: str, row: dict[str, Any], why: str
) -> None:
    report = _with_signals((claim, "ev_0003"), **row)
    assert "`open remote shell`" in _signals(report)
    assert f"stay open beside their row in §5: `open remote shell` ({why})" in _limits(report)


def test_a_match_in_another_file_is_not_placed_in_the_sample() -> None:
    report = _with_signals((DENIAL, "ev_0003"), places=0, where="", elsewhere=["ev_0004"], opened=0)
    assert "| in another file than the sample |" in _signals(report)


def _signatures(*rows: tuple[str, int | None, bool | None]) -> MalwareReport:
    return _report(
        "Benign",
        dynamic=DynamicBehavior(
            sandbox_signatures=[
                SandboxSignature(name=name, severity=severity, sample_process_tree=side)
                for name, severity, side in rows
            ]
        ),
    )


def test_the_signatures_of_the_sample_s_own_tree_are_named_first() -> None:
    generic = [(f"Generic {n}", None, None) for n in range(10)]
    limits = _limits(_signatures(*generic, ("Injects into another process", 10, True)))
    assert "raised in the sample's process tree: `Injects into another process`;" in limits
    assert "with no process tree stated: `Generic 0`" in limits and "and 3 more" in limits


def test_a_signature_of_two_sides_is_never_said_to_be_of_others_alone() -> None:
    rows = [("Injects", 3, False), ("Injects", 8, True)]
    assert "raised in the sample's process tree: `Injects`" in _limits(_signatures(*rows))


def test_a_published_technique_is_named_under_benign() -> None:
    said = _analyst(_report("Benign")).split("MITRE ATT&CK mapping\n", 1)[1].split("\n## ", 1)[0]
    assert "(T1140 (Deobfuscate/Decode Files or Information))" in said


def test_the_words_of_the_writer_stand_beside_a_count_the_report_words_anew() -> None:
    words = "The routine at 0x10 is not discussed in this report because it was not read."
    report = _report("Benign", claims_not_discussed=[_undiscussed()])
    analysis = report.technical_analysis
    assert analysis is not None
    analysis.analyst_limitations = TechnicalSubsection(title="Limitations", body=words)
    limits = _limits(report)
    assert words in limits
    assert "1 analyst claim in force is discussed neither in this report nor" in limits


@pytest.mark.parametrize("supported", [[], ["code claim 2"]])
@pytest.mark.parametrize("disputed", ["", " (disputed)"])
@pytest.mark.parametrize("part", ["", " (at 0x4010)"])
@pytest.mark.parametrize("doubt", ["", " But who calls it is not known."])
@pytest.mark.parametrize("denied", ["denied_by", "technique_denied_by", ""])
def test_whatever_speaks_against_benign_is_said_in_the_report_itself(
    supported: list[str], disputed: str, part: str, doubt: str, denied: str
) -> None:
    given: dict[str, Any] = {"denied_by": "", "supported_by": supported, "places": 3}
    if denied:
        given[denied] = f"static claim 1{part}{disputed}"
    report = _with_signals((f"{DENIAL}{doubt}", "ev_0003"), **given)
    report.dynamic = DynamicBehavior(
        sandbox_signatures=[
            SandboxSignature(name="Injects", severity=10, sample_process_tree=True),
            *(SandboxSignature(name=f"Generic {n}") for n in range(12)),
        ]
    )
    text, limits = _analyst(report), _limits(report)
    assert "`Injects`" in limits and "T1140" in text
    against = bool(supported or (denied and (disputed or part or doubt)))
    if denied == "technique_denied_by":
        against = True
    assert ("`open remote shell`" in limits) is against
    if not against:
        assert "`open remote shell`" in _signals(report) or "2 of Matcher" in limits
    if supported or (denied and disputed):
        assert "matched rule" in text.split("## 2.", 1)[0]


# -- a Malware report ------------------------------------------------------------


def test_a_malware_report_keeps_its_sections_and_leaves_the_record() -> None:
    report = _report()
    text, bundle = _analyst(report), _bundle(report)
    assert _headings(text)[4:11] == [
        "5. Functionality",
        "6. Command and control",
        "7. Conclusion",
        "8. Detection",
        "9. Recommendations",
        "10. MITRE ATT&CK mapping",
        "11. Limitations",
    ]
    assert "`drafted_one`" in text and "unique body text" not in text
    assert "their bodies are in the evidence bundle" in text and BODY in bundle
    assert "| T1140 |" in text and "carried forward" not in text
    assert "How the run decided a technique" in text and "carried forward" in bundle


def test_a_file_only_others_wrote_and_a_further_record_are_counted() -> None:
    report = _report()
    text, bundle = _analyst(report), _bundle(report)
    assert "others.log" not in text and "others.log" in bundle
    # Another digest is another file, and stays; the same one again is a record of it.
    assert text.count("note.txt") == 2 and "2" * 64 in text and "1" * 64 in text
    # The record does not say who wrote it: it stays.
    assert "unsaid.log" in text
    assert "1 further record of a file listed and 1 file written by a process outside" in text


def test_a_row_left_to_the_bundle_takes_its_entry_along() -> None:
    files = [
        {**row, "evidence_ids": ["ev_0005" if "others" in row["path"] else "ev_0001"]}
        for row in _FILES
    ]
    report = _report(dynamic=DynamicBehavior(file_operations=files))
    text = _analyst(report)
    # The rows that stay have one source, said once beside the column's name.
    assert re.search(r"\| How found\[\[\d+\]\]", text) and "ev_0005" not in text
    left = [line for line in _bundle(report).splitlines() if "others.log" in line]
    assert left and any("ev_0005" in line for line in left)


def test_many_versions_of_a_file_are_named_by_their_digests_in_one_line() -> None:
    files = [
        {
            "operation": "write",
            "path": "C:\\out\\note.txt",
            "size": 100 - n,
            "sha256": f"{n:064x}",
            SAMPLE_TREE_KEY: True,
        }
        for n in range(1, 13)
    ]
    text = _analyst(_report(dynamic=DynamicBehavior(file_operations=files)))
    assert all(f"{n:064x}" in text for n in range(1, 13))
    assert "11 further versions of these files, by SHA-256: `C:\\out\\note.txt`" in text
    assert text.count("note.txt") == 2


@pytest.mark.parametrize(
    ("note", "kept"),
    [
        (
            "carried forward: the further turn neither wrote it again nor withdrew it; "
            "kept by the judge when asked (It decodes; at run time); the judge names a row of "
            "ev_0002, which was not found there as quoted",
            "the judge's quote was not found in ev_0002",
        ),
        (
            "kept with doubt: no entry shows the routine is ever called",
            "kept with doubt: no entry shows the routine is ever called",
        ),
        (
            "carried forward: the round-2 revision neither wrote it again nor withdrew it; "
            "objection L2 (round 2) names a claim it rests on",
            "objection L2 (round 2) names a claim it rests on",
        ),
        ("kept by the judge when asked (It decodes.); the judge names a row of ev_0002", ""),
    ],
)
def test_what_limits_a_published_technique_stays_in_its_row(note: str, kept: str) -> None:
    report = _report()
    report.capability_matrix[0].note = note
    row = next(line for line in _analyst(report).splitlines() if "| T1140 |" in line)
    assert (f"_({kept})_" in row) if kept else ("_(" not in row)


@pytest.mark.parametrize(("sides", "said"), [((False, False), True), ((False, None), False)])
def test_a_technique_only_others_raised_says_so_in_its_row(
    sides: tuple[bool | None, ...], said: bool
) -> None:
    mark = ObservedIn(
        detonation="d2",
        launched_with="-x",
        signatures=[
            TaggingSignature(name=f"S{n}", technique_id="T1140", sample_process_tree=side)
            for n, side in enumerate(sides)
        ],
    )
    assert (limits_of("", SimpleNamespace(observed_in=[mark])) == [ONLY_OUTSIDE]) is said


def test_the_bundle_prints_no_introduction_to_rules_it_holds_above() -> None:
    bundle = _bundle(_report())
    assert "Drafted from templates over this report's own values" not in bundle
    assert "drafted from templates over this report's own values and reviewed by no" in _analyst(
        _report()
    )


def test_the_flow_s_source_is_printed_where_no_figure_draws_it() -> None:
    page = HtmlRenderer(layout=BUNDLE)
    report = _report("Benign")
    assert "language-mermaid" in page.render(report, embed_figures=False)
    assert "language-mermaid" not in page.render(report)


def test_an_option_the_command_table_states_is_printed_once() -> None:
    text = _analyst(_report())
    assert text.count("`--quiet`") <= 1 and "says no word" not in text
    assert "stands once" in text and "says no word" in _bundle(_report())
    assert "_1 flag the command table above states is not repeated" in text


# -- every verdict -------------------------------------------------------------


@pytest.mark.parametrize("given", [{"verdict": "Suspicious"}, {"verdict_not_given": True}])
def test_a_verdict_the_table_does_not_name_prints_every_part(
    given: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _report(**given)
    assert _analyst(report) == _whole(report, monkeypatch)
    assert MOVED_TITLE not in _bundle(report)


# A note's number is not the same in two shapes.
_NOTE = re.compile(r"\[\[\d+\]\]\([^)\s]*\)")
_PARTED = re.compile(r"\| | \|| _?\(|\)_? ")
# What the report says of its own layout, which another shape says in its own words.
_OF_THE_LAYOUT = re.compile(
    r"In the evidence bundle: \[|See §\d+ for what|are in the appendix|the evidence bundle prints"
    r"|are not discussed in this report|The run recorded no limitation"
)


@pytest.mark.parametrize("verdict", VERDICTS)
def test_report_and_bundle_hold_every_sentence_of_the_whole_report(
    verdict: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _with_signals((DENIAL, "ev_0003"), verdict=verdict)
    whole = _whole(report, monkeypatch)
    texts = [_NOTE.sub("", text) for text in (whole, _analyst(report), _bundle(report))]
    lost = [line for line in not_held(texts[:1], texts[1:]) if line and line[:2] != "**"]
    # A Malware report parts a cell from its reason, which the bundle prints beside its value.
    held = "\n".join(texts[1:])
    parted = {
        line
        for line in lost
        if line[0] == "|"
        and all(p.strip(" ;") in held for p in re.split(r"\| | \|| _?\(|\)_? ", line))
    }
    assert not parted or verdict == "Malware"
    assert [line for line in lost if line not in parted and not _OF_THE_LAYOUT.search(line)] == []


@pytest.mark.parametrize("verdict", VERDICTS)
def test_what_reads_the_reports_words_reads_the_same_under_every_verdict(
    verdict: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _with_signals((DENIAL, "ev_0003"), verdict=verdict)
    read = verbatim_texts(report), printed_procedures(report)
    monkeypatch.setattr(report_shape, "SHAPES", {})
    assert (verbatim_texts(report), printed_procedures(report)) == read


@pytest.mark.parametrize("verdict", VERDICTS)
def test_every_link_into_the_bundle_lands_whatever_the_verdict(verdict: str) -> None:
    products = render_products(_with_signals((DENIAL, "ev_0003"), verdict=verdict))
    links = re.findall(r'href="' + re.escape(BUNDLE_HTML) + r'#([^"]+)"', products.report_html)
    ids = re.findall(r'\bid="([^"]+)"', products.bundle_html)
    assert links and set(links) <= set(ids)
    assert len(ids) == len(set(ids))
    assert "rendering failed" not in products.report_html + products.bundle_html


def test_the_html_and_the_pdf_page_print_the_shape_of_the_verdict() -> None:
    report = _with_signals((DENIAL, "ev_0003"))
    for renderer in (
        HtmlRenderer(layout=ANALYST),
        HtmlRenderer(layout=ANALYST, self_contained=True),
    ):
        page = renderer.render(report)
        assert "What looked suspicious" in page and "Command and control" not in page


# -- cost ------------------------------------------------------------------------


def _part(size: int) -> str:
    rows = [f"| `v{n}` | word {n} |" for n in range(size)]
    items = [f"- s{n}." for n in range(size)]
    return "\n".join(["### Part", "", "| A | B |", "|---|---|", *rows, "", *items])


def test_what_the_bundle_lacks_is_found_in_linear_time() -> None:
    assert_scales(_part, 1000, lambda text: not_held([text, "- none."], [f"{text}\n| `v` |"]))


def _denied(size: int) -> MalwareReport:
    report = _with_signals(*[(DENIAL, "ev_0003")] * size)
    report.rule_standings = [
        report.rule_standings[0].model_copy(
            update={"rule": f"rule {n}", "denied_by": f"static claim {n}"}
        )
        for n in range(1, size + 1)
    ]
    report.evidence_index = [
        EvidenceIndexRow(id=f"ev_{n:04d}", agent="static", tool="tool") for n in range(1, size + 1)
    ]
    return report


def test_a_long_claim_is_read_in_linear_time() -> None:
    row = _with_signals((DENIAL, "ev_0003")).rule_standings[0]
    assert_scales(lambda n: f"{DENIAL} It is but at 0x4010. " * n, 300, lambda t: excerpt(t, row))


def test_the_signals_are_read_in_linear_time() -> None:
    assert_scales(_denied, 200, rule_signals)
