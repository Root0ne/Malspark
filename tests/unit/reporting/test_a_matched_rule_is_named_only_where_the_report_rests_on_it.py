"""The detection section names a matched rule only where the report itself stands on it.

A rule match says a pattern was found, not that the program does what the rule
is called. What is held here, for every engine whose rows a rule table holds:

* a rule a kept finding or the body states without denying it, and one behind a
  published technique, is named; every other matched rule is counted, one a
  sentence certainly only repeats the match of among them;
* a rule a finding names only to deny it is counted, whatever its row asserts;
* the words say what a match is and call nothing a capability;
* the table of the rule hits keeps every row, and says which claims doubt or deny it.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from malspark.reporting.models import (
    CapabilityCell,
    EvidenceSection,
    FileHashes,
    KeyFinding,
    MalwareReport,
    SampleIdentity,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.reported_matches import only_reported
from malspark.reporting.rule_matches_said import WHAT_A_MATCH_IS, engine_matches
from tests.linear_cost import assert_scales_grown

RULES = [
    ("", "contain loop", "", ""),
    ("host/shell", "open remote shell", "Execution [T1059.003]", ""),
    ("host/file", "list files", "Discovery [T1083]", ""),
    ("data/xor", "encode data", "", ""),
    ("data/xor", "encode data twice", "", ""),
]


def _report(
    findings: list[str], *, techniques: tuple[str, ...] = (), key: str = ""
) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64)),
        verdict="Malware",
        malware_category="loader",
        generated_at=datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
    )
    report.sections = [
        EvidenceSection(
            key="capa_capabilities",
            title="Matcher capabilities",
            kind="table",
            columns=["Namespace", "Rule", "ATT&CK", "MBC"],
            rows=[list(row) for row in RULES],
            evidence_ids=["ev_0008"],
        ),
        EvidenceSection(
            key="yara_matches",
            title="Bytes rule matches",
            kind="table",
            columns=["Rule", "Tags", "Where"],
            rows=[["file_apis", "", ""]],
            evidence_ids=["ev_0007"],
        ),
        EvidenceSection(
            key="findings",
            title="Findings",
            kind="table",
            columns=["Agent", "Finding", "Techniques", "Confidence", "Evidence"],
            rows=[["static", text, "", "", "ev_0008"] for text in findings],
        ),
    ]
    report.capability_matrix = [
        CapabilityCell(
            technique_id=t,
            technique_name="a name",
            tactic="TA0007",
            tactic_name="Discovery",
            evidence=["seen"],
        )
        for t in techniques
    ]
    if key:
        report.key_findings = [KeyFinding(text=key, evidence_ids=["ev_0008"])]
    return report


def _named(report: MalwareReport) -> dict[str, tuple[tuple[str, ...], int]]:
    return {row.engine: (row.named, row.others) for row in engine_matches(report)}


def _section(report: MalwareReport, layout: str, heading: str) -> str:
    text = MarkdownRenderer(layout=layout).render(report)
    return text.split(heading, 1)[1].split("\n#", 1)[0]


def test_rules_no_finding_names_are_counted_in_one_sentence() -> None:
    report = _report(["The file is a console program."])
    assert _named(report) == {"Matcher": ((), 5), "Bytes": ((), 1)}
    said = _section(report, ANALYST, "### 8.2 Detection rules")
    assert WHAT_A_MATCH_IS in said
    assert "Matcher: 5 rules matched, none named here; " in said
    assert "Bytes: 1 rule matched, not named here; " in said
    assert "contain loop" not in said and "open remote shell" not in said
    assert "capabilit" not in said.lower()


def test_a_rule_a_finding_or_the_body_names_is_named() -> None:
    report = _report(
        ["The routine at 0x4010 encodes each block twice, as Encode Data Twice says."],
        key="It walks the folders with the calls file_apis lists.",
    )
    assert _named(report) == {"Matcher": (("encode data twice",), 4), "Bytes": (("file_apis",), 0)}
    said = _section(report, ANALYST, "### 8.2 Detection rules")
    assert "`encode data twice`. 4 further rules of this engine matched, none named here; " in said
    assert "`file_apis`." in said


def test_a_rule_behind_a_published_technique_is_named() -> None:
    report = _report([], techniques=("T1083",))
    assert _named(report)["Matcher"] == (("list files",), 4)


def test_a_rule_a_finding_only_denies_is_counted() -> None:
    denied = "The match open remote shell is not supported by the code at 0x4760."
    report = _report([denied], techniques=("T1059.003",))
    assert _named(report)["Matcher"] == ((), 5)
    both = _report([denied, "The code connects out and starts cmd.exe: open remote shell."])
    assert _named(both)["Matcher"] == (("open remote shell",), 4)
    repeated = _report([denied, "Matcher reports open remote shell."], techniques=("T1059.003",))
    assert _named(repeated)["Matcher"] == ((), 5)


@pytest.mark.parametrize(
    "said",
    [
        "Matcher reports open remote shell at 0x4760 [ev_0008].",
        "The rule Open Remote Shell matched at 0x4760.",
        "Matcher labels a routine as 'open remote shell' (T1059.003) at 0x4760;",
        "The Matcher rule 'open remote shell' is recorded under T1059.003 [ev_0008].",
        "Command shell [T1059.003]: a rule matcher reports open remote shell at 0x4760.",
        "The file imports GetProcAddress, and Matcher matches 'open remote shell'.",
        "Matcher reports list files at 0x4010, contain loop at 0x4020, and open remote shell.",
        "T1059.003 matches are open remote shell at 0x4760 and 0x4770.",
    ],
)
def test_a_sentence_that_only_repeats_the_match_states_no_behaviour(said: str) -> None:
    assert _named(_report([], key=said))["Matcher"] == ((), 5)
    assert _named(_report([said]))["Matcher"] == ((), 5)


@pytest.mark.parametrize(
    "said",
    [
        "The code at 0x4760 opens a remote shell, which Matcher reports as open remote shell.",
        "It starts cmd.exe with its handles on a socket (open remote shell at 0x4760).",
        "The handler opens a shell to a remote host: Matcher reports open remote shell at 0x4760.",
        "Matcher's open remote shell at 0x4760 is the routine that starts cmd.exe.",
    ],
)
def test_a_sentence_that_says_what_the_code_does_names_its_rule(said: str) -> None:
    assert _named(_report([], key=said))["Matcher"] == (("open remote shell",), 4)


@pytest.mark.parametrize(
    "said",
    [
        # The writer concludes from the match, before it, after it or in the next sentence.
        "It is a shell program, as Matcher's open remote shell match shows.",
        "Matcher reports open remote shell at 0x4760, so the program is a backdoor.",
        "Matcher reports open remote shell at 0x4760, which marks a backdoor.",
        "Matcher reports open remote shell because the routine starts cmd.exe.",
        "The rule open remote shell matched at 0x4760, where CreateProcessW starts cmd.exe.",
        "The rule open remote shell matched at 0x4760 where CreateProcessW starts cmd.exe.",
        "Matcher reports open remote shell at 0x4760, giving the operator a console.",
        "Matcher reports open remote shell at 0x4760, and this makes it a backdoor.",
        "Matcher reports open remote shell (the routine starts cmd.exe).",
        "The program takes orders: Matcher reports open remote shell at 0x4760.",
        "Matcher reports open remote shell at 0x4760. Thus the program is a backdoor.",
        # What stands beside the match, or right before it, speaks of the same thing.
        "Shells: the import is CreateProcessW, and the rule open remote shell matches.",
        "The file imports the shells' calls, and Matcher reports open remote shell.",
        "The program opens a console. Matcher reports open remote shell at 0x4760.",
        "Matcher's match open remote shell at 0x4760 is the same routine.",
    ],
)
def test_a_match_the_report_may_rest_on_is_named(said: str) -> None:
    assert _named(_report([], key=said))["Matcher"] == (("open remote shell",), 4)


@pytest.mark.parametrize(
    ("rule", "said"),
    [
        ("compiled with Go", "It is a Go binary, and Matcher matches 'compiled with Go'."),
        ("compiled with Go", "Go wrote its symbols, and Matcher reports compiled with Go."),
        ("registry_run_keys", "The Run key is stored, and the rule registry_run_keys matches."),
    ],
)
def test_a_short_word_and_a_plural_join_a_match_to_what_is_said(rule: str, said: str) -> None:
    assert only_reported(said, [rule], ["Matcher"]) == set()
    beside = said.replace("Go binary", "console program").replace("Go wrote", "It wrote")
    beside = beside.replace("The Run key is", "The path is")
    assert only_reported(beside, [rule], ["Matcher"]) == {rule}


def test_a_name_without_its_end_is_still_a_report() -> None:
    rules = ["get system information on Windows", "list files"]
    said = "Matcher reports list files, get system information and list files again."
    assert only_reported(said, ["list files"], ["Matcher"], rules=rules) == set()
    said = said.replace(" again", "")
    assert only_reported(said, ["list files"], ["Matcher"], rules=rules) == {"list files"}
    assert only_reported(said, ["list files"], ["Matcher"]) == set()


def test_a_denial_beside_a_repeated_match_rests_nothing_on_it() -> None:
    said = "No shell was seen in the runs. Matcher reports open remote shell at 0x4760."
    assert _named(_report([], key=said))["Matcher"] == ((), 5)


def test_a_finding_titled_as_the_rule_states_it() -> None:
    assert _named(_report(["Encode data twice"]))["Matcher"] == (("encode data twice",), 4)


def test_the_reading_of_a_report_is_linear() -> None:
    for unit in ("rule ", "Matcher reports list files, ", "and ", "  ", "[(", "a; "):
        assert_scales_grown(
            lambda n, unit=unit: unit * n + "list files",
            500,
            lambda text: only_reported(text, ["list files"], ["Matcher"], before=text),
        )


def test_a_row_says_which_claims_deny_its_match() -> None:
    report = _report([])
    plain = MarkdownRenderer(layout=BUNDLE).render(report)
    assert "Doubted or denied by" not in plain
    assert "denied_rule_matches" not in report.model_dump()
    report.denied_rule_matches = {"open remote shell": "a_b claim 5, dynamic claim 6 (disputed)"}
    text = MarkdownRenderer(layout=BUNDLE).render(report)
    assert "| Doubted or denied by |" in text
    rows = [line for line in text.splitlines() if "open remote shell" in line and "|" in line]
    assert rows and all("claim 5, dynamic claim 6 (disputed) |" in row for row in rows)
    others = [line for line in text.splitlines() if "encode data twice" in line and "|" in line]
    assert others and all(row.endswith("| - |") for row in others)


def test_a_table_two_engines_filled_gives_a_line_each() -> None:
    report = _report([])
    table = report.sections[1]
    table.title = "Bytes and Other rule matches"
    table.columns = [*table.columns, "Tool"]
    table.rows = [["file_apis", "", "", "Bytes"], ["mutex_name", "", "", "Other"]]
    assert _named(report) == {"Matcher": ((), 5), "Bytes": ((), 1), "Other": ((), 1)}


def test_the_single_file_report_says_the_same_and_keeps_every_row() -> None:
    report = _report(["Encode data twice"])
    said = _section(report, FULL, "Rules that matched this sample")
    assert WHAT_A_MATCH_IS in said
    assert "`encode data twice`" in said and "4 further rules of this engine" in said
    assert "contain loop" not in said
