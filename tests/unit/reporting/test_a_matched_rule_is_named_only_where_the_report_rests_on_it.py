"""The detection section names a matched rule only where the report itself stands on it.

A rule match says a pattern was found, not that the program does what the rule
is called. What is held here, for every engine whose rows a rule table holds:

* a rule a claim in force says is right with the code it matched in cited, and one
  whose own entry stands behind a published technique with an entry that is no rule's
  answer, is named; every other matched rule is counted, and so are those among them
  whose code no agent opened;
* a rule a claim denies, or whose technique it denies, is counted, whatever else holds,
  and so is one a finding or the body only names;
* the words say what a match is and call nothing a capability;
* the table of the rule hits keeps every row, and says which claims doubt or deny it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.reporting.models import (
    CapabilityCell,
    EvidenceSection,
    FileHashes,
    KeyFinding,
    MalwareReport,
    RuleStanding,
    SampleIdentity,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.rule_matches_said import WHAT_A_MATCH_IS, engine_matches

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


def _stands(report: MalwareReport, **said: dict[str, Any]) -> MalwareReport:
    """``report`` with a standing for every rule: a place nobody opened, or what ``said`` has."""
    rules = [("capa_capabilities", "ev_0008", name) for _, name, _, _ in RULES]
    tags = {"open remote shell": ["T1059.003"], "list files": ["T1083"]}
    report.rule_standings = [
        RuleStanding(
            table=table,
            rule=name,
            entries=[entry],
            techniques=tags.get(name, []),
            **{"places": 1, **said.get(name.replace(" ", "_"), {})},
        )
        for table, entry, name in [*rules, ("yara_matches", "ev_0007", "file_apis")]
    ]
    return report


RIGHT = {"supported_by": ["static claim 2"], "opened": 1}


def test_rules_nothing_stands_behind_are_counted_in_one_sentence() -> None:
    report = _stands(_report([]), contain_loop={"opened": 1}, list_files={"places": 0})
    assert _named(report) == {"Matcher": ((), 5), "Bytes": ((), 1)}
    said = _section(report, ANALYST, "### 8.2 Detection rules")
    assert WHAT_A_MATCH_IS in said
    assert (
        "Matcher: 5 rules matched, none named here; no agent opened the code that 3 of them "
        "matched in; " in said
    )
    assert "Bytes: 1 rule matched, not named here; no agent opened the code it matched in; " in said
    assert "contain loop" not in said and "open remote shell" not in said
    assert "capabilit" not in said.lower()


def test_a_name_in_a_finding_or_the_body_alone_names_no_rule() -> None:
    text = "The rule Encode Data Twice matched at 0x4010."
    assert _named(_stands(_report([text], key="It matched file_apis."))) == {
        "Matcher": ((), 5),
        "Bytes": ((), 1),
    }


@pytest.mark.parametrize("layout", [ANALYST, FULL])
def test_a_report_stored_without_standings_reads_as_it_was_written(layout: str) -> None:
    texts = [
        "The rule Encode Data Twice matched at 0x4010.",
        "The rule list files is not supported by the code.",
    ]
    report = _report(texts, techniques=("T1083", "T1059.003"), key="It matched file_apis.")
    # Named in a sentence that denies nothing, or by a published technique and not only denied.
    assert _named(report) == {
        "Matcher": (("open remote shell", "encode data twice"), 3),
        "Bytes": (("file_apis",), 0),
    }
    heading = "### 8.2 Detection rules" if layout == ANALYST else "Rules that matched this sample"
    said = _section(report, layout, heading)
    assert (
        "matched rules a finding or a published technique names: `open remote shell`, "
        "`encode data twice`. 3 further rules of this engine matched, none named here; " in said
    )
    assert "opened" not in said and "beyond the match" not in said


def test_a_rule_a_claim_backs_with_its_code_is_named() -> None:
    report = _stands(_report([]), encode_data_twice=RIGHT, file_apis=RIGHT)
    assert _named(report) == {"Matcher": (("encode data twice",), 4), "Bytes": (("file_apis",), 0)}
    said = _section(report, ANALYST, "### 8.2 Detection rules")
    assert (
        "Matcher, matched rules the report rests on beyond the match: `encode data twice`. "
        "4 further rules of this engine matched, none named here; no agent opened the code that "
        "4 of them matched in; " in said
    )
    assert "`file_apis`." in said


@pytest.mark.parametrize(
    ("behind", "named"),
    [
        (["ev_0008", "ev_0020"], ("list files",)),
        # The match alone, a match of another tool beside it, and evidence that is not the rule's.
        (["ev_0008"], ()),
        (["ev_0008", "ev_0007"], ()),
        (["ev_0020"], ()),
    ],
)
def test_a_rule_behind_a_published_technique_is_named_where_more_stands_there(
    behind: list[str], named: tuple[str, ...]
) -> None:
    report = _stands(_report([], techniques=("T1083",)))
    report.capability_matrix[0].evidence_ids = behind
    # The answer holds many rules: its entry alone does not say which of them is meant.
    assert _named(report)["Matcher"] == ((), 5)
    report.capability_matrix[0].evidence = ["The rule list files matched where it reads them."]
    assert _named(report)["Matcher"] == (named, 5 - len(named))
    report.capability_matrix[0].not_published = "held back"
    assert _named(report)["Matcher"] == ((), 5)


def test_a_statement_that_holds_a_text_the_rule_matched_names_the_rule() -> None:
    held = {"texts": ["demo_value"]}
    report = _stands(_report([], techniques=("T1083",)), list_files=held)
    cell = report.capability_matrix[0]
    cell.evidence_ids = ["ev_0008", "ev_0020"]
    assert _named(report)["Matcher"] == ((), 5)
    cell.evidence = ["It reads Demo_Value from the file."]
    assert _named(report)["Matcher"] == (("list files",), 4)
    # The match alone, and the text inside a longer word.
    cell.evidence_ids = ["ev_0008"]
    assert _named(report)["Matcher"] == ((), 5)
    cell.evidence_ids, cell.evidence = ["ev_0008", "ev_0020"], ["It reads demo_values2."]
    assert _named(report)["Matcher"] == ((), 5)


@pytest.mark.parametrize("denied", ["denied_by", "technique_denied_by"])
def test_a_rule_a_claim_denies_is_counted_whatever_stands_behind_it(denied: str) -> None:
    said = {**RIGHT, denied: "dynamic claim 3 (disputed)"}
    report = _stands(_report([], techniques=("T1083",)), list_files=said, encode_data=said)
    report.capability_matrix[0].evidence_ids = ["ev_0008", "ev_0020"]
    assert _named(report)["Matcher"] == ((), 5)


def test_a_row_says_which_claims_deny_its_match() -> None:
    report = _report([])
    plain = MarkdownRenderer(layout=BUNDLE).render(report)
    assert "Doubted or denied by" not in plain
    assert "denied_rule_matches" not in report.model_dump()
    report.denied_rule_matches = {"open remote shell": "a_b claim 5, dynamic claim 6 (disputed)"}
    text = MarkdownRenderer(layout=BUNDLE).render(report)
    # A report stored without the standings.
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
    report = _stands(_report([]), encode_data_twice=RIGHT)
    said = _section(report, FULL, "Rules that matched this sample")
    assert WHAT_A_MATCH_IS in said
    assert "`encode data twice`" in said and "4 further rules of this engine" in said
    assert "contain loop" not in said
