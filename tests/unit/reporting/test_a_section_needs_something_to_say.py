"""A prose section is written only where the run has something of its subject to say.

A claim that asserts something of it, a technique of it the run stands by, or a finding
in the file or an act of the sample's own processes opens it. A count of names, a rule's
tag, a denial or another program's traffic is shown inside an opened section and opens none.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.extractors.capability_matrix import benign_technique_reason
from malspark.reporting.composer import (
    _PROSE_SECTIONS,
    RULE_FACTS_HEADING,
    _bundle_text,
    nothing_to_say,
    section_bundle,
    section_title,
)
from malspark.reporting.models import (
    CapabilityCell,
    DynamicBehavior,
    FileHashes,
    MalwareReport,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    PersistenceMechanism,
    SampleIdentity,
    StaticAnalysis,
    TTPMapping,
)
from malspark.schemas.isr_models import AgentISR, ClaimEvidence, judge_dropped_reason

_COUNTED = StaticAnalysis(
    api_capabilities={"evasion": 4, "anti_debug": 2, "discovery": 9, "persistence": 1},
    api_capabilities_evidence_ids=["ev_0010"],
    api_technique_hits=[
        {"technique_id": "T1622", "name": "Debugger Evasion"},
        {"technique_id": "T1082", "name": "System Information Discovery"},
    ],
)


def _report(**given: Any) -> MalwareReport:
    given = {"verdict": "Malware", **given}
    return MalwareReport(identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)), **given)


def _claims(*said: str) -> dict[str, AgentISR]:
    claims = [ClaimEvidence(claim=text, evidence_ref="ev_0003", confidence=0.7) for text in said]
    return {"static": AgentISR(agent_id="static", domain="static", claims=claims)}


def _cell(tid: str, not_published: str = "") -> CapabilityCell:
    return CapabilityCell(
        tactic="TA0007",
        tactic_name="Discovery",
        technique_id=tid,
        technique_name="A technique",
        not_published=not_published,
    )


def _open(report: MalwareReport, *said: str) -> set[str]:
    isr = _claims(*said) if said else {}
    return {
        section
        for section in _PROSE_SECTIONS
        if not nothing_to_say(section, section_bundle(section, report, isr), report)
    }


@pytest.mark.parametrize("verdict", ["Malware", "Benign"])
def test_counts_and_rule_tags_open_no_section(verdict: str) -> None:
    assert _open(_report(verdict=verdict, static=_COUNTED)) == set()


def test_an_opened_section_is_shown_the_counts_and_the_tags() -> None:
    report = _report(static=_COUNTED)
    isr = _claims("It hides behind an anti-debugging check.")
    bundle = section_bundle("evasion_antiforensics", report, isr)
    assert not nothing_to_say("evasion_antiforensics", bundle, report)
    text = _bundle_text("evasion_antiforensics", bundle)
    assert '- names_in_the_import_table_by_catalogue_group: {"anti_debug": 2, "evasion": 4}' in text
    assert '- evasion_techniques: ["T1622"]' in text


def test_a_claim_opens_the_section_it_asserts_something_of_and_a_denial_does_not() -> None:
    assert _open(_report(), "It enumerates the mounted drives.") == {"discovery"}
    assert _open(_report(), "It does not enumerate the mounted drives.") == set()
    both = "No scheduled task was found, but it registers a service."
    assert "persistence_detail" in _open(_report(), both)


def test_words_only_the_evidence_holds_open_no_section() -> None:
    isr = _claims("It reads a file.")
    isr["static"].claims[0].evidence_ref = "ev_0003, the string 'registry query'"
    report = _report()
    assert nothing_to_say("discovery", section_bundle("discovery", report, isr), report)


@pytest.mark.parametrize(
    ("technique", "section"),
    [
        ("T1082", "discovery"),
        ("T1547.001", "persistence_detail"),
        ("T1622", "evasion_antiforensics"),
        ("T1027.002", "packing_obfuscation"),
        ("T1071.001", "command_and_control"),
    ],
)
def test_a_published_technique_opens_the_section_of_its_subject(
    technique: str, section: str
) -> None:
    mapping = TTPMapping(technique_id=technique, technique_name="A technique")
    # The tool's answer alone, which opens no section.
    bundle = {"tool_outputs": [{"tool": "list_strings", "output": "text"}]}
    assert nothing_to_say(section, bundle, _report())
    assert not nothing_to_say(section, bundle, _report(ttp_mappings=[mapping]))


@pytest.mark.parametrize(
    ("reason", "opened"),
    [
        (benign_technique_reason(), True),
        (benign_technique_reason("the judge kept it when asked (it queries the version)"), True),
        (benign_technique_reason(judge_dropped_reason("an ordinary call")), False),
    ],
)
def test_under_benign_a_technique_counts_where_only_the_verdict_withholds_it(
    reason: str, opened: bool
) -> None:
    report = _report(verdict="Benign", static=_COUNTED, capability_matrix=[_cell("T1082", reason)])
    assert ("discovery" in _open(report)) is opened


def test_under_benign_a_claim_of_what_was_looked_for_opens_no_section_about_hiding() -> None:
    said = ("The sections read as code with ordinary entropy.", "It starts the socket service.")
    assert _open(_report(verdict="Benign"), *said) == set()
    assert _open(_report(verdict="Benign"), "It connects to the host it is given.") == {
        "command_and_control"
    }


def test_what_was_found_in_the_file_or_done_by_the_sample_opens_its_section() -> None:
    found = StaticAnalysis(obfuscation_indicators=["xor loop"])
    assert _open(_report(static=found)) == {"packing_obfuscation"}
    kept = [PersistenceMechanism(kind="registry_run", target="Run")]
    assert _open(_report(persistence=kept)) == {"persistence_detail"}


@pytest.mark.parametrize(
    ("own", "opened"), [(True, {"payloads"}), (None, {"payloads"}), (False, set())]
)
def test_a_file_another_process_wrote_opens_no_section(own: bool | None, opened: set[str]) -> None:
    write = {"operation": "write", "path": "C:\\a\\b.tmp", "sample_process_tree": own}
    assert _open(_report(dynamic=DynamicBehavior(file_operations=[write]))) == opened


def test_an_address_opens_the_network_section_by_whose_it_is() -> None:
    def _net(own: bool | None) -> NetworkIOCs:
        ip = NetworkIP(address="192.0.2.7", source="sandbox", sample_process_tree=own)
        return NetworkIOCs(ips=[ip])

    assert _open(_report(network=_net(True))) == {"command_and_control"}
    assert _open(_report(network=_net(False))) == set()
    held = NetworkIOCs(urls=[NetworkURL(url="http://a.example/x")])
    assert _open(_report(network=held)) == {"command_and_control"}
    assert _open(_report(verdict="Benign", network=held)) == set()
    assert _open(_report(verdict="Benign", network=_net(True))) == {"command_and_control"}


def test_a_rule_s_tag_stands_apart_from_the_parsers_facts_with_the_run_s_decision() -> None:
    report = _report(
        static=StaticAnalysis(
            api_technique_hits=[
                {"technique_id": tid, "name": "A technique"} for tid in ("T1622", "T1497", "T1140")
            ]
        ),
        ttp_mappings=[TTPMapping(technique_id="T1622", technique_name="Debugger Evasion")],
        capability_matrix=[_cell("T1622"), _cell("T1497", judge_dropped_reason("a plain wait"))],
    )
    text = _bundle_text(
        "evasion_antiforensics", section_bundle("evasion_antiforensics", report, {})
    )
    assert "DETERMINISTIC FACTS:" not in text
    block = text.split(RULE_FACTS_HEADING + "\n", 1)[1].split("\n\n", 1)[0].splitlines()
    assert block[0].startswith('- evasion_techniques: ["T1622", "T1497", "T1140"]')
    assert block[1] == '- T1622: "published"'
    assert block[2].startswith('- T1497: "not published: ') and "a plain wait" in block[2]
    assert block[3] == '- T1140: "no row in the report\'s technique table"'


def test_a_section_s_title_names_no_malicious_purpose_under_benign() -> None:
    malware = _report()
    assert {s: section_title(s, malware) for s in _PROSE_SECTIONS} == _PROSE_SECTIONS
    titles = " ".join(section_title(s, _report(verdict="Benign")) for s in _PROSE_SECTIONS)
    for word in ("Evasion", "Anti-", "Persistence", "Command and Control", "Obfuscation", "Drop"):
        assert word not in titles
