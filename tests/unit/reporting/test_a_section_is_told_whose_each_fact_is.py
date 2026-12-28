"""Each fact a section is shown stands under a heading that is true of it.

A section's writer reads that what a parser read outranks a claim, so a value no parser read
may not stand there: the judge's stands under the judge's heading, where this report's decision
holds it, what only an analyst listed or a rule tagged under theirs, and everything else, a key
nobody sorted included, under one that is true of whatever the run's record holds. Every name
here is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.reporting.composer import (
    CODE_AROUND_FACT,
    JUDGED_FACTS_HEADING,
    LISTED_FACTS_HEADING,
    RECORD_FACTS_HEADING,
    RULE_FACTS_HEADING,
    _bundle_text,
    section_bundle,
)
from malspark.reporting.composer_pro import ANALYST_SECTIONS, analyst_bundle
from malspark.reporting.evidence_bundles import (
    JUDGED_FACTS,
    LISTED_FACTS,
    READ_FACTS,
    RECORD_FACTS,
    RULE_FACTS,
    SECTIONS,
    bundle_for,
    is_empty,
)
from malspark.reporting.models import (
    DynamicBehavior,
    EmulatedStrings,
    EvidenceIndexRow,
    EvidenceSection,
    FamilyAttribution,
    FileHashes,
    InventoryQuestion,
    JudgeIndicator,
    LimitationInventory,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    PersistenceMechanism,
    ProcessNode,
    RecoveredValue,
    SampleIdentity,
    SeverityAssessment,
    StaticAnalysis,
    TTPMapping,
)

READ_HEADING = "DETERMINISTIC FACTS:"
HEADINGS = (
    READ_HEADING,
    JUDGED_FACTS_HEADING,
    LISTED_FACTS_HEADING,
    RULE_FACTS_HEADING,
    RECORD_FACTS_HEADING,
)
EVERY_SECTION = (*SECTIONS, "host_identifiers", *ANALYST_SECTIONS)
SEEN, LISTED = "seen.example", "listed.example"


def _row(entry: str, kind: str) -> EvidenceIndexRow:
    return EvidenceIndexRow(id=entry, agent="reader", tool=kind, facts={"v": 1, "kind": kind})


def _static(**over: Any) -> StaticAnalysis:
    fields: dict[str, Any] = {
        "sections": [{"name": ".blob", "virtual_address": "0x1000", "entropy": 7.9}],
        "imports": [{"dll": "NETLIB.dll", "function": "OpenVault"}],
        "imports_partial": ["the table is damaged"],
        "exports": ["Start"],
        "permissions": ["READ_VAULT"],
        "interesting_strings": [{"value": "Global\\Vault", "kind": "mutex"}],
        "embedded_resources": [{"carved": True, "name": "blob", "size": 9}],
        "obfuscation_indicators": ["xor loop"],
        "packer_matches": [{"name": "Squeeze"}],
        "api_capabilities": {"crypto": 1, "evasion": 1, "registry": 1},
        "api_capabilities_resolved": {"discovery": 2},
        "api_capabilities_unlisted": {"network": 1},
        "api_technique_hits": [{"technique_id": "T1057"}, {"technique_id": "T1027"}],
    }
    return StaticAnalysis(**fields | over)


def _report(**over: Any) -> MalwareReport:
    """A judged report holding every fact a section can be shown."""
    fields: dict[str, Any] = {
        "identity": SampleIdentity(
            hashes=FileHashes(sha256="a" * 64),
            file_type="PE32",
            platform="windows",
            language_or_compiler="C",
        ),
        "verdict": "Malware",
        "overall_confidence": 0.91,
        "malware_category": "downloader",
        "severity": SeverityAssessment(
            rating="High", business_impact="Files are lost.", likely_targets=["small offices"]
        ),
        "attribution": FamilyAttribution(
            family="Vaultling",
            family_confidence=0.55,
            family_source="judge",
            family_evidence_ids=["ev_0001"],
        ),
        "ttp_mappings": [TTPMapping(technique_id="T1547.001", technique_name="Registry Run Keys")],
        "static": _static(),
        "dynamic": DynamicBehavior(
            process_tree=[ProcessNode(pid=4, name="C:\\in\\file.exe", staged_by_sandbox=True)],
            file_operations=[{"operation": "write", "path": "C:\\out.bin"}],
            api_capabilities={"crypto": 1, "discovery": 1, "anti_debug": 1, "evasion": 1},
        ),
        "network": NetworkIOCs(
            domains=[
                NetworkDomain(fqdn=SEEN, source="sandbox"),
                NetworkDomain(fqdn=LISTED, source="analyst"),
            ],
            ips=[NetworkIP(address="192.0.2.7", port=443, source="sandbox")],
            urls=[NetworkURL(url=f"https://{SEEN}/a", source="strings")],
            user_agents=["Vault/1.0"],
        ),
        "persistence": [PersistenceMechanism(kind="registry_run", target="HKCU\\Run")],
        "emulated_strings": EmulatedStrings(
            values={SEEN: "ev_0001"},
            recovered_by={
                SEEN: [RecoveredValue(tool="floss", entry="ev_0001", functions=["0x1000"])]
            },
        ),
        "sections": [
            EvidenceSection(
                key="artifact_persistence",
                title="Persistence",
                kind="table",
                source="artifact:reader",
                columns=["kind", "target"],
                rows=[["registry_run", "HKCU\\Run"]],
                evidence_ids=["ev_0001"],
            ),
            EvidenceSection(
                key="processes@d2",
                title="Processes of the second detonation",
                kind="table",
                columns=["pid", "name"],
                rows=[["4", "child.exe"]],
                evidence_ids=["ev_0002"],
            ),
        ],
        "evidence_index": [
            _row("ev_0001", "strings"),
            _row("ev_0002", "sandbox_processes"),
            _row("ev_0003", "crypto_constants"),
        ],
        "degradation_reasons": ["triage.rules_failed"],
        "degraded_mode": True,
        "run_summary": {
            "evidence": {"redone": [{"entry_id": "ev_0004", "answered_by": ["ev_0005"]}]}
        },
    }
    return MalwareReport(**fields | over)


def _by_heading(section: str, bundle: dict[str, Any]) -> dict[str, dict[str, str]]:
    """The fact lines of a section's request, by the heading each stands under."""
    found: dict[str, dict[str, str]] = {}
    heading = ""
    for line in _bundle_text(section, bundle).splitlines():
        if line in HEADINGS:
            heading = line
        elif not line.startswith("- "):
            heading = ""
        elif heading:
            key, _, value = line[2:].partition(": ")
            found.setdefault(heading, {})[key] = value
    return found


def _reports() -> list[MalwareReport]:
    """Reports that between them hold every fact: judged ones whose packer reading named a
    packer, hinted at one and found none, and one with its limitations measured."""
    inventory = LimitationInventory(
        entries=3,
        recorded=["triage.rules_failed"],
        questions=[InventoryQuestion(agent="reader", question="Which key?", reason="open")],
    )
    return [
        _report(),
        _report(limitation_inventory=inventory),
        _report(judge_indicators=[JudgeIndicator(kind="domain", value=LISTED)]),
        _report(static=_static(packer_matches=[], packer_hint="Squeeze")),
        _report(static=_static(packer_matches=[], packer_checked=True)),
    ]


class TestEveryFactIsSorted:
    def test_every_fact_a_section_is_shown_is_in_one_group(self) -> None:
        shown = {
            key
            for report in _reports()
            for section in EVERY_SECTION
            for key in section_bundle(section, report, None)["facts"]
        }
        read = READ_FACTS | {CODE_AROUND_FACT}
        groups = (read, JUDGED_FACTS, LISTED_FACTS, frozenset(RULE_FACTS), RECORD_FACTS)
        every = frozenset().union(*groups)
        assert sum(map(len, groups)) == len(every)
        assert shown == every, "sort a new fact by whose it is, and take a gone one out"

    @pytest.mark.parametrize("section", EVERY_SECTION)
    def test_each_group_stands_under_its_own_heading(self, section: str) -> None:
        for report in _reports():
            held = _by_heading(section, section_bundle(section, report, None))
            assert held.get(READ_HEADING, {}).keys() <= READ_FACTS | {CODE_AROUND_FACT}
            assert held.get(JUDGED_FACTS_HEADING, {}).keys() <= JUDGED_FACTS
            assert held.get(LISTED_FACTS_HEADING, {}).keys() <= LISTED_FACTS
            # Below them stands what the run decided of each technique they name.
            tagged = held.get(RULE_FACTS_HEADING, {}).keys()
            assert {key for key in tagged if not key.startswith("T1")} <= set(RULE_FACTS)
            assert held.get(RECORD_FACTS_HEADING, {}).keys() <= RECORD_FACTS

    def test_a_fact_nobody_sorted_is_the_record_s_and_no_parser_s(self) -> None:
        held = _by_heading("mitigations", {"facts": {"a_new_fact": ["x"], "persistence": ["y"]}})
        assert held == {
            READ_HEADING: {"persistence": '["y"]'},
            RECORD_FACTS_HEADING: {"a_new_fact": '["x"]'},
        }


_ASSESSED = {
    "verdict",
    "verdict_confidence",
    "family",
    "family_confidence",
    "category",
    "severity",
}
# What the judge states of each section that is told of its decision or its ratings.
JUDGED = {
    "executive_summary": {"verdict", "confidence", "category", "severity", "top_ttps"},
    "introduction": {"category", "family"},
    "mitigations": {"ttps"},
    "summary": _ASSESSED,
    "conclusion": _ASSESSED | {"business_impact", "likely_targets"},
    "attack_procedures": {"published_techniques"},
}


def _headings(section: str, report: MalwareReport) -> dict[str, dict[str, str]]:
    if section in ANALYST_SECTIONS:
        return _by_heading(section, analyst_bundle(section, report))
    return _by_heading(section, bundle_for(section, report))


class TestWhatTheJudgeStated:
    @pytest.mark.parametrize("section", JUDGED)
    def test_each_decision_and_rating_of_the_judge_stands_under_its_heading(
        self, section: str
    ) -> None:
        assert _headings(section, _report())[JUDGED_FACTS_HEADING].keys() == JUDGED[section]

    @pytest.mark.parametrize("section", JUDGED)
    def test_a_run_of_a_single_agent_is_decided_by_the_judge_too(self, section: str) -> None:
        one = _report(sections=[], persistence=[], technical_evidence={"reader": []})
        assert _headings(section, one)[JUDGED_FACTS_HEADING].keys() == JUDGED[section]

    @pytest.mark.parametrize("section", ["introduction", "summary", "conclusion"])
    def test_a_family_only_the_sandbox_named_is_said_to_be_the_sandbox_s(
        self, section: str
    ) -> None:
        boxed = FamilyAttribution(family="Boxling", family_source="sandbox")
        held = _headings(section, _report(attribution=boxed))
        assert "family" not in held[JUDGED_FACTS_HEADING]
        assert held[RECORD_FACTS_HEADING]["family"] == (
            '"Boxling (named by the sandbox\'s own classification; the judge named none)"'
        )
        assert "category" in held[JUDGED_FACTS_HEADING]


def _unjudged(**over: Any) -> MalwareReport:
    """What the platform writes where the judge never answered: a verdict, and no confidence."""
    fields: dict[str, Any] = {
        "verdict": "Suspicious",
        "overall_confidence": None,
        "malware_category": None,
        "severity": None,
        "attribution": FamilyAttribution(),
        "degradation_reasons": [],
        "run_summary": {"verdict_reading": "fallback"},
    }
    return _report(**fields | over)


class TestWhereNoJudgeDecided:
    @pytest.mark.parametrize("section", ["executive_summary", "summary", "conclusion"])
    @pytest.mark.parametrize("reasons", [[], ["judge failed (TimeoutError)"]])
    def test_the_platform_s_own_verdict_is_said_to_be_no_judge_s(
        self, section: str, reasons: list[str]
    ) -> None:
        held = _headings(section, _unjudged(degradation_reasons=reasons))
        assert "verdict" not in held.get(JUDGED_FACTS_HEADING, {})
        said = held[RECORD_FACTS_HEADING]["verdict"]
        assert said.startswith('"Suspicious (no confidence assessed: ')
        assert not said.endswith(': )"')

    @pytest.mark.parametrize(
        ("section", "key"),
        [
            ("executive_summary", "top_ttps"),
            ("mitigations", "ttps"),
            ("attack_procedures", "published_techniques"),
        ],
    )
    def test_the_techniques_no_judge_decided_are_the_record_s(self, section: str, key: str) -> None:
        held = _headings(section, _unjudged())
        assert key in held[RECORD_FACTS_HEADING] and key not in held.get(JUDGED_FACTS_HEADING, {})

    @pytest.mark.parametrize("section", ["executive_summary", "summary", "conclusion"])
    def test_a_verdict_the_judge_stated_without_a_confidence_is_its_own(self, section: str) -> None:
        held = _headings(section, _report(overall_confidence=None))
        assert held[JUDGED_FACTS_HEADING]["verdict"] == '"Malware (no confidence assessed)"'

    @pytest.mark.parametrize("section", ["executive_summary", "summary", "conclusion"])
    def test_a_word_published_where_no_judge_gave_a_verdict_says_so(self, section: str) -> None:
        held = _headings(section, _unjudged(verdict_not_given="the judge did not answer"))
        assert "verdict" not in held.get(JUDGED_FACTS_HEADING, {})
        assert held[RECORD_FACTS_HEADING]["verdict"] == (
            '"Suspicious (no verdict was given: the judge did not answer; the word is published '
            'in its place)"'
        )

    def test_a_run_with_no_verdict_says_so_in_its_place(self) -> None:
        held = _headings("summary", _unjudged(verdict_not_assessed="the run was stopped"))
        assert held[RECORD_FACTS_HEADING]["verdict"] == '"not assessed (the run was stopped)"'

    def test_a_family_the_judge_named_beside_no_verdict_of_its_own_says_who_named_it(self) -> None:
        named = FamilyAttribution(family="Vaultling", family_source="judge")
        held = _headings("introduction", _unjudged(attribution=named))
        assert held[RECORD_FACTS_HEADING]["family"] == '"Vaultling (named by the judge)"'


ONLY_LISTED = "network_values_only_an_analyst_listed"
NAMED_TOO = "network_values_an_analyst_listed_and_an_entry_or_the_judge_names"
NETWORK_SECTIONS = ("communications", "command_and_control", "configuration", "mitigations")
_LISTED_NET = NetworkIOCs(domains=[NetworkDomain(fqdn=LISTED, source="analyst")])
# An answer that holds the host among the indicators of a signature.
_SIGNATURES = {
    "reader": [
        {
            "tool": "signatures",
            "seq": 1,
            "output": json.dumps({"indicators": [{"signature": "contacts", "ioc": LISTED}]}),
        }
    ]
}


class TestWhatOnlyAnAnalystListed:
    @pytest.mark.parametrize("section", ["communications", "command_and_control", "configuration"])
    def test_a_host_no_tool_saw_stands_apart_from_the_seen_ones(self, section: str) -> None:
        held = _headings(section, _report())
        assert held[READ_HEADING]["domains"] == f'["{SEEN}"]'
        assert held[LISTED_FACTS_HEADING] == {
            "network_values_only_an_analyst_listed": f'["{LISTED}"]'
        }

    @pytest.mark.parametrize("section", NETWORK_SECTIONS)
    def test_a_host_nothing_else_names_is_only_the_analyst_s(self, section: str) -> None:
        held = _headings(section, _report(network=_LISTED_NET))
        assert held[LISTED_FACTS_HEADING][ONLY_LISTED] == f'["{LISTED}"]'
        assert NAMED_TOO not in held.get(RECORD_FACTS_HEADING, {})

    @pytest.mark.parametrize("section", NETWORK_SECTIONS)
    @pytest.mark.parametrize(
        "named",
        [
            {"judge_indicators": [JudgeIndicator(kind="domain", value=LISTED.upper())]},
            {"judge_indicators": [JudgeIndicator(kind="url", value=f"https://{LISTED}/a")]},
            {"technical_evidence": _SIGNATURES, "evidence_index": [_row("ev_0002", "signatures")]},
        ],
        ids=["the judge", "the judge's url", "an entry"],
    )
    def test_a_listed_host_the_judge_or_an_entry_names_is_not_said_to_be_only_listed(
        self, section: str, named: dict[str, Any]
    ) -> None:
        held = _headings(section, _report(network=_LISTED_NET, **named))
        assert held[RECORD_FACTS_HEADING][NAMED_TOO] == f'["{LISTED}"]'
        assert ONLY_LISTED not in held.get(LISTED_FACTS_HEADING, {})

    def test_each_listed_value_stands_once_whichever_names_it(self) -> None:
        net = NetworkIOCs(
            domains=[NetworkDomain(fqdn=LISTED, source="analyst")],
            ips=[
                NetworkIP(address="192.0.2.8", port=443, source="analyst"),
                NetworkIP(address="192.0.2.9", source="analyst"),
            ],
            urls=[NetworkURL(url="https://other.example/a", source="analyst")],
        )
        judged = [JudgeIndicator(kind="ip", value="192.0.2.8")]
        facts = bundle_for("communications", _report(network=net, judge_indicators=judged))["facts"]
        assert facts[NAMED_TOO] == ["192.0.2.8:443"]
        assert facts[ONLY_LISTED] == [LISTED, "192.0.2.9", "https://other.example/a"]


class TestWhetherTheRunHasNetwork:
    @pytest.mark.parametrize(
        ("net", "said"),
        [
            (NetworkIOCs(domains=[NetworkDomain(fqdn=SEEN, source="sandbox")]), "True"),
            (NetworkIOCs(ips=[NetworkIP(address="192.0.2.7", source="strings")]), "True"),
            (_LISTED_NET, None),
            (NetworkIOCs(urls=[NetworkURL(url=f"https://{LISTED}/a", source="analyst")]), None),
            (NetworkIOCs(), "False"),
            (None, "False"),
        ],
    )
    def test_it_is_denied_only_where_the_report_holds_no_host(
        self, net: NetworkIOCs | None, said: str | None
    ) -> None:
        bundle = bundle_for("mitigations", _report(network=net))
        assert _by_heading("mitigations", bundle)[READ_HEADING].get("has_network") == said
        assert not is_empty(bundle)

    def test_a_listed_host_alone_still_opens_the_section(self) -> None:
        bare = _report(network=_LISTED_NET, ttp_mappings=[], persistence=[], sections=[])
        assert not is_empty(bundle_for("mitigations", bare))
