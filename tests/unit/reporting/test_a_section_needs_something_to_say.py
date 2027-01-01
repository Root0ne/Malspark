"""A prose section is written only where the run has something of its subject to say.

A claim that asserts something of it or names a technique of it, a technique of it the run
stands by, or a finding in the file or an act of the sample's own processes opens it. A
count of names, a rule's tag, a denial or another program's traffic is shown inside an
opened section and opens none. Under Benign a claim opens less than under another verdict.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from langchain_core.messages import AIMessage

from malspark.extractors.capability_matrix import benign_technique_reason
from malspark.pipeline.rule_match_statements import says_not_shown
from malspark.reporting import report_shape
from malspark.reporting.composer import (
    _INSTRUCTIONS,
    _PROSE_SECTIONS,
    RULE_FACTS_HEADING,
    ReportComposer,
    _bundle_text,
    nothing_to_say,
    section_bundle,
    section_title,
)
from malspark.reporting.models import (
    CapabilityCell,
    DynamicBehavior,
    EvidenceIndexRow,
    FileHashes,
    MalwareReport,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    PersistenceMechanism,
    SampleIdentity,
    StaticAnalysis,
    TechnicalAnalysis,
    TechnicalSubsection,
    TTPMapping,
)
from malspark.reporting.renderers.analyst import bundle_anchor
from malspark.reporting.renderers.bundle import render_products
from malspark.reporting.renderers.html import _FIGURE_ANCHORS
from malspark.reporting.renderers.layout import ANALYST, BUNDLE, FULL
from malspark.reporting.renderers.markdown import BENIGN_HEADINGS, MarkdownRenderer
from malspark.schemas.isr_models import AgentISR, ClaimEvidence, Finding, judge_dropped_reason
from tests.linear_cost import assert_scales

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


def _claims(*said: str, technique: str | None = None) -> dict[str, AgentISR]:
    claims = [
        ClaimEvidence(claim=text, evidence_ref="ev_0003", confidence=0.7, technique_id=technique)
        for text in said
    ]
    return {"static": AgentISR(agent_id="static", domain="static", claims=claims)}


def _cell(tid: str, not_published: str = "") -> CapabilityCell:
    return CapabilityCell(
        tactic="TA0007",
        tactic_name="Discovery",
        technique_id=tid,
        technique_name="A technique",
        not_published=not_published,
    )


def _open(report: MalwareReport, *said: str, technique: str | None = None) -> set[str]:
    isr = _claims(*said, technique=technique) if said else {}
    return {
        section
        for section in _PROSE_SECTIONS
        if not nothing_to_say(section, section_bundle(section, report, isr), report, isr)
    }


@pytest.mark.parametrize("verdict", ["Malware", "Benign"])
def test_counts_and_rule_tags_open_no_section(verdict: str) -> None:
    assert _open(_report(verdict=verdict, static=_COUNTED)) == set()


def test_an_opened_section_is_shown_the_counts_and_the_tags() -> None:
    report = _report(static=_COUNTED)
    isr = _claims("It hides behind an anti-debugging check.", technique="T1622")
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


@pytest.mark.parametrize(
    ("said", "opened"),
    [
        ("It installs a service named updater, and no run key is written.", True),
        ("It writes a run key without a value and with no path.", True),
        ("The sample registers a service which is not started.", True),
        ("Services and tasks were not changed.", False),
        ("The registry was not written.", False),
        ("No run key is written, and no service is installed.", False),
    ],
)
def test_a_sentence_that_also_denies_opens_by_what_it_states_first(said: str, opened: bool) -> None:
    assert ("persistence_detail" in _open(_report(), said)) is opened


@pytest.mark.parametrize(
    ("said", "section"),
    [
        ("It drops a payload that is not signed.", "payloads"),
        ("It beacons to a host that was not reachable.", "command_and_control"),
        ("It enumerates drives that are not removable.", "discovery"),
        ("It unhooks ntdll so that EDR does not see its calls.", "evasion_antiforensics"),
        ("If no service exists, it installs one named X.", "persistence_detail"),
        ("It is not a service itself, it registers one named X.", "persistence_detail"),
        ("No run key is written, and it installs a service.", "persistence_detail"),
        (
            "Neither a run key nor a task is written, and it installs a service.",
            "persistence_detail",
        ),
        ("It installs a service when no copy is running.", "persistence_detail"),
        ("No module names it, because it hides behind an unhooked call.", "evasion_antiforensics"),
    ],
)
def test_a_statement_opens_its_section_whatever_the_sentence_also_denies(
    said: str, section: str
) -> None:
    assert section in _open(_report(), said)


@pytest.mark.parametrize(
    "said",
    [
        "There is no evidence that it installs a service.",
        "Neither a service nor a scheduled task was found.",
        "It is neither a service nor does it write a run key.",
        "There is no evidence that, at run time, it installs a service.",
        "It is not known whether it installs a service.",
        "It is not known whether, once started, it installs a service.",
        "It is not clear if it installs a service.",
        "It does not install a service or write a run key.",
        "The sample does not persist, register a service or add a scheduled task.",
        "The service table shows that no entry was added.",
        "No service is installed, it starts one thread.",
        "It is no service, it is one of many tools.",
        "No service that starts by itself was added.",
    ],
)
def test_what_a_denial_reaches_opens_no_section(said: str) -> None:
    assert "persistence_detail" not in _open(_report(), said)


# A claim whose own words name no subject of any section, and its evidence behind it.
_PLAIN = "It stops the protection and clears what was logged."


@pytest.mark.parametrize("verdict", ["Malware", "Suspicious"])
@pytest.mark.parametrize("technique", ["T1055", "T1070.004", "T1562.001", "T1070.001"])
def test_a_claim_s_own_technique_opens_its_section_where_no_row_publishes_it(
    verdict: str, technique: str
) -> None:
    held_back = _cell(technique, "no current entry of the catalogue holds this id")
    report = _report(verdict=verdict, static=_COUNTED, capability_matrix=[held_back])
    assert _open(report, _PLAIN, technique=technique) == {"evasion_antiforensics"}
    assert _open(report, _PLAIN) == set()


def test_a_technique_the_judge_dropped_opens_no_section_by_its_claim() -> None:
    dropped = _cell("T1055", judge_dropped_reason("a plain read"))
    report = _report(static=_COUNTED, capability_matrix=[dropped])
    assert _open(report, _PLAIN, technique="T1055") == set()


def test_under_benign_a_claim_s_technique_opens_no_section() -> None:
    report = _report(verdict="Benign", static=_COUNTED)
    assert _open(report, _PLAIN, technique="T1055") == set()


@pytest.mark.parametrize(
    ("rows", "unavailable", "opened"),
    [
        ([], [], False),
        ([False], [], False),
        ([False, True], [], True),
        ([None], [], False),
        ([], ["tcp"], True),
    ],
)
def test_under_benign_a_claim_opens_the_network_section_by_whose_flows_were_seen(
    rows: list[bool | None], unavailable: list[str], opened: bool
) -> None:
    ips = [
        NetworkIP(address=f"192.0.2.{at}", source="sandbox", sample_process_tree=own)
        for at, own in enumerate(rows, 1)
    ]
    watched = _report(
        verdict="Benign",
        dynamic=DynamicBehavior(unavailable=unavailable),
        network=NetworkIOCs(ips=ips),
    )
    said = "Every network row names a process outside the sample's tree."
    assert ("command_and_control" in _open(watched, said)) is opened


def _watched(*trees: bool | None, tool: str = "decompile") -> MalwareReport:
    """A benign program whose code an entry holds, with flows of these attributions."""
    ips = [
        NetworkIP(address=f"192.0.2.{at}", source="sandbox", sample_process_tree=own)
        for at, own in enumerate(trees, 1)
    ]
    row = EvidenceIndexRow(id="ev_0003", tool="t", source="pack", facts={"v": 1, "kind": tool})
    return _report(
        verdict="Benign",
        dynamic=DynamicBehavior(),
        network=NetworkIOCs(ips=ips),
        evidence_index=[row],
    )


@pytest.mark.parametrize("trees", [(), (None,), (False,)])
@pytest.mark.parametrize("kind", ["decompile", "function_disassembly"])
def test_under_benign_how_the_code_connects_opens_the_network_section(
    trees: tuple[bool | None, ...], kind: str
) -> None:
    said = "The connect routine reads the proxy type and opens the connection."
    assert "command_and_control" in _open(_watched(*trees, tool=kind), said)
    assert "command_and_control" not in _open(_watched(*trees, tool="strings"), said)


@pytest.mark.parametrize(
    "said",
    [
        "It prints its usage and returns before any network step.",
        "The routine does not connect to any host.",
    ],
)
def test_under_benign_code_that_does_not_connect_opens_no_network_section(said: str) -> None:
    assert "command_and_control" not in _open(_watched(None), said)


@pytest.mark.parametrize(
    ("said", "trees", "opened"),
    [
        ("The program connects to updates.example over HTTPS.", (None,), True),
        ("The sample then sends an HTTP request to the host.", (False, None), True),
        ("The HTTP request to the host is made by the sample.", (None,), True),
        ("The program connects to updates.example over HTTPS.", (False,), False),
        ("The HTTP requests are Windows certificate checks.", (None,), False),
        ("Every network row names a process outside the sample's tree.", (None,), False),
        ("No HTTP request is made by the sample.", (None,), False),
        ("Whether the sample itself makes network connections is open.", (None,), False),
        ("It consists of HTTP fetches by the system's own client.", (None,), False),
    ],
)
def test_under_benign_a_flow_of_no_named_process_is_the_program_s_where_a_claim_says_so(
    said: str, trees: tuple[bool | None, ...], opened: bool
) -> None:
    assert ("command_and_control" in _open(_watched(*trees, tool="pcap"), said)) is opened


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


def test_a_section_is_handed_only_the_tags_the_run_itself_speaks_of() -> None:
    tags = ("T1622", "T1497", "T1140", "T1027")
    report = _report(
        static=StaticAnalysis(
            api_technique_hits=[{"technique_id": t, "name": "A technique"} for t in tags]
        ),
        ttp_mappings=[TTPMapping(technique_id="T1622", technique_name="Debugger Evasion")],
    )

    def _tags(isrs: dict[str, Any]) -> list[str]:
        bundle = section_bundle("evasion_antiforensics", report, isrs)
        assert set(bundle["rule_decisions"]) == set(bundle["facts"]["evasion_techniques"])
        return list(bundle["facts"]["evasion_techniques"])

    def _isrs(technique: str | None) -> dict[str, Any]:
        claim = ClaimEvidence(
            claim="It waits.", evidence_ref="[ev_0003]", confidence=0.8, technique_id=technique
        )
        return {"static": AgentISR(agent_id="static", domain="static", claims=[claim])}

    assert _tags({}) == list(tags), "no answer in force to hold them to"
    assert _tags(_isrs(None)) == ["T1622"]
    assert _tags(_isrs("T1497.003")) == ["T1622", "T1497"]
    # A conclusion no claim states stands in a finding, with its technique.
    held = _isrs(None)
    held["static"].findings = [Finding(title="It decodes its strings.", technique_ids=["T1140"])]
    assert _tags(held) == ["T1622", "T1140"]
    held["static"].claims = []
    assert _tags(held) == ["T1622", "T1140"]


# A claim that lists the technique of a rule's tag to say that the tag does not show it.
NOT_SHOWN = "The matcher tags the loop T1140. The tags describe code, not observed use."


def _listing(agent: str, *claims: str, technique: str = "T1140") -> dict[str, Any]:
    held = [
        ClaimEvidence(claim=c, evidence_ref="[ev_0003]", confidence=0.8, technique_id=technique)
        for c in claims
    ]
    return {agent: AgentISR(agent_id=agent, domain=agent, claims=held)}


def test_a_tag_only_denying_claims_list_is_handed_over_with_their_denial() -> None:
    report = _report(
        static=StaticAnalysis(
            api_technique_hits=[{"technique_id": "T1140", "name": "A technique"}]
        ),
    )

    def _said(isrs: dict[str, Any]) -> str:
        bundle = section_bundle("evasion_antiforensics", report, isrs)
        assert bundle["facts"]["evasion_techniques"] == ["T1140"]
        return str(bundle["rule_decisions"]["T1140"])

    one = _listing("static", NOT_SHOWN)
    assert _said(one).endswith(
        " | the only claim that lists it says it is not shown: static claim 1"
    )
    two = one | _listing("dynamic", "T1140 is not supported by the code.")
    assert _said(two).endswith(
        " | the claims that list it each say it is not shown: static claim 1, dynamic claim 1"
    )
    # A finding stands on its analyst's claims, and one claim that says otherwise carries it.
    two["static"].findings = [Finding(title="Tagged routines", technique_ids=["T1140"])]
    assert "not shown" in _said(two)
    two["dynamic"].claims[0].claim = "The loop at 0x1000 decodes the stored texts."
    assert "not shown" not in _said(two)


@pytest.mark.parametrize("verdict", ["Benign", "Malware"])
def test_no_section_opens_for_a_technique_only_denying_claims_list(verdict: str) -> None:
    withheld = {"not_published": benign_technique_reason()} if verdict == "Benign" else {}
    report = _report(verdict=verdict)
    if withheld:
        report.capability_matrix = [_cell("T1497", withheld["not_published"])]
    denying = _listing("static", "The T1497 row is not established.", technique="T1497")
    stating = _listing("static", "It waits ten minutes first.", technique="T1497")

    def _opened(isrs: dict[str, Any]) -> bool:
        section = "evasion_antiforensics"
        return not nothing_to_say(section, section_bundle(section, report, isrs), report, isrs)

    assert _opened(stating) and not _opened(denying)
    # What the run publishes is the run's word.
    report.ttp_mappings = [TTPMapping(technique_id="T1497", technique_name="A name")]
    assert _opened(denying)


@pytest.mark.parametrize(
    ("claim", "not_shown"),
    [
        ("The T1027 rows at 0x1000 and 0x2000 are not established.", True),
        ('The rule "a name" (T1027) is not corroborated.', True),
        ("The tags T1027 and T1140 describe code, not its use.", True),
        ("Nothing decodes data here, so T1027 is not observed in use.", True),
        ("The matcher gives T1027. They are not evidence that data is obfuscated.", True),
        ("The tag is unverified.", True),
        # Another technique, another subject, a condition, and what a sandbox did not see.
        ("T1140 is not supported.", False),
        ("The loop encodes data (T1027) and the packer is not confirmed.", False),
        ("T1027 is not supported by the strings, but the loop at 0x1000 hides them.", False),
        ("T1027 is not observed in the sandbox.", False),
        ("The name is not evidence of obfuscated data.", False),
        ("The RC4 match is unconfirmed until the code is read.", False),
        ("The loop encodes the texts (T1027).", False),
    ],
)
def test_a_claim_that_says_a_technique_is_not_shown_is_told_from_any_other(
    claim: str, not_shown: bool
) -> None:
    assert says_not_shown(claim, "T1027") is not_shown


@pytest.mark.parametrize("piece", [" T1027", " the tags", " T1027 rows and", ' (")', " a"])
def test_that_reading_is_linear(piece: str) -> None:
    assert_scales(
        lambda n: f"The T1027 rows{piece * n} are here", 4_000, lambda c: says_not_shown(c, "T1027")
    )


def test_a_section_s_title_names_no_malicious_purpose_under_benign() -> None:
    malware = _report()
    assert {s: section_title(s, malware) for s in _PROSE_SECTIONS} == _PROSE_SECTIONS
    titles = " ".join(section_title(s, _report(verdict="Benign")) for s in _PROSE_SECTIONS)
    for word in ("Evasion", "Anti-", "Persistence", "Command and Control", "Obfuscation", "Drop"):
        assert word not in titles


@pytest.mark.parametrize("layout", [ANALYST, BUNDLE, FULL])
def test_no_heading_of_a_benign_report_names_a_malicious_purpose(layout: str) -> None:
    def _text(verdict: str) -> str:
        said = {
            name: TechnicalSubsection(title=name, body="It reads the file. [ev_0003]")
            for name in (
                "packing_obfuscation",
                "persistence_detail",
                "discovery",
                "payloads",
                "lateral_movement",
                "impact",
            )
        }
        analysis = TechnicalAnalysis(**said)
        return MarkdownRenderer(layout=layout).render(
            _report(verdict=verdict, technical_analysis=analysis)
        )

    def _headings(verdict: str) -> str:
        return "\n".join(line for line in _text(verdict).splitlines() if line.startswith("#"))

    benign, malware = _headings("Benign"), _headings("Malware")
    for title, neutral in BENIGN_HEADINGS.items():
        assert title in malware and neutral not in malware
        assert title not in benign
        # The analyst report of this verdict leaves these sections to the bundle.
        assert (neutral in benign) is (layout != ANALYST)


def test_a_link_to_a_renamed_section_and_its_figure_find_the_heading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The report that prints every part, so its link to the section stands.
    monkeypatch.setattr(report_shape, "SHAPES", {})
    products = render_products(_report(verdict="Benign"))
    link = bundle_anchor(BENIGN_HEADINGS["Command and control"])
    assert f"#{link})" in products.report_markdown
    assert f'id="{link}"' in products.bundle_html
    assert bundle_anchor("Command and control") not in products.report_markdown
    for anchors in _FIGURE_ANCHORS.values():
        assert {BENIGN_HEADINGS.get(title, title) for title in anchors} <= set(anchors)


class _Asked:
    """A model that keeps what it was asked and answers with an empty object."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def ainvoke(self, messages: Any, **_kw: Any) -> AIMessage:
        self.asked.append("\n".join(str(message.content) for message in messages))
        return AIMessage(content="{}")


@pytest.mark.parametrize("verdict", ["Benign", "Suspicious", "Malware"])
@pytest.mark.asyncio
async def test_the_summary_and_the_conclusion_are_asked_by_the_verdict(verdict: str) -> None:
    llm = _Asked()
    report = _report(verdict=verdict, executive_summary="A console program.")
    supported = "malspark.reporting.composer.structured_output_supported_for_llm"
    with patch(supported, return_value=False):
        await ReportComposer(llm=llm).compose(report, _claims("The program reads a file."))
    asked = "\n".join(llm.asked)
    for section in ("summary", "conclusion"):
        plain, benign = _INSTRUCTIONS[section], _INSTRUCTIONS[f"{section}_benign"]
        assert (benign in asked, plain in asked) == (verdict == "Benign", verdict != "Benign")
        assert "what this run did not check" in benign
