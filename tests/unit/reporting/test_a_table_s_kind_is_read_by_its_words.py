"""An analyst's table lists indicators where the words of its kind say so.

An analyst names a table freely: ``c2_iocs``, ``contact addresses``,
``ransom_note``. Its words decide whether its values are read as listed: one of
an indicator's words, unless another says the table copies traffic the run
observed or that its values are no indicators. Such a table is read only where
a row types its value, a table of notes only where a cell is a whole URL. The
words do not say whose a value is, so one of such a table is taken only where
an entry of the run holds it; the publish rule then answers it as it answers
any other. A table that types addresses, names or URLs and is still not read is
named in section 11, with its kind and how many rows type one.

Every value is synthetic.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import pytest

from malspark.extractors.network_extractor import url_host
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.detection_signatures import build_detection_rules
from malspark.reporting.ledger_projection import (
    kept_network_values,
    listing_kind,
    network_from_ledger,
)
from malspark.reporting.ledger_report import ARTIFACT_SOURCE
from malspark.reporting.limitation_inventory import build_inventory, printed_rows
from malspark.reporting.models import (
    EvidenceSection,
    FileHashes,
    LimitationInventory,
    MalwareReport,
    SampleIdentity,
)
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer
from malspark.schemas.evidence import build_entry
from malspark.schemas.isr_models import AgentISR, Artifact
from tests.linear_cost import assert_scales

NAME = "gate7731.example-c2.com"
SITE = f"http://{NAME}/chat"
VICTIM = "corp7731.example-victim.com"


def _onion() -> str:
    """A hidden service's address, valid on its own syntax."""
    key, version = bytes(range(32)), bytes([3])
    checksum = hashlib.sha3_256(b".onion checksum" + key + version).digest()[:2]
    return base64.b32encode(key + checksum + version).decode().lower() + ".onion"


CHAT = f"http://{_onion()}/"


def _kept(kind: str, *rows: list[str], columns: tuple[str, ...] = ()) -> list[tuple[str, str]]:
    return kept_network_values(Artifact(kind=kind, columns=list(columns), rows=list(rows)))


@pytest.mark.parametrize(
    "kind",
    [
        "ransom_note_iocs",
        "network-indicator",
        "C2 domains",
        "c2_infrastructure",
        "sample endpoint",
        "contact_addresses",
        "contacts",
        "url_list",
        "embedded-urls",
        "domain",
        "victim_chat_urls",
        "known_c2_domains",
        "internal c2 addresses",
    ],
)
def test_a_kind_with_an_indicator_s_word_is_read(kind: str) -> None:
    assert _kept(kind, ["domain", NAME]) == [("domain", NAME)]
    assert listing_kind(kind) == "values"


@pytest.mark.parametrize(
    "kind",
    [
        "observed_domains",
        "observed endpoints",
        "c2_traffic",
        "endpoint-flows",
        "domain_flow",
        "contacted_domains",
        "domains seen",
        "sandbox_domains",
        "dns_domains",
        "excluded_urls",
        "ignored-urls",
        "benign_domains",
        "not_indicators",
        "false_positive_iocs",
        "ruled_out_indicators",
        "expected_domains",
        "iocs_negative",
        "decoy_urls",
        "other_family_iocs",
        "related_family_iocs",
        "similar_sample_c2",
        "previous_campaign_addresses",
        "reference_urls",
        "sinkhole_domains",
        "known_good_domains",
        "clean urls",
        "c2_not_contacted",
        "dns_c2",
        "capabilities",
        "addressing",
        "curls",
    ],
)
def test_a_copy_of_traffic_a_denial_and_any_other_kind_is_not(kind: str) -> None:
    assert _kept(kind, ["domain", NAME]) == []
    assert listing_kind(kind) == ""


class TestWhatIsReadOfIt:
    def test_an_untyped_cell_of_a_kind_read_by_its_words_is_not_read(self) -> None:
        assert _kept("contact_addresses", [NAME, "seen once"]) == []
        assert _kept("endpoints", [NAME, "seen once"]) == [("domain", NAME)]

    def test_a_note_s_table_gives_its_whole_urls_too(self) -> None:
        rows = (["site listed in the note", SITE], ["extension", "qzxwvu"], ["said by", NAME])

        assert ("url", SITE) in _kept("ransom_note", *rows, columns=("Field", "Value"))
        assert _kept("c2_details", *rows, columns=("Field", "Value")) == []

    @pytest.mark.parametrize("kind", ["notes", "analyst_notes", "ransom_note"])
    def test_a_table_of_notes_gives_nothing_its_rows_only_type(self, kind: str) -> None:
        rows = (
            ["Injection host", "explorer.exe"],
            ["Host", "library-1.2.so"],
            ["Victim domain", VICTIM],
            ["ip", "203.0.113.7"],
        )
        assert _kept(kind, *rows) == []
        assert _kept(kind, ["Chat URL", SITE]) == [("url", SITE), ("domain", NAME)]
        # A kind that says besides that it lists indicators is read as one that does.
        assert _kept(f"{kind}_iocs", ["domain", NAME]) == [("domain", NAME)]


def _run(
    kind: str, *rows: list[str], answer: str = "nothing of it", verdict: str = "Malware"
) -> MalwareReport:
    """A run whose network analyst lists ``rows`` in a table of ``kind``, and whose one entry
    answered ``answer``."""
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="static",
        tool="decompile_function",
        args={},
        server=None,
        output=answer,
    )
    table = Artifact(kind=kind, rows=list(rows), source="network")
    report = MalwareReportBuilder(
        file_hash="b" * 64,
        file_name="sample.exe",
        sample_path=None,
        sandbox_report={},
        reports={},
        isr_reports={"network": AgentISR(agent_id="network", domain="network", artifacts=[table])},
        stix_output={"objects": []},
        run_summary={},
        discussion_history=[],
        final_decision=verdict,
        overall_confidence=0.9,
        malware_category="ransomware",
        sample_platform="windows",
        sample_file_type="pe",
        evidence_ledger=[entry],
    ).build_deterministic()
    report.stix_bundle_extended = ExtendedSTIXRenderer().render(report).model_dump(mode="json")
    report.consolidated_iocs = build_consolidated_iocs(report)
    report.detection_signatures = build_detection_rules(report)
    return report


def _listed(report: MalwareReport) -> list[tuple[str, str | None]]:
    """The report's network rows, each with its source."""
    network = report.network
    if network is None:
        return []
    named = [(row.url, row.source) for row in network.urls]
    named += [(row.fqdn, row.source) for row in network.domains]
    return named + [(row.address, row.source) for row in network.ips]


def _published(report: MalwareReport) -> str:
    """What an export or a drafted rule matches on."""
    bodies = [rule.body for rule in report.detection_signatures]
    return json.dumps([report.stix_bundle_extended, bodies])


class TestAValueIsTakenWhereAnEntryHoldsIt:
    @pytest.mark.parametrize("verdict", ["Malware", "Suspicious"])
    @pytest.mark.parametrize(
        ("kind", "row"),
        [
            ("notes", ["Similar campaign of another family used", CHAT]),
            ("analyst_notes", ["Similar campaign of another family used", CHAT]),
            ("analyst_notes", ["Write-up", f"https://blog.{NAME}/post"]),
            ("ransom_note", ["Chat site", CHAT]),
            ("related_urls", ["url", CHAT]),
            ("c2_details", ["domain", NAME]),
            ("victim_domains", ["domain", VICTIM]),
        ],
    )
    def test_one_no_entry_holds_reaches_no_table_no_source_and_no_export(
        self, kind: str, row: list[str], verdict: str
    ) -> None:
        report = _run(kind, row, verdict=verdict)

        # No row at all: an outside source is asked about the rows of the report.
        assert _listed(report) == []
        assert not [item for item in report.consolidated_iocs if item.is_network]
        assert (url_host(row[1]) or row[1]) not in _published(report)

    @pytest.mark.parametrize(
        ("kind", "row"),
        [
            ("ransom_note", ["Chat site", CHAT]),
            ("victim_chat_urls", ["url", CHAT]),
            ("contact addresses", ["url", CHAT]),
        ],
    )
    def test_one_an_entry_holds_is_answered_as_any_other(self, kind: str, row: list[str]) -> None:
        report = _run(kind, row, answer=f"the note says {CHAT} and nothing else")

        assert _listed(report) == [(CHAT, "strings"), (_onion(), "strings")]
        assert _onion() in _published(report)

    @pytest.mark.parametrize("kind", ["known_c2_domains", "victim_domains"])
    def test_an_entry_that_holds_it_does_not_publish_it(self, kind: str) -> None:
        report = _run(kind, ["domain", VICTIM], answer=f"it writes {VICTIM} down")

        assert _listed(report) == [(VICTIM, "strings")]
        assert VICTIM not in _published(report)

    @pytest.mark.parametrize("kind", ["analyst_notes", "iocs_negative", "other_family_iocs"])
    def test_an_entry_s_word_does_not_open_a_table_that_is_not_read(self, kind: str) -> None:
        report = _run(kind, ["Host", "library-1.2.so"], ["Domain", NAME], answer=f"{NAME} seen")
        assert _listed(report) == [] and NAME not in _published(report)

    def test_a_kind_that_is_asked_for_lists_what_no_entry_holds(self) -> None:
        assert _listed(_run("iocs", ["domain", NAME])) == [(NAME, "analyst")]

    def test_without_a_search_of_the_run_nothing_of_a_free_kind_is_taken(self) -> None:
        def _network(kind: str) -> Any:
            table = Artifact(kind=kind, rows=[["domain", NAME]], source="network")
            isr = AgentISR(agent_id="network", domain="network", artifacts=[table])
            return network_from_ledger([], {"network": isr})

        assert _network("c2_domains") is None
        assert [row.fqdn for row in _network("iocs").domains] == [NAME]


def _report(kind: str, *rows: list[str]) -> MalwareReport:
    section = EvidenceSection(
        key=f"artifact_{kind}",
        title=kind,
        columns=["Listed by", "Evidence", "Type", "Value"],
        rows=[["network", "ev_0001", *row] for row in rows],
        source=f"{ARTIFACT_SOURCE}network",
    )
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)), sections=[section]
    )


def _tables(report: MalwareReport) -> list[str]:
    return [row.text for row in printed_rows(build_inventory(report, [])) if "tables" in row.text]


class TestATableThatIsNotReadIsNamed:
    def test_with_its_kind_and_how_many_rows_type_a_value(self) -> None:
        report = _report("observed_domains", ["domain", NAME], ["url", SITE], ["note", "none"])

        assert _tables(report) == [
            "Analysts' tables of addresses, names or URLs not read as indicators, by the words "
            "of their kind: observed_domains (2 rows)."
        ]

    @pytest.mark.parametrize("kind", ["excluded_urls", "c2_not_contacted", "dns_c2"])
    def test_one_whose_kind_takes_its_values_back_is_named_too(self, kind: str) -> None:
        said = _tables(_report(kind, ["url", SITE]))[0]
        assert said.endswith(f"not read as indicators, by the words of their kind: {kind} (1 row).")

    def test_a_table_of_notes_is_named_for_the_rows_it_only_types(self) -> None:
        rows = (["Victim domain", VICTIM], ["Chat URL", SITE], ["Site", SITE], ["Extension", "x"])
        assert "analyst_notes (1 row)" in _tables(_report("analyst_notes", *rows))[0]

    @pytest.mark.parametrize(
        ("kind", "row"),
        [("c2_domains", ["domain", NAME]), ("observed_files", ["file", "state.bin"])],
    )
    def test_not_where_it_is_read_or_types_no_network_value(
        self, kind: str, row: list[str]
    ) -> None:
        inventory = build_inventory(_report(kind, row), [])
        assert inventory.tables_not_read == []
        assert "tables_not_read" not in inventory.model_dump()
        assert LimitationInventory.model_validate(inventory.model_dump()) == inventory


def test_a_wide_table_is_read_in_linear_time() -> None:
    def _build(count: int) -> Any:
        return Artifact(kind="ransom_note", rows=[["site", f"{SITE}/{n}"] for n in range(count)])

    assert_scales(_build, 400, kept_network_values)
