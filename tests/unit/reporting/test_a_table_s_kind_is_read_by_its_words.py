"""An analyst's table lists indicators where the words of its kind say so.

An analyst names a table freely: ``c2_iocs``, ``contact addresses``,
``ransom_note``. Its words decide whether its typed values are read as listed:
one of an indicator's words, or a note's, unless another says the table copies
traffic the run observed or that its values are no indicators. Such a table is
read only where a row types its value, a note's also where a cell is a whole
URL; the publish rule then answers each value as it answers any other. A table
that types addresses, names or URLs and is still not read is named in section
11, with its kind and how many rows type one.

Every value is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting.ledger_projection import kept_network_values, listing_kind
from malspark.reporting.ledger_report import ARTIFACT_SOURCE
from malspark.reporting.limitation_inventory import build_inventory, printed_rows
from malspark.reporting.models import (
    EvidenceSection,
    FileHashes,
    LimitationInventory,
    MalwareReport,
    SampleIdentity,
)
from malspark.schemas.isr_models import Artifact
from tests.linear_cost import assert_scales

NAME = "gate7731.example-c2.com"
SITE = f"http://{NAME}/chat"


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
            "Analysts' tables of addresses, names or URLs not read as indicators, since their "
            "kind lists none: observed_domains (2 rows)."
        ]

    def test_one_whose_kind_denies_its_values_is_named_too(self) -> None:
        assert "excluded_urls (1 row)" in _tables(_report("excluded_urls", ["url", SITE]))[0]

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
