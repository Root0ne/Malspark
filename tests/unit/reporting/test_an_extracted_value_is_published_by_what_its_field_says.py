"""An address a sandbox extracted is published only where its field says it is one.

A configuration holds names that have an address's form (a mutex, a log file, a
library), the sites of a victim and the sandbox's own links beside the servers of
the sample. The field's general words say which is which.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.analysis.extracted_items import read_extracted, role_of
from malspark.reporting.detection_signatures import build_detection_rules
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import MalwareReport
from malspark.reporting.renderers.layout import BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import (
    ExtendedSTIXRenderer,
    corroborating_values,
    judge_value_answer,
    publishes,
)
from tests.unit._extracted_runs import CHAT, NOTE, entry, onion, report_of

THING = "names a file, a key, a user or another thing"
VICTIM = "names a victim, a target or an allowed or excluded site"
LINK = "names the sandbox's or a rule's own link"
UNNAMED = "a bare name of two labels"

HOST = "relay.example7731.com"
URL = f"https://{HOST}/gate"


def _answers(item: dict[str, Any], verdict: str = "Malware") -> dict[str, str]:
    report = report_of(entry("ev_0003", [item]), verdict=verdict)
    return {str(r.value): str(r.published) for r in report.consolidated_iocs if r.kind != "hash"}


def _everywhere(report: MalwareReport) -> str:
    """Every export a published value reaches, as one text."""
    return "\n".join(
        [
            ExtendedSTIXRenderer().render(report).model_dump_json(),
            json.dumps(build_misp_attributes(report, owner="o"), default=str),
            *(rule.body for rule in build_detection_rules(report)),
        ]
    )


@pytest.mark.parametrize(
    ("item", "value", "why"),
    [
        ({"config": {"mutex": "Mutex.Global"}}, "mutex.global", THING),
        ({"config": {"log_file": "log.info"}}, "log.info", THING),
        ({"config": {"logFile": "log.info"}}, "log.info", THING),
        ({"config": {"dll2": "evil.zip"}}, "evil.zip", THING),
        ({"config": {"campaign-name": HOST}}, HOST, THING),
        ({"config": {"user": {"value": "user.name"}}}, "user.name", THING),
        ({"config": [{"type": "mutex", "value": "svc.host"}]}, "svc.host", THING),
        ({"config": {"victim": "desk@example7731.com"}}, "desk@example7731.com", VICTIM),
        ({"config": {"company_site": URL}}, URL, VICTIM),
        ({"config": {"victimIP": "45.77.12.9"}}, "45.77.12.9", VICTIM),
        ({"config": {"victimIPs": ["45.77.12.9"]}}, "45.77.12.9", VICTIM),
        ({"config": {"whitelist_domains": [HOST]}}, HOST, VICTIM),
        ({"config": {"excluded_hosts": [HOST]}}, HOST, VICTIM),
        ({"config": {"targets": [URL]}}, URL, VICTIM),
        ({"config": {"web_injects": [{"url": URL}]}}, URL, VICTIM),
        ({"report_url": URL}, URL, LINK),
        ({"link": URL}, URL, LINK),
        ({"analysis": {"permalink": URL}}, URL, LINK),
        ({"source": URL}, URL, LINK),
        ({"signature": URL}, URL, LINK),
        ({"rule": {"reference": URL}}, URL, LINK),
        ({"config": {"build": "app.run"}}, "app.run", UNNAMED),
        ({"strings": ["setup.app"]}, "setup.app", UNNAMED),
    ],
)
def test_one_its_field_says_is_something_else_is_a_row_that_is_not_published(
    item: dict[str, Any], value: str, why: str
) -> None:
    report = report_of(entry("ev_0003", [item]))
    rows = {str(row.value).lower(): row for row in report.consolidated_iocs}
    answer = str(rows[value].published)
    assert answer.startswith("no: the sandbox extracted it (ext:1), ev_0003, but ")
    assert why in answer
    assert not [
        row.value
        for row in report.consolidated_iocs
        if row.kind != "hash" and publishes(row.published)
    ]
    exported = _everywhere(report).lower()
    assert value not in exported and HOST not in exported
    # The value stands in the bundle, with why it is not published.
    bundle = MarkdownRenderer(layout=BUNDLE).render(report)
    assert "What the sandbox extracted" in bundle and why in bundle


@pytest.mark.parametrize(
    ("item", "value"),
    [
        ({"config": {"c2": "example7731.com"}}, "example7731.com"),
        ({"config": {"C2Servers": ["example7731.com"]}}, "example7731.com"),
        ({"config": {"domain_name": "example7731.com"}}, "example7731.com"),
        ({"config": {"gate1": "example7731.com"}}, "example7731.com"),
        ({"config": {"contacts": ["example7731.com"]}}, "example7731.com"),
        ({"config": [{"type": "domain", "value": "example7731.com"}]}, "example7731.com"),
        ({"config": {"a": "example7731.com:8443"}}, "example7731.com"),
        ({"config": {"a": "tcp://example7731.com"}}, "example7731.com"),
        ({"config": {"a": HOST}}, HOST),
        # The name beside a block is the block's, not what the values in it are.
        ({"name": "Log Reader", "data": {"c2": HOST}}, HOST),
        ({"config": {"a": URL}}, URL),
        ({"config": {"a": "45.77.12.9:443"}}, "45.77.12.9"),
        ({"a": onion("chat")}, onion("chat")),
        ({"ransom_note": {"urls": [CHAT]}}, CHAT),
        # One field that names a server beside one that names a thing.
        ({"config": {"name": HOST, "c2": HOST}}, HOST),
        # A hidden service a note names is no victim's site.
        ({"note": NOTE, "victim_portal": CHAT}, CHAT),
    ],
)
def test_one_its_field_says_nothing_against_is_published(item: dict[str, Any], value: str) -> None:
    assert publishes(_answers(item)[value])


def test_a_victim_s_site_stays_one_whatever_else_names_it() -> None:
    item = {"config": {"hosts": [HOST], "victim": HOST}}
    assert VICTIM in _answers(item)[HOST]
    two = [{"config": {"hosts": [HOST]}}, {"config": {"victim": HOST}}]
    report = report_of(entry("ev_0003", two))
    (row,) = [row for row in report.consolidated_iocs if row.value == HOST]
    assert VICTIM in str(row.published)


def test_a_block_s_list_name_says_what_its_items_are() -> None:
    read = read_extracted(
        {"extracted": {"victims": [{"host": HOST}], "c2": [{"value": "example8842.net"}]}}
    )
    assert read is not None
    roles = {row["value"]: row.get("role") for item in read["items"] for row in item["addresses"]}
    assert roles == {HOST: "victim", "example8842.net": None}


def test_a_refused_value_gives_the_judge_s_indicator_nothing() -> None:
    held = report_of(entry("ev_0003", [{"config": {"victim": HOST}}]))
    without = report_of()
    said = [
        judge_value_answer(report, "domain", HOST, corroborating_values(report))
        for report in (held, without)
    ]
    assert said[0] == said[1] and not publishes(said[0])


@pytest.mark.parametrize(
    ("field", "role"),
    [
        ("config.keylogger_host", ""),
        ("config.catalog.url", ""),
        ("libraries", "thing"),
        ("resource", ""),
        ("Analyses.URLs", "link"),
        ("", ""),
        ("....", ""),
    ],
)
def test_a_word_is_read_whole(field: str, role: str) -> None:
    assert role_of(field) == role


class TestTheDraftedRule:
    """What the sandbox extracted never makes the YARA draft harder to satisfy."""

    OWN = ["mal-alpha.example7731.com", "mal-beta.example7731.com", "mal-gamma.example7731.com"]
    GATES = [f"gate{n}.example8842.net" for n in range(9)]

    def _draft(self, tmp_path: Any, held: list[str], gates: list[str], *, scanned: bool) -> Any:
        from malspark.reporting import detection_signatures as drafts
        from malspark.reporting.models import ConsolidatedIOC

        sample = tmp_path / "sample.bin"
        sample.write_bytes(b"MZ\x00" + b"\x00".join(one.encode() for one in held) + b"\x00")
        report = report_of(entry("ev_0003", [{"config": {"c2": gates}}])) if gates else report_of()
        own = [
            ConsolidatedIOC(
                type="Domain", kind="domain", value=one, source="strings", published="yes: a test"
            )
            for one in self.OWN
        ]
        # What the extraction adds stands wherever the table lists it.
        report.consolidated_iocs = [*report.consolidated_iocs, *own]
        return drafts._build_yara(report, drafts.OwnSample(str(sample), 30) if scanned else None)

    def test_where_the_file_is_not_scanned_the_count_is_the_one_without_them(
        self, tmp_path: Any
    ) -> None:
        with_them = self._draft(tmp_path, [], self.GATES, scanned=False)
        without = self._draft(tmp_path, [], [], scanned=False)
        assert "2 of them" in with_them.body and "2 of them" in without.body
        assert all(one in with_them.body for one in self.GATES)
        assert "left out" not in with_them.body

    def test_one_the_file_does_not_hold_is_left_out_and_counted(self, tmp_path: Any) -> None:
        pytest.importorskip("yara")
        rule = self._draft(tmp_path, [*self.OWN[:2], self.GATES[4]], self.GATES, scanned=True)
        assert rule.matched_by == ["strings"]
        assert f'"{self.GATES[4]}"' in rule.body and f'"{self.GATES[3]}"' not in rule.body
        assert "2 of them" in rule.body
        assert (
            "// Addresses the sandbox extracted left out: 8 found nowhere in the sample's bytes."
            in rule.body
        )
        assert "File names left out" not in rule.body
        assert {one.value for one in rule.values_left_out} == set(self.GATES) - {self.GATES[4]}
