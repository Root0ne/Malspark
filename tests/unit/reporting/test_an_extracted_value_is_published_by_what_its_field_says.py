"""An address a sandbox extracted is published only where a name says it is the sample's own.

A configuration holds names that have an address's form (a mutex, a log file, a
library), the sites of a victim, decoys and the sandbox's own links beside the
servers of the sample. The general words of the names above a value say which is
which, and a word nobody listed publishes nothing.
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
from tests.unit._extracted_runs import CHAT, LEAK, NOTE, entry, onion, report_of

THING = "names a file, a key, a user or another thing"
VICTIM = "a name it stands under says it is somebody else's"
LINK = "names the sandbox's or a rule's own link"
UNNAMED = "no field that holds it says it is the sample's own address"
ON_A_NOTE = "it stands under a note, which may name anybody's address"

HOST = "relay.example7731.com"
URL = f"https://{HOST}/gate"
MAILBOX = "drop@example7731.com"


def _answers(item: Any, verdict: str = "Malware") -> dict[str, str]:
    """What is said of each address of one item, or of a whole ``extracted`` with its lists."""
    whole = isinstance(item, list) or "configs" in item
    report = report_of(entry("ev_0003", item if whole else [item]), verdict=verdict)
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
        # A form that can only be an address says nothing of whose it is.
        ({"config": {"a": "example7731.com:8443"}}, "example7731.com", UNNAMED),
        ({"config": {"a": f"tcp://{HOST}"}}, HOST, UNNAMED),
        ({"config": {"a": URL}}, URL, UNNAMED),
        ({"config": {"a": "45.77.12.9:443"}}, "45.77.12.9", UNNAMED),
        ({"a": onion("chat")}, onion("chat"), UNNAMED),
        ({"ransom_note": {"urls": [URL]}}, URL, ON_A_NOTE),
        ({"ransom_note": {"c2": HOST}}, HOST, ON_A_NOTE),
        ({"ransom_note": {"victim_mail": MAILBOX}}, MAILBOX, VICTIM),
        ({"config": {"username": MAILBOX}}, MAILBOX, UNNAMED),
        ({"victims": [{"host": HOST, "username": MAILBOX}]}, MAILBOX, VICTIM),
        ({"servers": [{"host": HOST, "type": "decoy"}]}, HOST, VICTIM),
        ({"hosts": [{"name": "the victim's", "value": HOST}]}, HOST, VICTIM),
        ({"config": {"c2_mutex": "svc.host"}}, "svc.host", THING),
        # The one block beside a stated family says what it holds; its key is no family.
        ({"config": {"family": "synth", "killswitch": {"url": URL}}}, URL, UNNAMED),
        ({"config": {"family": "synth", "webfakes": [{"url": URL}]}}, URL, UNNAMED),
        ({"config": {"family": "synth", "proxy": {"host": HOST}}}, HOST, UNNAMED),
        ({"config": {"family": "synth", "dns": [{"ip": "45.77.12.9"}]}}, "45.77.12.9", UNNAMED),
        ({"config": {"proxy": {"host": HOST}}}, HOST, UNNAMED),
        # The name shown to a server and the server of names are no contact.
        ({"config": {"tls": {"server_name": HOST}}}, HOST, UNNAMED),
        ({"config": {"name_server": "45.77.12.9"}}, "45.77.12.9", UNNAMED),
        # What a stolen account logs on to.
        ({"credentials": [{"domain": HOST, "username": "a", "password": "x"}]}, HOST, UNNAMED),
        ({"credentials": [{"domain": HOST, "login": f"a@{HOST}"}]}, f"a@{HOST}", UNNAMED),
        # What a sample reaches its server through, or asks whether to go on.
        ({"config": {"c2": {"proxy_host": HOST}}}, HOST, UNNAMED),
        ({"config": {"c2": {"front_domain": HOST}}}, HOST, UNNAMED),
        ({"config": {"c2": {"killswitch_url": URL}}}, URL, UNNAMED),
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
        ({"config": {"host_names": ["example7731.com"]}}, "example7731.com"),
        ({"config": {"beacon_url": "https://example7731.com/a"}}, "https://example7731.com/a"),
        # A user name beside a domain with how it is reached is the sample's account there.
        (
            {"credentials": [{"domain": HOST, "protocol": "ftp", "username": "a"}]},
            HOST,
        ),
        ({"config": {"domain": HOST, "user_agent": "Synthetic/1.0"}}, HOST),
        ({"config": [{"type": "domain", "value": "example7731.com"}]}, "example7731.com"),
        # The name beside a block is the block's, not what the values in it are.
        ({"name": "Log Reader", "data": {"c2": HOST}}, HOST),
        ({"ransom_note": {"urls": [CHAT]}}, CHAT),
        ({"ransom_note": {"emails": [MAILBOX]}}, MAILBOX),
        # One field that names a server beside one that names a thing.
        ({"config": {"name": HOST, "c2": HOST}}, HOST),
        # A hidden service a note names is no victim's site.
        ({"note": NOTE, "victim_portal": CHAT}, CHAT),
    ],
)
def test_one_a_name_says_is_the_sample_s_is_published(item: dict[str, Any], value: str) -> None:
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
        # Names that only the sample's contact has: nothing above is asked.
        ("campaign.c2", ""),
        ("campaigns.c2", ""),
        ("files.c2", ""),
        ("analysis.config.c2", ""),
        ("report.malware_config.c2", ""),
        ("rule.config.c2", ""),
        ("TargetCompany.C2", ""),
        ("404 KeyLogger.C2", ""),
        ("DLL Loader.c2", ""),
        ("FileCoder.c2", ""),
        ("C2s", ""),
        ("CNCs", ""),
        ("CnC", ""),
        ("C&C Server", ""),
        ("commandAndControl", ""),
        ("c2_url", ""),
        ("C2Server", ""),
        ("gate1", ""),
        ("config.panel_url", ""),
        # Right under such a block the other words need not be known.
        ("c2.report_url", ""),
        ("c2.region_url", ""),
        ("c2.primary", ""),
        ("c2.list.0.value", ""),
        ("c2.registrar", "unnamed"),
        ("c2.reference_url", "link"),
        ("c2.legit_url", "victim"),
        ("c2.region.host", "unnamed"),
        ("c2.front_domain", "unnamed"),
        ("c2.proxy_host", "unnamed"),
        ("config.server_name", "unnamed"),
        ("config.host_name", ""),
        ("victim.host_name", "victim"),
        # A general word for a host among words that say nothing.
        ("config.Host:Port:Password", ""),
        ("config.log_server", ""),
        ("config.key_server", ""),
        ("config.dll_urls", ""),
        ("config.file_url", ""),
        ("config.smtp.server", ""),
        ("dropper.urls.url", ""),
        ("config.network.http.servers.value", ""),
        ("config.keylogger_host", "unnamed"),
        ("config.catalog.url", "unnamed"),
        ("config.dns_server", "unnamed"),
        ("config.proxy.host", "unnamed"),
        ("config.\u0436\u0435\u0440\u0442\u0432\u0430_url", "unnamed"),
        # Somebody else's, at whatever height.
        ("decoy_c2", "victim"),
        ("config.decoy", "victim"),
        ("Decoys", "victim"),
        ("legit_url", "victim"),
        ("benign_hosts", "victim"),
        ("trusted", "victim"),
        ("safelist", "victim"),
        ("spoofed_domain", "victim"),
        ("phished_brand", "victim"),
        ("bank_urls", "victim"),
        ("customer_domain", "victim"),
        ("blocked_hosts", "victim"),
        ("connectivity_check", "victim"),
        ("ip_check_url", "victim"),
        ("host_header", "victim"),
        ("referer", "victim"),
        ("signer", "victim"),
        ("certificate.issuer_url", "victim"),
        ("victims.config.network.host", "victim"),
        ("victims.unknown.host", "victim"),
        # The sandbox's or a rule's.
        ("href", "link"),
        ("screenshot_url", "link"),
        ("task_url", "link"),
        ("submission_url", "link"),
        ("wiki", "link"),
        ("vendor_url", "link"),
        ("payload_source_url", "link"),
        ("Analyses.URLs", "link"),
        ("links", "unnamed"),
        ("libraries", "thing"),
        ("c2_key", "thing"),
        ("resource", "unnamed"),
        ("ransom_note.urls", "note"),
        ("", "unnamed"),
        ("....", "unnamed"),
    ],
)
def test_the_names_above_a_value_say_whose_it_is(field: str, role: str) -> None:
    assert role_of(field) == role


SMTP = {"protocol": "smtp", "host": HOST, "port": 587, "username": MAILBOX, "password": "x"}


@pytest.mark.parametrize(
    ("extracted", "published"),
    [
        # An item with its configuration under general names.
        ([{"config": {"family": "synth", "c2": [HOST], "botnet": "a.run"}}], {HOST}),
        ([{"config": {"c2": [URL], "decoy": ["www.example8842.net"]}}], {URL, HOST}),
        ([{"config": {"c2": [HOST], "dns": ["45.77.12.9"]}}], {HOST}),
        ([{"config": {"attr": {"url": URL}}}], {URL, HOST}),
        ([{"ransom_note": {"note": NOTE, "urls": [CHAT, URL]}}], {CHAT, LEAK}),
        ([{"ransom_note": {"emails": [MAILBOX], "contact": [URL]}}], {MAILBOX}),
        ([{"dropper": {"urls": [{"type": "exe.dropper", "url": URL}]}}], {URL, HOST}),
        ([{"dropper": {"source": URL}}], set()),
        ([{"config": {"credentials": [SMTP]}}], {HOST, MAILBOX}),
        (
            [{"credentials": {**SMTP, "email_to": "to@example7731.com"}}],
            {HOST, MAILBOX, "to@example7731.com"},
        ),
        ([{"credentials": {"username": MAILBOX}}], set()),
        ([{"credentials": {"username": MAILBOX, "host": "none"}}], set()),
        # A list of configurations, each under its family's name.
        ({"configs": [{"KeyLogger": {"Host": [HOST]}}]}, {HOST}),
        ({"configs": [{"404 KeyLogger": {"Host": HOST}, "_hashes": ["a"]}]}, {HOST}),
        ({"configs": [{"DLL Loader": {"address": [f"{HOST}:443"]}}]}, {HOST}),
        ({"configs": [{"FileCoder": {"C2": [HOST], "mutex": ["a.host"]}}]}, {HOST}),
        ({"configs": [{"TargetCompany": {"C2": [HOST]}}]}, {HOST}),
        ({"configs": [{"synth": {"C2Server": [f"{HOST},/path"]}}]}, {HOST}),
        ({"configs": [{"synth": {"Decoys": ["www.example8842.net"], "C2": HOST}}]}, {HOST}),
        ({"configs": [{"synth": {"Username": MAILBOX, "Host": HOST}}]}, {HOST, MAILBOX}),
        ({"configs": [{"synth": {"Host:Port:Password": [f"{HOST}:443:x"]}}]}, {HOST}),
        # One key that says what the block holds is no family.
        ({"configs": [{"victims": {"host": HOST}}]}, set()),
        ({"configs": [{"web_injects": {"url": URL}}]}, set()),
        ({"configs": [{"proxy": {"host": HOST}, "c2": "example8842.net"}]}, {"example8842.net"}),
        # The stated family gives no word, whatever its name.
        (
            [{"family": "TargetCompany", "config": {"TargetCompany": {"Host": HOST}, "n": 1}}],
            {HOST},
        ),
        # Connections that say what each is for.
        ([{"tcp": [{"server_domain": HOST, "usage": "c2"}]}], {HOST}),
        ([{"tcp": [{"server_domain": HOST, "usage": "download"}]}], {HOST}),
        ([{"tcp": [{"server_domain": HOST, "usage": "decoy"}]}], set()),
        ([{"tcp": [{"server_domain": HOST, "usage": "propagate"}]}], set()),
        ([{"network": {"purpose": "the victim's", "http": {"hostname": HOST}}}], set()),
        ([{"connection": {"role": {"a": 1}, "host": HOST}}], set()),
    ],
)
def test_a_block_as_sandboxes_write_it_publishes_the_sample_s_own(
    extracted: Any, published: set[str]
) -> None:
    answers = _answers(extracted)
    assert {
        value
        for value, said in answers.items()
        # The host of a published hidden service is a row of its own.
        if publishes(said) and not (value.endswith(".onion") and "/" not in value)
    } == published


@pytest.mark.parametrize(
    "value",
    [
        "example.com",
        "c2.example.org",
        "http://a.example.net/x",
        "a.test",
        "a.invalid",
        "a@example.com",
    ],
)
def test_a_name_reserved_for_examples_is_never_published(value: str) -> None:
    assert not [one for one in _answers({"c2": value}).values() if publishes(one)]


@pytest.mark.parametrize(
    ("value", "addresses", "kept"),
    [
        (f"{HOST},/path", {(HOST, None)}, True),
        (f"45.77.12.9,/ca,{HOST},/ca", {("45.77.12.9", None), (HOST, None)}, True),
        (f"{HOST}:587:Pass", {(HOST, 587)}, True),
        (f"{HOST}|443", {(HOST, 443)}, False),
        (f"{HOST},443,/a", {(HOST, 443)}, True),
        (f"{HOST}:443", {(HOST, 443)}, False),
        (f"{HOST}:443/", {(HOST, 443)}, False),
    ],
)
def test_what_stands_behind_an_address_belongs_to_it(
    value: str, addresses: set[Any], kept: bool
) -> None:
    read = read_extracted({"extracted": [{"config": {"C2Server": value}}]})
    assert read is not None
    (item,) = read["items"]
    assert {
        (row["value"], row.get("port")) for row in item["addresses"] if row["alone"]
    } == addresses
    # A path or a password behind it stays a value of the record.
    assert [row["value"] for row in item["values"]] == ([value] if kept else [])
    assert all(publishes(one) for one in _answers({"config": {"C2Server": value}}).values())


@pytest.mark.parametrize(
    "value", [f"/path,{HOST}", f"Visit {HOST} /now", f"{HOST},99999", f"{HOST},0655359999"]
)
def test_a_text_with_another_word_states_no_address(value: str) -> None:
    assert not [one for one in _answers({"c2": value}).values() if publishes(one)]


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

    def test_one_of_several_strings_is_never_enough(self, tmp_path: Any) -> None:
        self.OWN = self.OWN[:1]
        for count in (1, 6, 9):
            rule = self._draft(tmp_path, [], self.GATES[:count], scanned=False)
            assert "2 of them" in rule.body and "any of them" not in rule.body
        assert "any of them" in self._draft(tmp_path, [], [], scanned=False).body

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
        assert "// Published values left out: 1 found nowhere in the sample's bytes." in rule.body
        assert {one.value for one in rule.values_left_out} == {
            *self.GATES,
            self.OWN[2],
        } - {self.GATES[4]}
