"""A drafted network rule matches the published name or URL itself, in the buffers a sensor fills,
and a YARA string holds the bytes of the value it was drafted from."""

from __future__ import annotations

import pytest

from malspark.reporting.detection_signatures import (
    _suricata_dns_rule,
    _suricata_http_rule,
    _yara_string,
    build_detection_rules,
)
from malspark.reporting.models import (
    ConsolidatedIOC,
    FileHashes,
    MalwareReport,
    NetworkDomain,
    NetworkURL,
    SampleIdentity,
)

SHA256 = "a" * 64


def _url(url: str) -> str:
    return _suricata_http_rule(NetworkURL(url=url), 1, SHA256, "x") or ""


def test_a_name_is_matched_whole_with_the_names_under_it() -> None:
    rule = _suricata_dns_rule(NetworkDomain(fqdn="evil7731.example."), 1, SHA256, "x") or ""

    assert 'dns.query; dotprefix; content:".evil7731.example"; endswith; nocase;' in rule


def test_a_request_s_host_holds_no_port_user_or_fragment() -> None:
    rule = _url("http://u:p@C2.example7731.com:8080/Gate?id=1#top")

    assert 'http.host; content:"c2.example7731.com"; startswith; endswith;' in rule
    assert 'content:"/Gate?id=1"' in rule
    assert "8080" not in rule and "top" not in rule and "u:p" not in rule


def test_an_encrypted_request_is_matched_by_the_name_the_handshake_states() -> None:
    rule = _url("https://c2.example7731.com/gate")

    assert rule.startswith("alert tls ")
    assert 'tls.sni; content:"c2.example7731.com"; startswith; endswith;' in rule
    assert "http.uri" not in rule


@pytest.mark.parametrize(
    ("url", "to"),
    [
        ("https://185.220.101.5/x", "[185.220.101.5] 443"),
        ("https://185.220.101.5:8443/x", "[185.220.101.5] 8443"),
    ],
)
def test_an_encrypted_request_to_an_address_names_the_address(url: str, to: str) -> None:
    assert f"-> {to} " in _url(url)
    assert "tls.sni" not in _url(url)


def test_a_path_with_percent_signs_is_matched_as_the_request_spells_it() -> None:
    rule = _url("http://c2.example7731.com/a%2Fb?q=%41")

    # The content writes the percent sign as its byte.
    assert 'http.uri.raw; content:"/a|25|2Fb?q=|25|41"; nocase;' in rule
    assert "http.uri;" in _url("http://c2.example7731.com/a/b?q=100%")


@pytest.mark.parametrize(
    "url", ["ftp://c2.example7731.com/x", "tcp://c2.example7731.com:443", "ldap://185.220.101.5/x"]
)
def test_a_url_no_http_rule_can_match_drafts_nothing(url: str) -> None:
    assert _url(url) == ""


@pytest.mark.parametrize("url", ["", "no-scheme/x", "http://", "http://[::1/x", "http://h:99999/"])
def test_a_url_that_names_no_host_drafts_nothing(url: str) -> None:
    assert _url(url) == ""


def _suricata(*urls: str) -> str:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256=SHA256)),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        consolidated_iocs=[
            ConsolidatedIOC(type="URL", kind="url", value=url, source="sandbox", published="yes: x")
            for url in urls
        ],
    )
    return next(r.body for r in build_detection_rules(report) if r.kind == "suricata")


class TestARuleOnTheHostAlone:
    """An encrypted request, or one that names no path, leaves a rule only the host to compare."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://www.microsoft.com/x7731",
            "https://drive.google.com/uc?id=7731",
            "https://8.8.8.8/dns-query",
            "http://www.microsoft.com/",
        ],
    )
    def test_a_well_known_benign_host_gets_a_comment_and_no_rule(self, url: str) -> None:
        body = _suricata(url, "https://c2.example7731.com/gate")

        (rule,) = [line for line in body.splitlines() if line.startswith("alert")]
        assert "c2.example7731.com" in rule
        (said,) = [line for line in body.splitlines() if line.startswith("# No rule for ")]
        assert said.endswith(
            "so a rule could compare the host alone, which is a well-known benign host"
        )

    def test_a_request_the_sensor_reads_is_still_matched_on_such_a_host(self) -> None:
        body = _suricata("http://www.microsoft.com/x7731")

        assert 'content:"www.microsoft.com"' in body and 'content:"/x7731"' in body
        assert "# No rule for " not in body

    @pytest.mark.parametrize("url", ["https://c2.example7731.com/gate", "https://185.220.101.5/x"])
    def test_every_other_one_says_the_path_is_not_compared(self, url: str) -> None:
        lines = _suricata(url).splitlines()
        at = next(i for i, line in enumerate(lines) if line.startswith("alert tls "))

        assert lines[at - 1] == (
            "# The rule matches every connection to this host: "
            "the path is encrypted and not compared."
        )

    def test_a_request_in_the_clear_does_not(self) -> None:
        assert "not compared" not in _suricata("http://c2.example7731.com/gate")


class TestAYaraString:
    def test_plain_text_is_a_text_string(self) -> None:
        assert _yara_string("Global\\Ex").startswith('"Global\\\\Ex" ')

    @pytest.mark.parametrize("value", ["Глобал", "a\x01b", "é.exe"])
    def test_anything_else_is_the_bytes_in_both_encodings(self, value: str) -> None:
        yara = pytest.importorskip("yara")
        rule = yara.compile(
            source=f"rule r {{ strings: $a = {_yara_string(value)} condition: $a }}"
        )

        assert rule.match(data=b"--" + value.encode() + b"--")
        assert rule.match(data=b"--" + value.encode("utf-16-le") + b"--")
        assert not rule.match(data=b"-- nothing of it --")

    def test_a_registry_value_is_one_with_its_key_and_none_by_its_name_alone(self) -> None:
        path = "HKEY_LOCAL_MACHINE\\Software\\ExampleVendor7731\\Setting"
        report = MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256=SHA256)),
            verdict="Malware",
            overall_confidence=0.9,
            malware_category="loader",
            consolidated_iocs=[
                ConsolidatedIOC(
                    type="Registry value",
                    kind="registry_value",
                    value=value,
                    source="analysis",
                    published="yes: x",
                )
                for value in (path, "ExampleSetting")
            ],
        )
        (body,) = [r.body for r in build_detection_rules(report) if r.kind == "yara"]

        assert _yara_string(path) in body
        assert "ExampleSetting" not in body
