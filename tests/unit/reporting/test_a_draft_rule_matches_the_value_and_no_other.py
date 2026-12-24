"""A drafted network rule matches the published name or URL itself, in the buffers a sensor fills,
and a YARA string holds the bytes of the value it was drafted from."""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting import detection_signatures as ds
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.detection_signatures import (
    _suricata_dns_rule,
    _suricata_http_rule,
    _yara_registry_string,
    _yara_string,
    build_detection_rules,
    drafts_not_built,
)
from malspark.reporting.models import (
    ConsolidatedIOC,
    FileHashes,
    MalwareReport,
    NetworkDomain,
    NetworkURL,
    SampleIdentity,
)
from malspark.reporting.renderers import MarkdownRenderer
from tests.linear_cost import assert_scales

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


def _published(*urls: str) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256=SHA256)),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        consolidated_iocs=[
            ConsolidatedIOC(type="URL", kind="url", value=url, source="sandbox", published="yes: x")
            for url in urls
        ],
    )


def _suricata(*urls: str) -> str:
    rules = build_detection_rules(_published(*urls))
    return next(r.body for r in rules if r.kind == "suricata")


class TestARuleOnTheHostAlone:
    """An encrypted request, or one that names no path, leaves a rule only the host to compare."""

    @pytest.mark.parametrize(
        ("url", "compared"),
        [
            ("https://www.microsoft.com/x7731", "host"),
            ("https://drive.google.com/uc?id=7731", "host"),
            ("https://8.8.8.8/dns-query", "address and port"),
            ("https://8.8.8.8:8443/x7731", "address and port"),
            ("http://www.microsoft.com/", "host"),
            # A request in the clear is matched on its host header, on any port.
            ("http://8.8.8.8/", "host"),
        ],
    )
    def test_a_well_known_benign_host_gets_a_comment_and_no_rule(
        self, url: str, compared: str
    ) -> None:
        body = _suricata(url, "https://c2.example7731.com/gate")

        (rule,) = [line for line in body.splitlines() if line.startswith("alert")]
        assert "c2.example7731.com" in rule
        (said,) = [line for line in body.splitlines() if line.startswith("# No rule for ")]
        assert said.endswith(
            f"so a rule could compare the {compared} alone, which is a well-known benign host"
        )

    def test_a_request_the_sensor_reads_is_still_matched_on_such_a_host(self) -> None:
        body = _suricata("http://www.microsoft.com/x7731")

        assert 'content:"www.microsoft.com"' in body and 'content:"/x7731"' in body
        assert "# No rule for " not in body

    @pytest.mark.parametrize(
        ("url", "matched"),
        [
            ("https://c2.example7731.com/gate", "every connection to this host"),
            ("https://185.220.101.5/x", "every TLS connection to this address and port"),
            ("https://185.220.101.5:8443/x", "every TLS connection to this address and port"),
        ],
    )
    def test_every_other_one_says_the_path_is_not_compared(self, url: str, matched: str) -> None:
        lines = _suricata(url).splitlines()
        at = next(i for i, line in enumerate(lines) if line.startswith("alert tls "))

        assert lines[at - 1] == (
            f"# The rule matches {matched}: the path is encrypted and not compared."
        )

    def test_a_request_in_the_clear_does_not(self) -> None:
        assert "not compared" not in _suricata("http://c2.example7731.com/gate")


class TestADraftHoldsARule:
    """A run whose network values leave no rule to write has no Suricata draft, and says why."""

    ENCRYPTED = "its request is encrypted, so a rule could compare the {} alone"
    NO_FORM = "this draft has no rule form for it"

    @pytest.mark.parametrize(
        ("urls", "said"),
        [
            (["https://www.microsoft.com/x7731"], [f"for a published URL, {ENCRYPTED}"]),
            (
                ["https://www.microsoft.com/x7731", "https://drive.google.com/x7731"],
                [f"for each of 2 published URLs, {ENCRYPTED}"],
            ),
            # Such a URL names a host or an address; no rule of the draft is written for it.
            (["ftp://c2.example7731.com/x"], [f"for a published value, {NO_FORM}"]),
            (["ftp://185.220.101.5/x"], [f"for a published value, {NO_FORM}"]),
            (
                ["https://www.microsoft.com/x7731", "ftp://c2.example7731.com/x"],
                [f"for a published URL, {ENCRYPTED}", f"for a published value, {NO_FORM}"],
            ),
            (
                [f"https://www.microsoft.com/{n}" for n in range(14)],
                [f"for each of 12 published URLs, {ENCRYPTED}", "2 more were not tried"],
            ),
        ],
    )
    def test_no_rule_is_no_draft_and_the_reason_is_recorded(
        self, urls: list[str], said: list[str]
    ) -> None:
        report = _published(*urls)
        rules = build_detection_rules(report)
        (item,) = [one for one in drafts_not_built(report, rules) if one.kind == "suricata"]

        assert [rule.kind for rule in rules] == ["yara"]
        for clause in said:
            assert clause.format("host") in item.why
        # The table has the values; the reason counts them.
        assert "microsoft" not in item.why and "7731" not in item.why

    def test_a_first_rule_past_the_draft_s_size_leaves_none(self) -> None:
        report = _published("http://c2.example7731.com/" + "a" * 16_000)
        (item,) = [
            one
            for one in drafts_not_built(report, build_detection_rules(report))
            if one.kind == "suricata"
        ]

        assert "does not fit the draft's size" in item.why

    @pytest.mark.parametrize("refused", [[16_100], [7_900, 7_900]])
    def test_a_comment_for_a_refused_url_never_costs_a_rule(self, refused: list[int]) -> None:
        body = _suricata(
            *(f"https://drive.google.com/{n}{'a' * long}" for n, long in enumerate(refused)),
            "http://c2.example7731.com/g",
        )

        assert body.count("\nalert ") == 1
        kept = body.count("\n# No rule for ")
        assert kept == len(refused) - 1
        assert "draft's size: 1 more indicators are not included" in body

    def test_the_comments_for_refused_urls_follow_every_rule(self) -> None:
        body = _suricata("https://drive.google.com/x7731", "http://c2.example7731.com/g")

        assert body.index("\nalert ") < body.index("\n# No rule for ")
        assert "not included" not in body

    def test_every_report_prints_the_reason(self) -> None:
        report = MalwareReportBuilder.attach_detection_signatures(
            _published("https://www.microsoft.com/x7731")
        )
        for layout in ("full", "analyst"):
            printed = MarkdownRenderer(layout=layout).render(report)

            assert "No Suricata draft: no published network value is left" in printed, layout

    @pytest.mark.parametrize("urls", [[], ["https://c2.example7731.com/gate"]])
    def test_a_run_with_a_rule_or_with_no_network_value_says_nothing(self, urls: list[str]) -> None:
        report = _published(*urls)

        said = drafts_not_built(report, build_detection_rules(report))
        assert "suricata" not in [one.kind for one in said]

    def test_a_draft_that_raises_is_said_to_and_ends_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _raises(*_args: object) -> str:
            raise RuntimeError("x7731")

        monkeypatch.setattr(ds, "_suricata_http_rule", _raises)
        report = _published("https://c2.example7731.com/gate")
        said = drafts_not_built(report, build_detection_rules(report))

        assert [one.why for one in said if one.kind == "suricata"] == [ds._DRAFT_RAISED]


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

        assert _yara_registry_string(path) in body
        assert "ExampleSetting" not in body


class TestARegistryPathIsMatchedUnderEveryNameOfItsHive:
    """A file writes a hive short or in full; either is the one published value."""

    CURRENT = ("HKEY_CURRENT_USER", "HKCU")
    MACHINE = ("HKEY_LOCAL_MACHINE", "HKLM", "\\REGISTRY\\MACHINE")

    def _rule(self, *values: str) -> Any:
        yara = pytest.importorskip("yara")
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
                for value in values
            ],
        )
        (rule,) = [r for r in build_detection_rules(report) if r.kind == "yara"]
        assert rule.compile_error is None
        # The rule's sources name each value under its hive's full name.
        assert all(f"string:registry_value:{value}" in rule.source_evidence for value in values)
        return yara.compile(source=rule.body)

    @pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le"])
    @pytest.mark.parametrize(
        "rest", ["\\Software\\X7731\\Up", '\\a/(b)+[c].$"*?|{1}^\t#', "\\É7731"]
    )
    @pytest.mark.parametrize("names", [CURRENT, MACHINE])
    def test_each_name_matches_and_another_hive_does_not(
        self, names: tuple[str, ...], rest: str, encoding: str
    ) -> None:
        rule = self._rule(names[0] + rest)

        for name in names:
            assert rule.match(data=b"--" + (name + rest).encode(encoding) + b"--"), name
        assert not rule.match(data=f"HKEY_USERS{rest}".encode(encoding))
        assert not rule.match(data=rest.encode(encoding))

    def test_the_path_is_no_expression(self) -> None:
        rule = self._rule("HKEY_CURRENT_USER\\Software\\a.c7731")

        assert rule.match(data=b"hkcu\\software\\A.C7731")
        assert not rule.match(data=b"HKCU\\Software\\abc7731")

    def test_one_value_under_two_names_counts_once(self) -> None:
        one, two = ("\\Software\\X7731\\One", "\\Software\\X7731\\Two")
        rule = self._rule(f"HKEY_CURRENT_USER{one}", f"HKEY_CURRENT_USER{two}")

        assert not rule.match(data=f"HKCU{one} HKEY_CURRENT_USER{one}".encode())
        assert rule.match(data=f"HKCU{one} HKEY_CURRENT_USER{two}".encode())

    @pytest.mark.parametrize("letter", ["\\", "É", "\U0001f600"])
    def test_the_longest_value_a_draft_takes_compiles(self, letter: str) -> None:
        path = "HKEY_LOCAL_MACHINE\\"
        path += letter * (200 - len(path))

        assert self._rule(path).match(data=path.replace("HKEY_LOCAL_MACHINE", "HKLM").encode())

    @pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le"])
    @pytest.mark.parametrize("name", ["\\Registry\\Machine", "hklm", "HKLM", "Hkey_Local_Machine"])
    @pytest.mark.parametrize("last", ["\\É7731", "\\Имя7731", "\\Имя (a)+[b]|/*.7731"])
    def test_a_path_outside_ascii_matches_its_hive_and_letters_in_any_case(
        self, last: str, name: str, encoding: str
    ) -> None:
        rule = self._rule(f"HKEY_LOCAL_MACHINE\\Software{last}")

        for key in ("\\Software", "\\SOFTWARE"):
            assert rule.match(data=b"--" + (name + key + last).encode(encoding) + b"--")
        assert not rule.match(data=f"HKCU\\Software{last}".encode(encoding))
        assert not rule.match(data=f"{name}\\Software\\Другое7731".encode(encoding))

    def test_one_value_outside_ascii_under_two_names_counts_once(self) -> None:
        one, two = ("\\Software\\É7731", "\\Software\\Имя7731")
        rule = self._rule(f"HKEY_CURRENT_USER{one}", f"HKEY_CURRENT_USER{two}")

        both = f"HKCU{one} HKEY_CURRENT_USER{one}"
        assert not rule.match(data=both.encode() + both.encode("utf-16-le"))
        assert rule.match(data=f"HKCU{one} ".encode() + f"HKCU{two}".encode("utf-16-le"))

    @pytest.mark.parametrize("rest", ["\\Software\\X7731", "\\Software\\Имя7731"])
    def test_the_scan_costs_the_length_of_the_file(self, rest: str) -> None:
        yara = pytest.importorskip("yara")
        string = _yara_registry_string(f"HKEY_LOCAL_MACHINE{rest}")
        # The engine warns of a string it can only find slowly.
        rule = yara.compile(
            source=f"rule r {{ strings: $a = {string} condition: $a }}", error_on_warning=True
        )

        assert_scales(
            lambda size: (f"HKLM{rest[:-1]} \\Registry\\Machine{rest[:-1]} " * size).encode(),
            small=100_000,
            call=lambda data: rule.match(data=data),
        )

    @pytest.mark.parametrize("path", ["Software\\X7731", "HKEY_OTHER\\X7731", "HKCUX\\X7731"])
    def test_a_path_without_a_hive_keeps_its_string(self, path: str) -> None:
        assert _yara_registry_string(path) == _yara_string(path)
