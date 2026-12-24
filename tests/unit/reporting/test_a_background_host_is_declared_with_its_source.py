"""A name every machine asks for is declared data, each entry with the document it was read in.

A name or a URL on one that no record places in the sample's tree waits for
the judge, and the reason names its category. A whole CDN, cloud or hosting
domain is never declared: a sample's own server stands there too, and so does
what a vendor's customers publish on the vendor's own hosts. The whole domains
the platform's earlier list held say that they rest on that list alone.
"""

from __future__ import annotations

import json
from datetime import date
from typing import Any

import pytest

from malspark.core.paths import resolve_data
from malspark.extractors.network_extractor import (
    background_host_category,
    background_name_category,
    is_public_resolver,
    is_shared_hosting_tenant,
    is_well_known_benign_host,
)
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.models import (
    FileHashes,
    JudgeIndicator,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    SampleIdentity,
    StaticAnalysis,
    StringIOC,
)
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer, publishes
from tests.linear_cost import assert_scales, repeated

DATA = "data/background_hosts_v1.json"
OCSP = "ocsp.digicert.com"
OWN = "c2.example7731.com"
# The one source that names no document, and the whole domains that rest on it.
EARLIER = "earlier_list"
EARLIER_ONLY = {
    "windows.com": "suffix",
    "ubuntu.com": "suffix",
    "archlinux.org": "suffix",
    "ntp.org": "suffix",
    "cloudflare.com": "suffix",
    # The names under them wait; a URL on one does not.
    "google.com": "name_only",
    "icloud.com": "name_only",
}
# Every whole domain the earlier list held.
EARLIER_LIST = (
    "microsoft.com",
    "windowsupdate.com",
    "windows.com",
    "msftncsi.com",
    "msftconnecttest.com",
    "apple.com",
    "icloud.com",
    "google.com",
    "gstatic.com",
    "cloudflare.com",
    "gvt1.com",
    "ntp.org",
    "pool.ntp.org",
    "debian.org",
    "ubuntu.com",
    "archlinux.org",
)
# Hosts of a vendor or a provider on which its customers publish their own content.
CUSTOMER_CONTENT = (
    "drive.google.com",
    "docs.google.com",
    "sites.google.com",
    "script.google.com",
    "storage.googleapis.com",
    "s3.us-east-1.amazonaws.com",
    "cdn.jsdelivr.net",
)


def _document() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(resolve_data(DATA).read_text(encoding="utf-8"))
    return loaded


def _published(network: NetworkIOCs, **over: Any) -> dict[str, str]:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        network=network,
        **over,
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    exported = " ".join(
        str(getattr(o, "pattern", "")) for o in ExtendedSTIXRenderer().render(report).objects
    )
    out = {row.value: str(row.published) for row in report.consolidated_iocs}
    for value, answer in out.items():
        if value != "a" * 64:
            assert (f"= '{value}'" in exported) is publishes(answer), value
    return out


class TestTheDeclaration:
    def test_every_entry_states_its_category_and_a_document_with_the_day_it_was_read(self) -> None:
        document = _document()
        names = [(entry["name"], entry["match"]) for entry in document["hosts"]]

        assert names and len(set(names)) == len(names)
        for entry in document["hosts"]:
            assert set(entry) == {"name", "match", "category", "document"}
            assert entry["match"] in ("host", "suffix", "name_only")
            assert entry["name"] == entry["name"].strip(".").lower()
            assert document["categories"][entry["category"]]
            assert entry["document"] in document["documents"]
        for key, page in document["documents"].items():
            assert page["title"]
            if key == EARLIER:
                assert "earlier list" in page["title"] and set(page) == {"title"}
                continue
            assert page["url"].startswith("https://")
            date.fromisoformat(page["read"])

    def test_only_the_named_domains_rest_on_the_earlier_list(self) -> None:
        resting = [entry for entry in _document()["hosts"] if entry["document"] == EARLIER]

        assert {entry["name"]: entry["match"] for entry in resting} == EARLIER_ONLY

    def test_no_name_customers_publish_under_is_declared_whole(self) -> None:
        for entry in _document()["hosts"]:
            if entry["match"] == "suffix":
                assert not is_shared_hosting_tenant(f"tenant7731.{entry['name']}"), entry["name"]

    @pytest.mark.parametrize("host", CUSTOMER_CONTENT)
    def test_no_entry_that_covers_a_url_covers_a_host_customers_publish_on(self, host: str) -> None:
        assert background_host_category(host) == ""
        for entry in _document()["hosts"]:
            under = entry["match"] == "suffix" and host.endswith(f".{entry['name']}")
            assert entry["name"] != host and not under, entry["name"]

    @pytest.mark.parametrize("name", ["drive.google.com", "host7731.icloud.com", "icloud.com"])
    def test_a_vendor_s_name_waits_as_a_name_and_not_as_a_url_s_host(self, name: str) -> None:
        url = f"https://{name}/example7731/x"
        asked = _published(NetworkIOCs(domains=[NetworkDomain(fqdn=name, source="sandbox")]))
        fetched = _published(NetworkIOCs(urls=[NetworkURL(url=url, source="sandbox")]))

        assert background_host_category(name) == ""
        assert background_name_category(name) in asked[name]
        assert not publishes(asked[name])
        assert publishes(fetched[url])

    @pytest.mark.parametrize(
        "name",
        [
            "example7731.azureedge.net",
            "example7731.cloudfront.net",
            "notmicrosoft.com",
            "microsoft.com.example7731.com",
            "example7731.akamaized.net",
            OWN,
        ],
    )
    def test_a_name_that_is_not_declared_is_no_background_host(self, name: str) -> None:
        assert not is_well_known_benign_host(name)


class TestWhatThePublishRuleSays:
    @pytest.mark.parametrize("host", [OCSP, "arc.msn.com", "www.microsoft.com"])
    def test_a_name_the_guest_asked_for_waits_and_the_reason_names_its_kind(
        self, host: str
    ) -> None:
        said = _published(NetworkIOCs(domains=[NetworkDomain(fqdn=host, source="sandbox")]))[host]

        assert not publishes(said)
        assert any(words in said for words in _document()["categories"].values())

    @pytest.mark.parametrize("name", EARLIER_LIST)
    def test_every_name_the_earlier_list_held_still_waits(self, name: str) -> None:
        hosts = (name, f"host7731.{name}")
        rows = [NetworkDomain(fqdn=host, source="sandbox") for host in hosts]
        said = _published(NetworkIOCs(domains=rows))

        assert [publishes(said[host]) for host in hosts] == [False, False]

    @pytest.mark.parametrize("host", CUSTOMER_CONTENT)
    def test_a_url_on_a_host_customers_publish_on_is_the_sample_s(self, host: str) -> None:
        url = f"https://{host}/example7731/payload.exe"

        assert publishes(_published(NetworkIOCs(urls=[NetworkURL(url=url, source="sandbox")]))[url])

    def test_a_url_on_one_waits_unless_a_record_places_it_in_the_tree(self) -> None:
        url = f"http://{OCSP}/a7731"

        def _row(**over: Any) -> str:
            row = NetworkURL(url=url, source="sandbox", **over)
            return _published(NetworkIOCs(urls=[row]))[url]

        assert not publishes(_row())
        assert "certificate authority" in _row()
        assert publishes(_row(sample_process_tree=True))

    def test_the_sample_s_own_name_is_published_as_before(self) -> None:
        network = NetworkIOCs(
            domains=[NetworkDomain(fqdn=OWN, source="sandbox")],
            urls=[NetworkURL(url=f"http://{OWN}/x", source="sandbox")],
        )
        assert all(publishes(said) for value, said in _published(network).items() if OWN in value)


class TestAPublicResolver:
    @pytest.mark.parametrize(
        "address",
        [
            "8.8.8.8",
            "2001:4860:4860::8888",
            "2001:4860:4860:0:0:0:0:8888",
            "::ffff:8.8.8.8",
            "[2606:4700:4700::1111]",
            "9.9.9.11",
            "2620:FE::FE",
            "208.67.222.123",
        ],
    )
    def test_each_documented_address_is_one_however_it_is_written(self, address: str) -> None:
        assert is_public_resolver(address)

    def test_an_address_beside_one_is_not(self) -> None:
        assert not is_public_resolver("8.8.8.9")
        assert not is_public_resolver("2001:4860:4860::8889")
        assert not is_public_resolver("dns.example")


def test_a_url_waits_with_the_address_it_stands_on() -> None:
    url = "http://192.0.2.5/x"
    network = NetworkIOCs(
        urls=[NetworkURL(url=url, source="sandbox")],
        ips=[NetworkIP(address="192.0.2.5", source="sandbox", sample_process_tree=True)],
    )
    said = _published(network)

    assert not publishes(said[url])


@pytest.mark.parametrize(
    ("mailbox", "second", "held"),
    [
        ("OPERATOR@EXAMPLE7731.COM", True, True),
        ("OPERATOR@EXAMPLE7731.COM", False, False),
        ("a@Foo.Bar7731", True, False),
    ],
)
def test_capitals_alone_refuse_no_mailbox_a_second_source_holds(
    mailbox: str, second: bool, held: bool
) -> None:
    from malspark.reporting.models import SecondSourceRead

    read = SecondSourceRead(
        entry="ev_0001", tool="box", standing="observes", cited=True, holds=[mailbox.lower()]
    )
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        static=StaticAnalysis(interesting_strings=[StringIOC(kind="email", value=mailbox)]),
        judge_indicators=[JudgeIndicator(kind="email", value=mailbox)],
        second_source_reads=[read] if second else [],
    )
    rows = {row.value: row for row in build_consolidated_iocs(report)}

    assert publishes(rows[mailbox].published) is held


def test_reading_a_long_name_costs_its_length() -> None:
    assert_scales(
        lambda n: "a." * n + "example.com",
        5_000,
        lambda host: repeated(lambda: is_well_known_benign_host(host), 100)(),
    )
