"""An address, a host, a URL or a key is read in each shape it takes, or named as left out."""

from __future__ import annotations

import pytest

from malspark.tools import strings, transforms
from malspark.tools.ioc_spans import string_iocs_with_spans
from tests.credential_shapes import password
from tests.linear_cost import assert_scales

READ = [
    ("url", "HTTPS://Evil.example.org/gate.php", "HTTPS://Evil.example.org/gate.php"),
    ("url", "see http://[2001:db8::7]:8080/a now", "http://[2001:db8::7]:8080/a"),
    ("url", "http://a.example.org/x,y;z/w.php", "http://a.example.org/x,y;z/w.php"),
    ("domain", "at two.three.four.badhost.org:80", "two.three.four.badhost.org"),
    ("domain", "resolve badhost.org. Then", "badhost.org"),
    ("domain", "host xn--80ak6aa92e.xn--p1ai here", "xn--80ak6aa92e.xn--p1ai"),
]


def _values(text: str, kind: str) -> list[str]:
    return [row["value"] for row in strings.iocs_from_text(text)["iocs"] if row["kind"] == kind]


def test_a_decoded_url_s_longer_reading_keeps_its_note() -> None:
    rows = transforms._indicators(b"http://c2.example/a,b/c", 0)
    assert [(row["value"], row.get("note")) for row in rows if row["kind"] == "url"] == [
        ("http://c2.example/a", None),
        ("http://c2.example/a,b/c", strings.URL_MAY_END_EARLIER),
    ]


@pytest.mark.parametrize(
    ("text", "short"),
    [
        ("http://c2.example/gate.php;Mozilla/5.0", "http://c2.example/gate.php"),
        ("http://c2.example/a,/tmp/x", "http://c2.example/a"),
        ("http://c2.example/a,ftp://b/", "http://c2.example/a"),
        ("http://c2.example/a,b;c/d.php", "http://c2.example/a"),
    ],
)
def test_a_url_that_goes_on_after_a_comma_is_given_both_ways(text: str, short: str) -> None:
    """The text does not tell the path that holds the mark from the field behind it."""
    rows = [row for row in strings.iocs_from_text(text)["iocs"] if row["kind"] == "url"]
    assert [(row["value"], row["notes"]) for row in rows] == [
        (short, None),
        (text, strings.URL_MAY_END_EARLIER),
    ]
    placed = [row for row in string_iocs_with_spans(text.encode()) if row["kind"] == "url"]
    assert [(r["value"], r["notes"]) for r in placed] == [(r["value"], r["notes"]) for r in rows]
    assert [text[row["start"] : row["end"]] for row in placed] == [r["value"] for r in placed]


def test_a_url_with_one_reading_carries_no_note() -> None:
    (row,) = strings.iocs_from_text("http://c2.example/a/b.php")["iocs"][:1]
    assert row["value"] == "http://c2.example/a/b.php" and row["notes"] is None


@pytest.mark.parametrize("around", ["{}", "import {}", "{};", "{}/2", "{}/.Main", "{}:0"])
@pytest.mark.parametrize(
    "name",
    [
        "com.example.app.main.menu",
        "kotlin.coroutines.jvm.internal.run",
        "cn.vendor.push.service.download",
        "MyApp.Core.Services.Network.Info",
        "this.props.data.user.name",
        "window.app.data.user.name",
        "runtime.internal.sys.arch.name",
        "golang.org.x.net.info",
        "jdk.internal.net.http.name",
        "scala.collection.immutable.list.map",
        "system.collections.specialized.data.info",
    ],
)
def test_a_code_name_of_five_labels_is_no_host(name: str, around: str) -> None:
    assert _values(around.format(name), "domain") == []


HOSTS = [
    "a7.edge.files.badhost.org",
    "A7.EDGE.FILES.BADHOST.ORG",
    "dns.msftncsi.com.example.net",
    "s3.eu-west-1.amazonaws.com.cn",
]


@pytest.mark.parametrize(
    "around",
    [
        "http://{}",
        "get https://{}/a",
        "tcp://{}:1",
        "Host: {}",
        "to {}:8443",
        "{}/a.php",
    ],
)
@pytest.mark.parametrize("name", HOSTS)
def test_five_labels_written_as_a_host_are_one(name: str, around: str) -> None:
    text = around.format(name)
    assert _values(text, "domain") == [name]
    placed = [row for row in string_iocs_with_spans(text.encode()) if row["kind"] == "domain"]
    assert [row["value"] for row in placed] == [name]


@pytest.mark.parametrize("around", ["{}", "{}.", "the value {} is kept"])
@pytest.mark.parametrize("name", [*HOSTS, "panel.toolbar.export.button.name"])
def test_five_labels_no_text_writes_as_a_host_are_not_read(name: str, around: str) -> None:
    assert _values(around.format(name), "domain") == []


@pytest.mark.parametrize(
    "text",
    [
        "-Dorg.apache.x.net.name/a",
        "-org.model.page.http.security:8443",
        "http://-kotlin.log.event.core.name",
    ],
)
def test_five_labels_that_open_with_a_hyphen_are_no_host(text: str) -> None:
    assert _values(text, "domain") == []


@pytest.mark.parametrize("before", ["http://", "Host: "])
def test_what_stands_in_a_host_s_place_is_one_whatever_its_labels(before: str) -> None:
    assert _values(f"x {before}app.data.files.badhost.org y", "domain") == [
        "app.data.files.badhost.org"
    ]


def test_a_host_behind_a_user_part_is_read() -> None:
    text = f"x ftp://me:{password(8)}@a7.edge.files.badhost.org y"
    web = text.replace("ftp", "http")
    assert _values(web, "domain") == ["a7.edge.files.badhost.org"]


def test_five_labels_are_placed_in_linear_time() -> None:
    for piece in ("a.bb.cc.dd.com ", "a.bb.cc.dd.com:", "Host:a.bb.cc.dd.com/"):
        assert_scales(lambda size, p=piece: p * (size // len(p)), 100_000, strings._domains_in)
    # One name in the middle of a long run of spaces: the look-back is bounded.
    assert_scales(
        lambda size: " " * size + "a.bb.cc.dd.com" + " " * size, 1_000_000, strings._domains_in
    )


@pytest.mark.parametrize(("kind", "text", "value"), READ)
def test_the_shape_is_read_whole(kind: str, text: str, value: str) -> None:
    assert value.lower() in [found.lower() for found in _values(text, kind)]


@pytest.mark.parametrize(
    "hive",
    [
        "HKEY_LOCAL_MACHINE",
        "HKEY_CURRENT_USER",
        "HKEY_CLASSES_ROOT",
        "HKEY_USERS",
        "HKEY_CURRENT_CONFIG",
    ],
)
def test_a_long_hive_name_is_a_registry_key(hive: str) -> None:
    key = f"{hive}\\Software\\Vendor\\Run"
    found = [row["value"] for row in strings.iocs_from_text(key)["iocs"]]
    assert key in found


def test_a_url_with_a_user_part_gives_the_host_after_it() -> None:
    url = f"https://user:{password(8)}@files.badhost.org/a.bin"
    assert _values(url, "url") == [url]
    assert _values(url, "domain") == ["files.badhost.org"]
    assert _values(url, "email") == []


@pytest.mark.parametrize(
    "text",
    [
        "http://a.example.org/x,http://b.example.org/y",
        "http://a.example.org/x;http://b.example.org/y",
        "http://a.example.org/x&quot;http://b.example.org/y",
    ],
)
def test_two_urls_side_by_side_stay_two(text: str) -> None:
    found = _values(text, "url")
    assert len(found) == 2 and found[1] == "http://b.example.org/y"


class TestAnAddressThatIsNotListed:
    def _left(self, text: str) -> dict[str, list[str]]:
        answer = strings.iocs_from_text(text)
        return {row["why"]: row["values"] for row in answer.get("addresses_left_out") or []}

    def test_a_first_number_up_to_five_is_named_with_the_reason(self) -> None:
        text = "connect 4.8.15.16 then 2.5.4.62 and 45.33.32.156"
        assert _values(text, "ip") == ["45.33.32.156"]
        assert self._left(text) == {strings.FIRST_OCTET_LEFT_OUT: ["4.8.15.16", "2.5.4.62"]}

    def test_a_product_s_version_is_named_with_the_reason(self) -> None:
        text = "Mozilla/5.0 Chrome/120.0.0.0 Safari"
        assert _values(text, "ip") == []
        assert self._left(text) == {strings.PRODUCT_VERSION_LEFT_OUT: ["120.0.0.0"]}

    def test_a_protocol_before_an_address_is_no_product(self) -> None:
        assert _values("TCP/45.33.32.156", "ip") == ["45.33.32.156"]

    def test_an_address_listed_elsewhere_is_not_left_out(self) -> None:
        text = "Agent/45.33.32.156 and 45.33.32.156"
        assert _values(text, "ip") == ["45.33.32.156"]
        assert self._left(text) == {}

    @pytest.mark.parametrize("text", ["185.1.2.3.443", "17.185.1.2.3", "6.1.4.1.311"])
    def test_one_in_a_longer_run_is_named_with_the_reason(self, text: str) -> None:
        assert _values(text, "ip") == []
        ((why, values),) = self._left(text).items()
        assert why == strings.LONGER_RUN_LEFT_OUT and len(values) == 1

    def test_a_full_stop_behind_an_address_makes_no_longer_run(self) -> None:
        assert _values("it calls 185.1.2.3. Then 2 more", "ip") == ["185.1.2.3"]

    def test_a_long_list_is_cut_and_its_count_is_whole(self) -> None:
        text = " ".join(f"4.8.{n // 250}.{n % 250}" for n in range(1_000))
        (row,) = strings.iocs_from_text(text)["addresses_left_out"]
        assert row["count"] == 1_000 and row["listed"] == strings.ADDRESSES_LISTED
        assert row["values"][0] == "4.8.0.0" and len(row["values"]) == strings.ADDRESSES_LISTED
        (short,) = strings.iocs_from_text("connect 4.8.15.16")["addresses_left_out"]
        assert "listed" not in short

    @pytest.mark.parametrize("text", ["127.0.0.1", "10.0.0.8", "version 4.8.15.16", "1.3.6.1.5.5"])
    def test_what_is_no_public_address_is_not_counted(self, text: str) -> None:
        assert self._left(text) == {}

    def test_a_question_for_other_kinds_says_nothing_of_addresses(self) -> None:
        assert "addresses_left_out" not in strings.iocs_from_text("4.8.15.16", kinds=["url"])


@pytest.mark.parametrize("text", [text for _kind, text, _value in READ])
def test_the_scan_with_places_gives_the_same_rows(text: str) -> None:
    blob = text.encode()
    plain = {(row["kind"], row["value"]) for row in strings.iter_string_iocs(blob)}
    placed = {(row["kind"], row["value"]) for row in string_iocs_with_spans(blob)}
    assert placed == plain


@pytest.mark.parametrize(
    "piece",
    [
        b"http://a/,",
        b"http://a/;b",
        b"http://" + b"a" * 200,
        b",a;b",
        b"/a,",
        b"1.2.3.4.",
        b"a.b.c.d.",
        b"Ab/9.8.7.6 ",
    ],
)
def test_a_hostile_run_is_read_in_linear_time(piece: bytes) -> None:
    lead = b"http://a/"
    assert_scales(
        lambda size: lead + piece * (size // len(piece)),
        60_000,
        lambda blob: strings.iter_string_iocs(blob, left_out={}),
    )
