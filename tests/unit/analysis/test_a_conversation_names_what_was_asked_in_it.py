"""A conversation holds the TLS server names and HTTP/1 requests its own packets carried.

The reader has the peer's address and the name or request in the same packet,
so each is joined there and nowhere else: never by order, time or volume, and
only from the side that sent to the peer. The row lists them with a count up
to a bound and counts the rest; the line shows a few and says how many more
there are. A name is the client's own text: escaped, cut and quoted, and said
once per block to prove nothing about who runs the address. A conversation in
which none was read says that none was read, never that none was sent.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from tests.linear_cost import assert_scales
from tests.unit.analysis.test_a_capture_line_names_both_ends_of_a_flow import (
    ACK,
    GUEST,
    PEER,
    PSH,
    PUBLIC,
    SYN,
    _facts,
    _pcap,
    _tcp,
    _udp,
    _write,
)
from tests.unit.analysis.test_capture_text_is_the_senders import _client_hello

from malspark.analysis.pcap_summary import (
    ASKED_LISTED,
    ASKED_NONE,
    ASKED_NOTE,
    asked_words,
    capture_facts,
    conversation_ends,
    conversation_line,
    http_request_of,
    summary_text,
)
from malspark.pipeline.triage_pack import _pcap as _pack_line
from malspark.reporting import ledger_report
from malspark.reporting.ledger_projection import network_from_ledger
from malspark.schemas.evidence import build_entry

ROOT = Path(__file__).resolve().parents[3]
NETWORK_SERVER = ROOT / "services" / "network-mcp" / "server.py"
JOB_LEAF = "job-asked00"


def _get(path: str, host: str = "a.example.test") -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()


def _out(payload: bytes, dst: bytes = PEER, dport: int = 80, sport: int = 50000) -> bytes:
    return _tcp(GUEST, dst, sport, dport, PSH | ACK, payload)


def _timed(*frames: bytes) -> list[tuple[float, bytes]]:
    return [(float(at), frame) for at, frame in enumerate(frames)]


def _row(facts: dict[str, Any], dst: str, dport: int = 80) -> dict[str, Any]:
    (row,) = [r for r in facts["conversations"] if (r["dst"], r["dport"]) == (dst, dport)]
    return dict(row)


def _http(path: str, host: str = "a.example.test", count: int = 1, **more: Any) -> dict[str, Any]:
    return {"kind": "http", "method": "GET", "path": path, "host": host, "count": count, **more}


# ------------------------------------------------------------- the join


def test_two_names_on_one_address_are_both_listed(tmp_path: Path) -> None:
    hellos = [_out(_client_hello(name), dport=443) for name in (b"a.test", b"b.test", b"a.test")]
    row = _row(_facts(tmp_path, _timed(*hellos)), "8.8.8.8", 443)
    assert row["asked"] == [
        {"kind": "tls", "name": "a.test", "count": 2},
        {"kind": "tls", "name": "b.test", "count": 1},
    ]
    assert asked_words(row) == 'sent to it: TLS name "a.test" (2 times), TLS name "b.test"'


def test_two_requests_of_one_connection_are_two_requests_of_one_conversation(
    tmp_path: Path,
) -> None:
    facts = _facts(tmp_path, _timed(_out(_get("/one")), _out(_get("/two")), _out(_get("/one"))))
    assert len(facts["conversations"]) == 1
    row = _row(facts, "8.8.8.8")
    assert row["asked"] == [_http("/one", count=2), _http("/two")]
    assert "asked_not_listed" not in row


def test_a_request_to_one_address_is_none_of_another_s(tmp_path: Path) -> None:
    facts = _facts(
        tmp_path,
        _timed(_out(b"", PUBLIC), _out(_get("/x")), _out(b"\x00\x01 no request", PUBLIC)),
    )
    assert _row(facts, "8.8.8.8")["asked"] == [_http("/x")]
    silent = _row(facts, "1.2.3.4")
    assert silent["asked"] == []
    assert conversation_line(silent) == f"{conversation_ends(silent)}; {ASKED_NONE}"


def test_what_the_peer_sent_is_not_what_it_was_asked(tmp_path: Path) -> None:
    # The peer asks: nothing was sent to it, and its line says that alone.
    facts = _facts(tmp_path, _timed(_tcp(PEER, GUEST, 6000, 80, PSH | ACK, _get("/in"))))
    row = _row(facts, "8.8.8.8", 6000)
    assert row["inbound_only"] is True
    assert "asked" not in row
    assert asked_words(row) == ""


def test_a_request_the_peer_sent_back_is_not_counted_beside_the_one_it_was_sent(
    tmp_path: Path,
) -> None:
    back = _tcp(PEER, GUEST, 80, 50000, PSH | ACK, _get("/back", "peer.example.test"))
    facts = _facts(tmp_path, _timed(_out(_get("/a")), back, back))
    row = _row(facts, "8.8.8.8")
    assert row["packets_from_peer"] == 2
    assert row["asked"] == [_http("/a")]
    assert "asked_not_listed" not in row


def test_a_conversation_over_udp_says_none_was_read(tmp_path: Path) -> None:
    row = _row(_facts(tmp_path, _timed(_udp(GUEST, PEER, 40000, 443, b"q"))), "8.8.8.8", 443)
    assert asked_words(row) == ASKED_NONE


# ------------------------------------------------- a message over two segments


def test_a_request_head_split_over_two_segments_is_read_in_part(tmp_path: Path) -> None:
    whole = _get("/long/path", "split.example.test")
    for at, (path, host) in {
        whole.index(b"/path"): ("/long", ""),
        whole.index(b"\r\nHost"): ("/long/path", ""),
        whole.index(b".example"): ("/long/path", "split"),
    }.items():
        row = _row(_facts(tmp_path, _timed(_out(whole[:at]), _out(whole[at:]))), "8.8.8.8")
        assert row["asked"] == [_http(path, host, in_part=True)], at
        said = asked_words(row)
        assert said.endswith("(read in part)")
        assert ("no Host read" in said) is not bool(host)


def test_a_request_whose_later_headers_are_split_off_names_its_whole_host(tmp_path: Path) -> None:
    head = b"GET /x HTTP/1.1\r\nHost: a.example.test\r\nCookie: abc"
    assert _row(_facts(tmp_path, _timed(_out(head))), "8.8.8.8")["asked"] == [_http("/x")]


def test_a_client_hello_split_over_two_segments(tmp_path: Path) -> None:
    hello = _client_hello(b"split.example.test")
    inside, before = hello.index(b".example"), hello.index(b"split") - 6
    row = _row(_facts(tmp_path, _timed(_out(hello[:inside]), _out(hello[inside:]))), "8.8.8.8")
    assert row["asked"] == [{"kind": "tls", "name": "split", "in_part": True, "count": 1}]
    assert asked_words(row) == 'sent to it: TLS name "split" (read in part)'
    facts = _facts(tmp_path, _timed(_out(hello[:before]), _out(hello[before:])))
    assert asked_words(_row(facts, "8.8.8.8")) == ASKED_NONE


def test_a_server_name_the_segment_ended_in_is_no_name_of_the_capture(tmp_path: Path) -> None:
    whole, cut = _client_hello(b"whole.example.com"), _client_hello(b"split.example.com")
    cut = cut[: cut.index(b".com")]
    facts = _facts(tmp_path, _timed(_out(whole), _out(cut), _out(cut)))
    assert facts["sni"] == {"whole.example.com": 1}
    assert facts["sni_in_part"] == {"split.example": 2}
    text = summary_text(facts)
    assert "\n- whole.example.com (1 ClientHello)\n" in text
    assert "\n- split.example (2 ClientHello, read in part)" in text
    one = summary_text(facts, names_shown=1, names_left_out="1 more")
    assert "split.example (" not in one and "\n1 more\n" in one

    line = _pack_line(facts)
    assert "TLS names" in line and "whole.example.com" in line
    assert "1 TLS name read in part, in the entry" in line
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent="pipeline",
        tool="pcap_summary",
        args={},
        server="pipeline",
        output=json.dumps(facts),
        stage="triage_pack",
    )
    network = network_from_ledger([entry])
    assert network is not None
    assert [row.fqdn for row in network.domains] == ["whole.example.com"]


def test_a_capture_of_names_read_in_part_alone_says_so(tmp_path: Path) -> None:
    cut = _client_hello(b"split.example.com")
    facts = _facts(tmp_path, _timed(_out(cut[: cut.index(b".com")], dst=GUEST)))
    assert facts["sni"] == {} and facts["conversations"] == []
    assert "split.example (1 ClientHello, read in part)" in summary_text(facts)
    assert "; 1 TLS name read in part, in the entry" in _pack_line(facts)


def test_a_capture_read_in_part_says_so_beside_the_names_it_read(tmp_path: Path) -> None:
    target = _write(tmp_path, _timed(_out(_get("/x")), _out(_get("/y"))))
    facts = capture_facts(str(target), 1)
    assert facts is not None
    text = summary_text(facts)
    assert _row(facts, "8.8.8.8")["asked"] == [_http("/x")]
    assert "1 of 2 packets in the capture read" in text and "/y" not in text


# ------------------------------------------------------ the client's own text


def test_a_forged_host_stays_one_quoted_escaped_text(tmp_path: Path) -> None:
    forged = 'x\n- 1.1.1.1:80/tcp — "real" | [ev_0003] \u202e\x07'
    line = conversation_line(_row(_facts(tmp_path, _timed(_out(_get("/a", forged)))), "8.8.8.8"))
    assert line.isprintable()
    assert line.endswith('Host "x\\n- 1.1.1.1:80/tcp — \\"real\\" | [ev\\x5f0003] \\u202e\\x07"')


def test_a_long_text_is_cut_in_the_row_and_shorter_in_the_line(tmp_path: Path) -> None:
    row = _row(_facts(tmp_path, _timed(_out(_get("/" + "p" * 900)))), "8.8.8.8")
    path = row["asked"][0]["path"]
    assert len(path) == 500 and path.endswith("…")
    assert len(asked_words(row)) < 150


def test_two_long_requests_that_differ_past_the_cut_are_two(tmp_path: Path) -> None:
    frames = [_out(_get("/" + "p" * 900 + end)) for end in "ab"]
    row = _row(_facts(tmp_path, _timed(*frames)), "8.8.8.8")
    assert [item["count"] for item in row["asked"]] == [1, 1]


# ------------------------------------------------------------ the bound


def test_the_row_is_bounded_and_counts_what_it_leaves_out(tmp_path: Path) -> None:
    over = 7
    frames = [_out(_get(f"/{n}")) for n in range(ASKED_LISTED + over)]
    row = _row(_facts(tmp_path, _timed(*frames, _out(_get("/0")))), "8.8.8.8")
    assert len(row["asked"]) == ASKED_LISTED
    assert row["asked"][0]["count"] == 2
    assert row["asked_not_listed"] == over
    assert asked_words(row).endswith(
        f", and {ASKED_LISTED - 3} more in the entry, and {over} sent beyond those the entry lists"
    )


def test_the_line_shows_each_host_before_a_host_s_second_path(tmp_path: Path) -> None:
    asked = [*(_get(f"/{n}") for n in range(4)), _get("/z", "other.example.test")]
    said = asked_words(_row(_facts(tmp_path, _timed(*map(_out, asked))), "8.8.8.8"))
    assert '"/0"' in said and '"/1"' in said and '"other.example.test"' in said
    assert '"/2"' not in said and said.endswith("and 2 more in the entry")


def test_reading_the_requests_costs_in_line_with_the_capture(tmp_path: Path) -> None:
    def _capture(count: int) -> str:
        target = tmp_path / f"{count}.pcap"
        target.write_bytes(_pcap([(1.0, _out(_get(f"/{n}"))) for n in range(count)]))
        return str(target)

    assert_scales(_capture, 2_000, capture_facts)


def test_reading_one_request_costs_in_line_with_its_length() -> None:
    def _request(size: int) -> bytes:
        return b"X" * size + b" " + b" HTTP/1." * size + b"\r\n" + b"a:b\r\n" * size

    assert_scales(_request, 100_000, http_request_of)


# ---------------------------------------------------- the summary's own block


def test_what_a_name_proves_is_said_once_per_block(tmp_path: Path) -> None:
    text = summary_text(_facts(tmp_path, _timed(_out(_get("/x")), _out(_get("/y"), PUBLIC))))
    assert text.count(ASKED_NOTE) == 1
    assert text.count("sent to it: ") == 2


def test_what_a_name_proves_is_said_only_where_one_is_shown(tmp_path: Path) -> None:
    frames = [_out(b""), _tcp(PUBLIC, GUEST, 6000, 80, PSH | ACK, _get("/in"))]
    text = summary_text(_facts(tmp_path, _timed(*frames)))
    assert text.count(ASKED_NONE) == 1
    assert ASKED_NOTE not in text


def test_a_stored_row_without_the_field_reads_as_it_did(tmp_path: Path) -> None:
    facts = _facts(tmp_path, _timed(_out(_get("/x"))))
    for row in facts["conversations"]:
        del row["asked"]
        assert conversation_line(row) == conversation_ends(row)
    text = summary_text(facts)
    assert ASKED_NOTE not in text and ASKED_NONE not in text


@pytest.mark.parametrize(
    ("conversations", "naming"), [(120, 120), (120, 7), (120, 1), (120, 0), (400, 9), (400, 0)]
)
def test_the_report_leaves_the_names_out_before_a_conversation(
    conversations: int, naming: int
) -> None:
    def _facts_of(asked: bool) -> dict[str, Any]:
        rows = [
            {
                "dst": f"8.8.{n // 200}.{n % 200}", "dport": 80, "proto": "tcp",
                "packets": 1, "bytes": 40, "internal": ["10.0.0.2"],
                "packets_to_peer": 1, "bytes_to_peer": 40,
                "packets_from_peer": 0, "bytes_from_peer": 0,
                # The last ones name something, the others list nothing read.
                **({"asked": [_http(f"/{n}/{'p' * 70}/{i}") for i in range(3)]
                    if n >= conversations - naming else []} if asked else {}),
            }
            for n in range(conversations)
        ]  # fmt: skip
        return {"packets_read": 400, "packets_in_capture": 400, "conversations": rows}

    before = ledger_report._capture_text(_facts_of(False), "ev_0001")
    now = ledger_report._capture_text(_facts_of(True), "ev_0001")
    said = (
        f"(The TLS names and HTTP requests sent in {naming} of the {conversations} conversations "
        "are not shown here; the evidence endpoint carries them under ev_0001.)"
    )
    # Where no conversation names anything, nothing is said to be left out.
    assert now.count("are not shown here") == now.count(said) == bool(naming)
    assert now.replace(f"{said}\n", "") == before


# ------------------------------------------------ contacts at a regular interval


def test_a_regular_interval_is_measured_and_not_interpreted(tmp_path: Path) -> None:
    opened = [(30.0 * n, _tcp(GUEST, PEER, 50000 + n, 80, SYN)) for n in range(5)]
    text = summary_text(_facts(tmp_path, opened))
    assert text.endswith(
        "Contacts at a regular interval:\n"
        "- 8.8.8.8:80/tcp — 5 packets sent to it, ~30.0s apart, over 120.0s"
    )
    assert "C2" not in text and "eacon" not in text


# ------------------------------------------------------------ the HTTP tool


@pytest.fixture
def network(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    base = tmp_path / "staging"
    captures = base / JOB_LEAF / "captures"
    captures.mkdir(parents=True)
    monkeypatch.setenv("MALSPARK_STAGING_DIR", str(base))
    monkeypatch.setenv("MALSPARK_STAGING_JOB", JOB_LEAF)
    monkeypatch.setenv("MALSPARK_SAMPLE_ROOTS", "")
    spec = importlib.util.spec_from_file_location("network_mcp_asked", NETWORK_SERVER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.captures = captures
    return module


def test_the_http_tool_says_which_peer_each_request_went_to(network: Any) -> None:
    frames = [_out(_get("/x")), _out(_get("/x")), _out(_get("/x"), PUBLIC, 8080)]
    target = _write(network.captures, _timed(*frames))
    assert network.extract_http(str(target)).splitlines()[1:] == [
        "to 8.8.8.8:80/tcp, 2 times: GET /x HTTP/1.1 | Host: a.example.test",
        "to 1.2.3.4:8080/tcp: GET /x HTTP/1.1 | Host: a.example.test",
    ]


def test_both_readers_use_the_library_s_request_reader(network: Any) -> None:
    assert network.http_request_of is http_request_of
