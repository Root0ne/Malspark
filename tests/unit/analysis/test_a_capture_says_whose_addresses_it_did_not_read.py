"""A capture names no external endpoint only where every packet's addresses were read.

IPv6 conversations are listed like IPv4 ones, the TLS names are printed with
or without a conversation, and packets that give no address are counted.
"""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

import pytest

from malspark.analysis.capture_reader import Record, decode
from malspark.analysis.pcap_summary import capture_facts, summarize_pcap, summary_text
from malspark.pipeline.triage_pack import _pcap

_INTERNAL_ONLY = "stayed internal to the sandbox"
_GUEST = "fd00::15"
_PEER = "2001:4860:4860::8888"


def _client_hello(name: bytes) -> bytes:
    server = b"\x00" + struct.pack("!H", len(name)) + name
    listed = struct.pack("!H", len(server)) + server
    extension = struct.pack("!HH", 0, len(listed)) + listed
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(extension)) + extension
    hello = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello


def _tcp6(src: str, dst: str, sport: int, dport: int, payload: bytes = b"") -> bytes:
    segment = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, 0x18, 8192, 0, 0) + payload
    head = struct.pack("!IHBB", 0x60000000, len(segment), 6, 64)
    return head + ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + segment


def _udp4(src: str, dst: str) -> bytes:
    head = struct.pack("!BBHHHBBH", 0x45, 0, 28, 0, 0, 64, 17, 0)
    ends = ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed
    return head + ends + struct.pack("!HHHH", 40000, 9, 8, 0)


def _ethernet(kind: int, body: bytes) -> bytes:
    return b"\x02" * 12 + struct.pack("!H", kind) + body


def _capture(tmp_path: Path, frames: list[bytes], linktype: int = 101) -> str:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for index, frame in enumerate(frames):
        out += struct.pack("<IIII", 1_700_000_000 + index, 0, len(frame), len(frame)) + frame
    target = tmp_path / "c.pcap"
    target.write_bytes(out)
    return str(target)


def test_an_ipv6_conversation_is_listed_with_its_ends_and_its_tls_name(tmp_path: Path) -> None:
    path = _capture(
        tmp_path,
        [
            _tcp6(_GUEST, _PEER, 50000, 443, _client_hello(b"c2.example")),
            _tcp6(_PEER, _GUEST, 443, 50000, b"answer"),
        ],
    )
    facts = capture_facts(path)
    assert facts is not None and "addresses_unread" not in facts
    (row,) = facts["conversations"]
    assert (row["dst"], row["dport"], row["proto"]) == (_PEER, 443, "tcp")
    assert row["internal"] == [_GUEST]
    assert (row["packets_to_peer"], row["packets_from_peer"]) == (1, 1)
    text = summarize_pcap(path)
    assert text is not None
    assert f"- [{_PEER}]:443/tcp — 2 pkts" in text
    assert "- c2.example (1 ClientHello)" in text
    assert _INTERNAL_ONLY not in text
    assert f"[{_PEER}]:443/tcp" in _pcap(facts)


def test_a_tls_name_is_printed_with_no_conversation(tmp_path: Path) -> None:
    hello = _client_hello(b"inside.example")
    path = _capture(tmp_path, [_tcp6(_GUEST, "fd00::16", 50000, 443, hello)])
    text = summarize_pcap(path)
    assert text is not None
    assert _INTERNAL_ONLY in text  # every packet's addresses were read
    assert "- inside.example (1 ClientHello)" in text
    facts = capture_facts(path)
    assert facts is not None
    assert "no external conversations; TLS names inside.example" in _pcap(facts)


@pytest.mark.parametrize(
    ("frames", "linktype"),
    [
        ([b"\x00" * 60, b"\x00" * 60], 147),  # a link type the reader does not read
        ([_ethernet(0x8847, b"\x00" * 40), _ethernet(0x8847, b"\x00" * 40)], 1),  # MPLS
        ([_udp4("10.0.0.2", "8.8.8.8")[:12], b""], 101),  # cut inside the header
    ],
)
def test_packets_that_give_no_address_are_counted_and_never_called_internal(
    tmp_path: Path, frames: list[bytes], linktype: int
) -> None:
    path = _capture(tmp_path, frames, linktype)
    facts = capture_facts(path)
    assert facts is not None and facts["addresses_unread"] == 2
    text = summary_text(facts)
    assert _INTERNAL_ONLY not in text
    assert "2 of the packets read gave no IP address" in text
    assert "is not known" in text
    line = _pcap(facts)
    assert "no external conversations among the addresses read (2 of the packets read" in line
    for said in (text, line):
        assert "rotocols: none read" in said and "no IP packets" not in said


def test_packets_that_carry_no_ip_are_still_called_that(tmp_path: Path) -> None:
    facts = capture_facts(_capture(tmp_path, [_ethernet(0x0806, b"\x00" * 28)], 1))
    assert facts is not None
    for said in (summary_text(facts), _pcap(facts)):
        assert "rotocols: no IP packets" in said


def test_long_tls_names_give_way_before_the_counts(tmp_path: Path) -> None:
    hello = _client_hello(b"n" * 200 + b".example")
    path = _capture(tmp_path, [_tcp6(_GUEST, "fd00::16", 50000, 443, hello)])
    facts = capture_facts(path)
    assert facts is not None
    whole = _pcap(facts)
    assert _pcap(facts, len(whole)) == whole
    counted = _pcap(facts, len(whole) - 1)
    assert "; 1 TLS names, listed in the entry; " in counted and "nnn" not in counted
    bare = _pcap(facts, len(counted) - 1)
    assert "no external conversations; contacts" in bare and "TLS" not in bare
    assert _pcap(facts, len(bare)) == bare
    assert _pcap(facts, len(bare) - 1) == ""


def test_a_listed_conversation_does_not_hide_the_packets_without_an_address(tmp_path: Path) -> None:
    frames = [_ethernet(0x0800, _udp4("10.0.0.2", "8.8.8.8")), _ethernet(0x8847, b"\x00" * 40)]
    facts = capture_facts(_capture(tmp_path, frames, 1))
    assert facts is not None and facts["addresses_unread"] == 1
    assert "1 of the packets read gave no IP address; whom" in summary_text(facts)
    assert "1 of the packets read gave no IP address" in _pcap(facts)


def test_a_frame_that_says_it_carries_no_ip_leaves_nothing_unread(tmp_path: Path) -> None:
    frames = [
        _ethernet(0x0806, b"\x00" * 28),  # ARP
        _ethernet(0x88CC, b"\x00" * 30),  # LLDP
        _ethernet(38, b"\x42\x42\x03" + b"\x00" * 35),  # 802.3 with an LLC header
        _ethernet(0x0800, _udp4("10.0.0.2", "10.0.0.3")),
    ]
    facts = capture_facts(_capture(tmp_path, frames, 1))
    assert facts is not None and "addresses_unread" not in facts
    assert _INTERNAL_ONLY in summary_text(facts)


def test_a_part_not_read_is_never_called_internal(tmp_path: Path) -> None:
    frames = [_udp4("10.0.0.2", "10.0.0.3"), _udp4("10.0.0.2", "8.8.8.8")]
    facts = capture_facts(_capture(tmp_path, frames), packet_limit=1)
    assert facts is not None
    text = summary_text(facts)
    assert _INTERNAL_ONLY not in text
    assert "part of the capture was not read" in text


def test_an_ipv4_datagram_inside_an_ipv6_one_keeps_its_own_addresses() -> None:
    inner = _udp4("10.0.0.2", "8.8.8.8")
    outer = struct.pack("!IHBB", 0x60000000, len(inner), 4, 64)
    ends = ipaddress.IPv6Address(_GUEST).packed + ipaddress.IPv6Address(_PEER).packed
    packet = decode(Record(0.0, outer + ends + inner, 101))
    assert (packet.ip_src, packet.ip_dst) == ("10.0.0.2", "8.8.8.8")
    assert packet.ipv6
