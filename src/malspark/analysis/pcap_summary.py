"""Deterministic whole-capture analysis for the network analyst.

The structured CAPE ``network`` block (dns/tcp/udp/hosts) lists *what* was
contacted, but not the packet-level dynamics — regular callback intervals
(C2 beaconing), byte volumes (exfiltration), or the encrypted destination
names inside TLS ClientHello (SNI). Those live only in the raw PCAP.

The capture is read once, as a stream: one packet in memory at a time, and
every packet in the file unless a caller asked for fewer. A count that stops
early is not a picture of the capture — one live capture held 14,887 packets
and the network server read the first 5,000 of them — so every answer carries
how many packets were read and how many the capture holds.

``capture_facts(path)`` is the structured view (counts, protocols, every
external conversation, SNI names, beacons); ``summarize_pcap(path)`` is the
same facts as a text block. Both are best-effort and side-effect free: a file
that cannot be read as a capture returns ``None``. The capture is read by
``analysis.capture_reader``.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from malspark.analysis.capture_reader import Capture, Packet, ReadNotes
from malspark.core.logger import logger
from malspark.utils.marked_cut import marked_cut
from malspark.utils.written_forms import controls_written_out, ids_written_out, pack_escaped

# Beaconing: a destination contacted at least this many times with a stable
# inter-arrival interval (coefficient of variation below the threshold) is a
# regular callback — the classic C2 heartbeat the structured block can't show.
_BEACON_MIN_HITS = 4
_BEACON_MAX_CV = 0.35
_BEACON_MIN_INTERVAL_S = 1.0

# What a conversation's row lists of the TLS server names and HTTP/1 requests
# sent to its peer: so many different ones, each text cut to a width. What the
# bound leaves out is counted on the row.
ASKED_LISTED = 20
_ASKED_CHARS = 500
# What a conversation's line shows of them.
ASKED_SHOWN = 3
_ASKED_SHOWN_CHARS = 80
_ASKED_LEAD = "sent to it: "
# Said on a line whose row lists none, and once per block that shows any.
ASKED_NONE = "no TLS name or HTTP/1 request read in what was sent to it"
ASKED_NOTE = (
    "a TLS name or request is the client's own text and does not prove who runs the address; "
    "HTTP/2, QUIC and the rest of a split message are not read"
)


@dataclass
class CaptureRead:
    """How much of one capture a reader read: the fact every answer states.

    ``limit`` is the caller's own, and ``None`` when it gave none — a read with
    no limit reads the whole capture. The rest is what the reader had to skip
    or where it stopped (``capture_reader.ReadNotes``): pcapng blocks it could
    not read, by kind of reason; the byte cap a gzip capture reached; where a
    gzip stream could not be decompressed further; where the capture's framing
    ended before the file did, and why; records whose headers could
    not be walked to the end. A surface adds what it could not extract: DNS
    names longer than DNS allows, and values it could not write. Each appears
    in the fields only when it happened, and the statement grows with the
    kinds of what happened, never with how many times.
    """

    packets_read: int = 0
    packets_in_capture: int = 0
    limit: int | None = None
    blocks_unreadable: int = 0
    unreadable_reasons: dict[str, dict[str, Any]] = field(default_factory=dict)
    byte_cap: int | None = None
    stream_error: str | None = None
    framing_end: str | None = None
    packets_undecoded: int = 0
    dns_names_malformed: int = 0
    dns_name_octets_first: int = 0
    values_unwritable: int = 0
    unwritable_reason: str = ""

    def note(self, notes: ReadNotes) -> None:
        self.blocks_unreadable = notes.blocks_unreadable
        self.unreadable_reasons = {k: dict(v) for k, v in notes.unreadable_reasons.items()}
        self.byte_cap = notes.byte_cap
        self.stream_error = notes.stream_error
        self.framing_end = notes.framing_end
        self.packets_undecoded = notes.packets_undecoded

    def malformed_dns_name(self, octets: int) -> None:
        if not self.dns_names_malformed:
            self.dns_name_octets_first = octets
        self.dns_names_malformed += 1

    def unwritable(self, exc: BaseException) -> None:
        if not self.values_unwritable:
            self.unwritable_reason = type(exc).__name__
        self.values_unwritable += 1

    @property
    def whole(self) -> bool:
        return (
            self.packets_read >= self.packets_in_capture
            and not self.blocks_unreadable
            and self.byte_cap is None
            and self.stream_error is None
            and self.framing_end is None
        )

    def statement(self) -> str:
        """``"14887 of 14887 packets in the capture read"``, and why fewer when fewer.

        When blocks were skipped, a byte cap stopped the read, a gzip stream
        broke off or the capture's framing ended early, the capture's own count
        is not known, and the statement says
        what was read and why instead: ``"6 packets read, 1 blocks unreadable:
        <reason> (1, the first at byte 72, interface 7)"``.
        """
        partial = (
            self.blocks_unreadable
            or self.byte_cap is not None
            or self.stream_error
            or self.framing_end
        )
        if partial:
            said = f"{self.packets_read} packets read"
        else:
            said = f"{self.packets_read} of {self.packets_in_capture} packets in the capture read"
        if self.packets_read < self.packets_in_capture and self.limit is not None:
            said += f" (the caller asked for {self.limit})"
        if self.blocks_unreadable:
            said += f", {self.blocks_unreadable} blocks unreadable: " + "; ".join(
                f"{reason} ({entry['count']}, the first {entry['first']})"
                for reason, entry in self.unreadable_reasons.items()
            )
        if self.byte_cap is not None:
            said += (
                f", reading stopped at the {self.byte_cap} decompressed bytes the platform "
                "allows a capture"
            )
        if self.stream_error:
            said += f", reading stopped where {self.stream_error}"
        if self.framing_end:
            said += f", reading stopped where {self.framing_end}"
        if self.packets_undecoded:
            said += (
                f", {self.packets_undecoded} of them read only to the headers before "
                "one that could not be decoded"
            )
        if self.dns_names_malformed:
            said += (
                f", {self.dns_names_malformed} DNS question names malformed: longer than "
                f"the 255 octets DNS allows (the first {self.dns_name_octets_first} octets)"
            )
        if self.values_unwritable:
            said += (
                f", {self.values_unwritable} values read but not written ({self.unwritable_reason})"
            )
        return said

    def as_fields(self) -> dict[str, Any]:
        fields: dict[str, Any] = {
            "packets_read": self.packets_read,
            "packets_in_capture": self.packets_in_capture,
            "packet_limit": self.limit,
        }
        if self.blocks_unreadable:
            fields["blocks_unreadable"] = self.blocks_unreadable
            fields["unreadable_reasons"] = {k: dict(v) for k, v in self.unreadable_reasons.items()}
        if self.byte_cap is not None:
            fields["byte_cap"] = self.byte_cap
        if self.stream_error:
            fields["stream_error"] = self.stream_error
        if self.framing_end:
            fields["framing_end"] = self.framing_end
        if self.packets_undecoded:
            fields["packets_undecoded"] = self.packets_undecoded
        if self.values_unwritable:
            fields["values_unwritable"] = self.values_unwritable
            fields["unwritable_reason"] = self.unwritable_reason
        return fields

    @classmethod
    def from_fields(cls, facts: dict[str, Any]) -> CaptureRead:
        reasons = facts.get("unreadable_reasons")
        return cls(
            packets_read=int(facts.get("packets_read") or 0),
            packets_in_capture=int(facts.get("packets_in_capture") or 0),
            limit=facts.get("packet_limit"),
            blocks_unreadable=int(facts.get("blocks_unreadable") or 0),
            unreadable_reasons=dict(reasons) if isinstance(reasons, dict) else {},
            byte_cap=facts.get("byte_cap"),
            stream_error=facts.get("stream_error"),
            framing_end=facts.get("framing_end"),
            packets_undecoded=int(facts.get("packets_undecoded") or 0),
            values_unwritable=int(facts.get("values_unwritable") or 0),
            unwritable_reason=str(facts.get("unwritable_reason") or ""),
        )


def asked_limit(packet_limit: Any) -> int | None:
    """A caller's packet limit as a positive count, or ``None`` for the whole capture.

    Nothing, zero, a negative number and a value that is not a number all mean
    no limit: a limit applies only when the caller passed one.
    """
    if packet_limit is None or isinstance(packet_limit, bool):
        return None
    try:
        wanted = int(packet_limit)
    except (TypeError, ValueError):
        return None
    return wanted if wanted > 0 else None


def each_packet(
    path: str, visit: Callable[[Packet], None], packet_limit: Any = None
) -> CaptureRead:
    """Call ``visit`` on each packet of the capture at ``path``, in file order.

    A stream: one packet in memory at a time, which is what lets a reader take
    the whole capture instead of a head of it. With a limit the walk stops
    there and the rest are counted without being decoded, so the answer still
    says how many the capture holds. Raises ``CaptureFormatError`` for a file
    that is not a capture.
    """
    limit = asked_limit(packet_limit)
    read = CaptureRead(limit=limit)
    with Capture(path) as capture:
        stream = capture.records()
        rest = 0
        for record in stream:
            if limit is not None and read.packets_read >= limit:
                rest = 1 + sum(1 for _record in stream)
                break
            read.packets_read += 1
            visit(capture.decode(record))
        read.packets_in_capture = read.packets_read + rest
        read.note(capture.notes)
    return read


def _is_external(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_link_local
        or addr.is_unspecified
    )


def _extract_sni(data: bytes) -> tuple[bytes, bool] | None:
    """Best-effort TLS SNI from a ClientHello, parsed from the raw TCP payload.

    Walks the TLS record -> handshake -> extensions to the server_name and
    answers the name's bytes, and whether the payload ended inside the name.
    Returns None on any shape mismatch — SNI is a bonus signal, never a hard
    dependency.
    """
    try:
        # TLS record: content_type(22=handshake) ver(2) len(2); handshake:
        # type(1=client_hello) len(3) ver(2) random(32) ...
        if len(data) < 45 or data[0] != 0x16 or data[5] != 0x01:
            return None
        idx = 43  # after record(5) + hs header(4) + ver(2) + random(32)
        sid_len = data[idx]
        idx += 1 + sid_len
        cs_len = int.from_bytes(data[idx : idx + 2], "big")
        idx += 2 + cs_len
        comp_len = data[idx]
        idx += 1 + comp_len
        ext_total = int.from_bytes(data[idx : idx + 2], "big")
        idx += 2
        end = min(idx + ext_total, len(data))
        while idx + 4 <= end:
            etype = int.from_bytes(data[idx : idx + 2], "big")
            elen = int.from_bytes(data[idx + 2 : idx + 4], "big")
            idx += 4
            if etype == 0x0000:  # server_name
                # server_name_list(2) + entry: type(1) + name_len(2) + name
                name_len = int.from_bytes(data[idx + 3 : idx + 5], "big")
                name = data[idx + 5 : idx + 5 + name_len]
                return (name, len(name) < name_len) if name else None
            idx += elen
    except Exception:
        return None
    return None


def _server_name(name: bytes) -> str:
    """A TLS server name as the sender's text.

    A host name is ASCII (RFC 6066, an A-label for an IDN); a byte outside it
    is written as an escape, not dropped, and the name is written as the
    triage pack writes a sample's strings: control characters escaped.
    """
    return pack_escaped(name.decode("ascii", "backslashreplace"))


# A request line as HTTP/1.x writes it: a method token (any, not a fixed
# list), a target, the version.
# The target is whatever the sender wrote (it may hold a bare line feed).
_REQUEST_LINE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+ .* HTTP/1\.[01]$", re.DOTALL)


def http_request_of(data: bytes) -> tuple[bytes, bytes] | None:
    """The request line and Host header of an HTTP/1.x request at the start of ``data``.

    Any method counts (PATCH, OPTIONS, CONNECT and a made-up one as much as
    GET). The Host header is found by name, case-insensitively, with or
    without the space after the colon, and only among the headers, never in a
    body after the blank line. ``None`` when ``data`` does not start with a
    request line; the host is the header line as sent, or ``b""`` when there is none.
    """
    head = data.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    # The five methods always read are kept as read before, however the segment
    # ends; any other method needs its whole request line.
    if not (
        data.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD "))
        or _REQUEST_LINE.match(lines[0])
    ):
        return None
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if colon and name.strip().lower() == b"host":
            return lines[0], line
    return lines[0], b""


def _asked_text(raw: bytes) -> str:
    """One text a client sent, cut to the row's width and escaped as a server name is."""
    return pack_escaped(marked_cut(raw.decode("utf-8", "backslashreplace"), _ASKED_CHARS))


def _request_row(data: bytes, line: bytes, host: bytes) -> dict[str, Any]:
    """An HTTP/1 request as a conversation's row lists it: method, path, Host.

    ``in_part`` where the segment ends before the head does and the Host it
    gave, or gave none, is therefore not all the client sent.
    """
    method, _, target = line.partition(b" ")
    if _REQUEST_LINE.match(line):
        target = target.rsplit(b" ", 1)[0]
    row: dict[str, Any] = {
        "kind": "http",
        "method": _asked_text(method),
        "path": _asked_text(target),
        "host": _asked_text(host.partition(b":")[2].strip()),
    }
    if b"\r\n\r\n" not in data and (not host or data.endswith(host)):
        row["in_part"] = True
    return row


def _asked_in(
    data: bytes, name: tuple[bytes, bool] | None
) -> tuple[tuple[Any, ...], Callable[[], dict[str, Any]]] | None:
    """What one segment asks its peer for: a key for equal ones, and the row that lists it."""
    if name is not None:
        said, cut = name

        def _name_row() -> dict[str, Any]:
            text = pack_escaped(marked_cut(said.decode("ascii", "backslashreplace"), _ASKED_CHARS))
            return {"kind": "tls", "name": text, **({"in_part": True} if cut else {})}

        return ("tls", said, cut), _name_row
    found = http_request_of(data)
    if found is None:
        return None
    row = _request_row(data, *found)
    return ("http", *found, row.get("in_part")), lambda: row


def _is_capture_time(value: Any) -> bool:
    """True for a packet time that can be placed: a finite, positive number.

    A corrupt record header can carry NaN, infinity or a negative time; one of
    them would stretch the duration to nonsense and put a gap into every
    beacon interval, so such a packet is counted but never timed.
    """
    return isinstance(value, (int, float)) and math.isfinite(value) and value > 0


class _Span:
    """The capture's earliest and latest packet time: two numbers however long it is."""

    def __init__(self) -> None:
        self.low = 0.0
        self.high = 0.0
        self.timed = 0

    def add(self, t: float) -> None:
        if self.timed == 0:
            self.low = self.high = t
        else:
            self.low = min(self.low, t)
            self.high = max(self.high, t)
        self.timed += 1

    def duration(self) -> float:
        return self.high - self.low if self.timed >= 2 else 0.0


class _Intervals:
    """One conversation's times, read sorted: a capture need not be in time order.

    Linear in the input, as it always was. A multi-interface capture
    interleaves its interfaces, so the times are sorted before the gaps are
    taken; a gap of zero (equal times) is not an interval.
    """

    def __init__(self) -> None:
        self.times: list[float] = []

    def add(self, t: float) -> None:
        self.times.append(t)

    def beacon(self) -> tuple[int, float, float] | None:
        """``(callbacks, mean interval, first to last)``, in seconds, for a regular callback.

        ``None`` when the times are not one.

        Regular: at least ``_BEACON_MIN_HITS`` times whose gaps average at least
        ``_BEACON_MIN_INTERVAL_S`` with a coefficient of variation at most
        ``_BEACON_MAX_CV``.
        """
        ts = sorted(self.times)
        if len(ts) < _BEACON_MIN_HITS:
            return None
        deltas = [b - a for a, b in zip(ts, ts[1:], strict=False) if (b - a) > 0]
        if len(deltas) < _BEACON_MIN_HITS - 1:
            return None
        mean = sum(deltas) / len(deltas)
        if mean < _BEACON_MIN_INTERVAL_S:
            return None
        variance = sum((x - mean) ** 2 for x in deltas) / len(deltas)
        if (variance**0.5) / mean <= _BEACON_MAX_CV:
            return len(ts), mean, ts[-1] - ts[0]
        return None


def capture_facts(pcap_path: str, packet_limit: Any = None) -> dict[str, Any] | None:
    """The capture's facts as data, or ``None`` when it could not be read.

    Keys: ``packets_read``, ``packets_in_capture``, ``packet_limit`` (the
    caller's, or ``None``), ``bytes``, ``duration_s``, ``protocols`` (count per
    ``tcp``/``udp``/``other`` of the IP packets read), ``conversations`` (every
    external peer and port as ``{dst, dport, proto, packets, bytes}``, both
    directions counted, the heaviest first; ``internal``, the addresses of the
    other end that are not public; ``packets_to_peer``/``bytes_to_peer``, what
    those sent to the peer; ``packets_from_peer``/``bytes_from_peer``, what the
    peer sent them; ``internal_to_peer`` and ``internal_from_peer``, the ones
    that sent to the peer and the ones it sent to, when both directions carried
    packets and those are not the same addresses; ``public_senders`` with
    ``packets_public_to_peer``/``bytes_public_to_peer`` when a public address
    sent to the peer too; ``inbound_only`` when the peer sent every packet; else
    ``asked``, the TLS server names and HTTP/1 requests the conversation's own
    packets carried to the peer, in order of first appearance, each
    ``{kind: "tls", name, count}`` or ``{kind: "http", method, path, host,
    count}``, ``in_part`` where the segment ended inside it, at most
    :data:`ASKED_LISTED`, with ``asked_not_listed`` counting those sent beyond
    them. Each is the client's own text, joined in the packet that carried it),
    ``addresses_unread`` (only when there are some: the packets read that gave
    no IP address and do not say they carry no IP datagram, so whom they were
    exchanged with is not known), ``sni`` (``{name: ClientHello count}``),
    ``sni_in_part`` (the same, only when there are some: what a segment that
    ended inside the name held of it, which is no name) and
    ``beacons`` (``{dst, dport,
    proto, callbacks, interval_s, over_s}``, measured on the packets toward the peer;
    when those are not regular, on the TCP connections the other side opened
    toward it, one per SYN source address and port, and then marked ``unit:
    "connection"``).
    """
    span = _Span()
    proto_counts: dict[str, int] = defaultdict(int)
    # (dst, dport, proto) -> {pkts, bytes, times}
    convs: dict[tuple[str, int, str], dict[str, Any]] = {}
    snis: dict[str, int] = defaultdict(int)
    snis_cut: dict[str, int] = defaultdict(int)
    unwritten: list[BaseException] = []
    total_bytes = 0
    unread = 0

    def _visit(pkt: Packet) -> None:
        nonlocal total_bytes, unread
        try:
            plen = pkt.length
            total_bytes += plen
            t = pkt.time if _is_capture_time(pkt.time) else 0.0
            if t:
                span.add(t)
            dst = pkt.ip_dst
            if dst is None:
                unread += 0 if pkt.no_ip else 1
                return
            sport = 0
            data, name = b"", None
            if pkt.tcp is not None:
                proto = "tcp"
                sport, dport = pkt.tcp.sport, pkt.tcp.dport
                # A ClientHello is recognised by its bytes, not its port: TLS
                # on 8443, 993 or a C2 port names its server the same way.
                data = pkt.tcp.data
                name = _extract_sni(data)
                if name:
                    try:
                        (snis_cut if name[1] else snis)[_server_name(name[0])] += 1
                    except Exception as exc:  # noqa: BLE001 - one value, counted
                        unwritten.append(exc)
            elif pkt.udp is not None:
                proto = "udp"
                sport, dport = pkt.udp.sport, pkt.udp.dport
            else:
                proto = "other"
                dport = 0
            proto_counts[proto] += 1
            # The summary is about the external (C2) surface: a conversation is
            # an external peer and its port, and holds the packets both ways.
            # A packet to an external address is toward it, as it always was;
            # one from an external address to an internal one is from it. The
            # other end is the packet's other address: internal by the same
            # rule, or a public sender when the capture gives no internal one.
            if _is_external(dst):
                key, from_peer, end = (dst, dport, proto), False, pkt.ip_src
            elif pkt.ip_src is not None and _is_external(pkt.ip_src):
                key, from_peer, end = (pkt.ip_src, sport, proto), True, dst
            else:
                return
            c = convs.setdefault(key, _conversation())
            c["pkts"] += 1
            c["bytes"] += plen
            if from_peer:
                c["receivers"].add(end)
                c["pkts_from"] += 1
                c["bytes_from"] += plen
                return
            if end is not None and not _is_external(end):
                c["senders"].add(end)
                c["pkts_to"] += 1
                c["bytes_to"] += plen
            else:
                if end is not None:
                    c["public"].add(end)
                c["pkts_public"] += 1
                c["bytes_public"] += plen
            if data:
                try:
                    _count_asked(c, _asked_in(data, name))
                except Exception as exc:  # noqa: BLE001 - one value, counted
                    unwritten.append(exc)
            # The beacon is measured on the packets toward the peer, as before,
            # and on the connections the sandbox's side opened toward it: one
            # per source address and port, so a retransmitted SYN is one.
            if t:
                c["times"].add(t)
                if pkt.tcp is not None and pkt.tcp.opens:
                    opener = (pkt.ip_src, sport)
                    if opener not in c["openers"]:
                        c["openers"].add(opener)
                        c["opens"].add(t)
        except Exception:  # noqa: BLE001 — one malformed packet is not a lost capture
            return

    try:
        read = each_packet(pcap_path, _visit, packet_limit)
    except Exception as exc:
        logger.warning("pcap_summary: the capture could not be read (%s).", type(exc).__name__)
        return None
    for failure in unwritten:
        read.unwritable(failure)

    logger.info("pcap_summary: %s", read.statement())

    beacons: list[dict[str, Any]] = []
    for (dst, dport, proto), c in convs.items():
        beacon = c["times"].beacon()
        unit: dict[str, str] = {}
        if beacon is None:
            beacon = c["opens"].beacon()
            unit = {"unit": "connection"}
        if beacon is not None:
            callbacks, interval, over = beacon
            beacons.append(
                {
                    "dst": dst,
                    "dport": dport,
                    "proto": proto,
                    "callbacks": callbacks,
                    "interval_s": round(interval, 1),
                    "over_s": round(over, 1),
                    **unit,
                }
            )

    ranked = sorted(convs.items(), key=lambda kv: kv[1]["bytes"], reverse=True)
    return {
        **read.as_fields(),
        "bytes": total_bytes,
        "duration_s": round(span.duration(), 1),
        "protocols": dict(sorted(proto_counts.items())),
        "conversations": [_conversation_row(key, c) for key, c in ranked],
        **({"addresses_unread": unread} if unread else {}),
        "sni": dict(sorted(snis.items())),
        **({"sni_in_part": dict(sorted(snis_cut.items()))} if snis_cut else {}),
        "beacons": beacons,
    }


def _conversation() -> dict[str, Any]:
    return {
        "pkts": 0,
        "bytes": 0,
        "pkts_to": 0,
        "bytes_to": 0,
        "pkts_from": 0,
        "bytes_from": 0,
        "pkts_public": 0,
        "bytes_public": 0,
        "senders": set(),
        "receivers": set(),
        "public": set(),
        "times": _Intervals(),
        "opens": _Intervals(),
        "openers": set(),
        "asked": {},
        "asked_not_listed": 0,
    }


def _count_asked(
    c: dict[str, Any], asked: tuple[tuple[Any, ...], Callable[[], dict[str, Any]]] | None
) -> None:
    """Count one name or request in its conversation, listed or, past the bound, counted alone."""
    if asked is None:
        return
    key, row = asked
    held = c["asked"].get(key)
    if held is not None:
        held["count"] += 1
    elif len(c["asked"]) < ASKED_LISTED:
        c["asked"][key] = {**row(), "count": 1}
    else:
        c["asked_not_listed"] += 1


def _address_order(ip: str) -> tuple[int, int, str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return (7, 0, ip)
    return (addr.version, int(addr), ip)


def _addresses(found: set[str]) -> list[str]:
    """The addresses of one end, in address order."""
    return sorted(found, key=_address_order)


def _conversation_row(key: tuple[str, int, str], c: dict[str, Any]) -> dict[str, Any]:
    """One conversation's row: its two ends, and the packets and bytes each sent."""
    dst, dport, proto = key
    row: dict[str, Any] = {
        "dst": dst,
        "dport": dport,
        "proto": proto,
        "packets": c["pkts"],
        "bytes": c["bytes"],
        "internal": _addresses(c["senders"] | c["receivers"]),
    }
    if c["senders"] and c["receivers"] and c["senders"] != c["receivers"]:
        # Each direction is named by its own addresses: one internal end that
        # only asked, or only got, is never said to have done both.
        row["internal_to_peer"] = _addresses(c["senders"])
        row["internal_from_peer"] = _addresses(c["receivers"])
    row.update(
        packets_to_peer=c["pkts_to"],
        bytes_to_peer=c["bytes_to"],
        packets_from_peer=c["pkts_from"],
        bytes_from_peer=c["bytes_from"],
    )
    if c["pkts_public"]:
        row["public_senders"] = _addresses(c["public"])
        row["packets_public_to_peer"] = c["pkts_public"]
        row["bytes_public_to_peer"] = c["bytes_public"]
    if c["pkts_from"] == c["pkts"]:
        # Every packet came from the external peer: the sandbox never sent to
        # it, so it is no peer the sample contacted.
        row["inbound_only"] = True
        return row
    row["asked"] = list(c["asked"].values())
    if c["asked_not_listed"]:
        row["asked_not_listed"] = c["asked_not_listed"]
    return row


def _sent(packets: Any, size: Any) -> str:
    return f"{packets} pkts, {size} bytes" if packets else "none"


def _ends(addresses: Any) -> str:
    return " and ".join(str(ip) for ip in addresses or ())


def endpoint(row: dict[str, Any]) -> str:
    """A row's peer as ``address:port/protocol``, an IPv6 address in brackets."""
    peer = str(row.get("dst"))
    return f"{f'[{peer}]' if ':' in peer else peer}:{row.get('dport')}/{row.get('proto')}"


def no_protocols(facts: dict[str, Any]) -> str:
    """What stands for the protocols where none was counted: none there, or none read."""
    return "none read" if facts.get("addresses_unread") else "no IP packets"


def unread_said(facts: dict[str, Any]) -> str:
    """What the capture's facts leave open about whom the packets were exchanged with, or ``""``.

    Packets that gave no address, and any part of the capture that was not read.
    """
    said = []
    unread = int(facts.get("addresses_unread") or 0)
    if unread:
        said.append(f"{unread} of the packets read gave no IP address")
    if not CaptureRead.from_fields(facts).whole:
        said.append("part of the capture was not read")
    return " and ".join(said)


# Whose capture a capture is, where a submission opened several tasks: the task
# and how many there were, as the provider that fetched it states it
# (``SandboxProvider.capture_of``). On the report's network block, and on the
# facts of an answer read from the capture.
CAPTURE_OF_KEY = "capture_of"
_TASK_CHARS = 80


def capture_of(stated: Any) -> dict[str, Any] | None:
    """What a provider states of its capture, as the run keeps it; ``None`` where it states none.

    ``{"task": <name>, "tasks": <how many>}``: a name on one line, cut to a
    bound, and a count of at least one. Anything else states nothing.
    """
    if not isinstance(stated, Mapping):
        return None
    task, tasks = stated.get("task"), stated.get("tasks")
    if not isinstance(task, str) or not task.strip():
        return None
    if not isinstance(tasks, int) or isinstance(tasks, bool) or tasks < 1:
        return None
    return {"task": marked_cut(controls_written_out(task.strip()), _TASK_CHARS), "tasks": tasks}


def capture_of_words(stated: Any) -> str:
    """``capture of behavioral1, 1 of 2 tasks (others not fetched)``.

    ``""`` where nothing is stated, or the submission opened one task.
    """
    held = capture_of(stated)
    if held is None or held["tasks"] < 2:
        return ""
    return f"capture of {held['task']}, 1 of {held['tasks']} tasks (others not fetched)"


def with_capture_of(answer: Any, stated: Any) -> Any:
    """An answer read from a capture, saying whose capture it is where that leaves tasks out.

    A mapping holds it under :data:`CAPTURE_OF_KEY`, and its summary is written
    again with it; a JSON object as text likewise. A JSON list as text is as it
    was, since a sentence after it would leave no JSON to read; any other text
    ends with the sentence. An error, and an answer of another shape, is as it
    was.
    """
    said = capture_of_words(stated)
    if not said:
        return answer
    if isinstance(answer, dict):
        if answer.get("error"):
            return answer
        out = {**answer, CAPTURE_OF_KEY: {**(capture_of(stated) or {}), "said": said}}
        if out.get("summary") and "packets_read" in out and "conversations" in out:
            out["summary"] = summary_text(out)
        return out
    if not isinstance(answer, str):
        return answer
    text = answer.strip()
    if text.startswith(("{", "[")):
        try:
            held = json.loads(text)
        except (ValueError, RecursionError):
            held = None
        if isinstance(held, list):
            return answer
        if isinstance(held, dict):
            if held.get("error"):
                return answer
            return json.dumps(with_capture_of(held, stated), ensure_ascii=False)
    return f"{answer}\n{said[0].upper()}{said[1:]}."


def _shown_text(value: Any) -> str:
    """A client's text as a line quotes it: cut, and no ledger id in it left readable as one."""
    return f'"{ids_written_out(marked_cut(str(value), _ASKED_SHOWN_CHARS))}"'


def _asked_words_of(item: Mapping[str, Any]) -> str:
    """One listed name or request in words: ``TLS name "a"``, ``GET "/x" Host "a" (3 times)``."""
    if item.get("kind") == "tls":
        said = f"TLS name {_shown_text(item.get('name'))}"
    else:
        # A method token holds no quote, space or control character unless it is
        # no token: it is then quoted as the other texts are.
        method = str(item.get("method") or "")
        plain = method.isascii() and method.isalpha() and len(method) <= 16
        host = f"Host {_shown_text(item['host'])}" if item.get("host") else "no Host read"
        said = f"{method if plain else _shown_text(method)} {_shown_text(item.get('path'))} {host}"
    notes = ["read in part"] if item.get("in_part") else []
    count = item.get("count")
    if isinstance(count, int) and count > 1:
        notes.append(f"{count} times")
    return said + (f" ({', '.join(notes)})" if notes else "")


def asked_words(row: Mapping[str, Any]) -> str:
    """What a conversation's peer was asked for, as its line says it, or ``""``.

    At most :data:`ASKED_SHOWN` of the row's names and requests, one of each
    name and Host first, then how many more there are. A row that lists none
    says none was read (:data:`ASKED_NONE`), never that none was sent; one the
    peer alone sent in, and one recorded before rows listed them, say nothing.
    """
    asked = row.get("asked")
    if not isinstance(asked, list):
        return ""
    held = [item for item in asked if isinstance(item, Mapping)]
    if not held:
        return ASKED_NONE
    first: dict[str, int] = {}
    for at, item in enumerate(held):
        first.setdefault(str((item.get("kind"), item.get("name"), item.get("host"))), at)
    leading = set(first.values())
    order = sorted(range(len(held)), key=lambda at: at not in leading)[:ASKED_SHOWN]
    said = _ASKED_LEAD + ", ".join(_asked_words_of(held[at]) for at in sorted(order))
    if len(held) > ASKED_SHOWN:
        said += f", and {len(held) - ASKED_SHOWN} more in the entry"
    if row.get("asked_not_listed"):
        said += f", and {row['asked_not_listed']} sent beyond those the entry lists"
    return said


def lists_asked(row: Mapping[str, Any]) -> bool:
    """Whether a conversation's row lists a name or request its packets carried."""
    asked = row.get("asked")
    return isinstance(asked, list) and any(isinstance(item, Mapping) for item in asked)


# A conversation's line with the words :func:`asked_words` ends it with, and the
# line that says what they prove. In any case: a run's search copy is lower-cased.
_ASKED_IN_TEXT = re.compile(
    rf"^(- \S+ — [^\n]*?); (?:{re.escape(_ASKED_LEAD)}[^\n]*|{re.escape(ASKED_NONE)})$"
    rf"|^\({re.escape(ASKED_NOTE)}\.\)\n",
    re.MULTILINE | re.IGNORECASE,
)


# The same in the facts written as JSON: a row's list, up to its end or the text's, and
# the line's words inside the summary's string, where a line end is an escaped one.
_ASKED_IN_FACTS = re.compile(
    r'"(?P<list>asked"\s*:\s*\[)(?:[^\]"]|"(?:[^"\\]|\\[\s\S])*+(?:"|\\?\Z))*+'
    rf'|(?P<line>(?<!\\)\\n- \S+ (?:—|\\u2014) (?:[^"\\]|\\[^n])*?); '
    rf'(?:{re.escape(_ASKED_LEAD)}(?:[^"\\]|\\[^n])*+(?:\\\Z)?|{re.escape(ASKED_NONE)})',
    re.IGNORECASE,
)
# Where a part of an answer that begins anywhere inside it stands outside every name for
# certain: a line end, which in the facts is an escaped one, or a key of the facts that no
# listed name or request has.
_OUTSIDE_IN_TEXT = re.compile("\n")
_OUTSIDE_IN_FACTS = re.compile(
    r'(?<=[^\\])\\n|"(?!(?:count|host|in_part|kind|method|name|path)")\w+"\s*:', re.IGNORECASE
)


def unasked_text(text: str, *, facts: bool = False, begins: bool = True) -> str:
    """An answer, or a part of it cut anywhere, without what its conversations' peers were asked.

    A printed summary (:func:`summary_text`), or, for ``facts``, the capture's
    facts as JSON, which hold that summary and each row's list. The printed
    summary is then what the summary of the same rows is where none lists any;
    a text that holds no such words is itself.

    A part that does not begin the answer (``begins`` false) may begin inside a
    name. It is read from its first line end or key on; what stands before that
    is kept where it holds no quote, since a quote ends every name. A part with
    neither is empty.
    """
    kept = ""
    if not begins:
        outside = (_OUTSIDE_IN_FACTS if facts else _OUTSIDE_IN_TEXT).search(text)
        if outside is None:
            return ""
        head, text = text[: outside.start()], text[outside.start() :]
        kept = "" if '"' in head else head
    if facts:
        return kept + _ASKED_IN_FACTS.sub(
            lambda found: f'"{found["list"]}' if found["list"] else found["line"], text
        )
    return kept + _ASKED_IN_TEXT.sub(lambda found: found.group(1) or "", text)


def conversation_line(row: dict[str, Any]) -> str:
    """One conversation as the summary writes it: its ends, then what its peer was asked for."""
    said = asked_words(row)
    return conversation_ends(row) + (f"; {said}" if said else "")


def conversation_ends(row: dict[str, Any]) -> str:
    """One conversation as every surface writes it: its two ends and what each sent.

    ``"<peer>:<port>/<proto> — N pkts, M bytes: <internal> sent K pkts, B
    bytes; <peer> sent K pkts, B bytes"``. Each direction names only the
    addresses that sent in it: the peer's names the internal ends it sent to
    (``to <internal>``) wherever they are not exactly the ones that sent to it,
    and a direction that carried nothing is ``none`` (an internal end that
    sent nothing beside the peer's packets: ``(inbound only)``, or ``(none
    back)`` where a public address sent to the peer). Several addresses are
    joined with ``and``; a public address that sent to the peer is named with
    what it sent, and a conversation with no internal end says so. A row
    recorded before the ends were named (``packets_from_host``, the peer's
    share) says what the peer was sent and sent and that the other end is not
    recorded; one recorded without the peer's share, when only the packets
    toward the peer were counted, says what the peer sent is not recorded.
    """
    peer = row.get("dst")
    line = f"{endpoint(row)} — {row.get('packets')} pkts, {row.get('bytes')} bytes: "
    inbound = " (inbound only)" if row.get("inbound_only") else ""
    if "internal" not in row:
        if "packets_from_host" not in row:
            # Counted toward the peer alone, or both ways with nothing from
            # the peer: the totals are what was sent to it either way.
            return line + (
                f"{peer} was sent {_sent(row.get('packets'), row.get('bytes'))}; what it "
                "sent and the other end are not recorded"
            )
        got_p = int(row.get("packets_from_host") or 0)
        got_b = int(row.get("bytes_from_host") or 0)
        sent_p = int(row.get("packets") or 0) - got_p
        sent_b = int(row.get("bytes") or 0) - got_b
        return line + (
            f"{peer} was sent {_sent(sent_p, sent_b)} and sent {_sent(got_p, got_b)}"
            f"{inbound}; the other end is not recorded"
        )
    internal = list(row.get("internal") or ())
    senders = row.get("internal_to_peer", internal if row.get("packets_to_peer") else [])
    receivers = row.get("internal_from_peer", internal if row.get("packets_from_peer") else [])
    public = row.get("packets_public_to_peer")
    parts: list[str] = []
    if senders:
        parts.append(
            f"{_ends(senders)} sent " + _sent(row.get("packets_to_peer"), row.get("bytes_to_peer"))
        )
    if not internal:
        parts.append("no internal end in the capture")
    elif row.get("packets_from_peer"):
        named = f" to {_ends(receivers)}" if receivers != senders or public else ""
        back = "" if senders or inbound else " (none back)"
        parts.append(
            f"{peer} sent "
            + _sent(row.get("packets_from_peer"), row.get("bytes_from_peer"))
            + f"{named}{inbound}{back}"
        )
    else:
        parts.append(f"{peer} sent none" + (f" to {_ends(senders)}" if public else ""))
    if public:
        parts.append(
            f"{_ends(row.get('public_senders')) or 'an address the capture does not give'} "
            f"sent {_sent(public, row.get('bytes_public_to_peer'))}"
        )
    return line + "; ".join(parts)


def tls_name_lines(facts: Mapping[str, Any]) -> list[str]:
    """Each TLS server name of the capture as the summary lists it, those read in part last."""
    return [
        f"- {name} ({n} ClientHello{said})"
        for key, said in (("sni", ""), ("sni_in_part", ", read in part"))
        for name, n in sorted((facts.get(key) or {}).items())
    ]


# How the printed summary begins, whatever part of the capture it is of.
SUMMARY_HEADING = "#### Packet Capture Analysis ("


def summary_text(
    facts: dict[str, Any],
    shown: int | None = None,
    left_out: str = "",
    names_shown: int | None = None,
    names_left_out: str = "",
    beacons_left_out: str = "",
) -> str:
    """The facts as the markdown block the network analyst and the report read.

    The protocols and the TLS names in the writer's order, whatever order a
    stored record keeps its keys in. ``shown`` lists the heaviest ``shown``
    conversations and ends the list with ``left_out``, the sentence saying how
    many are not and where they are; ``names_shown`` and ``names_left_out`` do
    the same for the TLS names. ``beacons_left_out`` ends the beacon list, the
    beacons the facts hold being those it shows. ``None`` lists them all.
    """
    read = CaptureRead.from_fields(facts)
    heading = f"{SUMMARY_HEADING}deterministic, whole capture):"
    if not read.whole:
        heading = f"{SUMMARY_HEADING}deterministic, part of the capture):"
    protocols = facts.get("protocols") or {}
    overview = (
        f"{read.statement()}: {facts.get('bytes', 0)} bytes over "
        f"{float(facts.get('duration_s') or 0.0):.1f}s. Protocols: "
        + (", ".join(f"{k}={v}" for k, v in sorted(protocols.items())) or no_protocols(facts))
    )
    of = capture_of_words(facts.get(CAPTURE_OF_KEY))
    if of:
        overview = f"{of[0].upper()}{of[1:]}. {overview}"
    conversations = facts.get("conversations") or []
    unread = unread_said(facts)
    listed_names = tls_name_lines(facts)
    names: list[str] = []
    if listed_names:
        names = [
            "",
            "TLS SNI (encrypted destinations):",
            *listed_names[:names_shown],
        ]
        if names_shown is not None and names_shown < len(listed_names):
            names.append(names_left_out)
    if not conversations:
        said = (
            f"No external (public) endpoint among the addresses read; {unread}, so whether "
            "one was contacted there is not known."
            if unread
            else "No external (public) endpoints contacted — traffic stayed internal to the "
            "sandbox."
        )
        return "\n".join([heading, overview, said, *names])
    listed = conversations if shown is None else conversations[: max(0, shown)]
    counted = (
        f"all {len(conversations)}"
        if len(listed) == len(conversations)
        else f"{len(listed)} of {len(conversations)}"
    )
    out = [
        heading,
        overview,
        "",
        f"External conversations ({counted}, by volume; each names its two ends and the "
        "bytes each sent):",
        *([f"({ASKED_NOTE}.)"] if any(map(lists_asked, listed)) else []),
        *[f"- {conversation_line(row)}" for row in listed],
    ]
    if len(listed) < len(conversations):
        out.append(left_out)
    if facts.get("addresses_unread"):
        out.append(
            f"{facts['addresses_unread']} of the packets read gave no IP address; whom they were "
            "exchanged with is not listed."
        )
    out += names
    beacons = facts.get("beacons") or []
    if beacons or beacons_left_out:
        out += [
            "",
            "Contacts at a regular interval:",
            *[
                f"- {endpoint(b)} — {b['callbacks']} "
                + ("connections opened" if b.get("unit") == "connection" else "packets sent")
                + f" to it, ~{b['interval_s']:.1f}s apart"
                + (f", over {b['over_s']:.1f}s" if b.get("over_s") is not None else "")
                for b in beacons
            ],
        ]
        if beacons_left_out:
            out.append(beacons_left_out)
    else:
        out += ["", "No regular beaconing interval detected in the packets read."]
    return "\n".join(out)


def summarize_pcap(pcap_path: str, packet_limit: Any = None) -> str | None:
    """The whole capture as a markdown block, or ``None`` when it holds no packet."""
    facts = capture_facts(pcap_path, packet_limit)
    if not facts or not facts.get("packets_read"):
        return None
    return summary_text(facts)
