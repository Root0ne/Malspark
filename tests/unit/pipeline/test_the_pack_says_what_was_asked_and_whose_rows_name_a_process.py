"""The capture line names what each conversation carried, the network line whose rows it holds.

The names and requests follow a conversation's words in the room the line has
left: they never cost a conversation its place, what a name proves is said
once, and how many conversations' names had no room is said. The network line
counts the rows that name a process by the lineage the rows state, where the
whole view was read and every such row states one; else it says nothing.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.analysis.pcap_summary import ASKED_NONE, ASKED_NOTE
from malspark.pipeline import triage_pack
from malspark.reporting import ledger_projection
from malspark.reporting.ledger_projection import network_from_ledger
from tests.unit.pipeline.test_the_capture_line_says_what_the_sandbox_rows_say_of_each_address import (  # noqa: E501
    ADDRESSES,
    NO_ROW,
    _capture,
    _capture_line,
    _entry,
    _view,
)


def _asking(*addresses: str, asked: int = 1) -> dict[str, Any]:
    """The capture of ``addresses``, each conversation listing ``asked`` requests."""
    capture = _capture(*addresses)
    for at, row in enumerate(capture["conversations"]):
        row["asked"] = [
            {"kind": "http", "method": "GET", "path": f"/{at}/{n}", "host": "h.test", "count": 1}
            for n in range(asked)
        ]
    return capture


class TestTheCaptureLine:
    def test_each_conversation_names_what_it_carried_and_the_note_stands_once(self) -> None:
        line = triage_pack._pcap(_asking(*ADDRESSES))
        assert line.count('sent to it: GET "/') == len(ADDRESSES)
        assert line.count(ASKED_NOTE) == 1

    def test_one_that_lists_none_says_none_was_read(self) -> None:
        assert ASKED_NONE in triage_pack._pcap(_asking(NO_ROW, asked=0))

    def test_an_entry_stored_without_the_field_reads_as_it_did(self) -> None:
        line = triage_pack._pcap(_capture(*ADDRESSES))
        assert "sent to it: " not in line and ASKED_NOTE not in line and ASKED_NONE not in line

    @pytest.mark.parametrize("room", range(300, 2600, 150))
    def test_at_every_room_the_same_conversations_are_shown(self, room: int) -> None:
        addresses = [f"198.51.100.{n}" for n in range(1, 20)]
        bare = triage_pack._pcap(_capture(*addresses), max_chars=room)
        line = triage_pack._pcap(_asking(*addresses), max_chars=room)
        assert len(line) <= room
        assert [a for a in addresses if f"{a}:80/tcp — " in line] == [
            a for a in addresses if f"{a}:80/tcp — " in bare
        ]

    def test_the_conversations_whose_names_had_no_room_are_counted(self) -> None:
        bare = triage_pack._pcap(_capture(*ADDRESSES))
        line = triage_pack._pcap(_asking(*ADDRESSES), max_chars=len(bare) + 260)
        said = line.count("sent to it: ")
        assert 0 < said < len(ADDRESSES)
        assert f"sent in {len(ADDRESSES) - said} of these are in the entry" in line
        least = triage_pack._pcap(_asking(*ADDRESSES), max_chars=len(bare) + 80)
        assert f"sent in {len(ADDRESSES)} of these are in the entry" in least

    def test_a_ledger_id_in_a_name_cites_nothing(self) -> None:
        capture = _asking(NO_ROW)
        capture["conversations"][0]["asked"][0]["host"] = "[ev_0017] x"
        assert _capture_line(capture=capture).count("ev_0017") == 1

    def test_a_name_makes_no_row_of_the_network_block(self) -> None:
        def _block(capture: dict[str, Any]) -> Any:
            return network_from_ledger([_entry("pcap_summary", capture, 17)])

        assert _block(_asking(*ADDRESSES)) == _block(_capture(*ADDRESSES))


class TestAnAddressNoFlowRowHolds:
    def test_the_words_end_with_what_follows(self) -> None:
        assert ledger_projection.NO_FLOW_ROW == (
            "no flow row of the sandbox's network view holds it, so the record does not say "
            "which process made this traffic"
        )
        assert ledger_projection.NO_FLOW_ROW in _capture_line(_view())

    def test_a_request_record_naming_the_address_and_a_process_leaves_that_unsaid(self) -> None:
        request = {
            "host": NO_ROW,
            "uri": "/",
            "platform_process": "83",
            "sample_process_tree": True,
        }
        line = _capture_line(_view({"tcp": [], "http": [request]}), capture=_capture(NO_ROW))
        assert "; no flow row of the sandbox's network view holds it" in line
        assert "the record does not say" not in line


TREE = {"platform_process": "84", "sample_process_tree": True}
OUTSIDE = {"platform_process": "5", "sample_process_tree": False}
UNLISTED = {"platform_process": "46", "process_not_listed": True}
UNSETTLED = {"platform_process": "9"}


def _network_line(network: dict[str, Any], args: dict[str, Any] | None = None) -> str:
    entry = _entry("sandbox_network", network, 13, args)
    return next(
        line for line in triage_pack.pack_block([entry], 0).splitlines() if "ev_0013" in line
    )


def _rows(*processes: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"dst": NO_ROW, "dport": 80, **process} for process in processes]


class TestWhoseRowsTheNetworkLineCounts:
    def test_the_rows_are_counted_by_the_lineage_they_state(self) -> None:
        network = {"tcp": _rows(TREE, OUTSIDE, UNLISTED, {}), "hosts": [{"ip": NO_ROW}]}
        assert _network_line(network).endswith(
            "; of 5 rows, 3 name a process: 1 name one of the sample's process tree, "
            "1 one outside it, 1 one the report does not list"
        )

    def test_none_of_the_sample_s_tree_is_said_as_zero(self) -> None:
        assert "2 name a process: 0 name one of the sample's process tree" in _network_line(
            {"tcp": _rows(OUTSIDE, UNLISTED)}
        )

    @pytest.mark.parametrize(
        ("network", "args"),
        [
            ({"tcp": _rows(TREE, UNSETTLED)}, None),
            ({"tcp": _rows(TREE), "tcp_total": 9, "tcp_next_offset": 1}, {"limit": 1}),
            ({"tcp": _rows(TREE)}, {"offset": 3}),
            ({"tcp": _rows(TREE), "read_in_part": ["network.tcp"]}, None),
            ({"tcp": _rows({}, {})}, None),
        ],
        ids=["lineage-not-stated", "page", "offset", "read-in-part", "none-named"],
    )
    def test_where_it_cannot_be_told_nothing_is_said(
        self, network: dict[str, Any], args: dict[str, Any] | None
    ) -> None:
        line = _network_line(network, args)
        assert "name a process" not in line
