"""The capture line names what each conversation carried, the network line whose rows it holds.

The names and requests follow a conversation's words in the room the line has
left: they never cost a conversation its place, what a name proves is said
once, and how many conversations' names had no room is said. The network line
counts the rows that name a process by the lineage the rows state, where the
whole view was read and every such row states one; else it says nothing.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from malspark.analysis.pcap_summary import ASKED_NONE, ASKED_NOTE
from malspark.pipeline import triage_pack
from malspark.reporting import ledger_projection
from malspark.reporting.ledger_projection import network_from_ledger
from tests.unit.pipeline.test_the_capture_line_says_what_the_sandbox_rows_say_of_each_address import (  # noqa: E501
    ADDRESSES,
    NO_ROW,
    UNLISTED_WORDS,
    _capture,
    _capture_line,
    _entry,
    _view,
)

TREE_PEER, UNLISTED = ADDRESSES[0], ADDRESSES[1]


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
        named = {"sni": {f"n{n}.example.test": 1 for n in range(4)}}
        bare = triage_pack._pcap(_capture(*addresses) | named, max_chars=room)
        line = triage_pack._pcap(_asking(*addresses) | named, max_chars=room)
        assert len(line) <= room
        assert [a for a in addresses if f"{a}:80/tcp — " in line] == [
            a for a in addresses if f"{a}:80/tcp — " in bare
        ]
        # The TLS names keep the room they had.
        assert line.split("; TLS names")[1:] == bare.split("; TLS names")[1:]

    def test_the_conversations_whose_names_had_no_room_are_counted(self) -> None:
        bare = triage_pack._pcap(_capture(*ADDRESSES))
        line = triage_pack._pcap(_asking(*ADDRESSES), max_chars=len(bare) + 260)
        said = line.count("sent to it: ")
        assert 0 < said < len(ADDRESSES)
        assert f"sent in {len(ADDRESSES) - said} of these are in the entry" in line
        least = triage_pack._pcap(_asking(*ADDRESSES), max_chars=len(bare) + 80)
        assert f"sent in {len(ADDRESSES)} of these are in the entry" in least

    @pytest.mark.parametrize("naming", [0, 1, 3])
    def test_only_a_conversation_that_lists_some_is_counted(self, naming: int) -> None:
        addresses = [f"198.51.100.{n}" for n in range(1, 7)]
        capture = _asking(*addresses)
        for row in capture["conversations"][: len(addresses) - naming]:
            row["asked"] = []
        bare = len(triage_pack._pcap(_capture(*addresses)))
        whole = len(triage_pack._pcap(capture))
        for room in range(bare - 100, whole + 1, 7):
            line = triage_pack._pcap(capture, max_chars=room)
            shown = line.count('sent to it: GET "/')
            naming_here = sum(
                f"{a}:80/tcp — " in line for a in addresses[len(addresses) - naming :]
            )
            counted = re.findall(r"requests sent in (\d+) of these are in the entry", line)
            assert counted in ([], [str(naming_here - shown)]), room
            assert "0" not in counted
            assert (ASKED_NOTE in line) is (shown > 0), room

    def test_what_a_name_proves_is_not_said_beside_rows_that_show_none(self) -> None:
        capture = _asking(*ADDRESSES)
        first, *rest = capture["conversations"]
        del first["asked"]
        for row in rest:
            row["asked"] = []
        assert ASKED_NOTE not in triage_pack._pcap(capture)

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
            "which process made this traffic; a missing row does not mean there was no contact"
        )
        assert ledger_projection.NO_FLOW_ROW in _capture_line(_view())

    @pytest.mark.parametrize(
        ("kind", "row"),
        [
            ("http", {"host": NO_ROW, "uri": "/"}),
            ("http", {"host": "a.example.test", "uri": "/", "dst": NO_ROW}),
            ("tls", {"sni": "a.example.test", "dst": NO_ROW}),
            ("icmp", {"dst": NO_ROW}),
            ("icmp", {"src": NO_ROW, "dst": "10.0.0.2"}),
            ("hosts", {"ip": NO_ROW}),
            ("hosts", {"address": NO_ROW}),
        ],
    )
    def test_a_row_naming_the_address_and_a_process_leaves_that_unsaid(
        self, kind: str, row: dict[str, Any]
    ) -> None:
        def _line(**process: Any) -> str:
            view = _view({"tcp": [], kind: [{**row, **process}]})
            return _capture_line(view, capture=_capture(NO_ROW))

        named = _line(platform_process="83", sample_process_tree=True)
        assert "; no flow row of the sandbox's network view holds it" in named
        assert "the record does not say" not in named
        # A row that names no process leaves the address as unattributed as no row does.
        assert ledger_projection.NO_FLOW_ROW in _line()


def _bounded(block: str) -> int:
    """The size of a pack's block that its room bounds: all but the heading."""
    return len(block) - len(triage_pack.PACK_HEADING) - 1


class TestTheRoomOfTheWords:
    """The words on a line's processes and names come first; what is added takes what they leave."""

    NO_ROWS = tuple(f"203.0.113.{n}" for n in range(1, 9))

    def _pack(self, room: int, *, plain: bool = False, sni: int = 3) -> str:
        """A pack whose last conversation alone has a flow; ``plain`` with nothing to add."""
        capture = (_capture if plain else _asking)(*self.NO_ROWS, TREE_PEER, UNLISTED)
        capture["sni"] = {f"n{n}.example.test": 1 for n in range(sni)}
        entries = [_view(), _entry("pcap_summary", capture, 17), _entry("hashes", {"md5": "x"}, 18)]
        return triage_pack.pack_block(entries, room, normalised_by=("box", "box"))

    def test_no_word_a_line_shows_is_pushed_out_by_what_is_added(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        rooms = range(150, len(self._pack(0)) + 50, 23)
        added = [self._pack(room) for room in rooms]
        # The same pack with none of the words that are added to a line.
        monkeypatch.setattr(triage_pack, "_FURTHER_RENDERERS", ())
        holds = ledger_projection.NO_FLOW_ROW_HOLDS
        monkeypatch.setattr(ledger_projection, "NO_FLOW_ROW", holds)
        assert len(added) > 50
        for room, block in zip(rooms, added, strict=True):
            first = self._pack(room, plain=True)
            assert _bounded(block) <= room
            for words in (
                ledger_projection.NO_FLOW_ROW_HOLDS,
                ledger_projection.SAMPLE_TREE_FLOW,
                UNLISTED_WORDS,
                "TLS names",
                "n0.example.test",
                "[ev_00",
            ):
                assert block.count(words) >= first.count(words), (room, words)

    def test_the_network_line_takes_its_room_after_the_capture_line(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _capture_lines(blocks: list[str]) -> list[str]:
            return [
                next((line for line in block.splitlines() if "[ev_0017]" in line), "")
                for block in blocks
            ]

        rooms = range(150, len(self._pack(0)) + 1, 23)
        both = [self._pack(room) for room in rooms]
        assert " name a process: " in both[-1]
        monkeypatch.setattr(triage_pack, "_FURTHER_RENDERERS", ("capture_summary",))
        assert _capture_lines(both) == _capture_lines([self._pack(room) for room in rooms])

    def test_no_entry_is_lost_to_the_network_line_s_words(self) -> None:
        network = _entry("sandbox_network", {"tcp": _rows(TREE, OUTSIDE)}, 13)
        silent = _entry("sandbox_network", {"tcp": _rows({}, {})}, 13)
        rest = [_entry("hashes", {"sha256": f"{n:064d}"}, 20 + n) for n in range(4)]
        whole = len(triage_pack.pack_block([network, *rest], 0))
        said = 0
        for room in range(150, whole + 1, 9):
            block = triage_pack.pack_block([network, *rest], room)
            plain = triage_pack.pack_block([silent, *rest], room)
            assert _bounded(block) <= room
            assert re.findall(r"^\[ev_\d+\]", block, re.M) == re.findall(
                r"^\[ev_\d+\]", plain, re.M
            ), room
            said += " name a process: " in block
        assert said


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

    def test_of_an_entry_whose_answer_was_cut_nothing_is_said(self) -> None:
        entry = _entry("sandbox_network", {"tcp": _rows(TREE, OUTSIDE)}, 13)
        assert " name a process: " in triage_pack.pack_block([entry], 0)
        cut = entry.model_copy(update={"truncated": True})
        assert " name a process: " not in triage_pack.pack_block([cut], 0)
