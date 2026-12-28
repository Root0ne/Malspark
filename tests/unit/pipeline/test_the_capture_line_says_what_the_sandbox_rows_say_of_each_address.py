"""The capture line says, per conversation, what the sandbox's flow rows say of the remote address.

From the record only, and where the pack line is written: the pack reads its
own network view entry with the run's reader, as the report's network block
is read (``ledger_projection.address_flow_facts``), and hands the capture's
renderer what the flow rows say of each conversation's address, in the
publish rule's words (``stix_renderer.address_flow_reason``): a flow of the
sample's process tree, the process the rows name, or that no flow row of the
view holds the address. The capture entry holds what its tool returned and
nothing else. A view that is not whole says nothing of any address, a value
that does not parse as an address gets no words, and the words never cost a
conversation the line would print without them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline import triage_pack
from malspark.reporting import ledger_projection
from malspark.schemas.evidence import build_entry
from malspark.tools import pcap

TREE = "198.51.100.1"
UNLISTED = "198.51.100.2"
NO_ROW = "198.51.100.3"
SILENT = "198.51.100.4"
ADDRESSES = (TREE, UNLISTED, NO_ROW, SILENT)
# A flow row naming a process the task does not list, as the reader writes one.
UNLISTED_ROW = {"platform_process": "46", "process_not_listed": True}
# What the publish rule says of each, by what it read in the flow rows to it.
UNLISTED_WORDS = (
    "the publish rule found a flow to it made by a process the report does not list (procid 46)"
)
SILENT_WORDS = "the publish rule read no process id from the flow to it"


def _capture(*addresses: str) -> dict[str, Any]:
    return {
        "summary": "#### Packet Capture Analysis (deterministic, whole capture):\n...",
        "empty": False,
        "packets_read": 400,
        "packets_in_capture": 400,
        "packet_limit": None,
        "bytes": 40_000,
        "duration_s": 60.0,
        "protocols": {"tcp": 400},
        "conversations": [
            {"dst": address, "dport": 80, "proto": "tcp", "packets": 100 - i, "bytes": 9000 - i}
            for i, address in enumerate(addresses)
        ],
        "sni": {},
        "beacons": [],
    }


def _flows(**more: Any) -> dict[str, Any]:
    return {
        "tcp": [
            {"dst": TREE, "dport": 80, "platform_process": "83", "sample_process_tree": True},
            {"dst": UNLISTED, "dport": 80, **UNLISTED_ROW},
            {"dst": SILENT, "dport": 80},
        ],
        **more,
    }


def _entry(tool: str, payload: Any, number: int, args: dict[str, Any] | None = None) -> Any:
    return build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="pipeline",
        tool=tool,
        args=args or {},
        server="pipeline",
        output=json.dumps(payload),
        stage="triage_pack",
        source=triage_pack.PACK_SOURCE,
    )


def _rows(line: str) -> dict[str, str]:
    """Each conversation's part of the capture line, by its remote address."""
    listed = re.split(r"external conversations by volume(?: \([^)]*\))?: ", line, maxsplit=1)[1]
    parts = listed.split("; contacts at a regular interval", 1)[0].split(" | ")
    return {part.split(":", 1)[0]: part for part in parts}


def _capture_line(
    *views: Any, capture: dict[str, Any] | None = None, room: int = 0, reader: bool = True
) -> str:
    """The capture's line of the pack written with the run's reader, beside ``views``."""
    entries = [*views, _entry("pcap_summary", capture or _capture(*ADDRESSES), 17)]
    over = {"normalised_by": ("box", "box")} if reader else {}
    block = triage_pack.pack_block(entries, room, **over)
    return next(line for line in block.splitlines() if line.startswith("[ev_0017]"))


def _view(network: dict[str, Any] | None = None, args: dict[str, Any] | None = None) -> Any:
    return _entry("sandbox_network", _flows() if network is None else network, 13, args)


class TestEachConversation:
    def test_a_flow_of_the_sample_s_tree_is_said(self) -> None:
        said = _rows(_capture_line(_view()))[TREE]
        assert said.endswith(f"; {ledger_projection.SAMPLE_TREE_FLOW}")

    def test_a_process_the_report_does_not_list_is_named_as_the_rows_name_it(self) -> None:
        assert _rows(_capture_line(_view()))[UNLISTED].endswith(f"; {UNLISTED_WORDS}")

    def test_a_flow_row_naming_no_process_says_what_the_rule_read(self) -> None:
        assert _rows(_capture_line(_view()))[SILENT].endswith(f"; {SILENT_WORDS}")


class TestTheWordsSayWhatWasRead:
    def test_an_address_no_flow_row_holds_says_no_flow_row_holds_it(self) -> None:
        said = _rows(_capture_line(_view()))[NO_ROW]
        assert said.endswith(
            "; no flow row of the sandbox's network view holds it, so the record does not say "
            "which process made this traffic"
        )

    def test_an_address_only_a_dns_answer_holds_is_held_by_no_flow_row(self) -> None:
        dns = [{"request": "c2.example.test", "type": "A", "answers": [{"data": NO_ROW}]}]
        said = _rows(_capture_line(_view(_flows(dns=dns))))[NO_ROW]
        assert said.endswith(f"; {ledger_projection.NO_FLOW_ROW}")

    def test_an_address_only_the_host_list_holds_is_held_by_no_flow_row(self) -> None:
        said = _rows(_capture_line(_view(_flows(hosts=[{"ip": NO_ROW}]))))[NO_ROW]
        assert said.endswith(f"; {ledger_projection.NO_FLOW_ROW}")

    def test_the_two_rows_one_unlisted_one_naming_none_are_worded_as_the_publish_rule(
        self,
    ) -> None:
        network = {"tcp": [{"dst": UNLISTED, **UNLISTED_ROW}, {"dst": UNLISTED}]}
        assert _rows(_capture_line(_view(network)))[UNLISTED].endswith(
            "; the publish rule found a flow to it made by a process the report does not list "
            "(platform_process 46) and read no process id from its other flow"
        )

    @pytest.mark.parametrize("value", ["c2.example.test", "12345", f"{NO_ROW}:53", "not an ip"])
    def test_a_value_that_does_not_parse_as_an_address_gets_no_words(self, value: str) -> None:
        line = _capture_line(_view(), capture=_capture(value))
        listed = line.split("external conversations by volume: ", 1)[1]
        assert ledger_projection.NO_FLOW_ROW not in listed
        assert listed.split("; contacts at a regular interval", 1)[0].endswith("not recorded")


class TestWhatAMissingFlowRowDoesNotMean:
    """Said once on a line that says of any address that no flow row holds it."""

    NONE_HELD = tuple(f"198.51.100.{n}" for n in range(1, 11))
    FOLLOWS = "so the record does not say which process made this traffic"
    NOTE = "a missing flow row does not mean there was no contact"

    def _line(self, room: int | None = None) -> str:
        facts = ledger_projection.address_flow_facts(
            [_view({"tcp": []})], normalised_by=("box", "box")
        )
        return triage_pack._pcap(_capture(*self.NONE_HELD), max_chars=room, facts=facts)

    def test_it_is_said_once_however_many_the_line_says_it_of(self) -> None:
        line = self._line()
        assert line.count(self.FOLLOWS) == len(self.NONE_HELD)
        assert line.count("does not mean there was no contact") == 1
        assert f"all 10 external conversations by volume ({self.NOTE}): " in line

    def test_each_address_s_words_come_before_it(self) -> None:
        line = self._line(2_500)
        assert line.count("no flow row of the sandbox's network view holds it") == 10
        assert line.count(self.FOLLOWS) == 7
        assert "there was no contact" not in line

    def test_it_changes_nothing_else_of_the_line(self, monkeypatch: pytest.MonkeyPatch) -> None:
        rooms = range(900, len(self._line()) + 20, 11)
        lines = [self._line(room) for room in rooms]
        monkeypatch.setattr(ledger_projection, "NO_FLOW_NOTE", "x" * 10_000)
        for room, line in zip(rooms, lines, strict=True):
            assert len(line) <= room
            assert line.replace(f" ({self.NOTE})", "") == self._line(room), room
        assert self.NOTE in lines[-1]

    def test_an_address_another_row_names_beside_a_process_is_one_of_them(self) -> None:
        named = {"icmp": [{"dst": NO_ROW, "platform_process": "83", "sample_process_tree": True}]}
        line = _capture_line(_view({"tcp": [], **named}), capture=_capture(NO_ROW))
        assert self.FOLLOWS not in line
        assert line.count(self.NOTE) == 1

    def test_a_line_that_says_it_of_none_leaves_it_out(self) -> None:
        line = _capture_line(_view(), capture=_capture(TREE, UNLISTED, SILENT))
        assert "there was no contact" not in line


def _page(rows: int) -> dict[str, Any]:
    """The view cut to its first ``rows`` flows, as the tool's own page says it."""
    whole = _flows()["tcp"]
    return {"tcp": whole[:rows], "tcp_total": len(whole), "tcp_next_offset": rows}


class TestAViewNotReadWholeSaysNothing:
    @pytest.mark.parametrize(
        ("network", "args"),
        [(_page(2), {"offset": 0, "limit": 2}), (None, {"offset": 2})],
        ids=["page", "offset"],
    )
    def test_a_page_says_nothing_of_any_address(
        self, network: dict[str, Any] | None, args: dict[str, Any]
    ) -> None:
        assert _capture_line(_view(network, args=args)) == _capture_line(reader=False)

    def test_an_answer_within_its_row_limit_is_the_whole_view(self) -> None:
        assert _capture_line(_view(args={"limit": 50})) == _capture_line(_view())

    def test_a_shortened_answer_says_nothing_of_any_address(self) -> None:
        shortened = _view(_flows(shortened=True, tcp_total=9))
        assert _capture_line(shortened) == _capture_line(reader=False)

    @pytest.mark.parametrize(
        ("network", "args"),
        [
            (None, {"offset": "2"}),
            (None, {"offset": -1}),
            ({"tcp": _flows()["tcp"]}, {"limit": "3"}),
            (_flows(shortened=True), None),
            (_flows(flows_total=9), None),
        ],
        ids=[
            "offset-as-text",
            "offset-below-zero",
            "limit-as-text-filled",
            "own-shortened-mark-alone",
            "total-naming-no-list",
        ],
    )
    def test_an_answer_cut_in_any_spelling_says_nothing_of_any_address(
        self, network: dict[str, Any] | None, args: dict[str, Any] | None
    ) -> None:
        assert _capture_line(_view(network, args=args)) == _capture_line(reader=False)

    def test_a_truncated_entry_says_nothing_of_any_address(self) -> None:
        truncated = _view().model_copy(update={"truncated": True})
        assert _capture_line(truncated) == _capture_line(reader=False)

    def test_a_whole_view_beside_a_part_of_one_says_nothing(self) -> None:
        part = _entry("sandbox_network", _page(1), 14, {"offset": 0, "limit": 1})
        assert _capture_line(_view(), part) == _capture_line(reader=False)

    def test_without_a_network_view_the_line_is_as_it_was(self) -> None:
        assert _capture_line() == _capture_line(reader=False)


class TestTheWordsNeverCostAConversation:
    def _facts(self) -> Any:
        return ledger_projection.address_flow_facts([_view()], normalised_by=("box", "box"))

    def test_a_room_of_the_line_without_words_prints_every_conversation(self) -> None:
        bare = triage_pack._pcap(_capture(*ADDRESSES))
        line = triage_pack._pcap(_capture(*ADDRESSES), max_chars=len(bare), facts=self._facts())
        assert line == bare
        assert f"all {len(ADDRESSES)} external conversations by volume" in line

    def test_the_words_are_added_in_order_while_room_remains(self) -> None:
        facts = self._facts()
        bare = triage_pack._pcap(_capture(*ADDRESSES))
        whole = triage_pack._pcap(_capture(*ADDRESSES), facts=facts)
        first = f"; {facts(TREE)}"
        line = triage_pack._pcap(
            _capture(*ADDRESSES), max_chars=len(bare) + len(first), facts=facts
        )
        rows = _rows(line)
        assert set(rows) == set(ADDRESSES)
        assert rows[TREE] == _rows(whole)[TREE]
        assert all(rows[one] == _rows(bare)[one] for one in ADDRESSES if one != TREE)

    def test_the_conversations_are_chosen_as_without_the_words(self) -> None:
        many = _capture(*(f"198.51.100.{n}" for n in range(1, 60)))
        bare = triage_pack._pcap(many, max_chars=900)
        line = triage_pack._pcap(many, max_chars=900, facts=lambda _address: "x" * 40)
        assert "of 59 external conversations by volume (the rest are in the entry)" in bare
        assert list(_rows(line)) == list(_rows(bare))
        assert len(line) <= 900


class TestTheEntryIsTheToolsAnswer:
    def _capture_entry(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flows: bool) -> Any:
        from tests.unit.pipeline.test_triage_pack import SANDBOX_REPORT, _pack, _write
        from tests.unit.tools.test_binary import _pe

        capture = tmp_path / "run.pcap"
        capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
        monkeypatch.setattr(pcap, "pcap_summary", lambda path, **_: _capture(*ADDRESSES))
        network: dict[str, Any] = {"pcap_local_path": str(capture)}
        if flows:
            network["tcp"] = _flows()["tcp"]
        report = {**SANDBOX_REPORT, "network": network}
        result = _pack(
            _write(tmp_path, "s.exe", _pe()),
            "pe",
            sandbox_report=report,
            sandbox_normalised_by=("box", "box"),
        )
        return next(entry for entry in result.entries if entry.tool == "pcap_summary"), result

    def test_the_capture_entry_is_byte_identical_with_or_without_a_network_view(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with_flows, _ = self._capture_entry(tmp_path, monkeypatch, flows=True)
        without, _ = self._capture_entry(tmp_path, monkeypatch, flows=False)
        assert with_flows.output == without.output
        assert with_flows.structured == without.structured == _capture(*ADDRESSES)

    def test_the_words_are_written_on_the_pack_line_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        entry, result = self._capture_entry(tmp_path, monkeypatch, flows=True)
        assert ledger_projection.SAMPLE_TREE_FLOW not in entry.output
        block = triage_pack.pack_block(
            triage_pack.pack_entries(result.entries), 0, normalised_by=("box", "box")
        )
        line = next(one for one in block.splitlines() if one.startswith(f"[{entry.id}]"))
        assert _rows(line)[TREE].endswith(f"; {ledger_projection.SAMPLE_TREE_FLOW}")


class TestThePackRowHeads:
    def test_a_row_s_head_carries_the_words_with_the_run_s_reader(self) -> None:
        capture = _entry("pcap_summary", _capture(*ADDRESSES), 17)
        rows = [_view().model_dump(mode="json"), capture.model_dump(mode="json")]
        heads = triage_pack.pack_row_heads(rows, normalised_by=("box", "box"))
        assert ledger_projection.SAMPLE_TREE_FLOW in heads["ev_0017"]
        assert ledger_projection.SAMPLE_TREE_FLOW not in triage_pack.pack_row_heads(rows)["ev_0017"]
