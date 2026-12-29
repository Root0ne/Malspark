"""What a sandbox extracted by itself is read once, whatever shape the sandbox gave it.

The normalised report holds it under ``extracted``: a list of items, a block of
named lists, configurations nested to any depth. No sandbox's name and no
vendor's key is a rule of the reading.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tests.linear_cost import assert_scales_grown
from tests.unit._extracted_runs import CHAT, LEAK, NOTE, NOTE_ITEM, WALLET_SHOP

from malspark.analysis.extracted_items import MAX_ITEMS, read_extracted
from malspark.analysis.sandbox_sections import Sections


def _read(extracted: Any, **over: Any) -> dict[str, Any]:
    read = read_extracted({"extracted": extracted}, **over)
    assert read is not None
    json.dumps(read)
    return read


def _addresses(item: dict[str, Any], alone: bool = True) -> list[str]:
    return [row["value"] for row in item["addresses"] if row["alone"] is alone]


class TestOneItem:
    def test_the_note_s_text_its_addresses_and_its_place_are_read(self) -> None:
        (item,) = _read([NOTE_ITEM])["items"]
        assert item["ids"] == ["ext:1"]
        assert item["family"] == ["synthlock"]
        assert item["found"] == [{"field": "path", "value": NOTE_ITEM["path"]}]
        assert _addresses(item) == [CHAT, LEAK]
        # One the text only mentions is told apart from one the sandbox states.
        assert _addresses(item, alone=False) == [WALLET_SHOP]
        (text,) = item["texts"]
        assert text == {"field": "ransom_note.note", "text": NOTE, "characters": len(NOTE)}

    def test_a_host_with_a_port_and_a_mailbox_are_addresses(self) -> None:
        (item,) = _read(
            [{"config": {"c2": "relay.example7731.com:8443", "contact": "team@example7731.com"}}]
        )["items"]
        rows = {row["value"]: row for row in item["addresses"]}
        assert rows["relay.example7731.com"]["port"] == 8443
        assert rows["team@example7731.com"]["kind"] == "email"
        assert all(row["alone"] for row in rows.values())

    def test_a_short_value_stands_under_the_path_of_its_keys(self) -> None:
        (item,) = _read([{"config": {"campaign": {"id": 41}, "debug": False}}])["items"]
        assert item["values"] == [
            {"field": "config.campaign.id", "value": "41"},
            {"field": "config.debug", "value": "false"},
        ]


class TestTheShapes:
    def test_a_block_of_named_lists_is_read_as_its_lists_items(self) -> None:
        block = {
            "configs": [{"host": "relay.example7731.com"}],
            "keys": [{"value": "k-1"}, {"value": "k-2"}],
        }
        read = _read(block)
        assert [item.get("list") for item in read["items"]] == ["configs", "keys", "keys"]
        assert _addresses(read["items"][0]) == ["relay.example7731.com"]

    def test_the_ids_are_the_ones_the_item_reader_serves(self) -> None:
        report = {"extracted": [NOTE_ITEM, {"config": {"mutex": "Synth7"}}]}
        served = list(Sections(report).items("extracted"))
        read = read_extracted(report)
        assert read is not None
        assert [item["ids"][0] for item in read["items"]] == [row["id"] for row in served]

    def test_the_same_item_of_two_tasks_is_one_with_both_ids(self) -> None:
        read = _read([{**NOTE_ITEM, "task": "a"}, {**NOTE_ITEM, "task": "b"}])
        (item,) = read["items"]
        assert item["ids"] == ["ext:1", "ext:2"]
        assert read["items_stated"] == 2

    def test_a_later_detonation_s_items_carry_its_name(self) -> None:
        (item,) = _read([NOTE_ITEM], detonation="d2")["items"]
        assert item["ids"] == ["d2/ext:1"]

    @pytest.mark.parametrize("report", [None, {}, {"extracted": None}, {"extracted": []}, []])
    def test_nothing_extracted_gives_nothing(self, report: Any) -> None:
        assert read_extracted(report) is None


class TestHostileInput:
    @pytest.mark.parametrize(
        "extracted",
        [
            "text",
            7,
            [None, 3, "s", [], {}],
            {"a": {"b": None}},
            [{1: {2: float("nan")}, "x": 10**5000}],
            [{"\ud800": "\ud800\x00"}],
        ],
    )
    def test_no_shape_raises(self, extracted: Any) -> None:
        read_extracted({"extracted": extracted})

    def test_deep_nesting_is_counted_and_not_followed(self) -> None:
        deep: Any = "end"
        for _ in range(900):
            deep = {"k": deep}
        (item,) = _read([{"config": deep, "name": "n"}])["items"]
        assert item["left_out"]

    def test_items_past_the_bound_are_counted(self) -> None:
        read = _read([{"config": {"n": f"value {at}"}} for at in range(MAX_ITEMS + 7)])
        assert len(read["items"]) == MAX_ITEMS
        assert read["items_left_out"] == 7


def test_the_cost_grows_with_the_items() -> None:
    def build(size: int) -> dict[str, Any]:
        return {"extracted": [{"config": {"v": f"value {at % 900}"}} for at in range(size)]}

    assert_scales_grown(build, 1_000, read_extracted, factor=8)


def test_the_cost_grows_with_the_text() -> None:
    def build(size: int) -> dict[str, Any]:
        return {"extracted": [{"note": "write to a@b.example7731.com \n" * size}]}

    assert_scales_grown(build, 300, read_extracted, factor=8)


def test_the_cost_grows_with_the_blocks_and_their_keys() -> None:
    def wide(size: int) -> dict[str, Any]:
        block: dict[str, Any] = {f"user{at}": "a@b.example7731.com" for at in range(size)}
        block.update({f"family{at}": f"name {at}" for at in range(size)})
        block["rows"] = [{"usage": "c2", "host": "none", "name": "x"} for _ in range(size)]
        return {"extracted": [{"config": block}]}

    assert_scales_grown(wide, 300, read_extracted, factor=8)
