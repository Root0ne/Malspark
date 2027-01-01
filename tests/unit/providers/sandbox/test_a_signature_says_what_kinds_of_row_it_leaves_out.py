"""What a signature's answer leaves out is said by its kinds of row, and who acted by its images."""

from __future__ import annotations

from typing import Any

from malspark.pipeline.triage_pack import pack_block, pack_entries
from malspark.providers.sandbox_tools import (
    SignatureIndicators,
    sandbox_items,
    sandbox_signatures,
)
from malspark.schemas.process_identity import ProcessKey
from tests.large_detonation import CAPE, OWN, SAMPLE, SHELL, document, entry, filler, mark
from tests.linear_cost import assert_scales


class TestTheSignatureRowsLeftOut:
    SIGNATURES = {
        "opens": [*filler(), mark(OWN, "HKLM\\Once", "Key created")],
        "alone": [mark(SHELL, "HKLM\\S")] * 3,
    }

    def test_every_row_is_in_a_kind_with_who_acted_what_and_on_which_value(self) -> None:
        answer = sandbox_signatures(document(self.SIGNATURES), normalised_by=CAPE)
        (rest,) = [r for r in answer["indicators_left_out"] if r["signature"] == "opens"]
        (kind,) = rest["kinds"]
        assert kind.startswith("child.exe (in the sample's process tree) ×401: ")
        assert "400 different values, the first ioc=HKEY_CURRENT_USER" in kind
        assert "Key created ×1, ioc=HKLM\\Once" in kind

    def test_the_images_that_acted_stand_in_place_of_a_yes_or_no(self) -> None:
        answer = sandbox_signatures(document(self.SIGNATURES), normalised_by=CAPE)
        assert answer["acted_by"] == {"opens": "child.exe ×401", "alone": "shell.exe ×3"}
        line = pack_block(pack_entries([entry(1, "sandbox_signatures", answer)]), 0)
        assert "opens (by child.exe ×401)" in line
        assert "alone (by shell.exe ×3, outside the sample's process tree)" in line
        assert "opens, 401 rows: child.exe (in the sample's process tree) ×401: " in line

    def test_a_pair_says_whether_the_process_acted_on_was_started_by_the_actor(self) -> None:
        pair = [{"process": {"id": "5"}, "target": {"id": str(n)}} for n in (6, 7)]

        class Two(SignatureIndicators):
            def __init__(self) -> None:
                self._rows = {
                    ProcessKey("", "6"): [{"pid": 6, "ppid": 5}],
                    ProcessKey("", "7"): [{"pid": 7, "ppid": 1}],
                }

            def resolved(self, name: str) -> Any:
                return pair, [1, 1]

        (kind,) = Two().kinds("writes")
        assert "(in 1 of these rows the process acted on is a child the acting one had" in kind

    def test_the_kinds_cost_what_the_rows_cost(self) -> None:
        assert_scales(
            lambda n: document({"opens": filler(n), "also": filler(n)}),
            400,
            lambda doc: sandbox_signatures(doc, normalised_by=CAPE),
            factor=8,
        )


class TestAnItemAnswerLeftEmpty:
    def test_it_says_what_was_searched_and_that_no_other_section_was(self) -> None:
        report = document({"a": [mark(OWN, "x")]})
        empty = sandbox_items(report, "processes", contains="nowhere", normalised_by=CAPE)
        assert empty["matched"] == 0
        assert empty["searched"] == (
            "the filters keep none of the 3 items of processes; no other section was searched"
        )
        held = sandbox_items(report, "processes", contains=SAMPLE, normalised_by=CAPE)
        assert held["matched"] and "searched" not in held
