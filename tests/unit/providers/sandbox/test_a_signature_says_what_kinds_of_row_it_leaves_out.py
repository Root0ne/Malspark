"""What a signature's answer leaves out is said by its kinds of row, and who acted by its images."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from malspark.pipeline.triage_pack import pack_block, pack_entries
from malspark.providers.sandbox_tools import (
    SignatureIndicators,
    _act_said,
    sandbox_items,
    sandbox_signatures,
)
from malspark.reporting.models import DynamicBehavior
from malspark.reporting.renderers.stix_renderer import _Placer, _recorded_text
from malspark.schemas.process_identity import ProcessKey
from tests.large_detonation import (
    CAPE,
    OWN,
    SAMPLE,
    SHELL,
    document,
    entry,
    filler,
    mark,
)
from tests.linear_cost import assert_scales

OUTSIDE = "shell.exe ×3 outside the sample's process tree"


class _Resolved(SignatureIndicators):
    """One signature's indicators as the entry states them, over the rows of a process list."""

    def __init__(self, stated: list[Any], rows: Any = None) -> None:
        self._stated_rows, self._rows = stated, rows or {}

    def resolved(self, name: str) -> Any:
        return self._stated_rows, [1] * len(self._stated_rows)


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
        assert answer["acted_by"] == {"opens": "child.exe ×401", "alone": OUTSIDE}
        line = pack_block(pack_entries([entry(1, "sandbox_signatures", answer)]), 0)
        assert "opens (by child.exe ×401)" in line
        assert f"alone (by {OUTSIDE})" in line
        assert "opens, 401 rows: child.exe (in the sample's process tree) ×401: " in line

    def test_an_actor_outside_the_tree_is_said_to_be_though_it_acts_on_a_process_in_it(
        self,
    ) -> None:
        pair = [{"process": {"id": "40", "image": "shell.exe", "sample_process_tree": False}}]
        pair[0]["target"] = {"id": "10", "image": SAMPLE, "sample_process_tree": True}
        assert _Resolved(pair).acted_by("writes") == (
            "shell.exe ×1 outside the sample's process tree"
        )

    def test_an_image_is_one_however_its_letters_are_cased(self) -> None:
        rows = [{"process": {"id": str(n), "image": i}} for n, i in enumerate(("A.exe", "a.EXE"))]
        assert _Resolved(rows).acted_by("writes").startswith("A.exe ×2")
        assert len(_Resolved(rows).kinds("writes")) == 1

    TWICE = {"process": {"id": "5", "not_settled": "the task lists 2"}, "target": {"id": "6"}}

    def test_an_id_listed_twice_is_said_to_be_that(self) -> None:
        said = _Resolved([self.TWICE]).acted_by("writes")
        assert said.startswith("a process id the report lists more than once ×1")

    def test_an_actor_not_settled_has_no_child(self) -> None:
        rows = {ProcessKey("", "6"): [{"pid": 6, "ppid": 5}]}
        (kind,) = _Resolved([self.TWICE], rows).kinds("writes")
        assert "child" not in kind

    def test_who_acted_outside_the_tree_is_no_second_source(self) -> None:
        report = document({"alone": [mark(SHELL, "HKLM\\S")] * 3})
        answer = sandbox_signatures(report, normalised_by=CAPE)
        assert "shell.exe" in answer["acted_by"]["alone"]
        made: Any = SimpleNamespace(dynamic=DynamicBehavior(process_tree=[]), identity=None)
        read = entry(15, "sandbox_signatures", answer)
        counted, _left = _recorded_text(read, None, _Placer(made), "sandbox_signatures")
        assert "shell.exe" not in counted
        # A tool's own word of that name, beside no indicators of ours, is a record as it was.
        own = entry(15, "sandbox_signatures", {"acted_by": "made-up.exe"})
        counted, _left = _recorded_text(own, None, _Placer(made), "sandbox_signatures")
        assert "made-up.exe" in counted

    def test_a_count_equal_to_a_process_id_stays_in_the_words(self) -> None:
        held = {"process": {"id": "4"}, "target": {"id": "7"}}
        said = {**held, "description": "PID 4 wrote 4 bytes to memory of 7"}
        assert _act_said(said) == "PID … wrote 4 bytes to memory of …"
        bare = {**held, "description": "4 wrote to memory of 7"}
        assert _act_said(bare) == "… wrote to memory of …"

    def test_a_pair_says_whether_the_process_acted_on_was_started_by_the_actor(self) -> None:
        pair = [{"process": {"id": "5"}, "target": {"id": str(n)}} for n in (6, 7)]

        rows = {
            ProcessKey("", "6"): [{"pid": 6, "ppid": 5}],
            ProcessKey("", "7"): [{"pid": 7, "ppid": 1}],
        }
        (kind,) = _Resolved(pair, rows).kinds("writes")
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
