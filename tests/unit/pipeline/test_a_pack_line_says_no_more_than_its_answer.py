"""A pack line's word is the answer's own: how far a check went, how common a hit is, whose rows.

A signature that is there is not one that was verified, a rule's name can say more than the
rule does, a behaviour can stand on most harmless files, and a count over two guests is no
guest's. Every name here is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.triage_pack import PIPELINE, render_pack
from malspark.reporting.composer import (
    JUDGED_FACTS_HEADING,
    LISTED_FACTS_HEADING,
    _bundle_text,
)
from malspark.reporting.evidence_bundles import JUDGE_FACTS
from malspark.schemas.evidence import build_entry
from malspark.tools.rules import _capa_meta


def _line(tool: str, payload: dict[str, Any]) -> str:
    entry = build_entry(
        entry_id="ev_0001",
        seq=1,
        agent=PIPELINE,
        tool=tool,
        args={},
        server=PIPELINE,
        output=json.dumps(payload),
        stage="triage_pack",
    )
    return render_pack([entry], 0)


@pytest.mark.parametrize(
    ("block", "said"),
    [
        ({"authenticode": {"present": True}}, "authenticode present, not verified"),
        ({"authenticode": {"present": True, "valid": True}}, "authenticode present, valid"),
        ({"authenticode": {"present": True, "valid": False}}, "authenticode present, not valid"),
        ({"apk": {"present": True, "schemes": ["v2"]}}, "apk v2, not verified"),
        ({"macho": {"present": True}}, "mach-o code signature present, not verified"),
    ],
)
def test_a_signature_says_whether_it_was_verified(block: dict[str, Any], said: str) -> None:
    assert _line("signing_info", {"format": "x", **block}).endswith(f"signature: {said}")


def test_no_packer_name_is_no_proof_of_no_packer() -> None:
    held = {"machine": 1, "sections": [], "packer_signatures": []}
    assert "no known packer's pattern matched (no proof that none is used)" in _line(
        "pe_info", held
    )
    held["packer_signatures"] = [{"name": "Squeeze"}]
    assert "patterns of known packers matched: Squeeze" in _line("pe_info", held)
    # An answer that holds no such list says nothing of one.
    del held["packer_signatures"]
    assert "packer" not in _line("pe_info", held)


def test_a_yara_hit_carries_what_its_rule_says_of_itself() -> None:
    matches = [
        {"rule": "listing_apis", "meta": {"description": "Listing APIs are present (common)"}},
        {"rule": "bare", "meta": {}},
    ]
    line = _line("yara_scan", {"matches": matches, "rule_count": 9})
    assert line.endswith(
        '2 hits of 9 rules (listing_apis "Listing APIs are present (common)", bare)'
    )


def test_a_rule_s_long_word_of_itself_is_cut_and_said_so() -> None:
    long = {"rule": "wordy", "meta": {"description": "x" * 300}}
    line = _line("yara_scan", {"matches": [long], "rule_count": 9})
    assert line.endswith(f'(wordy "{"x" * 159}…")')


def test_a_behaviour_carries_the_share_of_benign_files_importing_it() -> None:
    answer = {
        "capabilities": [
            {"api": "OpenGate", "category": "execution"},
            {"api": "ShutGate", "category": "tunnelling"},
        ],
        "behaviour_rates": {"execution": {"seen_on_benign_percent": 93.5}},
    }
    line = _line("api_capability", answer)
    assert (
        "behaviours (the percentage is the share of benign files whose imports hold it; it says "
        "nothing about this file) execution 93.5%, tunnelling" in line
    )
    # The whole the share is of is named where the answer names it, once.
    answer["corpora"] = {"benign": "40 files of one set"}
    answer["capabilities"][0]["techniques"] = [
        {"technique_id": "T1106", "measured": {"seen_on_benign_percent": 12.5}}
    ]
    line = _line("api_capability", answer)
    assert "share of benign files (40 files of one set) whose imports hold it" in line
    assert line.count("40 files of one set") == 1
    del answer["capabilities"][0]["techniques"]
    del answer["behaviour_rates"]
    assert _line("api_capability", answer).endswith("behaviours execution, tunnelling")


def test_a_technique_carries_the_share_of_the_rarest_rule_matched_for_it() -> None:
    def cited(technique: str, percent: float, files: int = 40) -> dict[str, Any]:
        rates = {"seen_on_benign_percent": percent, "seen_on_benign_files": files}
        return {"technique_id": technique, "measured": rates}

    # The last fires on one file of thousands: that is not none.
    common = [cited("T1055", 12.5), cited("T1055", 0.5), cited("T1010", 0.0, 1)]
    answer = {
        "capabilities": [
            {"api": "OpenGate", "techniques": common},
            {"api": "ShutGate", "techniques": [{"technique_id": "T1113"}]},
        ]
    }
    assert _line("api_capability", answer).endswith(
        "associated techniques (the percentage is the share of benign files its rarest matched "
        "rule fires on; it says nothing about this file) T1055 0.5%, T1010 <0.1%, T1113"
    )
    answer["capabilities"] = answer["capabilities"][1:]
    assert _line("api_capability", answer).endswith("associated techniques T1113")


class TestACountNamesTheGuestsItIsOf:
    @staticmethod
    def _processes(*tasks: str, **more: Any) -> dict[str, Any]:
        rows = [{"pid": n, "name": f"p{n}.exe", "task": t} for n, t in enumerate(tasks)]
        return {"processes": rows, "total": len(rows), **more}

    def test_processes(self) -> None:
        line = _line("sandbox_processes", self._processes("one", "two", "two", ""))
        assert line.endswith("; processes by task: one 1, two 2, no task named 1")

    def test_rows_of_one_guest_name_it(self) -> None:
        line = _line("sandbox_processes", self._processes("one", "one"))
        assert line.endswith("; processes by task: one 2")
        flows = {"tcp": [], "udp": [{"dst": "192.0.2.2", "platform_task": "two"}], "dns": []}
        assert "; tcp and udp flows by task: two 1" in _line("sandbox_network", flows)

    @pytest.mark.parametrize(
        ("tasks", "more"),
        [(("", ""), {}), (("one", "two"), {"next_offset": 2})],
    )
    def test_rows_that_name_no_guest_or_are_a_page_get_no_count(
        self, tasks: tuple[str, ...], more: dict[str, Any]
    ) -> None:
        assert "by task" not in _line("sandbox_processes", self._processes(*tasks, **more))

    def test_flows(self) -> None:
        answer = {
            "tcp": [{"dst": "192.0.2.1", "platform_task": "one"}],
            "udp": [{"dst": "192.0.2.2", "platform_task": t} for t in ("one", "two")],
            "dns": [],
        }
        assert "; tcp and udp flows by task: one 2, two 1" in _line("sandbox_network", answer)


def test_the_rules_that_matched_are_not_counted_as_rules_run() -> None:
    from malspark.core.rule_matches import _rule_count

    meta = _capa_meta({"rules": {"a": {}, "b": {}}})
    assert meta["rules_matched"] == 2
    assert _rule_count(meta) is None


def test_a_section_is_told_whose_rows_its_facts_are() -> None:
    facts = {
        "persistence": ["run key"],
        "verdict": "Malicious",
        "ttps": ["T1547.001"],
        "persistence_assessed": ["a run key is written"],
        "evasion_techniques": [],
    }
    text = _bundle_text("mitigations", {"facts": facts, JUDGE_FACTS: ("ttps", "verdict")})
    parsed, _, rest = text.partition(JUDGED_FACTS_HEADING)
    judged, _, listed = rest.partition(LISTED_FACTS_HEADING)
    assert "DETERMINISTIC FACTS:\n- persistence:" in parsed and "verdict" not in parsed
    assert "- verdict:" in judged and "- ttps:" in judged
    assert "- persistence_assessed:" in listed and "evasion_techniques" not in listed
    decided = {"facts": {"verdict": "Malicious"}, JUDGE_FACTS: ("verdict",)}
    only = _bundle_text("mitigations", decided)
    assert "DETERMINISTIC FACTS:" not in only and LISTED_FACTS_HEADING not in only
