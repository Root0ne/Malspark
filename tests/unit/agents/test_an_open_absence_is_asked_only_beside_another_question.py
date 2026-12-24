"""A claim whose one run observation may be cited for an absence is asked so in a turn sent anyway.

The question (``isr.absence_not_stated``) opens no turn, is published as no
finding and is kept on no record. Left unanswered, the claim is read by its
words. Every sentence and id here is made up for the test.
"""

from __future__ import annotations

import json
from unittest.mock import patch

from malspark.agents.base_agent import BaseAnalyst
from malspark.analysis.stated_absence import absences_of
from malspark.pipeline.validation import ABSENCE_NOT_STATED_CODE, CLAIM_WITHOUT_CONFIDENCE_CODE
from malspark.schemas.evidence import LedgerEntry
from tests.unit.agents.test_a_describe_finding_opens_no_turn_of_its_own import _Analyst, _check

RUN = [
    LedgerEntry(
        id="ev_0003",
        tool="sandbox_processes",
        args={},
        output=json.dumps({"processes": [{"pid": 84, "name": "a.exe"}]}),
        structured={"processes": [{"pid": 84, "name": "a.exe"}]},
    )
]
OPEN = (
    "CLAIM 1: A Run key name is a string of the file, for persistence at logon through the "
    "registry; process 84 did not write it.\nEVIDENCE: [ev_0003]{stated}\nCONFIDENCE: 0.6\n"
    "TECHNIQUE: T1547.001\n---\n"
)
NO_CONFIDENCE = (
    "CLAIM 2: The sample sleeps before it starts.\nEVIDENCE: [ev_0003]\n{line}"
    "TECHNIQUE: NONE\n---\n"
)


def test_alone_it_opens_no_turn_and_leaves_no_record() -> None:
    analyst = _Analyst([], RUN)
    result, published = _check(analyst, OPEN.format(stated=""))
    assert analyst.seen_turns == []
    assert ABSENCE_NOT_STATED_CODE not in [v.code for v in analyst.validation_findings]
    assert ABSENCE_NOT_STATED_CODE not in [code for _state, code in published]
    assert absences_of(result.claims[0]) is None


def test_beside_another_finding_it_is_asked_and_the_answer_is_read() -> None:
    fixed = NO_CONFIDENCE.format(line="CONFIDENCE: 0.7\n")
    for stated, read in (("; NOT IN: NONE", frozenset()), ("", None)):
        analyst = _Analyst([OPEN.format(stated=stated) + fixed], RUN)
        result, published = _check(analyst, OPEN.format(stated="") + NO_CONFIDENCE.format(line=""))
        (turns,) = analyst.seen_turns
        question = str(turns[-1].content)
        assert f"[{CLAIM_WITHOUT_CONFIDENCE_CODE}]" in question
        assert "NOT IN:" in question and "only observation of a run" in question
        assert ABSENCE_NOT_STATED_CODE not in [v.code for v in analyst.validation_findings]
        assert ABSENCE_NOT_STATED_CODE not in [code for _state, code in published]
        assert ABSENCE_NOT_STATED_CODE not in analyst.validation_fed_back
        # Answered or not, both claims stand.
        assert [c.technique_id for c in result.claims] == ["T1547.001", None]
        assert absences_of(result.claims[0]) == read


def test_the_kept_entries_are_read_for_an_open_claim_and_for_no_other() -> None:
    fixed = NO_CONFIDENCE.format(line="CONFIDENCE: 0.7\n")
    own = [LedgerEntry(id="ev_0002", tool="any_reader", output="window")]
    for first, is_open in (
        (OPEN.format(stated=""), True),
        (OPEN.format(stated="; NOT IN: NONE"), False),
    ):
        # The entry is one of an earlier loop: only the kept entries hold it.
        analyst = _Analyst([first + fixed], own)
        with patch.object(BaseAnalyst, "_kept_map_entries", return_value=list(RUN)) as kept:
            _check(analyst, first + NO_CONFIDENCE.format(line=""))
        (turns,) = analyst.seen_turns
        assert ("only observation of a run" in str(turns[-1].content)) is is_open
        assert kept.called is is_open
