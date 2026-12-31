"""The checks that ask whether a cited entry holds a value count no answer that only repeats it.

The whole value of a table row, or its id, cited to a call that asked for it and found nothing
("No strings matching 'X' found.") read as held, since the answer writes X. The question that
follows says what was read and no more: the entry names the value only in its answer to a call
that asked for it, in a place the check does not read as a record. A lookup that says something
about its argument (a listing, a yes) still answers for it. A sentence that names the value and
cites such an entry is not asked about, whatever its words: it may say that nothing was found.
Neither kind of entry is offered as one that holds the value.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import (
    CITATION_WRONG_ENTRY_CODE,
    ID_NOT_IN_CITED_ENTRY_CODE,
    STATED_VALUE_UNHELD_CODE,
    EntryTexts,
    answer_holds,
    cited_id_violations,
    echoed_argument_citations,
    stated_value_violations,
    wrong_entry_citations,
)
from malspark.schemas.evidence import LedgerEntry

NAME = "qwzx_lock.cfg"
LOCK = r"Global\QwzxLock77"
NO_MATCH = f"No strings matching '{NAME}' found."
ONLY_ASKED = (
    "; ev_0001 names it only in its answer to a call that asked for it, in a place this check does "
    "not read as a record"
)
CALL_FAILED = "; ev_0001 writes it, and its call failed"


def _entry(ref: str, answer: Any, args: dict[str, Any] | None = None, ok: bool = True) -> Any:
    output = answer if isinstance(answer, str) else json.dumps(answer)
    return LedgerEntry(id=ref, tool="any_tool", args=args or {}, output=output, ok=ok)


HOLDS = _entry("ev_0002", f'0x140012a0  "{NAME}"')


def _asked(sentence: str, *entries: Any) -> list[Any]:
    return wrong_entry_citations(
        {"body": sentence}, EntryTexts.from_ledger(entries), prose=("body",)
    )


def _of_a_row(*entries: Any) -> list[Any]:
    rows = [{"kind": "file name", "value": NAME, "evidence_refs": ["ev_0001"]}]
    return wrong_entry_citations({"identifiers": rows}, EntryTexts.from_ledger(entries))


class TestTheValueOfARow:
    @pytest.mark.parametrize(
        "answer",
        [NO_MATCH, {"result": NO_MATCH}, {"q": NAME, "hits": []}],
        ids=["plain", "one text in JSON", "a record with no row"],
    )
    def test_the_entry_that_holds_it_is_offered(self, answer: Any) -> None:
        (found,) = _of_a_row(_entry("ev_0001", answer, {"q": NAME}), HOLDS)

        assert found.code == CITATION_WRONG_ENTRY_CODE
        assert ONLY_ASKED in found.message
        assert "it was found whole in ev_0002" in found.message
        assert found.labels == (
            f'"{NAME}" was not found whole in ev_0001; ev_0001 names it only in its answer to a '
            "call that asked for it; it was found whole in ev_0002 (any_tool)",
        )

    def test_a_lookup_that_says_something_of_its_argument_answers_for_it(self) -> None:
        listing = f"References to {NAME}:\n  0x140012a0 in f\n  0x140033f0 in g"
        assert _of_a_row(_entry("ev_0001", listing, {"q": NAME}), HOLDS) == []

    def test_so_does_one_that_says_yes(self) -> None:
        said = _entry("ev_0001", {"path": NAME, "exists": True}, {"path": NAME})
        assert _of_a_row(said, HOLDS) == []


class TestASentence:
    @pytest.mark.parametrize(
        "sentence",
        [
            f"The program defines no function named `{NAME}` [ev_0001].",
            f"`{NAME}` is absent from the strings [ev_0001].",
            f"The file lacks `{NAME}` [ev_0001].",
            f"A search for `{NAME}` returned nothing [ev_0001].",
            f"The lookup of `{NAME}` came back empty [ev_0001].",
            f"`{NAME}` kaydın dizgeleri arasında yok [ev_0001].",
            # No form of the sentence tells this one from those above.
            f"It writes `{NAME}` [ev_0001].",
        ],
    )
    @pytest.mark.parametrize("answer", [NO_MATCH, {"q": NAME, "hits": []}], ids=["plain", "JSON"])
    def test_one_that_cites_the_search_is_not_asked_about(self, answer: Any, sentence: str) -> None:
        # Another entry holds the name as something else, an import or a string.
        assert _asked(sentence, _entry("ev_0001", answer, {"q": NAME}), HOLDS) == []

    def test_a_search_that_found_nothing_is_offered_for_no_value(self) -> None:
        cited = _entry("ev_0003", "imports: 12")
        searched = _entry("ev_0001", NO_MATCH, {"q": NAME})
        assert _asked(f"It writes `{NAME}` [ev_0003].", cited, searched) == []
        (found,) = _asked(f"It writes `{NAME}` [ev_0003].", cited, searched, HOLDS)
        assert "it was found whole in ev_0002" in found.message
        assert "ev_0001" not in found.message

    def test_a_sentence_on_a_failed_call_is_not_asked_about(self) -> None:
        failed = _entry("ev_0001", f"timeout while searching {NAME}", {"q": NAME}, ok=False)
        assert _asked(f"The search for `{NAME}` ran into its limit [ev_0001].", failed, HOLDS) == []


class TestATermOfALongerQuestion:
    ARGS = {"pattern": f"{NAME}|other.bin"}

    def _asked(self, answer: str, sentence: str) -> list[Any]:
        texts = EntryTexts.from_ledger([_entry("ev_0001", answer, self.ARGS)])
        return echoed_argument_citations({"body": sentence}, texts, prose=("body",))

    def test_a_plain_answer_is_not_asked_about(self) -> None:
        # Nothing parts the echo of the call from a find in it.
        said = f'It writes "{NAME}" [ev_0001].'
        assert self._asked(f"No strings matching '{NAME}|other.bin' found.", said) == []

    def test_one_that_lists_it_is_not(self) -> None:
        assert self._asked(f'0x140012a0 "{NAME}"', f'It writes "{NAME}" [ev_0001].') == []


class TestARow:
    def _asked(self, *entries: Any, cites: tuple[str, ...] = ("ev_0001",)) -> list[Any]:
        rows = [{"kind": "mutex", "value": LOCK, "evidence_refs": list(cites)}]
        return stated_value_violations({"identifiers": rows}, EntryTexts.from_ledger(entries))

    def test_a_repeated_question_does_not_hold_it(self) -> None:
        (found,) = self._asked(_entry("ev_0001", f"No match for {LOCK}", {"q": LOCK}))

        assert found.code == STATED_VALUE_UNHELD_CODE
        assert ONLY_ASKED in found.message

    @pytest.mark.parametrize("args", [{"q": LOCK}, {}], ids=["asked", "not asked"])
    def test_nor_does_a_failed_call(self, args: dict[str, Any]) -> None:
        (found,) = self._asked(_entry("ev_0001", f"timeout at {LOCK}", args, ok=False))

        assert CALL_FAILED in found.message

    def test_a_record_of_it_does(self) -> None:
        assert self._asked(_entry("ev_0001", f'0x140012a0 "{LOCK}"', {"q": LOCK})) == []

    def test_another_entry_that_only_repeats_it_leaves_the_row_asked_about(self) -> None:
        cited = _entry("ev_0001", "imports: 12")
        repeats = _entry("ev_0002", f"No match for {LOCK}", {"q": LOCK})
        assert len(self._asked(cited, repeats)) == 1

    def test_one_of_the_two_checks_asks_where_another_entry_holds_it(self) -> None:
        entries = EntryTexts.from_ledger(
            [
                _entry("ev_0001", f"timeout at {LOCK}", {"q": LOCK}, ok=False),
                _entry("ev_0002", f'0x140012a0 "{LOCK}"'),
            ]
        )
        rows = {"identifiers": [{"kind": "mutex", "value": LOCK, "evidence_refs": ["ev_0001"]}]}

        assert stated_value_violations(rows, entries) == []
        (found,) = wrong_entry_citations(rows, entries)
        assert CALL_FAILED in found.message


def test_a_failure_whose_text_ends_in_the_value_does_not_hold_it_either() -> None:
    entries = EntryTexts.from_ledger(
        [_entry("ev_0001", rf"cannot open C:\Data\{NAME}", ok=False), HOLDS]
    )
    rows = {"identifiers": [{"kind": "file name", "value": NAME, "evidence_refs": ["ev_0001"]}]}

    (found,) = [*stated_value_violations(rows, entries), *wrong_entry_citations(rows, entries)]
    assert found.code == CITATION_WRONG_ENTRY_CODE
    assert "it was found whole in ev_0002" in found.message


def test_the_id_of_a_row_is_not_held_by_a_repeated_question() -> None:
    entries = EntryTexts.from_ledger(
        [
            _entry("ev_0001", f"No strings matching '{LOCK}' found.", {"q": LOCK}),
            _entry("ev_0002", LOCK),
        ]
    )
    rows = {"commands": [{"id": LOCK, "name": "lock", "evidence_refs": ["ev_0001"]}]}
    (found,) = cited_id_violations(rows, entries)

    assert found.code == ID_NOT_IN_CITED_ENTRY_CODE
    assert ONLY_ASKED in found.message
    assert "ev_0002" in found.message


class TestWhetherAnAnswerHoldsAValue:
    @pytest.mark.parametrize(
        ("answer", "holds"),
        [
            (NO_MATCH, False),
            ({"result": NO_MATCH}, False),
            ([{"type": "text", "text": NO_MATCH}], False),
            (f"{NAME}\nhits: 0", False),
            (f"{NAME}\nhits: 2", True),
            (f"path: {NAME}\nhits: 0", False),
            (f'0x140012a0 "{NAME}"', True),
            (f"{NAME} is read by 0x140012a0", True),
        ],
    )
    def test_a_plain_answer(self, answer: Any, holds: bool) -> None:
        entries = EntryTexts.from_ledger([_entry("ev_0001", answer, {"q": NAME})])
        assert answer_holds(entries, "ev_0001", NAME) is holds

    def test_an_expression_that_escapes_the_name_asks_for_it(self) -> None:
        listing = "function qwzx_lock.cfg\n  0x140012a8  call rax"
        entries = EntryTexts.from_ledger([_entry("ev_0001", listing, {"q": r"qwzx_lock\.cfg"})])
        assert answer_holds(entries, "ev_0001", NAME)
