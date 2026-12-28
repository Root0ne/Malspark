"""A report's sentence names an import in the spelling it writes, and the ledger answers it.

An index row, an import list and a sentence can each write one import its own way: with an
import slot's marks, with its calling convention, with its library. A sentence denying a call a
row lists is shown that row whichever of them it writes. An import by ordinal is its library's:
the number alone names none where two libraries of the file have it, or an export does. Every
name and address here is synthetic.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.analysis.function_index_reads import WRITTEN_NAME, name_key, plain_name
from malspark.reporting.ledger_entities import run_names
from malspark.reporting.models import (
    FileHashes,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.section_agreement import (
    _api_fact,
    agreement_violations,
    name_readings,
    passages_of,
)
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown

BASE = 0x400000
ROUTINE = 0x5A10
INDEX = {"v": 1, "kind": "function_index", "reader": "function_table"}
LISTING = {"v": 1, "kind": "decompile", "reader": "listing"}


def _index(*calls: str) -> LedgerEntry:
    """The pack's own index, whole: one routine, calling ``calls``."""
    row = {
        "function": hex(BASE + ROUTINE),
        "offset": hex(ROUTINE),
        "callees": [],
        "imports": [{"name": name, "sources": ["ev_0004"]} for name in calls],
    }
    data = {"image_base": hex(BASE), "rows": [row], "total": 1, "other_callees": {}}
    return LedgerEntry(id="ev_0009", tool="routine_table", output=json.dumps(data), facts=INDEX)


def _header(*imports: tuple[str, str], export: str = "") -> LedgerEntry:
    rows = [{"rva": "0x7700", "name": export}] if export else []
    return LedgerEntry(
        id="ev_0004",
        tool="file_header",
        structured={
            "imports": [{"dll": dll, "function": function} for dll, function in imports],
            "export_rows": rows,
        },
    )


def _answers(sentence: str, *entries: LedgerEntry) -> list[str]:
    """The clause the ledger answers each import with that the sentence is held on."""
    names = run_names(entries, (BASE,))
    readings = name_readings(sentence, "", names)
    facts = [_api_fact(r.key, names, {}, {}) for r in readings if r.kind == "api"]
    return [fact.qualifier for fact in facts if fact is not None]


def _called(name: str) -> str:
    return f"the function index lists a call to {name} from the routine at offset 0x5a10"


class TestANameInAnySpelling:
    @pytest.mark.parametrize(
        ("called", "written"),
        [
            ("__imp_OpenVaultEx", "__imp_OpenVaultEx"),
            ("__imp_OpenVaultEx", "OpenVaultEx"),
            ("OpenVaultEx", "__imp_OpenVaultEx"),
            ("_OpenVaultEx@8", "_OpenVaultEx@8"),
            ("OpenVaultEx", "_OpenVaultEx@8"),
            ("VAULT.dll!OpenVaultEx", "OpenVaultEx"),
        ],
    )
    @pytest.mark.parametrize("sentence", ["`{}` is not called.", "No routine calls {}."])
    def test_a_denial_of_a_listed_call_is_answered_with_the_call(
        self, called: str, written: str, sentence: str
    ) -> None:
        said = _answers(sentence.format(written), _index(called), _header())
        assert said == [_called("OpenVaultEx")]

    def test_two_spellings_in_one_sentence_are_one_fact_each_can_be_denied_by(self) -> None:
        sentence = "The slot `__imp_OpenVaultEx` is filled, and OpenVaultEx is not called."
        assert set(_answers(sentence, _index("OpenVaultEx"))) == {_called("OpenVaultEx")}

    def test_an_answer_on_the_fact_is_about_the_sentence_that_writes_another_spelling(self) -> None:
        sentence = "`__imp_OpenVaultEx` is not called [ev_0009]."
        report = MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="e" * 64)),
            verdict="Malware",
            generated_at=datetime(2026, 1, 1, tzinfo=UTC),
            technical_analysis=TechnicalAnalysis(
                analyst_limitations=TechnicalSubsection(title="Limitations", body=sentence)
            ),
        )
        passages = passages_of(report, entries=[_index("__imp_OpenVaultEx"), _header()])
        (fact,) = [p for p in passages if p.id.startswith("ledger.")]
        row: dict[str, Any] = {
            "passage": "limitations",
            "sentence": sentence,
            "sources": [fact.id],
            "decision": "rewrite",
            "rewrite": "Routine 0x5a10 calls OpenVaultEx [ev_0009].",
        }
        found = agreement_violations({"sentences": [row]}, passages)
        assert [v for v in found if v.path.startswith("sentences.0")] == []


class TestAnOrdinalIsItsLibrarys:
    SHARED = _header(("NETLIB.dll", "Ordinal_9"), ("VAULT.dll", "Ordinal_9"))

    def test_the_number_alone_is_answered_where_one_library_has_it(self) -> None:
        header = _header(("NETLIB.dll", "Ordinal_9"))
        for called in ("NETLIB.dll!#9", "netlib!Ordinal_9", "#9"):
            said = _answers("Ordinal_9 is never called.", _index(called), header)
            assert [s.lower() for s in said] in (
                [_called("NETLIB.dll!Ordinal_9").lower()],
                [_called("netlib!Ordinal_9").lower()],
            )

    @pytest.mark.parametrize(
        "sentence",
        ["The import Ordinal_9 of NETLIB.dll is never called.", "No routine calls Ordinal_9."],
    )
    def test_nothing_is_said_of_a_number_two_libraries_share(self, sentence: str) -> None:
        assert _answers(sentence, _index("VAULT.dll!#9"), self.SHARED) == []

    @pytest.mark.parametrize("mark", ["#9", "Ordinal_9"])
    def test_each_library_s_own_is_answered_where_the_sentence_names_it(self, mark: str) -> None:
        index = _index("VAULT.dll!#9")
        assert _answers(f"No routine calls NETLIB.dll!{mark}.", index, self.SHARED) == [
            "the function index lists no call to NETLIB.dll!Ordinal_9"
        ]
        assert _answers(f"No routine calls VAULT.dll!{mark}.", index, self.SHARED) == [
            _called("VAULT.dll!Ordinal_9")
        ]

    def test_a_row_naming_a_shared_number_alone_may_mean_either(self) -> None:
        # The row's call may be the one the sentence denies: neither is said uncalled.
        for sentence in ("No routine calls Ordinal_9.", "No routine calls NETLIB.dll!#9."):
            assert _answers(sentence, _index("#9"), self.SHARED) == []

    def test_an_export_named_by_the_same_number_gets_no_import_s_call(self) -> None:
        entries = [
            _index("NETLIB.dll!#4"),
            _header(("NETLIB.dll", "Ordinal_4"), export="Ordinal_4"),
        ]
        sentence = "The export Ordinal_4 is never called."
        assert _answers(sentence, *entries) == []
        readings = name_readings(sentence, "", run_names(entries, (BASE,)))
        assert [r.kind for r in readings] == ["export"]
        assert _answers("No routine calls NETLIB.dll!#4.", *entries) == [
            _called("NETLIB.dll!Ordinal_4")
        ]

    def test_a_bare_number_in_prose_names_no_import(self) -> None:
        header = _header(("NETLIB.dll", "Ordinal_9"))
        assert _answers("Finding #9 is not confirmed.", _index("NETLIB.dll!#9"), header) == []

    def test_a_listing_s_line_is_shown_by_the_number_only_where_one_import_has_it(self) -> None:
        one = run_names([_header(("NETLIB.dll", "Ordinal_9"))], (BASE,))
        assert one.written("netlib!ordinal_9") == [
            "NETLIB.dll!Ordinal_9",
            "Ordinal_9",
            "NETLIB.dll!#9",
            "#9",
        ]
        both = run_names([self.SHARED], (BASE,))
        assert both.written("vault!ordinal_9") == ["VAULT.dll!Ordinal_9", "VAULT.dll!#9"]

    def test_a_listed_routine_s_call_line_is_shown_beside_its_row(self) -> None:
        code = LedgerEntry(
            id="ev_0007",
            tool="lift_routine",
            args={"address": hex(BASE + ROUTINE)},
            output=f"int FUN_{BASE + ROUTINE:x}(int a)\n{{\n  Ordinal_9(0x50);\n}}\n",
            facts=LISTING,
        )
        names = run_names([_index("NETLIB.dll!#9"), _header(("NETLIB.dll", "Ordinal_9"))], (BASE,))
        listed = {BASE + ROUTINE: ("ev_0007",)}
        fact = _api_fact("netlib!ordinal_9", names, listed, {"ev_0007": code})
        assert fact is not None and "Ordinal_9(0x50);" in fact.text

    def test_a_name_keeps_no_library_and_an_ordinal_does(self) -> None:
        assert plain_name("NETLIB.dll!OpenVault") == "OpenVault"
        assert plain_name("NETLIB.dll!#009") == "NETLIB.dll!Ordinal_9"
        assert plain_name("NETLIB.dll.#9", {"netlib"}) == "NETLIB.dll!Ordinal_9"
        assert name_key("NETLIB.dll!#9") == name_key("netlib!Ordinal_9") == "netlib!ordinal_9"


@pytest.mark.parametrize("piece", ["a.", "a-", "a@1", "a!", "a.b!#", "_", "a.dll!ordinal_", "a1.#"])
def test_a_text_s_names_are_found_in_linear_time(piece: str) -> None:
    def every(text: str) -> int:
        return sum(1 for _ in WRITTEN_NAME.finditer(text))

    assert_scales_grown(lambda n: piece * n, 4000, every, factor=4)
