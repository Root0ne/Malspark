"""A value stands on what an answer observed: not on what a call was given, nor on another row."""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.composer_pro import statements_to_fold
from malspark.reporting.evidence_bundles import UNLISTED_PROFILE_FACT, bundle_for, is_empty
from malspark.reporting.ledger_projection import (
    IMPORT_TABLE_DAMAGED_KEY,
    IMPORTS_UNREAD_KEY,
    names_the_run_resolved,
    static_from_ledger,
)
from malspark.reporting.models import (
    CapabilityCell,
    EvidenceIndexRow,
    EvidenceSection,
    FileHashes,
    MalwareReport,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    SampleIdentity,
    StaticAnalysis,
    StringIOC,
    TrafficMakers,
    UnplacedTraffic,
)
from malspark.reporting.narrative_agent import build_prompt_text
from malspark.reporting.renderers.layout import BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import (
    LEFT_ECHO,
    LEFT_OUT,
    publishes,
    second_source_reads,
    unlisted_reasons,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.tools import knowledge

MUTEX = "Global\\RelayLock7"
ADDRESS = "185.199.111.20"
REQUEST = f"http://{ADDRESS}/gate.php"


def _asked(output: Any, args: dict[str, Any], *, structured: bool = False) -> MalwareReport:
    """A report whose string row's mutex a cited entry of an undeclared tool answers about."""
    report = MalwareReport(
        verdict="Malware",
        overall_confidence=0.8,
        identity=SampleIdentity(hashes=FileHashes(sha256="e" * 64), file_name="sample.bin"),
        static=StaticAnalysis(interesting_strings=[StringIOC(kind="mutex", value=MUTEX)]),
        sections=[
            EvidenceSection(
                key="findings",
                title="Findings",
                kind="table",
                columns=["Agent", "Finding"],
                rows=[["dynamic", "the sample creates one mutex"]],
                evidence_ids=["ev_0001"],
                source="finding",
            )
        ],
        evidence_index=[
            EvidenceIndexRow(
                id="ev_0001", agent="dynamic", tool="watcher", source="mcp:x", facts={"v": 1}
            )
        ],
        executive_summary="",
    )
    entry = LedgerEntry(
        id="ev_0001",
        agent="dynamic",
        tool="watcher",
        args=args,
        output=output if isinstance(output, str) else json.dumps(output),
        structured=output if structured else None,
    )
    report.second_source_reads = second_source_reads(report, [entry])
    return report


def _published(report: MalwareReport, value: str) -> str:
    (row,) = [row for row in build_consolidated_iocs(report) if row.value == value]
    return str(row.published)


class TestWhatACallWasGivenIsNoSecondSource:
    @pytest.mark.parametrize("structured", [False, True])
    @pytest.mark.parametrize(
        "answer",
        [
            {"mutex": MUTEX, "matches": []},
            {"mutex": MUTEX, "reputation": "unknown"},
            {"mutex": MUTEX, "found": True, "hits": 3},
            {"args": {"mutex": MUTEX}, "matches": []},
        ],
    )
    def test_an_answer_that_only_repeats_it_confirms_nothing(
        self, answer: dict[str, Any], structured: bool
    ) -> None:
        report = _asked(answer, {"mutex": MUTEX}, structured=structured)

        said = _published(report, MUTEX)
        assert not publishes(said), said
        assert " in ".join(["holds it only", ", ".join(LEFT_OUT[LEFT_ECHO])]) in said
        assert "its other fields are not taken as a confirmation of it" in said
        assert report.second_source_reads[0].only_in == {LEFT_ECHO: [MUTEX.lower()]}

    @pytest.mark.parametrize(
        "answer",
        [
            {"mutex": MUTEX, "matches": [{"created": MUTEX, "times": 2}]},
            {"matches": [{"mutex": MUTEX}]},
            {"mutex": MUTEX, "log": f"created {MUTEX} at start"},
            f"pid 4 opened two\n0x140012a0  {MUTEX}",
            MUTEX,
        ],
    )
    def test_an_answer_that_holds_it_beside_the_call_s_words_confirms_it(self, answer: Any) -> None:
        assert publishes(_published(_asked(answer, {"mutex": MUTEX}), MUTEX))

    @pytest.mark.parametrize(
        "answer",
        [
            f"No mutex matching '{MUTEX}' was seen.",
            f"Searching for {MUTEX} ... 0 results",
            f"mutex: {MUTEX}\nmatches: 0",
            [{"type": "text", "text": f"no process opened {MUTEX}"}],
            # Nothing in its form parts a sentence that affirms from one that denies.
            f"mutex created: {MUTEX}",
        ],
    )
    def test_nor_does_a_plain_text_that_only_repeats_the_question(self, answer: Any) -> None:
        report = _asked(answer, {"mutex": MUTEX})

        said = _published(report, MUTEX)
        assert not publishes(said)
        assert "holds it only in its answer to a call that was given it, where this check" in said
        assert "repeats" not in said
        assert report.second_source_reads[0].only_in == {LEFT_ECHO: [MUTEX.lower()]}

    @pytest.mark.parametrize("args", [{"mutex": MUTEX}, {}])
    def test_nor_does_a_call_that_failed(self, args: dict[str, Any]) -> None:
        report = _asked({"created": [MUTEX]}, args)
        failed = LedgerEntry(
            id="ev_0001",
            agent="dynamic",
            tool="watcher",
            args=args,
            output=f"timeout while watching {MUTEX}",
            ok=False,
        )
        report.second_source_reads = second_source_reads(report, [failed])

        assert not publishes(_published(report, MUTEX))
        assert report.second_source_reads == []

    def test_an_answer_to_a_call_that_was_not_given_it_confirms_it(self) -> None:
        report = _asked({"mutex": MUTEX}, {"pid": 4})

        assert publishes(_published(report, MUTEX))
        assert report.second_source_reads[0].only_in == {}


def _entry(entry_id: str, tool: str, answer: dict[str, Any]) -> LedgerEntry:
    return LedgerEntry(id=entry_id, agent="static", tool=tool, structured=answer)


def _capability(names: list[str], *before: LedgerEntry, resolved: Any = None) -> StaticAnalysis:
    answer = knowledge.api_capability(names, resolved_names=resolved)
    static = static_from_ledger([*before, _entry("ev_0009", "api_capability", answer)])
    assert static is not None
    return static


def _table(names: list[str], dll: str = "KERNEL32.dll", **table: Any) -> LedgerEntry:
    rows = [{"dll": dll, "function": name} for name in names]
    return _entry("ev_0001", "pe_info", {"imports": rows, "delay_imports": [], **table})


def _rules(static: StaticAnalysis) -> list[tuple[str, str, tuple[str, ...]]]:
    return [
        (hit["technique_id"], hit["rule"], tuple(hit["matched_apis"]))
        for hit in static.api_technique_hits
    ]


INJECTION = ["CreateRemoteThread", "QueueUserAPC", "VirtualAllocEx", "WriteProcessMemory"]
SOCKETS = ["WSAStartup", "socket", "connect", "send", "recv"]


class TestANameTheImportTableDoesNotListIsNoImport:
    @pytest.mark.parametrize(
        ("imports", "dll"),
        [(["GetLastError"], "KERNEL32.dll"), ([], ""), (["_CorExeMain"], "mscoree.dll")],
        ids=["a native file", "an empty table", "a managed file"],
    )
    def test_it_is_counted_apart_and_every_rule_still_fires(
        self, imports: list[str], dll: str
    ) -> None:
        static = _capability(INJECTION, _table(imports, dll))

        assert static.api_capabilities == {} and static.api_capabilities_resolved == {}
        assert static.api_capabilities_evidence_ids == []
        assert sum(static.api_capabilities_unlisted.values()) == len(INJECTION)
        assert static.api_capabilities_unlisted_evidence_ids == ["ev_0009"]
        # The rows a run with no import table at all has, each saying what it matched.
        assert _rules(static) == _rules(_capability(INJECTION)) != []
        for hit in static.api_technique_hits:
            assert hit["unlisted_apis"] == hit["matched_apis"]
            assert "resolved_apis" not in hit

    def test_a_name_a_function_index_gave_a_slot_is_of_this_class(self) -> None:
        slots = {f"0x{0x140003000 + 8 * at:x}": n for at, n in enumerate(INJECTION)}
        read = {"image_base": "0x140000000", "resolved_slots": slots}
        index = _entry("ev_0002", "function_index", read)
        assert names_the_run_resolved([index])
        static = _capability(INJECTION, _table(["GetLastError"]), index)

        assert static.api_capabilities_resolved == {}
        assert sum(static.api_capabilities_unlisted.values()) == len(INJECTION)

    def test_an_import_is_counted_as_before(self) -> None:
        static = _capability(INJECTION, _table(INJECTION))

        assert sum(static.api_capabilities.values()) == len(INJECTION)
        assert static.api_capabilities_unlisted == {}
        assert all("unlisted_apis" not in hit for hit in static.api_technique_hits)

    @pytest.mark.parametrize("library", ["WS2_32.dll", "WSOCK32.dll"])
    @pytest.mark.parametrize("named", [[], ["WSACleanup"]])
    def test_a_function_imported_by_ordinal_is_an_import(
        self, named: list[str], library: str
    ) -> None:
        ordinals = ["Ordinal_115", "Ordinal_23", "Ordinal_4", "Ordinal_19", "Ordinal_16", *named]
        static = _capability(SOCKETS, _table(ordinals, library))

        assert sum(static.api_capabilities.values()) == len(SOCKETS)
        assert static.api_capabilities_unlisted == {}

    def test_the_other_spelling_of_an_import_is_an_import(self) -> None:
        table = _table(["CryptEncrypt", "InternetOpenA"])
        static = _capability(["InternetOpenW", "InternetOpen"], table)

        assert sum(static.api_capabilities.values()) >= 1
        assert static.api_capabilities_unlisted_evidence_ids == []

    def test_a_delay_import_is_an_import(self) -> None:
        delayed = [{"dll": "KERNEL32.dll", "function": name} for name in INJECTION]
        static = _capability(INJECTION, _table(["GetLastError"], delay_imports=delayed))

        assert sum(static.api_capabilities.values()) == len(INJECTION)

    @pytest.mark.parametrize(
        "table",
        [
            None,
            {"truncated": True},
            {IMPORT_TABLE_DAMAGED_KEY: "a descriptor points outside the file"},
            {IMPORTS_UNREAD_KEY: "no: the symbol table lies outside the file"},
        ],
    )
    def test_where_no_table_was_read_whole_a_name_may_be_an_import(
        self, table: dict[str, Any] | None
    ) -> None:
        before = [] if table is None else [_table(["GetLastError"], **table)]
        static = _capability(INJECTION, *before)

        assert sum(static.api_capabilities.values()) == len(INJECTION)
        assert static.api_capabilities_unlisted == {}

    def test_a_report_without_such_a_name_is_stored_as_before(self) -> None:
        stored = _capability(INJECTION, _table(INJECTION)).model_dump(mode="json")

        assert not [key for key in stored if "unlisted" in key]
        assert StaticAnalysis.model_validate(stored).api_capabilities_unlisted == {}


# What each mix of the three classes is called: the rule's words, and its source's label.
_NOT_LISTED = "names the sample's import table does not list"
_MIXES = [
    (4, 0, f"matched no import, only {_NOT_LISTED}: `", f"only on {_NOT_LISTED}; not counted"),
    (2, 0, f"; {_NOT_LISTED}: `", None),
    (
        2,
        2,
        "matched no import; names resolved at runtime from hashes `",
        f"only on names resolved at runtime from hashes and {_NOT_LISTED}; not counted",
    ),
    (1, 1, "; names resolved at runtime from hashes `", None),
]


def _mixed(unlisted: int, resolved: int) -> StaticAnalysis:
    """The injection names: the first not listed, the next resolved, the rest imported."""
    apart = unlisted + resolved
    return _capability(
        INJECTION[:unlisted] + INJECTION[apart:],
        _table(["GetLastError", *INJECTION[apart:]]),
        resolved=INJECTION[unlisted:apart],
    )


class TestEverySurfaceSaysWhatTheNameIs:
    @pytest.mark.parametrize(("unlisted", "resolved", "words", "label"), _MIXES)
    def test_the_report_s_attack_table(
        self, unlisted: int, resolved: int, words: str, label: str | None
    ) -> None:
        static = _mixed(unlisted, resolved)
        cell = CapabilityCell(
            tactic="TA0005",
            tactic_name="Defense Evasion",
            technique_id="T1055",
            technique_name="Process Injection",
            contributing_layers=["static"],
            statements=["static: it writes into another process"],
        )
        report = MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
            static=static,
            capability_matrix=[cell],
        )
        text = MarkdownRenderer(layout=BUNDLE).render(report)
        (row,) = [line for line in text.splitlines() if "| T1055 |" in line]

        assert words in row
        assert ("not counted as corroboration" in row) is (label is not None)
        if label is not None:
            assert label in row
        assert ("**Techniques a rule matched only on " in text) is (label is not None)
        assert f"over {_NOT_LISTED}" in text.split("The Procedure cell names", 1)[1]
        assert f"asked of the API catalogue that {knowledge.NOT_LISTED}** (ev_0009): " in text
        assert bool(statements_to_fold(report)) is (label is not None)

    def test_the_digest_and_the_section_facts(self) -> None:
        static = _mixed(2, 1)
        report = MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)), static=static
        )
        digest = build_prompt_text(report)

        assert f"Names {knowledge.NOT_LISTED}, asked of the catalogue: " in digest
        assert digest.count(f"({knowledge.NOT_LISTED})") >= 2
        for section in ("string_resolution", "cli_flags"):
            facts = bundle_for(section, report)["facts"]
            assert facts[UNLISTED_PROFILE_FACT] == static.api_capabilities_unlisted

    def test_names_of_this_class_open_the_section_their_category_belongs_to(self) -> None:
        names = ["CryptEncrypt", "CryptGenKey"]
        report = MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
            static=_capability(names, _table(["GetLastError"])),
        )
        bundle = bundle_for("encryption_scheme", report)

        assert bundle["facts"][UNLISTED_PROFILE_FACT] == {"crypto": names}
        assert bundle["fact_sources"][UNLISTED_PROFILE_FACT] == ["ev_0009"]
        assert not is_empty(bundle)


def _requested(tree: bool | None, **url: Any) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        malware_category="loader",
        overall_confidence=0.9,
        network=NetworkIOCs(
            ips=[NetworkIP(address=ADDRESS, source="sandbox", sample_process_tree=tree)],
            urls=[NetworkURL(url=REQUEST, source="sandbox", **url)],
        ),
    )


class TestARequestIsReadByItsOwnRecordFirst:
    def test_one_another_process_made_is_not_the_sample_s(self) -> None:
        maker = TrafficMakers(outside=["updater.exe (procid 7)"])
        said = _published(_requested(True, sample_process_tree=False, made_by=maker), REQUEST)

        assert not publishes(said), said
        assert "updater.exe (procid 7)" in said

    def test_one_no_record_places_is_not_the_sample_s(self) -> None:
        unplaced = UnplacedTraffic(processes=["helper.exe (procid 9)"], views=[""])
        said = _published(_requested(True, unplaced=unplaced), REQUEST)

        assert not publishes(said), said
        assert "helper.exe (procid 9)" in said

    def test_one_the_sample_made_is_the_sample_s(self) -> None:
        assert publishes(_published(_requested(False, sample_process_tree=True), REQUEST))

    @pytest.mark.parametrize(("tree", "published"), [(True, True), (False, False)])
    def test_one_whose_record_names_no_process_takes_its_address_s_row(
        self, tree: bool, published: bool
    ) -> None:
        assert publishes(_published(_requested(tree), REQUEST)) is published

    def test_an_unlisted_process_s_request_is_said_so_beside_an_address_the_sample_reached(
        self,
    ) -> None:
        maker = TrafficMakers(unlisted=["procid 11"])
        report = _requested(True, sample_process_tree=False, made_by=maker)

        ((key, why),) = unlisted_reasons(report.network).items()
        assert key[0] == "url" and "procid 11" in why
