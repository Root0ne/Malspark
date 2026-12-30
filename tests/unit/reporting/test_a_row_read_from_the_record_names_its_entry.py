"""A row the platform fills from the run's record names the entry it was read from.

The tables of commands, dropped files, requests, sections and imports printed what the
ledger holds without saying which entry holds it. The reader that fills a row carries the
entry along now. Rows of one source name it once for the table, rows of several each their
own, and a row no entry is known for says nothing. Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.composer_pro import held_text
from malspark.reporting.extracted_record import entries_of_the_text
from malspark.reporting.ledger_projection import (
    dynamic_from_ledger,
    identity_from_ledger,
    network_from_ledger,
    static_from_ledger,
)
from malspark.reporting.models import (
    ConsolidatedIOC,
    FileHashes,
    MalwareReport,
    ProcessNode,
    RansomNote,
    SampleIdentity,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.layout import ANALYST, FULL
from malspark.reporting.renderers.markdown import (
    MarkdownRenderer,
    dropped_files_left_out,
    one_source,
    sourced_table,
)
from malspark.schemas.evidence import LedgerEntry, build_entry
from tests.linear_cost import assert_scales

DIGEST = "5a" * 32
HOST = "files.example.test"
NOTE = "Your files are locked by the example group.\nWrite to the address in this note.\n"


def _entry(number: int, tool: str, answer: Any, **fields: Any) -> LedgerEntry:
    return build_entry(
        **{
            "entry_id": f"ev_{number:04d}",
            "seq": number,
            "agent": "pipeline",
            "tool": tool,
            "args": {},
            "server": "pipeline",
            "output": answer if isinstance(answer, str) else json.dumps(answer),
            **fields,
        }
    )


PROCESSES = {
    "processes": [
        {"pid": 10, "ppid": 1, "name": "sample.exe", "command_line": "sample.exe"},
        {"pid": 11, "ppid": 10, "name": "tool.exe", "command_line": "tool.exe /q"},
    ]
}
LEDGER = [
    _entry(1, "hashes", {"sha256": DIGEST, "md5": "6b" * 16, "size": 4096}),
    _entry(2, "sandbox_processes", PROCESSES),
    _entry(3, "sandbox_dropped_files", {"dropped": [{"path": "C:\\Lab\\a", "size": 4}]}),
    _entry(4, "sandbox_mutexes", {"mutexes": ["Local\\example"]}),
    _entry(5, "sandbox_registry_ops", {"registry": [{"key": "HKLM\\Software\\Lab"}]}),
    _entry(6, "sandbox_signatures", {"signatures": [{"name": "writes a file"}]}),
    _entry(7, "sandbox_api_calls", {"apis": [{"api": "CreateFileW", "count": 3}]}),
    _entry(
        8,
        "sandbox_network",
        {
            "http": [
                {
                    "method": "GET",
                    "url": "http://files.example.test/a",
                    "host": "files.example.test",
                }
            ]
        },
    ),
]


def _report(ledger: list[LedgerEntry], **fields: Any) -> MalwareReport:
    identity = identity_from_ledger(
        ledger,
        sample_path=None,
        file_name="sample.exe",
        file_hash=DIGEST,
        file_type="pe",
        platform="Windows",
    )
    return MalwareReport(
        **{
            "identity": identity,
            "dynamic": dynamic_from_ledger(ledger),
            "static": static_from_ledger(ledger),
            "network": network_from_ledger(ledger),
            "run_summary": {"sandbox": {"status": "ok"}},
            **fields,
        }
    )


def _under(text: str, heading: str) -> str:
    return text.split(heading, 1)[1].split("\n#", 1)[0]


class TestTheReaderCarriesTheEntry:
    def test_each_block_of_the_sandbox(self) -> None:
        dynamic = dynamic_from_ledger(LEDGER)
        assert dynamic is not None
        (root,) = dynamic.process_tree
        assert root.evidence_ids == root.children[0].evidence_ids == ["ev_0002"]
        assert [op["evidence_ids"] for op in dynamic.file_operations] == [["ev_0004"], ["ev_0003"]]
        assert dynamic.registry_mods[0].evidence_ids == ["ev_0005"]
        assert dynamic.sandbox_signatures[0].evidence_ids == ["ev_0006"]
        assert dynamic.notable_apis[0]["evidence_ids"] == ["ev_0007"]

    def test_the_first_answer_that_lists_a_row_stands_for_the_ones_after_it(self) -> None:
        again = _entry(9, "sandbox_dropped_files", {"dropped": [{"path": "C:\\Lab\\a", "size": 4}]})
        dynamic = dynamic_from_ledger([*LEDGER, again])
        assert dynamic is not None
        (row,) = [op for op in dynamic.file_operations if op["operation"] == "write"]
        assert row["evidence_ids"] == ["ev_0003"]

    def test_a_fact_of_the_file(self) -> None:
        assert _report(LEDGER).identity.facts_from == dict.fromkeys(
            ("sha256", "md5", "size"), "ev_0001"
        )

    def test_an_observed_request(self) -> None:
        network = network_from_ledger(LEDGER)
        assert network is not None
        assert [url.evidence_ids for url in network.urls if url.source == "sandbox"] == [
            ["ev_0008"]
        ]

    def test_what_names_no_entry_is_dumped_as_it_was(self) -> None:
        assert "evidence_ids" not in ProcessNode(pid=1, ppid=0, name="a").model_dump()
        identity = SampleIdentity(hashes=FileHashes(sha256=DIGEST))
        assert "facts_from" not in identity.model_dump()
        assert "held_in" not in RansomNote().model_dump()
        assert "held_in" not in json.dumps(RansomNote.model_json_schema())


class TestTheTablePrintsIt:
    def test_the_bundle_says_one_source_once_under_the_table(self) -> None:
        text = MarkdownRenderer(layout=FULL).render(_report(LEDGER))
        for heading, entry in (
            ("Process tree", "ev_0002"),
            ("File operations", "ev_0003"),
            ("Mutexes", "ev_0004"),
            ("Registry modifications", "ev_0005"),
            ("Sandbox signatures", "ev_0006"),
            ("Notable APIs", "ev_0007"),
        ):
            assert _under(text, f"# {heading}").count(f"_Evidence: {entry}_") == 1, heading
        assert "| Size | 4,096 bytes (ev_0001) |" in text

    def test_the_report_says_it_as_a_note(self) -> None:
        text = MarkdownRenderer(layout=ANALYST).render(_report(LEDGER))
        assert "| Size | 4,096 bytes[[" in text
        assert "Commands the sample started _(observed)_[[" in text
        assert "| How found[[" in text
        (requests,) = [x for x in text.splitlines() if x.startswith("Requests")]
        assert "#cite-" in requests

    def test_rows_of_two_detonations_each_name_their_own(self) -> None:
        report = _report(LEDGER)
        assert report.dynamic is not None
        report.dynamic.file_operations = [
            {"operation": "write", "path": "C:\\Lab\\a", "size": 4, "evidence_ids": ["ev_0003"]},
            {"operation": "write", "path": "C:\\Lab\\b", "size": 4, "evidence_ids": ["ev_0009"]},
        ]
        full = MarkdownRenderer(layout=FULL).render(report)
        assert "| Path | Operation | API | Evidence |" in full
        assert "dropped (sandbox); ev_0009 |" in full
        analyst = MarkdownRenderer(layout=ANALYST).render(report)
        assert "| How found |" in analyst
        assert analyst.count("in the sandbox's dropped-files list[[") == 2

    @pytest.mark.parametrize("layout", [ANALYST, FULL])
    def test_a_report_stored_without_the_entries_prints_as_it_did(self, layout: Any) -> None:
        report = _report([])
        report.dynamic = dynamic_from_ledger(LEDGER)
        assert report.dynamic is not None
        report.dynamic.process_tree = [
            ProcessNode(pid=10, ppid=1, name="sample.exe", command_line="sample.exe")
        ]
        for row in [*report.dynamic.registry_mods, *report.dynamic.sandbox_signatures]:
            row.evidence_ids = []
        for op in [*report.dynamic.file_operations, *report.dynamic.notable_apis]:
            op.pop("evidence_ids")
        text = MarkdownRenderer(layout=layout).render(report)
        assert "_Evidence: " not in text
        assert "ev_000" not in text

    def test_an_unpublished_row_names_the_first_holders_and_counts_the_rest(self) -> None:
        from malspark.reporting.models import RowEntries
        from malspark.reporting.renderers.markdown import _Context, _held_in

        row = ConsolidatedIOC(
            type="Domain", value="a.example.test", context="", kind="domain", published="no: x"
        )
        report = _report([])
        ids = [f"ev_{n:04d}" for n in range(1, 6)]
        report.row_entries = [RowEntries(kind="domain", value="a.example.test", held_by=ids)]
        said = _held_in(row, _Context(report))
        assert said == "held in ev_0001, ev_0002, ev_0003 and 2 more"


def test_a_table_gets_a_column_only_where_its_rows_differ() -> None:
    assert one_source([["ev_1"], ["ev_1"]]) == ["ev_1"]
    assert one_source([["ev_1"], []]) == []
    assert one_source([]) == []
    assert sourced_table(["A"], [["x"], ["y"]], [["ev_1"], ["ev_1"]]) == [
        "| A |",
        "|---|",
        "| x |",
        "| y |",
        "",
        "_Evidence: ev_1_",
    ]
    assert sourced_table(["A"], [["x"], ["y"]], [["ev_1"], []])[2:] == [
        "| x | ev_1 |",
        "| y | - |",
    ]
    assert sourced_table(["A"], [["x"]], [[]]) == ["| A |", "|---|", "| x |"]


def test_a_file_two_answers_list_is_one_file_whatever_they_are() -> None:
    rows = [
        {"operation": "write", "sha256": "aa" * 32, "evidence_ids": ["ev_0003"]},
        {"operation": "write", "sha256": "aa" * 32, "evidence_ids": ["ev_0009"]},
    ]
    assert dropped_files_left_out(rows, 1) == 0


class TestTheNote:
    @staticmethod
    def _entries(*entries: LedgerEntry) -> EntryTexts:
        return EntryTexts.from_ledger(list(entries))

    def test_it_names_the_entry_that_holds_every_line(self) -> None:
        whole = _entry(1, "file_strings", {"strings": NOTE.splitlines()})
        part = _entry(2, "file_strings", {"strings": NOTE.splitlines()[:1]})
        assert entries_of_the_text(NOTE, self._entries(whole, part)) == ["ev_0001"]

    def test_an_entry_that_was_given_it_holds_nothing(self) -> None:
        given = _entry(1, "search_text", {"found": NOTE}, args={"text": NOTE})
        assert entries_of_the_text(NOTE, self._entries(given)) == []

    def test_a_short_text_and_one_nothing_holds_name_none(self) -> None:
        held = _entry(1, "file_strings", {"strings": ["readme"]})
        assert entries_of_the_text("readme", self._entries(held)) == []
        assert entries_of_the_text(NOTE, self._entries(held)) == []
        assert entries_of_the_text(NOTE, None) == []

    def test_it_is_printed_before_the_text(self) -> None:
        note = RansomNote(filename="README.txt", verbatim_content=NOTE, held_in=["ev_0001"])
        report = _report([], technical_analysis=TechnicalAnalysis(ransom_note=note))
        full = MarkdownRenderer(layout=FULL).render(report)
        assert "\nText [ev_0001]:\n\n```text\nYour files" in full
        assert "\nText[[" in MarkdownRenderer(layout=ANALYST).render(report)
        note.held_in = []
        assert "\nText" not in MarkdownRenderer(layout=FULL).render(report)

    def test_the_cost_grows_with_the_record(self) -> None:
        def _build(size: int) -> Any:
            lines = [f"line {n} of an answer" for n in range(size)]
            entries = self._entries(_entry(1, "file_strings", {"strings": lines}))
            entries_of_the_text(NOTE, entries)
            return entries

        assert_scales(_build, 20_000, lambda entries: entries_of_the_text(NOTE, entries))


def test_the_text_a_section_s_question_reads_holds_none_of_the_new_names() -> None:
    held = held_text(_report(LEDGER))
    assert not any(word in held for word in ("facts_from", "rows_from"))
    dumped = json.loads(held)
    assert dumped["dynamic"]["process_tree"]
    assert "evidence_ids" not in json.dumps([dumped["dynamic"], dumped["network"]])
