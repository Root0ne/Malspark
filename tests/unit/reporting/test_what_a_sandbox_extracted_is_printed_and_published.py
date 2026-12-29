"""What a sandbox extracted by itself reaches the report and the exports from the record.

A note's text and the addresses in it stood in the report only where an
analyst asked for the item and a writer copied it whole; one run of a sample
published the addresses and the next did not.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from malspark.pipeline.validation import flow_voice_violations
from malspark.reporting.composer import _INSTRUCTIONS, ReportComposer, _note_instruction
from malspark.reporting.defang import defang
from malspark.reporting.detection_signatures import build_detection_rules
from malspark.reporting.evidence_bundles import sandbox_entry_ids, sandbox_item_observation
from malspark.reporting.models import (
    ConsolidatedIOC,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    RansomNote,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer, _sandbox_held_sentence
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer, publishes
from malspark.schemas.evidence import LedgerEntry
from tests.unit._extracted_runs import (
    CHAT,
    LEAK,
    NOTE,
    NOTE_ITEM,
    NOTE_PLACE,
    WALLET_SHOP,
    entry,
    report_of,
)
from tests.unit._ledger_helpers import entry as ledger_entry


def _rows(report: MalwareReport) -> dict[str, ConsolidatedIOC]:
    return {row.value: row for row in report.consolidated_iocs or [] if row.kind != "hash"}


def _published(report: MalwareReport) -> set[str]:
    return {value for value, row in _rows(report).items() if publishes(row.published)}


def _host(url: str) -> str:
    return url.removeprefix("http://")


def _printed(report: MalwareReport) -> str:
    return MarkdownRenderer(layout=ANALYST).render(report)


def _bundle(report: MalwareReport) -> str:
    return MarkdownRenderer(layout=BUNDLE).render(report)


def _stix(report: MalwareReport) -> str:
    return ExtendedSTIXRenderer().render(report).model_dump_json()


def test_the_entry_it_was_read_in_is_an_observation_to_cite() -> None:
    """An item cited by its own id is one, so a step citing the entry is not asked for another."""
    report = report_of(entry("ev_0003", [NOTE_ITEM]))
    index = SimpleNamespace(holds_items=True, known=lambda one: one == "ext:1")
    observed = sandbox_item_observation(report, index)  # type: ignore[arg-type]
    assert observed is not None and observed("ext:1")
    assert sandbox_entry_ids(report) == ["ev_0003"]
    step = {"order": 1, "voice": "observed", "action": "x", "evidence_refs": ["ev_0003"]}
    assert flow_voice_violations({"steps": [step]}, sandbox_entry_ids(report)) == []


# ---------------------------------------------------------------------------
# The indicators
# ---------------------------------------------------------------------------


class TestTheAddresses:
    def test_a_stated_address_is_published_under_a_malicious_verdict(self) -> None:
        report = report_of(entry("ev_0003", [NOTE_ITEM]))
        assert _published(report) == {CHAT, LEAK, _host(CHAT), _host(LEAK)}
        row = _rows(report)[CHAT]
        assert row.source == "extracted" and row.evidence_ids == ["ev_0003"]
        assert row.published == "yes: the sandbox extracted it (ext:1), ev_0003"
        assert row.context == (
            f"extracted by the sandbox from {NOTE_PLACE}; an extracted value, not a recorded "
            "contact"
        )
        assert CHAT in _stix(report) and WALLET_SHOP not in _stix(report)

    @pytest.mark.parametrize("verdict", ["Benign"])
    def test_none_is_published_under_a_benign_verdict(self, verdict: str) -> None:
        report = report_of(entry("ev_0003", [NOTE_ITEM]), verdict=verdict)
        assert _published(report) == set()
        assert "the verdict is Benign" in str(_rows(report)[CHAT].published)
        assert CHAT not in _stix(report)

    def test_one_a_text_only_mentions_is_a_row_that_is_not_published(self) -> None:
        answer = str(_rows(report_of(entry("ev_0003", [NOTE_ITEM])))[WALLET_SHOP].published)
        assert answer.startswith("no: ") and "only inside a text" in answer

    def test_an_ordinary_host_is_stopped_as_everywhere(self) -> None:
        items = [{"config": {"update": "https://www.microsoft.com/en-us/", "gate": "10.0.0.5:443"}}]
        assert _published(report_of(entry("ev_0003", items))) == set()

    def test_a_host_of_a_configuration_is_published_with_its_port(self) -> None:
        items = [{"config": {"c2": ["relay.example7731.com:8443"]}}]
        row = _rows(report_of(entry("ev_0003", items)))["relay.example7731.com"]
        assert publishes(row.published) and "port 8443" in row.context

    def test_a_drafted_rule_calls_an_extracted_address_no_server(self) -> None:
        items = [{"config": {"c2": ["45.77.12.9:443"]}}]
        drafts = build_detection_rules(report_of(entry("ev_0003", items)))
        (body,) = [rule.body for rule in drafts if "45.77.12.9" in rule.body]
        assert "published because the sandbox extracted it (ext:1), ev_0003" in body
        assert "C2" not in body and "[45.77.12.9]" in body

    def test_two_detonations_with_the_same_item_give_one_row_with_both_entries(self) -> None:
        report = report_of(entry("ev_0003", [NOTE_ITEM]), entry("ev_0009", [NOTE_ITEM], "d2"))
        (item,) = report.extracted
        assert item.ids == ["ext:1", "d2/ext:1"]
        assert _rows(report)[CHAT].evidence_ids == ["ev_0003", "ev_0009"]

    def test_a_value_another_entry_holds_stays_one_row_with_every_entry(self) -> None:
        from malspark.schemas.evidence import EvidenceCounter

        strings = ledger_entry("strings", {"strings": [CHAT, "x"], "total": 2}, EvidenceCounter())
        iocs = LedgerEntry(
            id="ev_0002",
            tool="extract_iocs_from_file",
            agent="pipeline",
            output=json.dumps({"iocs": [{"kind": "url", "value": CHAT}]}),
            structured={"iocs": [{"kind": "url", "value": CHAT}]},
            seq=2,
        )
        report = report_of(strings, iocs, entry("ev_0003", [NOTE_ITEM]))
        same = [row for row in report.consolidated_iocs or [] if row.value == CHAT]
        assert len(same) == 1 and publishes(same[0].published)
        assert "ev_0003" in same[0].evidence_ids and len(same[0].evidence_ids) > 1


# ---------------------------------------------------------------------------
# The table and the note
# ---------------------------------------------------------------------------


class TestTheTable:
    def test_both_documents_print_it_beside_the_configuration(self) -> None:
        report = report_of(entry("ev_0003", [NOTE_ITEM]))
        printed, bundle = _printed(report), _bundle(report)
        for text in (printed, bundle):
            assert "What the sandbox extracted" in text
            assert defang(CHAT, "url") in text and CHAT not in text
            assert "a text of" in text
        assert defang(WALLET_SHOP, "url") in bundle
        assert "1 address only a text names" in printed

    def test_the_report_says_before_it_that_no_channel_was_described(self) -> None:
        printed = _printed(report_of(entry("ev_0003", [NOTE_ITEM])))
        section = printed[printed.index("No command-and-control channel was described") :]
        assert 0 < section.index("6.2 Configuration") < section.index("What the sandbox extracted")

    def test_the_sentence_on_the_sandbox_counts_what_it_extracted_too(self) -> None:
        report = report_of(entry("ev_0003", [NOTE_ITEM]))
        extracted = "1 item it extracted by itself, stating 3 URLs"
        assert _sandbox_held_sentence(report) == f"The sandbox is the source of {extracted}."
        report.network = NetworkIOCs(
            domains=[NetworkDomain(fqdn="time.example.org", source="sandbox")]
        )
        held = f"the source of 1 domain, and of {extracted}"
        assert _sandbox_held_sentence(report) == f"The sandbox is {held}."
        assert f"- Sandbox: {held}" in _bundle(report)

    def test_the_report_s_table_is_short_and_counts_the_rest(self) -> None:
        items = [{"config": {f"key{at}": f"value {at}"}} for at in range(60)]
        report = report_of(entry("ev_0003", items))
        printed, bundle = _printed(report), _bundle(report)
        assert printed.count("| `config.key") == 25 and "35 more rows" in printed
        assert bundle.count("| `config.key") == 60

    def test_the_bundle_fences_a_long_text_no_fence_of_it_closes(self) -> None:
        text = "line\n```\n# forged heading\n| a | b |\n````\n\x1b[2J" + "y" * 400
        bundle = _bundle(report_of(entry("ev_0003", [{"config": {"script": text}}])))
        at = bundle.index("# forged heading")
        assert "`````text" in bundle[:at] and "`````" in bundle[at:]
        assert "\x1b" not in bundle and "\\x1b[2J" in bundle

    def test_a_run_whose_sandbox_extracted_nothing_prints_nothing_of_it(self) -> None:
        report = report_of()
        assert "extracted" not in report.model_dump(mode="json")
        for text in (_printed(report), _bundle(report)):
            assert "sandbox extracted" not in text


def _note(text: str | None, **over: Any) -> RansomNote:
    return RansomNote(verbatim_content=text, **over)


class TestTheNote:
    @pytest.mark.parametrize(
        "copy",
        [
            NOTE,
            NOTE[:900],
            " ".join(NOTE.split()),
            NOTE.replace("Your files were taken", "Your file was taken"),
            None,
            "none",
            "See ext:1",
            "The whole text of the note stands in the entry ev_0003.",
        ],
        ids=[
            "whole",
            "cut",
            "reflowed",
            "one word wrong",
            "empty",
            "placeholder",
            "pointer",
            "remark",
        ],
    )
    def test_the_text_is_the_record_s_whatever_the_writer_copied(self, copy: str | None) -> None:
        report = report_of(entry("ev_0003", [NOTE_ITEM]), note=_note(copy, filename="R.txt"))
        bundle, printed = _bundle(report), _printed(report)
        assert "The text as the sandbox extracted it: ext:1" in bundle
        assert "Your files were taken" in bundle and "The data is published at" in bundle
        assert "Your file was taken" not in bundle
        # The report cuts it, and names each address the cut part holds.
        assert "The data is published at" not in printed
        (cut,) = [one for one in printed.splitlines() if "The note is cut here" in one]
        assert defang(LEAK, "url") in cut and defang(CHAT, "url") not in cut

    def test_the_heading_names_the_sandbox_where_the_note_is_all_there_is(self) -> None:
        def heading(note: RansomNote | None) -> str:
            text = _bundle(report_of(entry("ev_0003", [NOTE_ITEM]), note=note))
            return next(line for line in text.splitlines() if line.startswith("### 5.9 "))

        assert heading(None).endswith("· _Observed in sandbox_")
        for written in (RansomNote(filename="READ.txt"), RansomNote(company_id_hash="a1" * 8)):
            assert heading(written).endswith("· _Written by the report model_")

    def test_a_note_no_writer_described_is_printed(self) -> None:
        assert "Your files were taken" in _printed(report_of(entry("ev_0003", [NOTE_ITEM])))

    def test_of_two_notes_none_is_printed_and_both_are_named(self) -> None:
        other = {"path": "C:\\other.txt", "ransom_note": "Another text of some words here.\n" * 9}
        report = report_of(entry("ev_0003", [NOTE_ITEM, other]), note=_note("none"))
        printed = _printed(report)
        assert "extracted 2 notes" in printed and "ext:1" in printed and "ext:2" in printed
        assert "Your files were taken" not in printed and "Another text of" not in printed
        # The writer's reference says which one is meant.
        report = report_of(
            entry("ev_0003", [NOTE_ITEM, other]), note=_note(None, evidence_ref="ev_0003 ext:2")
        )
        assert "Another text of" in _printed(report)

    def test_a_note_only_the_writer_holds_is_printed_as_written(self) -> None:
        text = "Pay the synthetic team or lose everything, they wrote.\n" * 100
        report = report_of(note=_note(text))
        assert text.strip() in _bundle(report)
        assert "The note is cut here at 4,000" in _printed(report)

    def test_a_citation_inside_the_note_is_no_citation(self) -> None:
        item = {"path": "a", "ransom_note": "Pay as told in [ev_0001] today, friend.\n" * 3}
        assert "[ev_0001] today" in _printed(report_of(entry("ev_0003", [item])))


# ---------------------------------------------------------------------------
# What the report model is asked
# ---------------------------------------------------------------------------


class _Writer:
    """Answers the note's section with ``answer`` and every other with nothing."""

    def __init__(self, answer: dict[str, Any]) -> None:
        self.answer = answer
        self.asked: list[str] = []

    async def ainvoke(self, messages: list[Any], **_: Any) -> Any:
        from langchain_core.messages import AIMessage

        text = "\n".join(str(one.content) for one in messages)
        if "The evidence for the ransom_note section follows." not in text:
            return AIMessage(content="{}")
        self.asked.append(text)
        return AIMessage(content=json.dumps(self.answer))


def _composed(answer: dict[str, Any], *ledger: LedgerEntry) -> tuple[_Writer, MalwareReport]:
    import asyncio

    report = report_of(*ledger)
    report.technical_evidence = {
        "static": [{"tool_name": "list_strings", "symbol": "", "output": "RESTORE.example.txt"}]
    }
    writer = _Writer(answer)
    with patch(
        "malspark.reporting.composer.structured_output_supported_for_llm", return_value=False
    ):
        composer = ReportComposer(llm=writer, per_section_timeout=30)  # type: ignore[arg-type]
        asyncio.run(composer.compose(report, {}, concurrent=False))
    return writer, report


class TestTheInstruction:
    def test_without_an_extracted_note_it_is_the_one_it_was(self) -> None:
        assert _note_instruction(report_of()) == _INSTRUCTIONS["ransom_note"]
        configured = report_of(entry("ev_0003", [{"config": {"mutex": "Synth7"}}]))
        assert _note_instruction(configured) == _INSTRUCTIONS["ransom_note"]

    def test_it_names_the_entry_and_not_the_text(self) -> None:
        asked = _note_instruction(report_of(entry("ev_0003", [NOTE_ITEM])))
        assert "ev_0003 ext:1" in asked and "Your files were taken" not in asked

    @pytest.mark.parametrize(
        "answer",
        [
            {"filename": "R.txt", "evidence_ref": "ev_0003 ext:1"},
            {"evidence_ref": "ev_0003"},
            {"filename": "R.txt", "verbatim_content": NOTE[:700]},
            {},
        ],
        ids=["named", "only named", "copied", "nothing"],
    )
    def test_the_report_holds_the_record_s_text(self, answer: dict[str, Any]) -> None:
        writer, report = _composed(answer, entry("ev_0003", [NOTE_ITEM]))
        assert writer.asked and "ev_0003 ext:1" in writer.asked[0]
        assert report.technical_analysis is not None
        note = report.technical_analysis.ransom_note
        assert note is not None and note.verbatim_content == NOTE.strip()
        assert note.filename == answer.get("filename")
        assert note.evidence_ref == "ev_0003 ext:1"
