"""The names a capture's conversation carried change no row of the report.

A conversation lists the TLS server names and requests its packets carried, as
the client's own text. They stand in the capture entry's facts, in the text
printed from them and in what the run saw of the answer, and in none of those
places are they a sighting, a second source or a record of a value: the report
of a run whose capture lists them equals the report of the same run whose
capture lists none, but for the capture's own section. An entry that holds no
such name is read as it is.

Every value here is synthetic.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from malspark.agents.run_evidence_corpus import RunEvidenceCorpus
from malspark.analysis.pcap_summary import summary_text
from malspark.core.platform_sources import PACK_SOURCE
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import sandbox_facts_for_the_judge
from malspark.schemas.evidence import LedgerEntry, build_entry
from malspark.schemas.isr_models import AgentISR, Artifact
from tests.linear_cost import assert_scales

PEER = "8.8.8.8"
NAME = "relay-alpha-7f3c.top"
TLS = "relay-beta-7f3c.top"
ADDRESS = "185.199.110.77"
URL = f"http://{NAME}/gate"
SERVER = "mcp:network"

ASKED = [
    {"kind": "http", "method": "POST", "path": "/gate", "host": NAME, "count": 1},
    {"kind": "http", "method": "GET", "path": URL, "host": ADDRESS, "count": 2},
    {"kind": "tls", "name": TLS, "count": 1},
]


def _facts(asked: list[dict[str, Any]] | None) -> dict[str, Any]:
    row: dict[str, Any] = {
        "dst": PEER, "dport": 8080, "proto": "tcp", "packets": 1, "bytes": 140,
        "internal": ["10.0.0.2"], "packets_to_peer": 1, "bytes_to_peer": 140,
        "packets_from_peer": 0, "bytes_from_peer": 0,
    }  # fmt: skip
    if asked is not None:
        row |= {"asked": asked, "asked_not_listed": 4} if asked else {"asked": []}
    return {
        "packets_read": 1, "packets_in_capture": 1, "packet_limit": None, "bytes": 140,
        "duration_s": 0.0, "protocols": {"tcp": 1}, "conversations": [row], "sni": {},
        "beacons": [],
    }  # fmt: skip


def _entry(number: int, tool: str, output: Any, kind: str = "") -> LedgerEntry:
    """An entry of the pack, or of a tool server that declares its tool's ``kind``."""
    entry = build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent="network",
        tool=tool,
        args={},
        server=None,
        output=output if isinstance(output, str) else json.dumps(output, ensure_ascii=False),
        source=SERVER if kind else PACK_SOURCE,
    )
    return entry.model_copy(update={"facts": {"v": 1, "kind": kind}}) if kind else entry


def _capture(asked: list[dict[str, Any]] | None) -> LedgerEntry:
    facts = _facts(asked)
    return _entry(1, "pcap_summary", {"summary": summary_text(facts), "empty": False, **facts})


def _capture_text(asked: list[dict[str, Any]] | None) -> LedgerEntry:
    return _entry(2, "read_pcap_summary", summary_text(_facts(asked)), "packet_overview")


def _listing(cites: str = "") -> dict[str, Any]:
    rows = [["domain", NAME], ["domain", TLS], ["ip", ADDRESS], ["url", URL]]
    listed = Artifact(
        kind="endpoints", rows=rows, evidence_ids=[cites] if cites else [], source="network"
    )
    return {"network": AgentISR(agent_id="network", domain="network", artifacts=[listed])}


def _judged(*patterns: str) -> dict[str, Any]:
    return {
        "objects": [
            {
                "type": "indicator", "id": f"indicator--{n:08d}-0000-4000-8000-000000000000",
                "name": "c2", "pattern_type": "stix", "pattern": pattern,
                "indicator_types": ["malicious-activity"],
            }
            for n, pattern in enumerate(patterns)
        ]
    }  # fmt: skip


JUDGED = _judged(
    f"[domain-name:value = '{NAME}']",
    f"[domain-name:value = '{TLS}']",
    f"[ipv4-addr:value = '{ADDRESS}']",
    f"[url:value = '{URL}']",
)

HTTP_TOOL = _entry(
    3, "extract_http",
    f"1 of 1 packets in the capture read.\nto {PEER}:8080/tcp: POST /gate HTTP/1.1 | Host: {NAME}",
    "http",
)  # fmt: skip
SANDBOX = _entry(
    4, "sandbox_network",
    {"http": [{"host": NAME, "uri": "/gate", "method": "POST", "platform_process": "83",
               "sample_process_tree": True}],
     "tcp": [{"dst": ADDRESS, "dport": 80, "platform_process": "5",
              "sample_process_tree": False}]},
)  # fmt: skip
SWEEP = _entry(
    5, "iocs_from_file",
    {"iocs": [{"kind": "domain", "value": NAME}, {"kind": "url", "value": URL},
              {"kind": "ip", "value": ADDRESS}]},
)  # fmt: skip
STRINGS = _entry(6, "strings", {"strings": [NAME, URL, ADDRESS, TLS], "total": 4})

CASES: dict[str, dict[str, Any]] = {
    "nothing-beside": {},
    "listed": {"isrs": _listing()},
    "listed-citing-the-capture": {"isrs": _listing("ev_0001")},
    "judged": {"stix": JUDGED},
    "listed-and-judged": {"isrs": _listing(), "stix": JUDGED},
    "in-the-sandbox": {"isrs": _listing(), "stix": JUDGED, "beside": [SANDBOX]},
    "in-the-http-tool-s-answer": {"isrs": _listing(), "stix": JUDGED, "beside": [HTTP_TOOL]},
    "in-the-file": {"isrs": _listing("ev_0001"), "beside": [SWEEP, STRINGS]},
    "in-the-file-and-judged": {
        "isrs": _listing("ev_0001"),
        "stix": JUDGED,
        "beside": [SWEEP, STRINGS],
    },
    "everywhere": {
        "isrs": _listing("ev_0001"),
        "stix": JUDGED,
        "beside": [HTTP_TOOL, SANDBOX, SWEEP, STRINGS],
    },
}
CAPTURES: dict[str, Callable[[list[dict[str, Any]] | None], list[LedgerEntry]]] = {
    "facts": lambda asked: [_capture(asked)],
    "text": lambda asked: [_capture_text(asked)],
    "both": lambda asked: [_capture(asked), _capture_text(asked)],
}


def _build(
    ledger: list[LedgerEntry],
    isrs: dict[str, Any] | None = None,
    stix: dict[str, Any] | None = None,
    corpus: Any = None,
) -> Any:
    return MalwareReportBuilder(
        file_hash="a" * 64,
        file_name="fixture.bin",
        sample_path=None,
        sandbox_report={},
        reports={},
        isr_reports=isrs or {},
        stix_output=json.loads(json.dumps(stix or {"objects": []})),
        run_summary={},
        discussion_history=[],
        final_decision="Malware",
        overall_confidence=0.8,
        sample_platform="windows",
        sample_file_type="PE",
        evidence_ledger=ledger,
        evidence_corpus=corpus,
    ).build_deterministic()


def _remembered(ledger: list[LedgerEntry]) -> RunEvidenceCorpus:
    corpus = RunEvidenceCorpus(10**8)
    for entry in ledger:
        corpus.remember(entry.id, entry.tool, entry.output)
    return corpus


# When the report was made, and the capture's own section, which prints the names.
_ITS_OWN = ("generated_at", "front_matter", "version_history", "sections")


def _read(report: Any) -> dict[str, Any]:
    said = report.model_dump(mode="json")
    capture = {"tool:pcap_summary", "tool:read_pcap_summary"}
    others = [s for s in said["sections"] if s["source"] not in capture]
    return {k: v for k, v in said.items() if k not in _ITS_OWN} | {"others": others}


def _printed(report: Any) -> str:
    """The analyst report and its evidence bundle, but for the time they were made."""
    made = report.generated_at.isoformat()
    return "\n".join(
        MarkdownRenderer(layout=layout).render(report).replace(made, "")
        for layout in (ANALYST, BUNDLE)
    )


def _row(report: Any, value: str) -> Any:
    (row,) = [r for r in report.consolidated_iocs if r.value == value]
    return row


@pytest.mark.parametrize("remembered", [False, True], ids=["stored", "remembered"])
@pytest.mark.parametrize("capture", CAPTURES)
@pytest.mark.parametrize("case", CASES)
def test_the_report_reads_as_it_does_without_the_names(
    case: str, capture: str, remembered: bool
) -> None:
    given = dict(CASES[case])
    beside = given.pop("beside", [])
    without, named, none_read = (
        _build(ledger, **given, corpus=_remembered(ledger) if remembered else None)
        for asked in (None, ASKED, [])
        for ledger in [[*CAPTURES[capture](asked), *beside]]
    )
    assert _read(named) == _read(without)
    assert _read(none_read) == _read(without)
    # Rendered, they differ in the words of the capture's own lines alone.
    from malspark.analysis.pcap_summary import unasked_text

    printed = _printed(without)
    assert f'Host "{NAME.replace(".", "[.]")}"' in _printed(named)
    assert unasked_text(_printed(named)) == printed
    assert unasked_text(_printed(none_read)) == printed


def test_a_name_the_judge_keeps_is_published_beside_the_capture_that_carried_it() -> None:
    report = _build([_capture(ASKED)], _listing(), JUDGED)
    (domain,) = [d for d in report.network.domains if d.fqdn == NAME]
    assert domain.source == "analyst"
    assert _row(report, NAME).published == "yes: kept as an indicator by the judge's indicator"


def test_the_judge_is_told_the_same_of_a_value_before_the_report_is_built() -> None:
    path = "/var/tmp/gate7731.sh"
    named = [{"kind": "http", "method": "GET", "path": path, "host": NAME, "count": 1}]
    # A command line that only mentions the value: a fact the judge is asked about.
    mention = _entry(
        7, "sandbox_processes", {"processes": [{"pid": 9, "name": "a", "command_line": path}]}
    )
    dynamic = _build([mention]).dynamic

    def _told(asked: list[dict[str, Any]] | None) -> list[str]:
        entries = [_capture(asked), _capture_text(asked), mention]
        return [
            str(sandbox_facts_for_the_judge(None, dynamic, [], {}, ledger=held, cited=cites)(*of))
            for held in ([entries[0], mention], [entries[1], mention])
            for cites in ([], ["ev_0001", "ev_0002"])
            for of in [("path", path)]
        ]

    assert all(_told(None))
    assert _told(named) == _told(None)


def test_reading_the_text_costs_in_line_with_its_length() -> None:
    from malspark.analysis.pcap_summary import unasked_text

    def _text(size: int) -> str:
        return f"- {'a' * size} — {'; sent to it ' * size}\n" + "- 8.8.8.8:80/tcp — \n" * size

    assert_scales(_text, 20_000, unasked_text)


def test_a_stored_text_that_holds_a_value_still_holds_it() -> None:
    # No facts, and no name the summary's writer printed: the text is read whole.
    stored = _entry(1, "pcap_summary", {"summary": f"traffic to {NAME}", "empty": False})
    report = _build([stored], _listing(), JUDGED)
    assert [tuple(held) for held in report.tool_sightings[NAME]] == [("ev_0001", "pcap_summary")]


def test_an_entry_that_lists_no_name_is_read_as_it_is() -> None:
    from malspark.reporting.asked_names import AskedNames

    entries = [_capture(None), _capture_text(None), HTTP_TOOL, SANDBOX]
    names = AskedNames(entries)
    corpus = _remembered(entries)
    assert all(mine is given for mine, given in zip(names.ledger, entries, strict=True))
    assert names.corpus(corpus) is corpus and names.corpus(None) is None


def test_a_cut_answer_holds_no_name_either() -> None:
    from malspark.reporting.asked_names import AskedNames

    whole = _capture(ASKED)
    at = whole.output.index(NAME) + len(NAME) + 1
    cut = whole.model_copy(update={"output": whole.output[:at], "truncated": True})
    assert NAME in cut.output
    (read,) = AskedNames([cut]).ledger
    assert NAME not in read.output and NAME not in json.dumps(read.structured)


def test_the_text_without_the_names_is_the_text_of_a_row_that_lists_none() -> None:
    from malspark.analysis.pcap_summary import unasked_text

    bare = summary_text(_facts(None))
    assert unasked_text(summary_text(_facts(ASKED))) == bare
    assert unasked_text(summary_text(_facts([]))) == bare
    assert unasked_text(summary_text(_facts(ASKED)).lower()) == bare.lower()
    assert unasked_text(bare) == bare
