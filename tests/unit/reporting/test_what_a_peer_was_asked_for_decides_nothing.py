"""The names a capture's conversation carried change no row of the report.

A conversation lists the TLS server names and requests its packets carried, as
the client's own text. They stand in the capture entry's facts, in the text
printed from them and in what the run saw of the answer, and in none of those
places are they a sighting, a second source or a record of a value: the report
of a run whose capture lists them equals the report of the same run whose
capture lists none, but for the capture's own section and the words that say
only a conversation's names hold a value. That stands wherever the answer is
read: stored whole, cut, blanked by the byte budget or read page by page. An
entry that holds no such name is read as it is.

Every value here is synthetic.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

import pytest

from malspark.agents._indicator_denylists import whole_value_in
from malspark.agents.mcp_client import TRUNCATION_MARKER
from malspark.agents.run_evidence_corpus import RunEvidenceCorpus, beside_key
from malspark.agents.tool_answer_clearing import paged_answer
from malspark.analysis.pcap_summary import summary_text
from malspark.core.platform_sources import PACK_SOURCE
from malspark.llm.context_window import no_room_sentence
from malspark.reporting.asked_names import AskedNames
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import publishes, sandbox_facts_for_the_judge
from malspark.reporting.row_entries import HELD_IN_NO_ANSWER
from malspark.schemas.evidence import LedgerEntry, build_entry, not_shown_record
from malspark.schemas.isr_models import AgentISR, Artifact
from tests.linear_cost import assert_scales

PEER = "8.8.8.8"
NAME = "relay-alpha-7f3c.top"
TLS = "relay-beta-7f3c.top"
ADDRESS = "185.199.110.77"
URL = f"http://{NAME}/gate"
PATH = "/var/tmp/gate7731.sh"
SERVER = "mcp:network"

ASKED = [
    {"kind": "http", "method": "POST", "path": PATH, "host": NAME, "count": 1},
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


def _entry(number: int, tool: str, output: Any, kind: str = "", **cut: Any) -> LedgerEntry:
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
        **cut,
    )
    return entry.model_copy(update={"facts": {"v": 1, "kind": kind}}) if kind else entry


def _capture(asked: list[dict[str, Any]] | None) -> LedgerEntry:
    facts = _facts(asked)
    return _entry(1, "pcap_summary", {"summary": summary_text(facts), "empty": False, **facts})


def _capture_over_lines(asked: list[dict[str, Any]] | None) -> LedgerEntry:
    """The capture's facts as a tool server writes them, spread over lines."""
    facts = json.loads(_capture(asked).output)
    return _entry(1, "pcap_summary", json.dumps(facts, ensure_ascii=False, indent=2), "pcap")


def _capture_text(asked: list[dict[str, Any]] | None) -> LedgerEntry:
    return _entry(2, "read_pcap_summary", summary_text(_facts(asked)), "packet_overview")


def _blanked(entry: LedgerEntry) -> LedgerEntry:
    """The entry as the byte budget leaves it: no answer, which the run's own copy still holds."""
    return entry.model_copy(update={"output": "", "structured": None, "truncated": True})


def _pages(text: str, size: int = 90) -> list[str]:
    """An answer read page by page, as ``read_evidence`` gives it."""
    length = len(text.encode())
    return [paged_answer(text, None, at, size) for at in range(0, length, size)]


# What the run read of an entry: its answer, then each page of it.
Read = dict[str, list[str]]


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
              {"kind": "ip", "value": ADDRESS}, {"kind": "path", "value": PATH}]},
)  # fmt: skip
STRINGS = _entry(6, "strings", {"strings": [NAME, URL, ADDRESS, TLS, PATH], "total": 5})

CASES: dict[str, dict[str, Any]] = {
    "nothing-beside": {},
    "listed": {"isrs": _listing()},
    "listed-citing-the-capture": {"isrs": _listing("ev_0001")},
    "judged": {"stix": JUDGED},
    "listed-and-judged": {"isrs": _listing(), "stix": JUDGED},
    "in-the-sandbox": {"isrs": _listing(), "stix": JUDGED, "beside": [SANDBOX]},
    "in-the-http-tool-s-answer": {"isrs": _listing(), "stix": JUDGED, "beside": [HTTP_TOOL]},
    "in-the-file": {"isrs": _listing("ev_0001"), "beside": [SWEEP, STRINGS]},
    "in-the-file-citing-the-text": {"isrs": _listing("ev_0002"), "beside": [SWEEP, STRINGS]},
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


def _cut_and_paged(entry: LedgerEntry) -> tuple[LedgerEntry, Read]:
    """A blanked entry whose answer the model got cut, and then read page by page."""
    return _blanked(entry), {entry.id: [entry.output[:120], *_pages(entry.output)]}


def _unshown_and_paged(entry: LedgerEntry) -> tuple[LedgerEntry, Read]:
    """An entry whose answer the conversation had no room for, then read page by page."""
    unshown = {"output": not_shown_record(9_000), "structured": None, "truncated": True}
    read = {entry.id: [no_room_sentence(9_000), *_pages(entry.output)]}
    return entry.model_copy(update=unshown), read


# The capture's entries as stored, and what the run read of the ones that are not stored whole.
CAPTURES: dict[str, Callable[[list[dict[str, Any]] | None], list[tuple[LedgerEntry, Read]]]] = {
    "facts": lambda asked: [(_capture(asked), {})],
    "text": lambda asked: [(_capture_text(asked), {})],
    "both": lambda asked: [(_capture(asked), {}), (_capture_text(asked), {})],
    "blanked-facts": lambda asked: [
        (_blanked(_capture(asked)), {"ev_0001": [_capture(asked).output]})
    ],
    "blanked-text": lambda asked: [
        (_blanked(_capture_text(asked)), {"ev_0002": [_capture_text(asked).output]})
    ],
    "paged-facts": lambda asked: [_cut_and_paged(_capture(asked))],
    "paged-text": lambda asked: [_cut_and_paged(_capture_text(asked))],
    "unshown-facts": lambda asked: [_unshown_and_paged(_capture(asked))],
    "unshown-facts-over-lines": lambda asked: [_unshown_and_paged(_capture_over_lines(asked))],
    "unshown-text": lambda asked: [_unshown_and_paged(_capture_text(asked))],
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


def _remembered(ledger: list[LedgerEntry], read: Read | None = None) -> RunEvidenceCorpus:
    corpus = RunEvidenceCorpus(10**8)
    for entry in ledger:
        answer, *pages = (read or {}).get(entry.id, [entry.output])
        corpus.remember(entry.id, entry.tool, answer)
        for at, page in enumerate(pages):
            corpus.remember(f"{entry.id}@{at}+", entry.tool, page)
    return corpus


# When the report was made, the capture's own section, which prints the names, and the record of
# which values only they hold.
_ITS_OWN = ("generated_at", "front_matter", "version_history", "sections", "peers_asked")
# The words that say it, beside a search that found the value in none.
_ONLY_ASKED = re.compile(
    r" and set apart what a capture's conversation asked its peer for in ev_\d{4} \(\w+\)"
    r"(?:, ev_\d{4} \(\w+\))*"
    r"|(only) what a capture's conversation asked its peer for holds it \([^)]*\)"
)


def _unsaid(text: str) -> str:
    return _ONLY_ASKED.sub(
        lambda found: "no tool answer in this run holds it" if found.group(1) else "", text
    )


def _read(report: Any) -> dict[str, Any]:
    said = report.model_dump(mode="json")
    capture = {"tool:pcap_summary", "tool:read_pcap_summary"}
    others = [s for s in said["sections"] if s["source"] not in capture]
    kept = {k: v for k, v in said.items() if k not in _ITS_OWN} | {"others": others}
    return dict(json.loads(_unsaid(json.dumps(kept))))


def _printed(report: Any) -> str:
    """The analyst report and its evidence bundle, but for the time they were made."""
    made = report.generated_at.isoformat()
    return _unsaid(
        "\n".join(
            MarkdownRenderer(layout=layout).render(report).replace(made, "")
            for layout in (ANALYST, BUNDLE)
        )
    )


def _row(report: Any, value: str) -> Any:
    (row,) = [r for r in report.consolidated_iocs if r.value == value]
    return row


@pytest.mark.parametrize("remembered", [False, True], ids=["stored", "remembered"])
@pytest.mark.parametrize("capture", CAPTURES)
@pytest.mark.parametrize("case", CASES)
def test_the_report_reads_as_it_does_without_the_names(
    case: str, capture: str, remembered: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A published value that only such a name holds names the capture as its entry, and one
    # nothing holds is withheld (the test below): left out here, on both sides.
    monkeypatch.setattr("malspark.reporting.export_gate.names_nothing", lambda *_held: False)
    monkeypatch.setattr("malspark.reporting.row_entries._asked_in", lambda *_row: [])
    given = dict(CASES[case])
    beside = given.pop("beside", [])

    def _built(asked: list[dict[str, Any]] | None) -> Any:
        stored = CAPTURES[capture](asked)
        ledger = [*(entry for entry, _read_of_it in stored), *beside]
        read = {eid: texts for _entry_, of_it in stored for eid, texts in of_it.items()}
        return _build(ledger, **given, corpus=_remembered(ledger, read) if remembered else None)

    without, named, none_read = (_built(asked) for asked in (None, ASKED, []))
    assert _read(named) == _read(without)
    assert _read(none_read) == _read(without)
    # Rendered, they differ in the words of the capture's own lines alone.
    from malspark.analysis.pcap_summary import unasked_text

    printed = _printed(without)
    if capture in ("facts", "text", "both"):
        assert f'Host "{NAME.replace(".", "[.]")}"' in _printed(named)
    assert unasked_text(_printed(named)) == printed
    assert unasked_text(_printed(none_read)) == printed


def test_a_name_the_judge_keeps_is_published_beside_the_capture_that_carried_it() -> None:
    report = _build([_capture(ASKED)], _listing(), JUDGED)
    (domain,) = [d for d in report.network.domains if d.fqdn == NAME]
    assert domain.source == "analyst"
    row = _row(report, NAME)
    assert row.published == "yes: kept as an indicator by the judge's indicator"
    assert row.evidence_ids == ["ev_0001"]


def test_a_name_the_judge_keeps_that_no_entry_holds_is_not_published() -> None:
    row = _row(_build([_capture([])], _listing(), JUDGED), NAME)
    assert HELD_IN_NO_ANSWER in str(row.published)
    assert not publishes(row.published)


@pytest.mark.parametrize("asked", [ASKED, []], ids=["asked", "not-asked"])
def test_a_url_another_tool_s_answer_states_in_parts_is_published_on_it(asked: Any) -> None:
    row = _row(_build([_capture(asked), HTTP_TOOL], _listing(), JUDGED), URL)
    assert publishes(row.published)
    assert row.evidence_ids == ["ev_0003"]


APART = "what a capture's conversation asked its peer for"


def test_a_value_only_a_conversation_asked_for_is_said_to_be_that() -> None:
    # No search is said to have found it nowhere: the entries that hold it are named.
    both = [_capture(ASKED), _capture_text(ASKED)]
    listed, judged = _build(both, _listing()), _build(both, stix=JUDGED)
    said = _row(listed, NAME).published
    assert said.endswith(
        f"found it in none and set apart {APART} in "
        "ev_0001 (pcap_summary), ev_0002 (read_pcap_summary)"
    )
    entries = "ev_0001 pcap_summary, ev_0002 read_pcap_summary"
    assert f"; only {APART} holds it ({entries}), and" in _row(judged, NAME).published
    # An answer to a query for it is named beside them.
    asked = _entry(9, "get_domain_report", {"domain": NAME}).model_copy(
        update={"args": {"domain": NAME}}
    )
    listed, judged = (
        _build([_capture(ASKED), asked], isrs, stix)
        for isrs, stix in ((_listing(), None), (None, JUDGED))
    )
    assert _row(listed, NAME).published.endswith(
        f"set apart ev_0009 (get_domain_report) and {APART} in ev_0001 (pcap_summary)"
    )
    assert (
        f"; only the answer to a query for it (ev_0009 get_domain_report) and {APART} "
        "(ev_0001 pcap_summary) hold it, and"
    ) in _row(judged, NAME).published


def test_a_value_an_answer_holds_is_not_said_to_be_asked_for_alone() -> None:
    held = _build([_capture(ASKED), HTTP_TOOL], _listing(), JUDGED)
    assert NAME not in held.peers_asked and TLS in held.peers_asked
    assert "peers_asked" not in _build([_capture([])], _listing(), JUDGED).model_dump()


def test_the_judge_is_told_the_same_of_a_value_before_the_report_is_built() -> None:
    path = PATH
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


def _in_a_model_s_words(text: str) -> tuple[LedgerEntry, Any]:
    """The capture's entry whose answer passed the output limit and a model wrote in its place."""
    entry = _entry(1, "pcap_summary", text, chars_dropped=9_000)
    assert entry.truncated
    return entry, _remembered([entry])


@pytest.mark.parametrize("opening", ["", "## Capture overview\n\n", "# "])
def test_prose_a_model_wrote_of_a_capture_lends_no_name(opening: str) -> None:
    entry, corpus = _in_a_model_s_words(f"{opening}The host asked {PEER} for {NAME}.")
    names = AskedNames([entry])

    (read,) = names.ledger
    assert read.output == "" and names.corpus(corpus).text_for(entry.id) == ""
    assert names.corpus(corpus).parts_of_entry(entry.id) == ()
    # What the search could not read is named beside its result, not claimed searched.
    assert names.asked_for({}, [("domain", NAME)]) == {}
    report = _build([entry], _listing())
    assert report.answers_not_searched == [(entry.id, entry.tool)]


_LISTED = f'[{{"peer": "{PEER}", "note": "{NAME}"}}'


@pytest.mark.parametrize(
    ("answer", "cut"),
    [
        pytest.param(f"flows: {PEER} {NAME}{TRUNCATION_MARKER}", {}, id="hard-cut"),
        pytest.param(f"{_LISTED}, {{{TRUNCATION_MARKER}", {}, id="cut-list"),
        pytest.param(f"{_LISTED}]", {}, id="shortened-list"),
        pytest.param(json.dumps({"flows": [NAME], "kept": 1}), {}, id="shortened-document"),
        # A tool's own whole text: the platform cut the text embedded beside it.
        pytest.param(
            f"flows: {PEER} {NAME}",
            {"chars_dropped": 0, "documents": "Notes.", "documents_dropped": 400},
            id="whole-beside-a-cut-text",
        ),
        # The same where none of that text had room: the entry says whose the cut characters were.
        pytest.param(
            f"flows: {PEER} {NAME}",
            {"chars_dropped": 0, "documents": "", "documents_dropped": 400},
            id="whole-beside-a-text-left-out",
        ),
    ],
)
def test_a_cut_answer_of_another_shape_is_read_as_far_as_it_goes(
    answer: str, cut: dict[str, Any]
) -> None:
    entry = _entry(1, "pcap_overview", answer, "pcap", **{"chars_dropped": 9_000, **cut})
    assert entry.truncated and entry.chars_dropped
    assert AskedNames([entry]).ledger == [entry]
    report = _build([entry], _listing())
    assert [tuple(held) for held in report.tool_sightings[NAME]] == [("ev_0001", "pcap_overview")]


@pytest.mark.parametrize("dropped", [0, 400])
def test_such_prose_beside_an_embedded_text_lends_no_name(dropped: int) -> None:
    beside = f"Notes.\n- {PEER}:80/tcp"
    entry = _entry(
        1,
        "pcap_overview",
        f"The host asked {PEER} for {NAME}.",
        "pcap",
        chars_dropped=9_000,
        documents=beside,
        documents_dropped=dropped,
    )
    (read,) = AskedNames([entry]).ledger
    assert (read.output, read.embedded_text) == ("", beside)
    report = _build([entry], _listing())
    assert report.answers_not_searched == [(entry.id, entry.tool)]
    assert not report.tool_sightings.get(NAME)


def test_an_embedded_text_beside_such_prose_is_read_without_the_names() -> None:
    beside = _capture_text(ASKED).output
    entry = _entry(1, "pcap_overview", "Prose.", "pcap", chars_dropped=9_000, documents=beside)
    assert NAME in entry.embedded_text
    (read,) = AskedNames([entry]).ledger
    assert read.output == "" and read.embedded_text and NAME not in read.embedded_text


@pytest.mark.parametrize(("embedded", "read_as"), [("", ""), ("Notes.", f"flows: {NAME}")])
def test_an_entry_that_does_not_say_whose_the_cut_was_is_read_by_its_texts(
    embedded: str, read_as: str
) -> None:
    entry = _entry(
        1, "pcap_overview", f"flows: {NAME}", "pcap", documents=embedded, documents_dropped=400
    )
    stored = entry.model_dump(mode="json")
    del stored["documents_dropped"]
    older = LedgerEntry.model_validate(stored)
    assert older.documents_dropped is None
    (read,) = AskedNames([older]).ledger
    assert read.output == read_as


def test_a_later_page_of_facts_behind_such_prose_keeps_no_name() -> None:
    facts = _capture(ASKED).output
    prose = "## Capture overview\n\nOne conversation."
    entry = _entry(1, "pcap_summary", prose, chars_dropped=9_000)
    corpus = _remembered([entry], {entry.id: [prose, *_pages(facts)]})
    assert NAME not in AskedNames([entry]).corpus(corpus).text_of_entry(entry.id)


def test_an_entry_that_lists_no_name_is_read_as_it_is() -> None:
    from malspark.reporting.asked_names import AskedNames

    entries = [_capture(None), _capture_text(None), HTTP_TOOL, SANDBOX]
    names = AskedNames(entries)
    assert all(mine is given for mine, given in zip(names.ledger, entries, strict=True))
    assert names.corpus(None) is None
    read = {entry.id: [entry.output, *_pages(entry.output)] for entry in entries}
    corpus = _remembered(entries, read)
    corpus.remember(beside_key("ev_0001"), "pcap_summary", f'said beside it: "{NAME}"')
    deciding = names.corpus(corpus)
    for entry in entries:
        assert deciding.parts_of_entry(entry.id) == corpus.parts_of_entry(entry.id)
        assert deciding.text_of_entry(entry.id) == corpus.text_of_entry(entry.id)
    beside = beside_key("ev_0001")
    assert deciding.text_for(beside) == corpus.text_for(beside) != ""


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


# A capture whose texts are cut anywhere below. The second conversation asked for texts that
# hold what the facts' JSON and the printed words are written with.
QUOTED = "relay-epsilon-7f3c.top"
HOSTILE = [
    {
        "kind": "http",
        "method": "GET",
        "path": '/a"]},[{\\n- b\\',
        "host": f'{QUOTED}"; (',
        "count": 1,
    },
    {"kind": "tls", "name": "relay-gamma-7f3c.top", "in_part": True, "count": 12},
]
SEEN = {"8.8.8.8": 443, "8.8.4.4": 80, "9.9.9.9": 53}
SNI = "relay-delta-7f3c.top"


def _long_capture() -> dict[str, Any]:
    asked = [ASKED, HOSTILE, []]
    rows = [
        {**_facts(asked[at])["conversations"][0], "dst": dst, "dport": SEEN[dst]}
        for at, dst in enumerate(SEEN)
    ]
    beacon = {"dst": "1.0.0.1", "dport": 443, "proto": "tcp", "callbacks": 5, "interval_s": 2.0}
    facts = {**_facts(None), "conversations": rows, "sni": {SNI: 3}, "beacons": [beacon]}
    return {"summary": summary_text(facts), "empty": False, **facts}


# Values only the conversations' names and requests hold, and the ones the capture recorded.
ONLY_ASKED = (NAME, TLS, ADDRESS, URL, PATH, "relay-gamma-7f3c.top", QUOTED)
RECORDED = (*SEEN, "1.0.0.1", SNI)
# How the answer is written: the facts on one line, spread over lines, and as printed.
WRITTEN: dict[str, Callable[[], str]] = {
    "facts": lambda: json.dumps(_long_capture(), ensure_ascii=False),
    "facts-in-ascii": lambda: json.dumps(_long_capture()),
    "facts-over-lines": lambda: json.dumps(_long_capture(), ensure_ascii=False, indent=2),
    "text": lambda: str(_long_capture()["summary"]),
    "text-of-a-tool-that-answers-facts": lambda: str(_long_capture()["summary"]),
}
# What a part that begins inside the answer is read from: its first whole line, or in the
# facts its first key that no name or request has.
_FIRST_WHOLE = {
    "facts": re.compile(r'(?<=[^\\])\\n|"(?:empty|packets\w*|dst|dport|asked\w*|sni|beacons)"'),
    "text": re.compile("\n"),
}


def _without_what_was_asked(text: str) -> str:
    """``text`` with every place a name or request is written in blanked out, at its length."""
    blank = text
    for value in (*(v for v in ONLY_ASKED), *(str(HOSTILE[0][k]) for k in ("path", "host"))):
        for written in {value, json.dumps(value)[1:-1], json.dumps(json.dumps(value)[1:-1])[1:-1]}:
            blank = blank.replace(written, "\x00" * len(written))
    return blank


@pytest.mark.parametrize("lowered", [False, True], ids=["as-written", "lower-cased"])
@pytest.mark.parametrize("written", WRITTEN)
def test_a_text_cut_anywhere_holds_no_name_and_keeps_every_address(
    written: str, lowered: bool
) -> None:
    from malspark.reporting.asked_names import AskedNames

    whole = WRITTEN[written]()
    whole = whole.lower() if lowered else whole
    blank = _without_what_was_asked(whole)
    length = len(whole)
    # Every third place, and each place right after a backslash: inside an escaped character.
    cuts = [(0, end) for end in range(1, length) if end % 3 == 1 or whole[end - 1] == "\\"]
    cuts += [(start, length) for start in range(1, length, 3)]
    cuts += [(start, end) for start in range(1, length, 41) for end in range(start + 1, length, 59)]
    tool, kind = (
        ("pcap_summary", "") if written != "text" else ("read_pcap_summary", "packet_overview")
    )
    entry = _blanked(_entry(1, tool, whole, kind))
    names = AskedNames([entry])
    # What the run holds of the answer beside the part: its beginning, that it was not
    # shown, or nothing.
    begun, unshown = whole[:40], no_room_sentence(length)
    for start, end in cuts:
        piece = whole[start:end]
        page_of_it = (
            f"[read_evidence: bytes {start}-{end} of {length} of the stored answer]\n{piece}"
        )
        parts = [(answer, page_of_it) for answer in ((begun, unshown, "") if start else (unshown,))]
        if not start:
            parts += [(piece, ""), (piece + TRUNCATION_MARKER, "")]
        for answer, page in parts:
            if start and answer != begun and written == "text-of-a-tool-that-answers-facts":
                # Without its beginning an answer is what its kind says: here, the facts.
                continue
            corpus = RunEvidenceCorpus(10**8)
            corpus.remember("ev_0001", tool, answer)
            corpus.remember("ev_0001@1+", tool, page)
            read = names.corpus(corpus).text_of_entry("ev_0001")
            held = [value for value in ONLY_ASKED if whole_value_in(value, read)]
            assert not held, (start, end, answer[:40], held)
            first = _FIRST_WHOLE[written.partition("-")[0]].search(piece)
            begins = 0 if not start else first.start() if first else len(piece)
            recorded = blank[start:end][begins:]
            lost = [
                value
                for value in RECORDED
                if whole_value_in(value, recorded) and not whole_value_in(value, read)
            ]
            assert not lost, (start, end, answer[:40], lost)
