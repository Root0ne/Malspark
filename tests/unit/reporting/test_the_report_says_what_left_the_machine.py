"""The report prints the run's disclosure block in Appendix B, and only where it was recorded.

A run summary that carries the record prints its sentences, in the markdown
and in the HTML made from it, with the footnote that says what "this machine"
covers; one stored without it, or with a record that was not built, prints no
block, so a stored report renders as it did. A host the run's own settings
addressed (as the record keeps them) prints as configured; any other host the
record holds prints defanged, whatever the process's settings say now. The
enrichment that follows a report is named in it, then what it asked.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

import pytest

from malspark.analysis.disclosure import (
    FOOTNOTE_SENTENCE,
    INTRO_SENTENCE,
    NOT_BUILT_REPORTING_OFF,
    disclosure_record,
    enrichment_source_row,
    not_built,
    rdap_row,
    upload_record,
    with_enrichment,
    with_enrichment_asked,
)
from malspark.reporting.models import FileHashes, MalwareReport, SampleIdentity
from malspark.reporting.renderers.markdown import MarkdownRenderer

SNAPSHOT = {
    "llm.provider": "openai",
    "llm.openai.base_url": "https://llm.example.org/v1",
    "sandbox.triage.base_url": "https://sandbox.example.net/api",
    "memory.backend": "memory",
}
GENERATED_AT = datetime(2026, 9, 1, tzinfo=UTC)
TOKENS = {
    "llm_calls": 3,
    "per_agent": {"static": {"llm_calls": 3, "models": {"openai/x @ https://llm.example.org": 3}}},
}


def _report(run_summary: dict) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64)),
        verdict="Malware",
        run_summary=run_summary,
        generated_at=GENERATED_AT,
    )


def _record(snapshot: dict | None = None) -> dict:
    return disclosure_record(
        SNAPSHOT if snapshot is None else snapshot,
        tokens=TOKENS,
        agents=["static"],
        uploads=[upload_record("triage", submitted=True, host="sandbox.example.net")],
    )


def _appendix(markdown: str) -> str:
    return markdown.split("Run summary", 1)[1].split("\n## Appendix C", 1)[0]


def _rendered(record: dict) -> str:
    return _appendix(
        MarkdownRenderer().render(_report({"final_decision": "Malware", "disclosure": record}))
    )


def test_a_recorded_disclosure_prints_in_the_run_summary_appendix() -> None:
    appendix = _rendered(_record())

    assert INTRO_SENTENCE in appendix
    assert (
        "- Model prompts: `llm.example.org` (outside this machine) received 3 calls (static 3)."
        in appendix
    )
    assert (
        "- Sample upload: the sample was submitted once to the `triage` sandbox at "
        "`sandbox.example.net` (outside this machine)."
    ) in appendix
    assert appendix.count(FOOTNOTE_SENTENCE) == 1
    assert appendix.rstrip().endswith(FOOTNOTE_SENTENCE)


def test_a_host_the_runs_settings_did_not_address_prints_defanged() -> None:
    record = _record({k: v for k, v in SNAPSHOT.items() if not k.startswith("sandbox.")})

    appendix = _rendered(record)

    assert record["addressed"] == ["llm.example.org"]
    assert "`llm.example.org`" in appendix
    assert "sandbox.example.net" not in appendix
    assert "`sandbox[.]example[.]net`" in appendix


def test_what_prints_as_configured_is_read_from_the_record_never_the_process_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A later render of a stored run prints the hosts its own run addressed, and only those."""
    from malspark.core import config

    record = _record()
    before = _rendered(record)

    def _refused() -> None:
        raise AssertionError("the renderer read the process's settings")

    monkeypatch.setattr(config, "get_settings", _refused)
    assert _rendered(record) == before
    assert "`sandbox.example.net`" in before


def test_the_html_report_carries_the_block() -> None:
    from malspark.reporting.renderers.html import HtmlRenderer

    html = HtmlRenderer().render(
        _report({"final_decision": "Malware", "disclosure": _record()}), nonce="fixed"
    )

    assert "<strong>Disclosure:</strong>" in html
    assert "<code>llm.example.org</code> (outside this machine) received 3 calls" in html


@pytest.mark.parametrize("held", [None, not_built(NOT_BUILT_REPORTING_OFF)])
def test_a_summary_without_a_built_record_prints_no_block(held: dict | None) -> None:
    summary = {"final_decision": "Malware", "elapsed_seconds": 12.0}
    without = MarkdownRenderer().render(_report(summary))
    marked = MarkdownRenderer().render(
        _report(summary if held is None else {**summary, "disclosure": held})
    )

    assert "Disclosure" not in without
    assert marked == without
    # The record is the only thing the block adds to the appendix.
    with_record = MarkdownRenderer().render(_report({**summary, "disclosure": _record()}))
    head = _appendix(with_record).split(INTRO_SENTENCE, 1)[0].rstrip("\n")
    assert head == _appendix(without).rstrip("\n")


def test_a_run_that_stayed_local_says_so_and_what_that_rests_on() -> None:
    record = disclosure_record(
        {
            "llm.provider": "openai",
            "llm.openai.base_url": "http://127.0.0.1:8080/v1",
            "memory.backend": "memory",
        },
        tokens={
            "llm_calls": 1,
            "per_agent": {
                "judge": {"llm_calls": 1, "models": {"openai/q @ http://127.0.0.1:8080": 1}}
            },
        },
        agents=["judge"],
        runtimes={"http://127.0.0.1:8080": "llama.cpp /props"},
    )

    appendix = _rendered(record)

    assert (
        "- Nothing left this machine. This rests on: every model endpoint in this run's "
        "settings is a local address that answered as a model runtime: `127.0.0.1` "
        "(llama.cpp /props) (a local address that answered as a model runtime is taken as "
        "running here, and a tunnel or proxy to a remote runtime cannot be told apart); the "
        "case-memory store is kept in the process or not configured; "
        "no lookup was asked, and tracing is off."
    ) in appendix


def test_the_enrichment_queued_after_the_report_is_named_then_what_it_asked() -> None:
    local = disclosure_record(
        {
            "llm.provider": "openai",
            "llm.openai.base_url": "http://127.0.0.1:8080/v1",
            "memory.backend": "memory",
        },
        tokens={
            "llm_calls": 1,
            "per_agent": {
                "judge": {"llm_calls": 1, "models": {"openai/q @ http://127.0.0.1:8080": 1}}
            },
        },
        agents=["judge"],
        runtimes={"http://127.0.0.1:8080": "llama.cpp /props"},
    )
    assert local["nothing_left"] is True
    source = enrichment_source_row("intel", kinds=["domain", "ip"], hosts=["api.intel.example"])
    queued = with_enrichment(local, [rdap_row(), source])

    appendix = _rendered(queued)

    assert queued["nothing_left"] is False
    assert "Nothing left this machine" not in appendix
    assert (
        "- Enrichment: a follow-up job queued after this report may send the report's public "
        "domains and addresses to RDAP (ip) at `rdap.arin.net` (the ARIN bootstrap alone: a "
        "referral to a regional registry is not followed), with no key; source `intel` "
        "(domain, ip) at `api.intel.example`. "
        "What it sends is added here once it has run."
    ) in appendix

    asked = with_enrichment_asked(
        queued,
        [
            {"source": "rdap", "host": "rdap.arin.net", "kinds": {"ip": 2}, "why": ""},
            {"source": "intel", "host": "api.intel.example", "kinds": {"domain": 1}, "why": ""},
        ],
    )
    assert asked["nothing_left"] is False
    assert (
        "- Enrichment: the follow-up job asked `api.intel.example` (outside this machine) "
        "about domain 1 (source `intel`); `rdap.arin.net` (outside this machine) about ip 2 "
        "(RDAP, the ARIN bootstrap alone: a referral to a regional registry is not followed)."
    ) in _rendered(asked)


# ``(markdown, html with the nonce "fixed")`` as dev 0517a43e renders the stored runs,
# none of which carries the record. Re-pinned when a sample's, a tool's or a
# finding's text came to print escaped (F7): every line that changed holds one
# of Markdown's own characters. haiku4 re-pinned when an analyst's listing came
# to be read by its headings (AUD-43): its six persistence rows headed "Type |
# Value | Offset" no longer print the offset as the payload.
# Re-pinned when every IOC-table row came to carry a publish answer and the
# export to name the sample by its identity digests (T-344, T-345): a dropped file's
# digest row the record names no process for now prints its refusal, so does
# a command line, the sample's indicator adds its SHA-1 and MD5, its imphash
# is an anomalous-activity indicator of its own, and an indicator's reason is
# read from the rebuilt table.
# Re-pinned when §10.2's introduction came to say that each draft rule's body
# is printed as written, its network values not defanged (T-357): that one
# line is the only change in each run's Markdown and HTML.
# run4 re-pinned when a key finding came to print only the entries its text
# does not cite itself (T-337): its eight key findings each wrote their
# citations into the sentence, and those lines are the only change.
# Re-pinned when Appendix A came to draw held code whole as listings and to say
# under a section with a value cut where it is whole, and the methodology to say
# code is never cut (T-384): only Appendix A and Appendix D changed.
# Re-pinned when the report model's host identifier table came to mark each
# row the IOC table publishes and its footer to say the table publishes
# nothing itself (T-386): only that table's marked rows and footer changed.
# Re-pinned when no table cell of the body came to be cut (T-399): the only
# changes are body cells that ended in … printed whole, the methodology's
# sentence about cut values, and the HTML print stylesheet's fixed table layout.
# Re-pinned when a decoded text the pack spells with a closing ``\x5c`` came to
# print as the text (T-493): run4, run5 and run7 print ``\Registry\Machine\``
# where they printed ``\Registry\Machine\x5c``, and nothing else changed.
# haiku4 and local8 re-pinned when the commands table came to list only what
# descends from a process running the sample (T-494): explorer.exe under
# sihost.exe leaves the table, which has no row left and is not printed; nothing else
# changed.
# Re-pinned when the product took its new name (T-576): the HTML's generator
# line names Malspark; with the previous name each HTML digest is the one
# pinned before, and the Markdown did not change.
# Re-pinned when the debate's last mean claim confidence came to be printed
# under its own label (T-662): that one line of the run summary appendix is the
# only change in run5, run7, local8 and haiku4's Markdown and HTML; run4 carries no debate figure.
# Re-pinned when the report model's host identifier table came to print the
# publish rule's answer for each row in a Published column, its footer saying
# so: that table's rows and footer are the only change in each run.
# Re-pinned when every surface came to print a technique's evidence as one set
# (T-597): the ATT&CK table's Evidence cells are the only change. A rule's entry
# the stored mapping does not list is named "rule matches", and a mapping that
# stores its sources (haiku4, run5, run7) lists the entries among them.
# run5's Markdown and HTML re-pinned when a count of trimmed ledger entries came
# to take the verb its number takes (T-749): "1 of 350 ledger entries was
# trimmed" is the only change; no other stored run prints a count of one.
# The Markdown re-pinned when text of the sample, a tool, a sandbox or the
# operator came to be written by the inline rule and every list item and step
# by the block-start rule (T-735): characters Markdown reads gain a backslash
# in the evidence appendix and the run summary, and the HTML, read from it,
# did not change.
# A stored run's Markdown re-pinned when a sentence quoting the mediator's words came
# to keep the writing of model prose again (T-735): those lines of the run
# summary are the only change, and the HTML did not change.
# A stored run's Markdown and HTML re-pinned when a tool's failure message came to be
# written by the inline rule (T-735): each backtick it holds is printed as a
# character in the tool failures list, the only change.
# A stored run's Markdown and HTML re-pinned when a platform sentence quoting a
# model's words, alone or with a value, came to be written whole as text
# (T-735): in the validation findings, retry and mediator lines each
# backtick, star and backslash the record holds is printed as a character and
# a pair no longer forms a code span, the only change.
# A stored run's Markdown re-pinned when a judge's reason in the ATT&CK table
# came to be written as text, cut and marked on its characters (T-735): each
# backtick and backslash of the reason is printed as a character, the only
# change.
# A stored run's Markdown re-pinned when a judge's reason in the run summary's
# corroboration table came to be written as text (T-735): each character Markdown
# reads in the reason gains a backslash in that table, the only change, and the
# HTML did not change.
# The Markdown and HTML re-pinned for the rules of T-780 and T-811, and haiku4's also for T-781: a
# platform sentence about every row it speaks of is a count of those rows where they hold an
# exception, and each cut a page makes to a technique's reason is counted in a line under the
# ATT&CK section, with where each reason stands whole (T-780); the context cell of a sandbox
# address the publish rule places in no tree states the sentence of the row's own publish answer
# (T-811); the reputation header cell names each count the lookup's record holds and states no
# fraction (T-781). Those are the only changes.
# The Markdown and HTML re-pinned when a publish answer came to be given as its parts (T-782b):
# a public DNS resolver's §9 row states the resolver first and the sandbox's fact after it, a
# listed row's states the judge's test with its why and the listing after them, and a cell beside
# such a value states its refusing parts. Those are the only changes.
# local8's Markdown and HTML re-pinned when a mark of a value the run does not publish came to be
# labelled from the render's own reading of its sentence (T-782b): the mark states the refusing
# parts the render's IOC table gives the value. That is the only change.
# run4's and run5's Markdown and HTML re-pinned when a value the string sweep holds and nothing
# admitted came to be refused with the row it is from and what the rule's lookup found (T-782c):
# the one such path row, in the strings table and in §9's table, is the only change.
# The Markdown and HTML re-pinned when a host row no record of which the publish rule could
# place came to say what the rule found (T-782d): each such digest row in §9's table is the
# only change.
# The Markdown and HTML re-pinned when every clause of a strings refusal came to name its
# finding as the publish rule's and its row by what the row records (T-782c): the one such
# path row, in the strings table and in §9's table, is the only change.
# The Markdown and HTML re-pinned when a sandbox address row's refusal came to say what the
# publish rule read in the flow rows to it, under one subject for every network row (T-811):
# read from its stored file, each such row with no reading prints "the publish rule placed no
# flow to it inside the sample's process tree" and each disputed one "the publish rule found a
# flow to it made by …", wherever the row's answer or its context cell prints. Those are the
# only changes.
# haiku4's and local8's Markdown and HTML re-pinned when a disputed address row read from its
# stored file, with no reading of its flow rows, came to say the publish rule "counted flows to
# it as made by" its processes, with no count of flows and no word of the other flows to it
# (T-811): that row's answer and context cell are the only change.
# run7's Markdown and HTML re-pinned when the line under an analyst's table the report reads no
# value of came to say so (T-780): that line is the only change.
# The Markdown and HTML digests also move with the sandbox lines, which count the rows of the
# list each was read from (C49, C47), the ATT&CK table's note on the sources that table marks
# `(rule match)` (T-845), the line over an analyst's table of values, which counts its rows by
# where the values it types as an indicator are (C15), and the methodology's sentence on where
# the JSON report holds the text a page cut was made from (T-780).
# Re-pinned when every count of the sandbox's signatures a report prints came to be the rows
# its signature table prints (T-882): a stored report that holds each signature row twice
# prints the table's count in the two lines saying what the held sandbox report lists.
# haiku4 re-pinned when the note on a technique whose cited sources are placed nowhere came to
# say what such a citation shows is not counted: those words are the only change.
# Re-pinned when section 5 came to list of each rule engine the matched rules a finding or a
# published technique names, with what a match says and how many further rules matched; when a
# count of the sandbox's network rows came to name their kinds; and when the validator's
# findings on what a claim describes came to be counted instead of printed, their code no
# longer in the technique table.
# Re-pinned when the matched rules section 5 does not name came to be counted and nothing more
# said of them: the end of each engine's line is the only change.
# The runs that hold a sandbox's command line were re-pinned when its row came to call the
# platform's number of the process one ("process 97", where it read "pid 97"): that cell is the
# only change.
# run4 re-pinned when the table of the sandbox's command lines came to count, in one line under
# it, the command lines it does not list and why: that line is the only change.
# haiku4 re-pinned when a technique one of whose citations is tied to no row of the record came to
# be called a capability without the words "not observed", and such a citation to be described so:
# those words, in the technique table, are the only change.
# local8 re-pinned when the mark on an address the run did not publish came to name the indicator
# table, where the reason stands in full, and no longer repeated it: that mark is the only change.
# haiku4 and run7 re-pinned when the mark of an execution step of several sentences came to name
# the step's entries as the whole step's: those step lines are the only change.
# Re-pinned when the mark on a technique's status came to say in words what its check found
# (haiku4, run5 and run7: "unresolved: its claim reads as saying the behaviour is absent"; local8:
# "an id not in the ATT&CK catalogue", "no technique of this file's platform"), where it named
# the check, and the note under a table with a cut value no longer to say that no code is cut:
# those cells and those notes are the only change.
# run7 and haiku4 re-pinned when the mark on an execution step came to say "the step cites" for
# "whole step": those lines, eight and thirteen, are the only change.
STORED_RENDERS = {
    "run7": ("d8c3d3793d88a67f", "af250ed8051c679c"),
    "run5": ("d9413c05f0420505", "40d6d68c1d4fb077"),
    "run4": ("b837b70cd968ae0b", "32e83b2d42a1accf"),
    "local8": ("85492a96212b8836", "560019555f185069"),
    "haiku4": ("5c0523306d51cf6f", "46717d070eef3fde"),
}


@pytest.mark.parametrize("run", sorted(STORED_RENDERS))
def test_a_stored_run_renders_as_it_did_before_the_block(run: str) -> None:
    from malspark.reporting.renderers import HtmlRenderer
    from tests.unit.reporting.test_an_entry_without_a_source_is_read_as_before import (
        _benchmark,
    )

    root = _benchmark()
    if root is None or not (root / run / "report.json").is_file():
        pytest.skip("the stored benchmark runs are not on this machine")
    data = json.loads((root / run / "report.json").read_text())
    assert "disclosure" not in (data.get("run_summary") or {})
    report = MalwareReport.model_validate(data)

    markdown = MarkdownRenderer().render(report)
    html = HtmlRenderer().render(report, nonce="fixed")

    digests = tuple(hashlib.sha256(text.encode()).hexdigest()[:16] for text in (markdown, html))
    assert digests == STORED_RENDERS[run]
    assert INTRO_SENTENCE not in markdown
