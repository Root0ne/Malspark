"""Every statement a model wrote in a report is listed once, with its place and its citations.

What the platform wrote itself is not in the list, a citation is read only where the writer
cites, and a statement written back at its place touches no other character. Every value here
is synthetic.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.extractors.capability_matrix import benign_technique_reason
from malspark.reporting.models import (
    C2Channel,
    CapabilityCell,
    ConfigItem,
    FileHashes,
    FlowStep,
    HostIdentifier,
    KeyFinding,
    MalwareReport,
    RansomNote,
    SampleIdentity,
    ServiceProcessKill,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.statements import (
    RECORD,
    SECTION,
    Place,
    Statement,
    by_place,
    cited_in,
    places_of,
    statements_in,
    statements_of,
    written_back,
)
from tests.linear_cost import assert_ratio


def _report(ta: TechnicalAnalysis | None = None, **fields: Any) -> MalwareReport:
    return MalwareReport(
        generated_at=datetime(2026, 1, 2, tzinfo=UTC),
        identity=SampleIdentity(
            hashes=FileHashes(sha256="a" * 64, md5="b" * 32, sha1="c" * 40),
            file_name="sample.bin",
            file_size_bytes=4096,
        ),
        technical_analysis=ta,
        **fields,
    )


def _text(text: str, **fields: Any) -> Place:
    return Place(id="discovery", label="5.8 Discovery", text=text, kind=SECTION, **fields)


def _said(text: str) -> list[str]:
    return [statement.text for statement in statements_in(_text(text))]


def _of(report: MalwareReport) -> dict[str, list[Statement]]:
    return by_place(statements_of(report))


# -- which texts are a model's ------------------------------------------------


def test_a_report_without_sections_has_no_statement_there() -> None:
    assert not [s for s in statements_of(_report()) if s.place != "executive_summary"]


def test_a_section_s_sentences_and_a_record_s_cells_are_listed_with_their_entries() -> None:
    report = _report(
        TechnicalAnalysis(
            discovery=TechnicalSubsection(
                title="Discovery",
                body="It lists drives [ev_0003]. It then waits.",
                evidence_refs=["ev_0003", "ev_0009"],
            ),
            execution_flow=[
                FlowStep(order=2, action="It encrypts files.", evidence_refs=["ev_0005"]),
                FlowStep(order=1, action="It reads its flags.", evidence_refs=["ev_0004"]),
            ],
            configuration=[
                ConfigItem(key="port", value="4443. or 8443", evidence_refs=["ev_0006"])
            ],
            host_identifiers=[
                HostIdentifier(
                    kind="mutex",
                    value="Global\\abc",
                    purpose="It keeps a second copy from running.",
                    evidence_refs=["ev_0007"],
                )
            ],
        ),
        key_findings=[KeyFinding(text="It encrypts files.", evidence_ids=["ev_0005"])],
        c2_channels=[
            C2Channel(name="main", endpoints=["a.example:4443"], evidence_refs=["ev_0008"])
        ],
    )
    held = _of(report)
    first, second = held["discovery"]
    assert (first.cites, first.of_record, first.kind) == (
        ("ev_0003",),
        ("ev_0003", "ev_0009"),
        SECTION,
    )
    assert (second.cites, second.of_paragraph) == ((), ("ev_0003",))
    assert (second.before, second.address) == (first.text, "discovery#2")
    assert [held[f"execution_flow.{n}"][0].of_record for n in (1, 2)] == [
        ("ev_0004",),
        ("ev_0005",),
    ]
    # A cell is one statement, however many marks it holds, and says what it is about.
    (port,) = held["configuration.1"]
    assert (port.text, port.subject, port.kind) == ("4443. or 8443", "port", RECORD)
    assert held["host_identifiers.1.value"][0].of_record == ("ev_0007",)
    assert held["key_findings.1"][0].of_record == ("ev_0005",)
    assert held["communications.1.endpoints.1"][0].of_record == ("ev_0008",)


def test_an_address_names_one_statement() -> None:
    report = _report(
        TechnicalAnalysis(
            service_process_kill=ServiceProcessKill(
                mechanism="It stops services. It ends processes.", kill_list=["one", "two"]
            ),
            shadow_copy_destruction=["remove all copies"],
        ),
        capabilities_narrative=["It reads. It writes.", "It waits."],
    )
    addresses = Counter(s.address for s in statements_of(report))
    assert max(addresses.values()) == 1
    assert {"service_process_kill.kill_list.2#1", "capabilities_narrative.2#1"} <= set(addresses)


def test_a_family_the_sandbox_named_is_no_model_s_statement() -> None:
    report = _report()
    report.attribution.family = "Nameless"
    report.attribution.family_source = "sandbox"
    assert "attribution.family" not in _of(report)
    report.attribution.family_source = "judge"
    assert "attribution.family" in _of(report)


def test_a_part_of_the_ransom_note_rests_on_the_entry_its_text_was_found_in() -> None:
    note = RansomNote(
        verbatim_content="Your files are locked.\n\nWrite to  a@b.example today.",
        sections=["Your files\nare locked.", "Write to a@b.example today.", "Write to a@b.ex"],
        held_in=["ev_0004"],
    )
    said = _of(_report(TechnicalAnalysis(ransom_note=note)))
    assert [said[f"ransom_note.sections.{n}"][0].of_record for n in (1, 2, 3)] == [
        ("ev_0004",),
        ("ev_0004",),
        (),
    ]
    note.held_in = []
    said = _of(_report(TechnicalAnalysis(ransom_note=note)))
    assert said["ransom_note.sections.1"][0].of_record == ()


def test_a_report_of_an_older_form_is_read() -> None:
    stored = _report(
        TechnicalAnalysis(discovery=TechnicalSubsection(title="Discovery", body="It runs."))
    ).model_dump(mode="json")
    for name in ("claims_in_force", "question_answers", "capabilities_narrative"):
        stored.pop(name, None)
    for name in ("host_identifiers", "execution_flow", "analyst_limitations"):
        stored["technical_analysis"].pop(name, None)
    assert [s.text for s in _of(MalwareReport.model_validate(stored))["discovery"]] == ["It runs."]


def test_a_value_and_the_label_a_model_gave_it_are_asked_about_as_one() -> None:
    report = _report(
        TechnicalAnalysis(
            configuration=[ConfigItem(key="Address it reports to", value="a.example")],
            discovery=TechnicalSubsection(title="Discovery", body="It runs."),
        ),
        c2_channels=[C2Channel(name="main", endpoints=["a.example:4443"])],
    )
    held = _of(report)
    (row,) = held["configuration.1"]
    assert (row.asked, row.text) == ("Address it reports to: a.example", "a.example")
    assert held["communications.1.endpoints.1"][0].asked == "main: a.example:4443"
    assert held["discovery"][0].asked == "It runs."


def test_the_category_the_judge_named_is_a_statement() -> None:
    assert _of(_report(malware_category="a quiet tool"))["malware_category"][0].text == (
        "a quiet tool"
    )
    for none in (None, "unknown"):
        assert "malware_category" not in _of(_report(malware_category=none))


@pytest.mark.parametrize(
    ("kept", "described", "expected"),
    [
        ("It calls X (twice).", "", {"kept": "It calls X (twice)."}),
        ("", "It reads.", {"described": "It reads."}),
        ("It does.", "It reads.", {"kept": "It does.", "described": "It reads."}),
    ],
)
def test_the_judge_s_words_on_a_technique_the_verdict_withholds_are_listed(
    kept: str, described: str, expected: dict[str, str]
) -> None:
    said = benign_technique_reason(
        f"the judge kept it when asked ({kept})" if kept else "",
        f"the judge described it: {described}" if described else "",
    )
    cell = CapabilityCell(
        tactic="TA0002",
        tactic_name="Execution",
        technique_id="T1134",
        technique_name="A thing",
        not_published=said,
    )
    held = {
        pid.removeprefix("attack_note.T1134."): " ".join(s.text for s in statements)
        for pid, statements in _of(_report(capability_matrix=[cell])).items()
        if pid.startswith("attack_note.")
    }
    assert held == expected
    # Listed as printed: a reason the table cuts is listed up to its cut.
    cell.not_published = benign_technique_reason(f"the judge kept it when asked ({'word ' * 90})")
    (cut,) = _of(_report(capability_matrix=[cell]))["attack_note.T1134.kept"]
    assert set(cut.text.split()) == {"word"} and len(cut.text) < 200
    # The entries its cut end names are its own all the same.
    cell.not_published = benign_technique_reason(
        f"the judge kept it when asked ({'word ' * 90}[ev_0004])"
    )
    (cut,) = _of(_report(capability_matrix=[cell]))["attack_note.T1134.kept"]
    assert "ev_0004" not in cut.text and "ev_0004" in (*cut.cites, *cut.of_record)


# -- the cut -------------------------------------------------------------------


def test_a_text_without_end_marks_is_one_statement() -> None:
    assert _said("it opens the file and reads it") == ["it opens the file and reads it"]


def test_a_heading_a_lead_in_and_an_empty_cell_state_nothing() -> None:
    text = "## What it does\n\nIt has two parts:\n- It reads.\n- It writes [ev_0001].\n"
    states = {s.text: s.states for s in statements_in(_text(text))}
    assert states["It has two parts:"] is False
    assert not any(states[said] for said in states if said.startswith("#"))
    assert sum(states.values()) == 2
    assert not any(s.states for s in statements_in(_text(" - ", whole=True)))
    assert statements_in(_text("  ", whole=True)) == []


def test_each_bullet_and_each_table_row_is_a_paragraph_of_its_own() -> None:
    text = "- It reads [ev_0001]. It waits.\n- It writes.\n\n| a | b |\n| --- | --- |\n| c | d |"
    held = statements_in(_text(text))
    waits = next(s for s in held if s.text == "It waits.")
    writes = next(s for s in held if "writes" in s.text)
    assert (waits.of_paragraph, writes.of_paragraph) == (("ev_0001",), ())
    assert not any(s.states for s in held if s.text.startswith(("| a", "| ---")))


def test_a_table_row_is_one_statement() -> None:
    text = "| a | b |\n| --- | --- |\n| It runs. It waits. | c. d |\n| e | f |\n\nIt | ends. Now."
    said = [s.text for s in statements_in(_text(text)) if s.states]
    assert said == ["| It runs. It waits. | c. d |", "| e | f |", "It | ends.", "Now."]


def test_a_citation_after_the_end_mark_is_the_sentence_s_before_it() -> None:
    first, second = statements_in(_text("It runs. [ev_0002] It stops."))
    assert (first.cites, second.cites, second.text) == (("ev_0002",), (), "It stops.")
    first, second = statements_in(_text("It runs. [ev_0002] shows it."))
    assert (first.cites, second.cites) == ((), ("ev_0002",))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Seen [ev_0002, ev_0001; ev_0002].", ("ev_0002", "ev_0001")),
        ("Seen in ev_0004 and EV_0003.", ("ev_0004", "ev_0003")),
        # An id the run never issued is listed as written: the run's entries decide it.
        ("Seen [ev_9999].", ("ev_9999",)),
        # What a sample wrote cites nothing, a code span that holds ids alone does.
        ('It prints "see [ev_0005] now".', ()),
        ("It prints `[ev_0005] ok`.", ()),
        ("Seen `[ev_0005]`.", ("ev_0005",)),
        ("Nothing is cited.", ()),
    ],
)
def test_ids_are_read_where_the_writer_cites(text: str, expected: tuple[str, ...]) -> None:
    assert cited_in(text) == expected


def test_other_scripts_are_cut_and_written_back() -> None:
    text = "Файл читается [ev_0001]. Затем он ждёт.\n它读取文件。它等待。"
    place = _text(text)
    held = statements_in(place)
    assert held[0].cites == ("ev_0001",)
    assert written_back(place, {s.number: s.text for s in held}) == text


# -- writing back --------------------------------------------------------------

_MIXED = "It runs [ev_0001].  It `a. b` waits.\n\n- One.\n- Two. Three.\n\n| x | y |\n"


def test_a_statement_written_back_touches_no_other_character() -> None:
    place = _text(_MIXED)
    held = statements_in(place)
    assert written_back(place, {}) == _MIXED
    assert written_back(place, {s.number: s.text for s in held}) == _MIXED
    for one in held:
        marker = "- " if one.text.startswith("- ") else ""
        assert written_back(place, {one.number: "NEW"}) == (
            _MIXED[: one.start] + marker + "NEW" + _MIXED[one.end :]
        )


def test_a_statement_written_anew_keeps_its_list_marker() -> None:
    place = _text("- One. Two.\n* Three.\n\nFour.")
    held = {s.text: s.number for s in statements_in(place)}
    said = {held["- One."]: "New.", held["* Three."]: "- Newer.", held["Four."]: "- 4."}
    assert written_back(place, said) == "- New. Two.\n* Newer.\n\n- 4."
    # A cell that opens like a list is its writer's own text.
    assert written_back(_text("- a", whole=True), {1: "b"}) == "b"


def test_a_statement_leads_to_its_place() -> None:
    report = _report(
        TechnicalAnalysis(
            discovery=TechnicalSubsection(title="Discovery", body="It runs. It waits. It ends.")
        )
    )
    _first, second, _third = _of(report)["discovery"]
    assert second.stands_in is not None and second.stands_in.write is not None
    second.stands_in.write(written_back(second.stands_in, {second.number: "It sleeps."}))
    assert [s.text for s in _of(report)["discovery"]] == ["It runs.", "It sleeps.", "It ends."]


def test_a_place_writes_into_the_report() -> None:
    report = _report(
        TechnicalAnalysis(
            discovery=TechnicalSubsection(title="Discovery", body="It runs. It waits."),
            configuration=[ConfigItem(key="port", value="4443")],
            ransom_note=RansomNote(filename="note.txt", sections=["who", "how"]),
        ),
        capabilities_narrative=["It reads.", "It writes."],
    )
    for place in places_of(report):
        if place.write is not None and place.id != "discovery":
            place.write(f"new {place.id}")
    ta = report.technical_analysis
    assert ta is not None and ta.discovery is not None and ta.ransom_note is not None
    assert ta.configuration[0].value == "new configuration.1"
    assert ta.ransom_note.sections == ["new ransom_note.sections.1", "new ransom_note.sections.2"]
    assert report.capabilities_narrative == [f"new capabilities_narrative.{n}" for n in (1, 2)]
    place = next(p for p in places_of(report) if p.id == "discovery")
    assert place.write is not None
    place.write(written_back(place, {1: "It ran."}))
    assert ta.discovery.body == "It ran. It waits."


# -- cost ------------------------------------------------------------------------


def _many(count: int) -> Place:
    return _text(" ".join(f"It writes part {n} of the file [ev_{n:04d}]." for n in range(count)))


def test_ten_thousand_sentences_cost_what_their_number_costs() -> None:
    small, large = _many(2_500), _many(10_000)
    assert len(statements_in(large)) == 10_000
    assert_ratio(lambda: statements_in(small), lambda: statements_in(large), limit=8)
    assert_ratio(
        lambda: written_back(small, {n: "x" for n in range(1, 2_500, 2)}),
        lambda: written_back(large, {n: "x" for n in range(1, 10_000, 2)}),
        limit=8,
    )


@pytest.mark.parametrize(
    "unit",
    [
        "-",
        "|-",
        "x. | ",
        "\n| a. b |",
        "\n- a. b.",
        "\n- a.\n\n  b.",
        "\n - a.\n  - b.\n\n  c.",
        '"',
        "`",
        "[ev_0001",
        "[",
        "**a",
        "1. ",
        "\n",
        "[ev_0001] ",
    ],
)
def test_a_hostile_text_costs_what_its_length_costs(unit: str) -> None:
    small, large = (_text("| a |\n" + unit * (n // len(unit)) + "x") for n in (200_000, 800_000))
    statements_in(large)
    assert_ratio(lambda: statements_in(small), lambda: statements_in(large), limit=9)
    anew = [(place, {s.number: "x" for s in statements_in(place)}) for place in (small, large)]
    assert_ratio(lambda: written_back(*anew[0]), lambda: written_back(*anew[1]), limit=9)
