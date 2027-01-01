"""What the analysis left open leaves the sections and is listed in the evidence bundle.

"The callers were not read" and "how the file was obtained is not recorded" say how far the
analysis went and are no finding on the file. Code takes the two forms out of the finished prose,
a whole sentence or the clause at its end, and keeps them for the bundle. A caveat on a finding, a
behaviour denied, what a program, a text or a run does and a value named nowhere else stay. Every
text and id is made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.reporting import open_points
from malspark.reporting.absence_answers import leaves_unsettled
from malspark.reporting.models import (
    CommandRow,
    ConfigItem,
    DefensiveRecommendation,
    EvidenceIndexRow,
    FlaggedStatement,
    FlowStep,
    KeyFinding,
    MalwareReport,
    QuestionAnswer,
    TechnicalSubsection,
    TechniqueProcedure,
)
from malspark.reporting.open_points import LISTED_TITLE, move_open_points
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from tests.linear_cost import assert_scales_grown
from tests.unit.reporting.test_a_statement_rests_on_what_it_cites_and_is_told_where_to_look_first import (  # noqa: E501
    _report,
)

FOUND = "It opens the store [ev_0001]."
# What the report says elsewhere, so that no question below is the one place for a word of it.
ELSEWHERE = FlowStep(
    order=1,
    action="A routine unpacks code, drops a batch, jumps to an address, decodes texts, makes a "
    "key and looks up the names it returns. It checks the environment, enumerates processes, calls "
    "a helper that deletes small files by a rule on size and magic, refers to two sites and "
    "contacts a server.",
    voice="assessed",
)


def _moved(body: str, **fields: Any) -> MalwareReport:
    report = _report(body, **fields)
    move_open_points(report)
    return report


def _body(report: MalwareReport) -> str:
    assert report.technical_analysis is not None
    return report.technical_analysis.discovery.body


@pytest.mark.parametrize(
    "said",
    [
        "The dropped bytes were not read.",
        "The content of the dropped file was not read in this analysis.",
        "The routine was not decompiled.",
        "The unpacked code was not recovered.",
        "The batch text was not read.",
        "Its indicators were not read.",
        "The environment check itself was not read.",
        "No call site for these names was read.",
        "The names at those addresses are not in the evidence read here.",
        "The rule for small files is not stated in the evidence read.",
        "The decompiles of these sites were not part of the evidence read.",
        "Most of the string table was not read.",
        "The bytes, size and magic of that file were not read.",
        "Decodings that no code refers to were not read.",
        # A question put as a noun.
        "The purpose of the routine is not established.",
        "Its role is unknown.",
        "The meaning of the decoded texts is not established.",
        "The target of the jump was not recovered.",
        "The names those routines return could not be established.",
        "The record does not name them.",
        "We could not establish the purpose of the batch file.",
        "The names are not known, because the index is not available in this analysis.",
        "How the key is made is not established.",
        "Which names the routine looks up is not shown in the code read.",
        "It is not known how the file was obtained.",
        "The record does not state how the file was obtained.",
        "We could not determine which of them is used.",
        "The callers were not read, so no deletion is shown.",
        "The callers were not read, so its role is not established.",
        "How the file came and where it was first seen is not recorded in the evidence.",
        "Whether the key is used is unknown, because the routine was not read [ev_0002].",
    ],
)
def test_a_sentence_on_what_the_analysis_left_open_goes_whole(said: str) -> None:
    report = _moved(f"{FOUND} {said} The store holds two keys.", execution_flow=[ELSEWHERE])
    assert _body(report) == f"{FOUND} The store holds two keys."
    (row,) = report.open_points
    assert row.text == said
    assert "Discovery" in row.where


@pytest.mark.parametrize(
    ("said", "left", "gone"),
    [
        (
            "It writes the file, but the callers were not read.",
            "It writes the file.",
            "but the callers were not read",
        ),
        (
            "It writes the file; how the key is made is not known.",
            "It writes the file.",
            "how the key is made is not known",
        ),
        (
            "The tool wrote a second file, which was not examined.",
            "The tool wrote a second file.",
            "which was not examined",
        ),
        (
            "Confidence is moderate, because most of the string table was not read.",
            "Confidence is moderate.",
            "because most of the string table was not read",
        ),
        (
            "The tables are a likely cause of the entropy, but this was not measured.",
            "The tables are a likely cause of the entropy.",
            "but this was not measured",
        ),
        # A conclusion: the reader keeps its ground.
        (
            "No routine was shown to list processes, so process enumeration is not established.",
            "No routine was shown to list processes.",
            "so process enumeration is not established",
        ),
        (
            "No packer signature matched, and so packing is not established.",
            "No packer signature matched.",
            "and so packing is not established",
        ),
        (
            "The region was not dumped, so whether it holds code is not established.",
            "The region was not dumped.",
            "so whether it holds code is not established",
        ),
        (
            "No lookup is listed, so contact with a server is not established.",
            "No lookup is listed.",
            "so contact with a server is not established",
        ),
        (
            "We assess that the names are resolved at run time, since the routine was not read.",
            "We assess that the names are resolved at run time.",
            "since the routine was not read",
        ),
        (
            "It calls the helper, whose body was not read, so its role is not established.",
            "It calls the helper.",
            "whose body was not read, so its role is not established",
        ),
        (
            "It writes `a; b is not known` and its rows were not read",
            "It writes `a; b is not known`",
            "and its rows were not read",
        ),
    ],
)
def test_only_the_clause_at_the_end_goes(said: str, left: str, gone: str) -> None:
    report = _moved(f"{FOUND} {said}", execution_flow=[ELSEWHERE])
    assert _body(report) == f"{FOUND} {left}"
    assert [row.text for row in report.open_points] == [gone]


def test_the_finding_keeps_the_citation_at_the_end_unless_it_has_its_own() -> None:
    report = _moved("It writes the file, but the callers were not read [ev_0002].")
    assert _body(report) == "It writes the file [ev_0002]."
    assert report.open_points[0].cites == ["ev_0002"]
    report = _moved("It writes the file [ev_0001], but the callers were not read [ev_0002].")
    assert _body(report) == "It writes the file [ev_0001]."
    assert report.open_points[0].text == "but the callers were not read [ev_0002]."
    assert report.open_points[0].cites == ["ev_0001"]


@pytest.mark.parametrize(
    "said",
    [
        # The file.
        "The file imports no network function.",
        "The routine does not check the result.",
        "The return value is not read.",
        "The server certificate is not verified.",
        "No encoded text was recovered.",
        "No packer is established.",
        "No persistence rows were listed.",
        "No network indicators were listed.",
        "The contents of the encrypted files cannot be recovered.",
        "The domain name cannot be resolved.",
        "No key is stored, so the files cannot be recovered.",
        "The names of the encrypted files are not shown by the sample.",
        "The mail is unread.",
        # What is said beside what is open.
        "The code at the entry, a decryption loop, was not read.",
        "The bytes, which hold a key, were not read.",
        "The purpose of this routine, which writes to the boot sector, is not established.",
        "How the loop, the last of three, is reached is not established.",
        # What a run did or did not show.
        "No flow of the sample was seen in either run.",
        "The sandbox recorded no file write.",
        "Encryption was not observed.",
        "The act is not confirmed in the sandbox.",
        "No session was established with the host.",
        # Whose a thing is.
        "They were made by processes outside its tree, so they are not attributed to the sample.",
        "The record does not say which process made the traffic.",
        # What a value is not.
        "The name is only a label and does not establish who wrote it.",
        "The bytes were not read, so this absence does not show that there are none.",
        # A caveat on a finding or a value.
        "It may be a loader, but this is not confirmed.",
        "It is a variant of a known family, but that is not verified.",
        "It names the store as its target, and is not confirmed.",
        "The label names a family, but the family is not confirmed.",
        "It carries a signature, whose validity was not verified.",
        "The signature was not verified, so its validity is not established.",
        "The curve is not confirmed.",
        "This is not established.",
        "The label is not established.",
        "The family is not named in the evidence read.",
        "The rule did not match, so the family is not established.",
        "No signer was looked up, so the attribution is unknown.",
        # The same caveat as a question or a noun.
        "Which family the sample belongs to is not established.",
        "Whether the string is a family label is not established.",
        "Whether the file is benign is not established.",
        "Whether the sample is malicious is not established.",
        "Whether the sample belongs to the same campaign is not known.",
        "Whether the sample is a variant of a known loader is not established.",
        "Whether it is the same build is not established.",
        "Whether the certificate is valid is not known.",
        "Whether the signature is valid is not established.",
        "Which cipher it uses is not established.",
        "Whether the curve is the standard one is not established.",
        "Whether this is the operator's address is not known.",
        "The sample resembles a known tool, but which actor uses it is not known.",
        "The tool is signed, but which company holds the key is not established.",
        "The name of the actor is not known.",
        "The role of the operator is not known.",
        "Who signed the file is not established.",
        "Who controls the address is not known.",
        "It is not known who built the file.",
        "No version data is there, so who built it is not established.",
        "Two strings match a known kit, so who wrote it is not established.",
        "It was not confirmed whether the key is reused.",
        "How the key is made was not verified.",
        # A conclusion on a finding, not on what is denied or open.
        "The routine opens a process and writes to it, so injection is not established.",
        "The table lists the service functions, so installing a service is not established.",
        "It reads the keyboard state, so keylogging is not established.",
        "The import of the call is the only sign, so encryption is not established.",
        "The sandbox score is 10, so malicious intent is not established.",
        "The name is random, so its target is unknown.",
        "The loop ends, so the rest of the bytes was not read.",
        # What a program does, and why.
        "The handler returns an error because the bytes were not read.",
        "The service retries, since the content was not read.",
        "No lookup was made, so the build is not confirmed.",
        "The evidence does not establish that it is a loader.",
        "The evidence does not rule out a second payload.",
        # A behaviour denied as such.
        "Persistence is not established.",
        "Anti-debugging is not established.",
        "API resolution by hash was not established.",
        "The use of process hollowing is not established.",
        "The use of a hard-coded key is not shown.",
        # Whether something worked or happened in a run.
        "Whether any of these deletions succeeded is not shown.",
        "The evidence does not show whether the command completed.",
        "Whether the copy was deleted remains open.",
        "Whether the host answers is not known.",
        "Whether the note gets written is not established.",
        "Whether it is able to reach the host is not established.",
        "How many files were deleted is not recorded.",
        "What the process wrote is not recorded.",
        "What data was stolen is not known.",
        "The source of the traffic is not established.",
        "Whether the deletion succeeded is not shown in the evidence read.",
        "The report has no such section, so whether any traffic occurred is not known.",
        "No file section is there, so the outcome of the encryption is unknown.",
        # The last of a list of clauses.
        "The trace is unavailable, the lookup was not run, and the capture was not read.",
        "Two gaps remain: the trace is unavailable; the capture was not read.",
        # What the file, a run or a text does or says.
        "The installer stops if the licence is not confirmed.",
        "It skips hosts where the domain is not confirmed.",
        "It skips hosts where the content was not read.",
        "It skips rows whose content was not read.",
        "The signature of the update was not verified before it was run.",
        "The credentials were not verified against the domain controller.",
        "The domain was not resolved by the sample's DNS query.",
        "The content was not read by the service.",
        "The registry value was queried but was not read.",
        "The dialog shows that the disk was not read.",
        "The dialog shows that the content was not read.",
        "The note says the file is gone, and its content was not read.",
        "The note says the payment is not confirmed until the day ends.",
        "It was not analysed by any engine on first submission.",
        # A sentence that begins with a clause of its own.
        "While the key was not recovered, the algorithm is AES-256-CBC.",
        "While the listing was read, the callers were not read.",
        # A mark that closes outside the clause, and two sentences in one.
        "**It writes the file, but the callers were not read.**",
        "<b>The callers were not read.</b>",
        "The callers were not read (the routine writes two keys).",
        "The callers were not read [ev_0001].The store holds two keys.",
        "The callers were not read.<br>The store holds two keys.",
        # A quoted text, and a finding behind the open point.
        'The note says "the key was not verified".',
        "The callers were not read, but the routine writes the file.",
        "It ends in a jump that was not resolved.",
        "If the host is not confirmed, the rule is skipped.",
    ],
)
def test_a_statement_on_the_file_a_run_or_an_owner_stays(said: str) -> None:
    report = _moved(f"{FOUND} {said}")
    assert _body(report) == f"{FOUND} {said}"
    assert not report.open_points


@pytest.mark.parametrize(
    "said",
    [
        "Why the sample stops the backup service is not established.",
        "The record does not show how the sample disables recovery.",
        "The purpose of the boot sector write is not established.",
        "The keylogger target is not known.",
        "The credential-dumping routine was not decompiled.",
        "Whether the miner is active is not known.",
    ],
)
def test_what_the_report_names_nowhere_else_stays(said: str) -> None:
    alone = f"{FOUND} {said}"
    assert _body(_moved(alone)) == alone
    action = (
        "The sample stops the backup service, disables recovery, writes the boot sector, dumps "
        "credentials, starts a keylogger and keeps an active miner."
    )
    step = FlowStep(order=1, action=action, voice="assessed")
    assert _body(_moved(alone, execution_flow=[step])) == FOUND


def test_a_reading_is_told_from_a_doing() -> None:
    assert leaves_unsettled("the bytes were not read")
    assert not leaves_unsettled("the bytes are not read")
    assert not leaves_unsettled("the value was not read from the registry")


@pytest.mark.parametrize(
    "value",
    ["`-wipe`", "FUN_00402000", "0x402000", "b.dll", "--path", "X25519", "Blowfish", "4444"],
)
def test_a_value_the_report_names_nowhere_else_keeps_its_sentence(value: str) -> None:
    said = f"The callers of {value} were not read."
    alone = f"{FOUND} {said}"
    assert _body(_moved(alone)) == alone
    # Named in another part of the report, it is not lost.
    step = FlowStep(order=1, action=f"It uses {value}.", voice="assessed")
    assert _body(_moved(alone, execution_flow=[step])) == FOUND


@pytest.mark.parametrize(
    "body",
    [
        'It opens. The note says: "Pay now. The content was not read. Pay." It ends.',
        "It opens.\n\n> Pay now\nThe content was not read.\n\nIt ends.",
        "It opens.\n\n    the content was not read.\n\nIt ends.",
        "It opens.\n\n```\nthe content was not read.\n\nthe rows were not read.\n```\nIt ends.",
        "| a | b |\nThe content was not read.\n\nIt ends.",
        "It opens. `Pay. The content was not read. Pay.` It ends.",
        "It opens. ``Pay. The `content` was not read. The rows were not read. Pay.`` It ends.",
        "It opens. It says: «Pay. The content was not read. Pay.» It ends.",
    ],
)
def test_what_is_set_apart_over_sentences_or_lines_is_not_touched(body: str) -> None:
    assert _body(_moved(body)) == body


@pytest.mark.parametrize(
    "after",
    [
        "Therefore it is a lead.",
        "These are leads.",
        "It is a lead.",
        "As a result, no claim is made.",
        "For this reason the act is a lead.",
        "Still, it writes.",
        "Yet the file is written.",
        "Nevertheless, it writes.",
        "Accordingly the act is a lead.",
        "Without it, no file can be restored.",
        "The latter would show it.",
        "In consequence it is a lead.",
        "Because of this, it is a lead.",
        "Despite this, the file is written.",
        "Given this, the act is a lead.",
        "As such, the act is a lead.",
        "Until then the act is a lead.",
        "Even then, the file is written.",
        "Even so, the file is written.",
        "On that basis the act is a lead.",
        "In that case the act is a lead.",
        "Only then can the claim stand.",
        "If it were read, the claim could stand.",
        "Reading them would settle the claim.",
        "Two of them write the file.",
        "The gap matters for the verdict.",
        "Here the gap matters.",
        "Because of that gap the claim is a lead.",
        "The act therefore is a lead.",
    ],
)
def test_a_sentence_the_next_one_points_back_to_stays(after: str) -> None:
    body = f"{FOUND} The callers were not read. {after}"
    assert _body(_moved(body)) == body


@pytest.mark.parametrize(
    ("after", "stays"),
    [("This matters.", True), ("Therefore the act is a lead.", True), ("It ends.", False)],
)
def test_the_next_paragraph_may_point_back_too(after: str, stays: bool) -> None:
    body = f"{FOUND} The callers were not read.\n\n{after}"
    assert _body(_moved(body)) == (body if stays else f"{FOUND}\n\n{after}")


def test_the_citations_of_a_sentence_that_goes_go_with_it() -> None:
    """A renderer prints the section's entries its text does not cite at the section's end."""
    report = _report(f"{FOUND} The callers were not read [ev_0002]. The store ends.")
    assert report.technical_analysis is not None
    section = report.technical_analysis.discovery
    section.evidence_refs = ["ev_0001", "ev_0002", "ev_0003"]
    move_open_points(report)
    assert section.body == f"{FOUND} The store ends."
    assert section.evidence_refs == ["ev_0001", "ev_0003"]


def test_a_fault_on_the_way_loses_no_text(monkeypatch: pytest.MonkeyPatch) -> None:
    said = f"{FOUND} The callers were not read."
    step = FlowStep(order=1, action=said, voice="assessed")
    report = _report(said, execution_flow=[step])
    before = report.model_dump(mode="json")
    without = open_points._without
    calls: list[str] = []

    def _second_fails(text: str, *rest: Any) -> str:
        calls.append(text)
        if len(calls) == 2:
            raise ValueError("unread")
        return without(text, *rest)

    monkeypatch.setattr(open_points, "_without", _second_fails)
    with pytest.raises(ValueError, match="unread"):
        move_open_points(report)
    assert report.model_dump(mode="json") == before


def test_a_row_of_the_bundle_makes_sense_alone() -> None:
    report = _report("It writes the file [ev_0001], but the callers were not read [ev_0002].")
    report.evidence_index = [
        EvidenceIndexRow(id=one, agent="static", tool="read") for one in ("ev_0001", "ev_0002")
    ]
    move_open_points(report)
    (row,) = report.open_points
    assert row.left == "It writes the file [ev_0001]."
    listed = MarkdownRenderer(layout=BUNDLE).render(report).rpartition(LISTED_TITLE)[2]
    assert "but the callers were not read" in listed
    assert "Left in the section: It writes the file" in listed
    assert "[ev_0001](#ev_0001)" in listed
    assert "[ev_0002](#ev_0002)" in listed
    assert "ev\\_0002" not in listed
    assert ".. Left" not in listed


def test_a_text_with_nothing_else_to_say_stays() -> None:
    step = FlowStep(order=1, action="The bytes were not read.", voice="assessed")
    row = TechniqueProcedure(technique_id="T1005", procedure="The callers were not read.")
    report = _moved("The rows were not read.", execution_flow=[step], technique_procedures=[row])
    assert _body(report) == "The rows were not read."
    assert not report.open_points


def test_a_topic_and_a_list_keep_what_stands_under_them() -> None:
    body = (
        "**Tasks.** The callers were not read.\n\n"
        "Two were seen:\n- The first body was not read.\n- The second body was not read.\n\n"
        f"{FOUND}"
    )
    assert _body(_moved(body)) == body


def test_a_line_left_empty_goes_with_its_break() -> None:
    items = "- It stops.\n- The rows were not read.\n- It ends."
    body = f"{FOUND}\n\nThe callers were not read.\n\n{items}"
    assert _body(_moved(body)) == f"{FOUND}\n\n- It stops.\n- It ends."


def test_a_line_left_empty_goes_with_its_break_where_lines_end_in_two_characters() -> None:
    body = f"{FOUND}\r\n\r\nThe callers were not read.\r\n\r\nIt ends."
    assert _body(_moved(body)) == f"{FOUND}\r\n\r\nIt ends."


def test_a_paragraph_a_colon_leads_to_stays() -> None:
    body = "It opens the store:\n\nThe callers were not read.\n\nIt ends."
    assert _body(_moved(body)) == body


def test_what_is_read_and_what_is_not() -> None:
    """Prose of the report model is read; the limitations, advice, an answer, a cell are not."""
    said = f"{FOUND} The callers were not read."
    report = _report(
        said,
        execution_flow=[FlowStep(order=1, action=said, voice="assessed")],
        technique_procedures=[TechniqueProcedure(technique_id="T1005", procedure=said)],
        analyst_conclusion=TechnicalSubsection(title="Conclusion", body=said),
        analyst_limitations=TechnicalSubsection(title="Limitations", body=said),
        configuration=[ConfigItem(key="port", value=said)],
        commands=[CommandRow(id="1", name="run", description=said)],
    )
    report.executive_summary = report.intro_background = said
    report.key_findings = [KeyFinding(text=said)]
    report.question_answers = [QuestionAnswer(question="Who?", outcome="partial", answer=said)]
    report.defensive_recommendations = [
        DefensiveRecommendation(
            category="edr_hunting", action="Watch it.", rationale=said, priority="P1"
        )
    ]
    move_open_points(report)
    ta = report.technical_analysis
    assert ta is not None and ta.analyst_conclusion is not None
    assert ta.analyst_limitations is not None
    for read in (
        report.executive_summary,
        report.intro_background,
        report.key_findings[0].text,
        ta.discovery.body,
        ta.execution_flow[0].action,
        ta.technique_procedures[0].procedure,
        ta.analyst_conclusion.body,
    ):
        assert read == FOUND
    for kept in (
        ta.analyst_limitations.body,
        ta.configuration[0].value,
        ta.commands[0].description,
        report.question_answers[0].answer,
        report.defensive_recommendations[0].rationale,
    ):
        assert kept == said
    assert len(report.open_points) == 7


def test_the_platform_s_fallback_summary_is_not_read() -> None:
    report = _report(FOUND)
    report.executive_summary = f"{FOUND} The callers were not read."
    move_open_points(report, narrative_written=False)
    assert not report.open_points


def test_the_platform_s_fact_keeps_its_sentence() -> None:
    body = f"{FOUND} The callers were not read. The record says: FUN_1 is listed in ev_0002."
    assert _body(_moved(body)) == body


def test_a_mark_follows_what_stays_of_its_sentence() -> None:
    clause = "It writes the file, but the callers were not read."
    whole = "The bytes were not read."
    report = _report(f"{FOUND} {clause} {whole}")
    report.flagged_statements = [
        FlaggedStatement(sentence=clause, code="a.code"),
        FlaggedStatement(sentence=whole, code="a.code"),
        FlaggedStatement(sentence=FOUND, code="a.code"),
    ]
    move_open_points(report)
    assert [row.sentence for row in report.flagged_statements] == ["It writes the file.", FOUND]


def test_the_bundle_lists_each_once_and_the_report_says_nothing_of_it() -> None:
    gone = "The callers were not read [ev_0002]."
    report = _moved(f"{FOUND} {gone} The store holds two keys. {gone}")
    analyst, bundle = (MarkdownRenderer(layout=one).render(report) for one in (ANALYST, BUNDLE))
    assert "The callers were not read" not in analyst
    assert LISTED_TITLE not in analyst
    _, _, listed = bundle.partition(LISTED_TITLE + " · ")
    assert listed.count("The callers were not read") == 1
    assert "Discovery" in listed
    # Read again, and stored before: nothing changes and no field is there.
    before = report.model_dump(mode="json")
    move_open_points(report)
    assert report.model_dump(mode="json") == before
    assert "open_points" not in _report(FOUND).model_dump(mode="json")


@pytest.mark.parametrize(
    "piece",
    [
        "The callers were not read. It stops. ",
        "the routine and ",
        "whether it runs, ",
        "[ev_0001] ",
        "no name ",
        "a, whose ",
        "a\n\n- b was not read.\n",
        "   ",
        "(",
        "[",
        "**",
        '"a ',
        "`a_1` were not read. ",
        "``a ",
        "«a ",
        "so no ",
        "how is ",
        "> a\n",
        "whether it ",
    ],
)
def test_the_pass_stays_linear(piece: str) -> None:
    def _text(size: int) -> str:
        return f"{piece * size}was not read."

    assert_scales_grown(_text, 50, lambda text: move_open_points(_report(text)))
