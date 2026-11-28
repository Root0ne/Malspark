"""A name the platform gave is not published as the sample's.

To start a sample with launch arguments the platform's launcher writes an
archive: the sample under a member name the platform chose, and the launch
script under another. The run's upload records hold both names. A value that
names a file (a file's path or name, or a stream: a file's path followed by
``:`` and the stream's name; not a folder) whose file name, read without case,
is such a name, or begins with it followed by ``.`` or ``:``, is refused where
the publish rule would publish it, where all of these hold: the submitted
file's own name is not that name; a mark of a detonation the archive was
submitted for stands on the row or on a read it cites; no row of another
detonation holds the value; and outside the reads of those detonations, the
entries whose call was given their launch text and the entries holding the name
only in their own call's echo, the run's search found the name whole in no
entry. The job's own detonation counts where its upload carried the launcher.
The words state the name, whom the platform gave it, the detonations and what
the search left out.

On the analysis's route the rule is asked after the placement check, so a row
that check refuses keeps its words. A row the rule refuses leaves the published
rows, MISP, STIX, the YARA strings and every Sigma selection; a sandbox row of
that name is not admitted to a selection either. A run that submitted no such
archive dumps and answers as before, and a report stored before the search ran
holds no record, of which the rule says nothing.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts, unpublished_value_violations
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.detection_signatures import build_detection_rules, sigma_admits
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    JudgeIndicator,
    MalwareReport,
    ProcessNode,
    TechnicalAnalysis,
)
from malspark.reporting.narrative_agent import published_answers
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer, publishes
from malspark.reporting.stated_host_values import identifier_answers, with_held_in
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.stix_models import Indicator

from ._launch_runs import (
    detonations_of,
    further_reads,
    further_report,
    own_reads,
    request,
    stated,
    static,
)

MEMBER = "ExampleMember.exe"
SCRIPT = "ExampleLaunch.ps1"
LAUNCH = "--token Q7example"
COPY = "C:\\Stage\\ExampleMember.exe"
SHA256 = "e" * 64
DIGEST_NAME = f"{SHA256}.exe"
OTHER = static("ev_0001", {"strings": ["unrelated text"]})

SINGULAR = (
    "no: a name the platform gave is not published as the sample's: its file name, read "
    "without case, is `ExampleMember.exe`, the name the platform gave the sample in the archive "
    "it submitted for detonation 2, and outside the reads of detonation 2, entries whose call "
    "was given that detonation's launch text and entries holding that name only where their "
    "answer repeats their own call, the run's search found it whole in no entry"
)


def _upload(detonation: str = "d2", *, launcher: bool = True, launch: str = LAUNCH) -> dict:
    """One upload record of the sample, as the run keeps it (``container.sample_uploads``)."""
    row: dict[str, Any] = {
        "provider": "examplebox",
        "submitted": True,
        "host": "box.example.org",
        "launch_arguments": launch,
        "launch_arguments_honoured": True,
    }
    if detonation != "d1":
        row["detonation"] = detonation
    if launcher:
        row["launch_launcher"] = {"sample_member": MEMBER, "launcher_member": SCRIPT}
    return row


def _report(command: str = "", written: tuple[str, ...] = ()) -> dict[str, Any]:
    """A detonation whose launched process starts a child with ``command``."""
    children = (("cmd.exe", command),) if command else ()
    return further_report(command=f"{MEMBER} {LAUNCH}", written=written, children=children)


def _built(
    ledger: list[LedgerEntry],
    identifiers: tuple[Any, ...] = (),
    uploads: list[dict] | None = None,
    *,
    file_name: str = DIGEST_NAME,
    from_summary: bool = False,
    judged: tuple[tuple[str, str], ...] = (),
) -> MalwareReport:
    """The report the run builds, handed the run's upload records (or, ``from_summary``, a
    rebuild reading them from the stored run summary's disclosure)."""
    summary: dict[str, Any] = {"environment": {"detonations": detonations_of(ledger)}}
    handed: dict[str, Any] = {}
    if from_summary:
        summary["disclosure"] = {"uploads": list(uploads or [])}
    elif uploads is not None:
        handed["sample_uploads"] = uploads
    report = MalwareReportBuilder(
        file_hash=SHA256,
        file_name=file_name,
        sample_path=None,
        sandbox_report={},
        reports={},
        isr_reports={},
        stix_output={"objects": []},
        run_summary=summary,
        discussion_history=[],
        final_decision="Malware",
        overall_confidence=0.8,
        judge_assessment=None,
        malware_category="rat",
        evidence_ledger=ledger,
        **handed,
    ).build_deterministic()
    report.judge_indicators = [JudgeIndicator(kind=kind, value=value) for kind, value in judged]
    report.technical_analysis = TechnicalAnalysis(
        host_identifiers=with_held_in(list(identifiers), EntryTexts.from_ledger(ledger))
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _copy_run(
    value: str = COPY,
    *,
    kind: str = "file path",
    before: tuple[LedgerEntry, ...] = (OTHER,),
    uploads: list[dict] | None = None,
    file_name: str = DIGEST_NAME,
    from_summary: bool = False,
) -> MalwareReport:
    """A further detonation whose child copies the sample to ``value``; the analysis states
    the value, citing the detonation's process read."""
    ledger = [
        *before,
        *own_reads(),
        request(LAUNCH),
        *further_reads(LAUNCH, _report(f"cmd /C copy {MEMBER} {value} /Y")),
    ]
    return _built(
        ledger,
        (stated(kind, value, "ev_0020"),),
        [_upload()] if uploads is None else uploads,
        file_name=file_name,
        from_summary=from_summary,
    )


def _answer(report: MalwareReport, value: str) -> str:
    return next(answer for held, answer in identifier_answers(report) if held.value == value)


def _published_as_today(answer: str, kind: str = "file path") -> bool:
    return answer == f"yes: stated by the analysis ({kind}, creates/writes), found whole in ev_0020"


class TestTheNameItsFileNameIsOrBeginsWith:
    def test_the_member_name_is_refused_with_the_rule_s_words(self) -> None:
        assert _answer(_copy_run(), COPY) == SINGULAR

    def test_a_bare_file_name_row_of_the_member_name(self) -> None:
        assert _answer(_copy_run(MEMBER, kind="file name"), MEMBER) == SINGULAR

    def test_another_case_is_the_same_name(self) -> None:
        value = "C:\\Stage\\EXAMPLEMEMBER.EXE"
        assert _answer(_copy_run(value), value) == SINGULAR

    def test_the_name_followed_by_an_extension(self) -> None:
        value = "C:\\Stage\\ExampleMember.exe.bat"
        assert _answer(_copy_run(value), value) == SINGULAR.replace(
            "is `ExampleMember.exe`", "begins with `ExampleMember.exe` followed by `.`"
        )

    def test_the_name_followed_by_a_stream(self) -> None:
        value = "C:\\Stage\\ExampleMember.exe:Zone.Identifier"
        assert _answer(_copy_run(value), value) == SINGULAR.replace(
            "is `ExampleMember.exe`", "begins with `ExampleMember.exe` followed by `:`"
        )

    @pytest.mark.parametrize(
        "value", ["C:\\Stage\\MyExampleMember.exe", "C:\\Stage\\ExampleMember.exe2"]
    )
    def test_a_longer_name_that_merely_contains_it_is_not_answered(self, value: str) -> None:
        assert _published_as_today(_answer(_copy_run(value), value))

    def test_a_copy_under_another_name_is_published_as_today(self) -> None:
        value = "C:\\Stage\\svc.exe"
        assert _published_as_today(_answer(_copy_run(value), value))

    def test_the_launch_script_s_member_name(self) -> None:
        value = f"C:\\Stage\\{SCRIPT}"
        assert _answer(_copy_run(value), value) == SINGULAR.replace(
            "`ExampleMember.exe`, the name the platform gave the sample in",
            "`ExampleLaunch.ps1`, the name the platform gave the sample's launch script in",
        )


STREAM_PUBLISHED = (
    "yes: stated by the analysis (alternate data stream, creates/writes), found whole in "
    "ev_0020; no STIX object for this kind; carried by /iocs, MISP and Sigma"
)


def _on_no_surface(report: MalwareReport, value: str) -> bool:
    """Neither a published row, ``/iocs``, MISP, STIX, a drafted rule (a YARA string, a Sigma
    selection) nor ``sigma_admits`` carries ``value`` or the member name."""
    bundle = ExtendedSTIXRenderer().render(report, base_bundle=None)
    patterns = " ".join(o.pattern for o in bundle.objects if isinstance(o, Indicator))
    bodies = " ".join(rule.body for rule in build_detection_rules(report))
    return (
        not [r for r in report.consolidated_iocs if r.value == value]
        and all(value not in str(a.get("value")) for a in build_misp_attributes(report, owner="t"))
        and MEMBER not in patterns
        and MEMBER.lower() not in bodies.lower()
        and value.lower() not in sigma_admits(report)
    )


class TestAStreamRowNamesAFileToo:
    @pytest.mark.parametrize(
        "value", ["C:\\Stage\\ExampleMember.exe:Zone.Identifier", "ExampleMember.exe:payload"]
    )
    def test_a_stream_of_the_member_name_is_refused_on_every_surface(self, value: str) -> None:
        report = _copy_run(value, kind="alternate data stream")
        assert _answer(report, value) == (
            "no: a name the platform gave is not published as the sample's: its file name, read "
            "without case, begins with `ExampleMember.exe` followed by `:`, the name the platform "
            "gave the sample in the archive it submitted for detonation 2, and outside the reads "
            "of detonation 2, entries whose call was given that detonation's launch text and "
            "entries holding that name only where their answer repeats their own call, the run's "
            "search found it whole in no entry"
        )
        assert _on_no_surface(report, value)

    @pytest.mark.parametrize("value", [":ExampleMember.exe", "C:\\Stage\\ExampleMember.exe\\:x"])
    def test_a_stream_with_no_file_name_before_the_colon_is_not_answered(self, value: str) -> None:
        with_launcher = _answer(_copy_run(value, kind="alternate data stream"), value)
        without = _answer(
            _copy_run(value, kind="alternate data stream", uploads=[_upload(launcher=False)]),
            value,
        )
        assert with_launcher == without
        assert publishes(with_launcher)

    def test_a_stream_row_without_a_launcher_record_publishes_as_before(self) -> None:
        value = "C:\\Stage\\ExampleMember.exe:Zone.Identifier"
        report = _copy_run(value, kind="alternate data stream", uploads=[_upload(launcher=False)])
        assert _answer(report, value) == STREAM_PUBLISHED
        assert [r.value for r in report.consolidated_iocs if r.value == value] == [value]
        assert value.lower() in sigma_admits(report)
        bodies = " ".join(rule.body for rule in build_detection_rules(report))
        assert ":Zone.Identifier" in bodies

    @pytest.mark.parametrize(
        ("kind", "value", "answer"),
        [
            (
                "folder",
                COPY,
                "yes: stated by the analysis (folder, creates/writes), found whole in ev_0020",
            ),
            (
                "mutex",
                MEMBER,
                "yes: stated by the analysis (mutex, creates/writes), found whole in ev_0020",
            ),
        ],
    )
    def test_a_row_of_a_kind_that_names_no_file_keeps_its_answer(
        self, kind: str, value: str, answer: str
    ) -> None:
        assert _answer(_copy_run(value, kind=kind), value) == answer
        without = _copy_run(value, kind=kind, uploads=[_upload(launcher=False)])
        assert _answer(without, value) == answer

    def test_the_kinds_the_rule_answers_are_stated_once(self) -> None:
        from malspark.reporting import platform_names

        assert platform_names.NAMES_A_FILE == frozenset({"path", "ads"})
        source = Path(platform_names.__file__).read_text(encoding="utf-8")
        assert source.count('"ads"') == 1


class TestTheConditions:
    def test_the_submitted_file_named_like_the_member_is_published_as_today(self) -> None:
        assert _published_as_today(_answer(_copy_run(file_name=f"C:\\in\\{MEMBER}"), COPY))

    def test_a_holder_outside_the_launcher_reads_publishes_as_today(self) -> None:
        holder = static("ev_0001", {"strings": [MEMBER]})
        assert _published_as_today(_answer(_copy_run(before=(holder,)), COPY))

    def test_an_entry_holding_it_only_in_its_own_call_s_echo_is_left_out(self) -> None:
        searched = LedgerEntry(
            id="ev_0001",
            tool="search_strings",
            agent="static",
            server="static",
            output=json.dumps({"query": MEMBER, "matches": []}),
            args={"query": MEMBER, "path": "sample.bin"},
        )
        assert _answer(_copy_run(before=(searched,)), COPY) == SINGULAR

    def test_an_entry_whose_call_was_given_the_launch_text_is_left_out(self) -> None:
        given = LedgerEntry(
            id="ev_0001",
            tool="note_launch",
            agent="dynamic",
            server="platform",
            output=json.dumps({"started": MEMBER}),
            args={"arguments": LAUNCH},
        )
        assert _answer(_copy_run(before=(given,)), COPY) == SINGULAR

    def test_with_no_launch_text_the_words_name_no_call_given_one(self) -> None:
        report = _copy_run(uploads=[_upload(launch="")])
        assert _answer(report, COPY) == SINGULAR.replace(
            "entries whose call was given that detonation's launch text and ", ""
        )

    def test_an_upload_without_a_launcher_record_is_not_answered(self) -> None:
        report = _copy_run(uploads=[_upload(launcher=False)])
        assert _published_as_today(_answer(report, COPY))

    def test_a_run_without_any_upload_record_dumps_and_answers_as_before(self) -> None:
        report = _copy_run(uploads=[])
        assert _published_as_today(_answer(report, COPY))
        assert "platform_given_names" not in report.model_dump(mode="json")

    def test_a_row_of_a_detonation_the_archive_was_not_for_holds_it(self) -> None:
        # A process of the job's own detonation, which no archive was submitted
        # for, written whole as the value.
        report = _copy_run()
        assert report.dynamic is not None
        report.dynamic.process_tree.append(ProcessNode(pid=77, ppid=1, name=COPY))
        assert _published_as_today(_answer(report, COPY))

    def test_a_row_no_launcher_detonation_marks_is_not_answered(self) -> None:
        # The cited entry is left out of the search (its call was given the launch
        # text) and reads no detonation: no mark stands on the row.
        cited = LedgerEntry(
            id="ev_0030",
            tool="note_launch",
            agent="dynamic",
            server="platform",
            output=json.dumps({"copied": COPY}),
            args={"arguments": LAUNCH},
        )
        ledger = [OTHER, *own_reads(), request(LAUNCH), *further_reads(LAUNCH, _report()), cited]
        report = _built(ledger, (stated("file path", COPY, "ev_0030"),), [_upload()])
        assert _answer(report, COPY) == (
            "yes: stated by the analysis (file path, creates/writes), found whole in ev_0030"
        )

    def test_a_row_the_placement_check_refuses_keeps_its_words(self) -> None:
        ledger = [
            OTHER,
            *own_reads(),
            request(LAUNCH),
            *further_reads(LAUNCH, _report(written=(COPY,))),
        ]
        report = _built(ledger, (stated("file path", COPY, "ev_0023"),), [_upload()])
        assert _answer(report, COPY) == "no: the publish rule found no process that wrote it"


class TestWhichDetonations:
    def test_the_job_s_own_detonation_as_the_launcher_detonation(self) -> None:
        own = _report(f"cmd /C copy {MEMBER} {COPY} /Y")
        ledger = [OTHER, *own_reads(own)]
        report = _built(ledger, (stated("file path", COPY, "ev_0002"),), [_upload("d1")])
        assert _answer(report, COPY) == SINGULAR.replace("detonation 2", "detonation 1")

    def test_two_launcher_detonations_give_the_plural_words(self) -> None:
        third = "--token R8example"
        ledger = [
            OTHER,
            *own_reads(),
            request(LAUNCH),
            *further_reads(LAUNCH, _report(f"cmd /C copy {MEMBER} {COPY} /Y")),
            request(third, "ev_0039"),
            *further_reads(third, _report(), ordinal=3, start=40),
        ]
        report = _built(
            ledger,
            (stated("file path", COPY, "ev_0020"),),
            [_upload(), _upload("d3", launch=third)],
        )
        assert _answer(report, COPY) == (
            "no: a name the platform gave is not published as the sample's: its file name, read "
            "without case, is `ExampleMember.exe`, the name the platform gave the sample in the "
            "archives it submitted for detonations 2 and 3, and outside the reads of "
            "detonations 2 and 3, entries whose call was given one of their launch texts and "
            "entries holding that name only where their answer repeats their own call, the "
            "run's search found it whole in no entry"
        )


class TestTheRecord:
    def test_a_rebuild_reads_the_stored_summary_s_upload_records(self) -> None:
        assert _answer(_copy_run(from_summary=True), COPY) == SINGULAR

    def test_the_record_names_each_member_with_its_holders(self) -> None:
        dumped = _copy_run().model_dump(mode="json")["platform_given_names"]
        assert dumped == [
            {
                "name": MEMBER,
                "given_to": "sample",
                "detonation": "d2",
                "launched_with": LAUNCH,
                "held_by": [],
            },
            {
                "name": SCRIPT,
                "given_to": "launch script",
                "detonation": "d2",
                "launched_with": LAUNCH,
                "held_by": [],
            },
        ]

    def test_a_live_build_and_a_rebuild_dump_the_same_record(self) -> None:
        # The job's own upload and a further detonation's, on hosts the stored
        # summary orders the other way round.
        from malspark.analysis.disclosure import _ordered, _sandbox_uploads

        raw = [_upload("d1"), {**_upload(), "host": "a.example.org"}]
        stored = json.loads(json.dumps(_ordered(_sandbox_uploads(raw))))
        live = _copy_run(uploads=raw).model_dump(mode="json")["platform_given_names"]
        rebuilt = _copy_run(uploads=stored, from_summary=True).model_dump(mode="json")
        assert rebuilt["platform_given_names"] == live
        assert [(row["detonation"], row["given_to"]) for row in live] == [
            ("d1", "sample"),
            ("d1", "launch script"),
            ("d2", "sample"),
            ("d2", "launch script"),
        ]

    def test_the_record_survives_storage(self) -> None:
        stored = MalwareReport.model_validate(_copy_run().model_dump(mode="json"))
        assert _answer(stored, COPY) == SINGULAR

    def test_a_report_stored_before_the_search_ran_is_answered_as_before(self) -> None:
        dumped = _copy_run().model_dump(mode="json")
        dumped.pop("platform_given_names")
        assert _published_as_today(_answer(MalwareReport.model_validate(dumped), COPY))

    def test_the_name_is_printed_as_a_launch_text_is_written(self) -> None:
        odd = "Odd`Member.exe"
        upload = _upload()
        upload["launch_launcher"] = {"sample_member": odd, "launcher_member": SCRIPT}
        value = f"C:\\Stage\\{odd}"
        assert _answer(_copy_run(value, uploads=[upload]), value) == SINGULAR.replace(
            "`ExampleMember.exe`", "`Odd\\x60Member.exe`"
        )

    def test_the_rule_names_no_member_of_its_own(self) -> None:
        source = Path(__file__).parents[3] / "src/malspark/reporting/platform_names.py"
        text = source.read_text(encoding="utf-8").lower()
        assert ".exe" not in text
        assert ".ps1" not in text


class TestEverySurfaceFollows:
    def test_no_published_row_misp_attribute_stix_pattern_or_rule_carries_it(self) -> None:
        report = _copy_run()
        assert not [r for r in report.consolidated_iocs if r.value == COPY]
        assert all(
            COPY not in str(a.get("value")) for a in build_misp_attributes(report, owner="t")
        )
        bundle = ExtendedSTIXRenderer().render(report, base_bundle=None)
        patterns = " ".join(o.pattern for o in bundle.objects if isinstance(o, Indicator))
        assert MEMBER not in patterns
        bodies = " ".join(rule.body for rule in build_detection_rules(report))
        assert MEMBER.lower() not in bodies.lower()

    def test_without_the_launcher_record_every_surface_carries_it(self) -> None:
        report = _copy_run(uploads=[_upload(launcher=False)])
        assert [r.value for r in report.consolidated_iocs if r.value == COPY] == [COPY]
        bundle = ExtendedSTIXRenderer().render(report, base_bundle=None)
        patterns = " ".join(o.pattern for o in bundle.objects if isinstance(o, Indicator))
        assert MEMBER in patterns

    def test_sigma_admits_no_sandbox_row_of_the_name(self) -> None:
        ledger = [
            OTHER,
            *own_reads(),
            request(LAUNCH),
            *further_reads(LAUNCH, _report(written=(COPY,))),
        ]
        with_launcher = _built(ledger, (), [_upload()])
        without = _built(ledger, (), [_upload(launcher=False)])
        (row,) = [r for r in with_launcher.consolidated_iocs if r.value == COPY]
        assert row.source == "sandbox"
        assert not publishes(row.published)
        assert COPY.lower() in sigma_admits(without)
        assert COPY.lower() not in sigma_admits(with_launcher)

    def test_every_other_route_asks_it_where_the_evidence_would_publish(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from malspark.reporting.renderers import stix_renderer

        ledger = [
            OTHER,
            *own_reads(),
            request(LAUNCH),
            *further_reads(LAUNCH, _report(written=(COPY,))),
        ]
        report = _built(ledger, (), [_upload()])
        monkeypatch.setattr(stix_renderer, "_evidence_answer", lambda *a, **k: "yes: kept")

        assert stix_renderer.publish_answer("path", COPY, "sandbox", report=report) == SINGULAR
        other = "C:\\Stage\\svc.exe"
        assert stix_renderer.publish_answer("path", other, "sandbox", report=report) == "yes: kept"


class TestTheRefusalReachesNoModel:
    def test_the_prose_check_tells_no_file_value_back(self) -> None:
        report = _copy_run()
        payload = {"body": f"It copies itself to {COPY}.", "evidence_refs": []}
        assert unpublished_value_violations(payload, published_answers(report)) == []

    def test_the_composer_s_text_holds_no_word_of_it(self) -> None:
        from malspark.reporting import composer

        shown = json.dumps(
            [composer._INSTRUCTIONS["host_identifiers"], composer._EXAMPLES["host_identifiers"]]
        )
        assert "the platform gave" not in shown
