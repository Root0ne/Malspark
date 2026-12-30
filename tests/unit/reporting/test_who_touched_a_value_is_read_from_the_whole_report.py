"""Who touched a host value is read from a detonation's whole report, not from the listed rows.

A signatures answer lists the indicators its room holds. Which those are decides
nothing: a value only processes outside the sample's tree touched is refused
though an analyst read it elsewhere in the report, a value the sample's tree set
is refused by no such record and is told to the judge as what it is, and where a
report is not at hand the reason says what was read.

Every value is synthetic.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from malspark.pipeline.nodes import judge_sandbox_facts
from malspark.pipeline.stopped_run import _deterministic_report
from malspark.providers.sandbox_tools import read_view, sandbox_items, sandbox_signatures
from malspark.reporting import indicator_records as module
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.indicator_records import UNLISTED_RECORDS_KEPT, indicator_records
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    HostIdentifier,
    JudgeIndicator,
    MalwareReport,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.stix_renderer import (
    ExtendedSTIXRenderer,
    _host_records,
    corroborating_values,
    judge_only_reason,
    judge_value_answer,
    publishes,
    sandbox_host_kwargs,
    unlisted_of_the_tree,
)
from malspark.reporting.stated_host_values import identifier_answers
from malspark.schemas.evidence import LedgerEntry
from tests.large_detonation import (
    CAPE,
    OWN,
    SAMPLE,
    SHA256,
    SHELL,
    TRIAGE,
    document,
    entry,
    filler,
    further,
    mark,
    pack_reads,
    per_task,
    raw_reads,
)
from tests.linear_cost import assert_scales, assert_under

KEY = "HKEY_CURRENT_USER\\Software\\ExampleVendor7731\\Components"
# A slow machine's allowance: a composition whose cost is quadratic takes many times it.
CPU_SECONDS_FOR_25000 = 60.0
SAMPLE_IDENTITY = {"file_name": SAMPLE, "sha256": SHA256}


def _signatures(pid: int, value: str = KEY) -> dict[str, list[Any]]:
    return {"Touches many keys": [*filler(), mark(pid, value)]}


def _report(
    ledger: list[Any], report: Any, reader: Any, *, held_in: list[str], later: Any = None
) -> MalwareReport:
    built = MalwareReportBuilder(
        file_hash=SHA256,
        file_name=SAMPLE,
        sample_path=None,
        sandbox_report=report,
        sandbox_normalised_by=reader,
        reports={},
        isr_reports={},
        stix_output=None,
        run_summary={},
        discussion_history=[],
        final_decision="Malware",
        overall_confidence=0.9,
        evidence_ledger=ledger,
        **({"later_detonations": later} if later else {}),
    ).build_deterministic()
    built.technical_analysis = TechnicalAnalysis(
        host_identifiers=[
            HostIdentifier(
                kind="registry key",
                value=KEY,
                use="creates/writes",
                evidence_refs=held_in or ["ev_0015"],
                held_in=held_in,
                unheld_as=None if held_in else "nowhere",
            )
        ]
    )
    built.consolidated_iocs = build_consolidated_iocs(built)
    return built


def _written_by(pid: int) -> LedgerEntry:
    """The sandbox's own record that a process wrote the key."""
    view = {"registry": [{"key": KEY, "operation": "create", "pids": [pid]}]}
    return entry(16, "sandbox_registry_ops", view)


def _said(report: MalwareReport) -> str:
    return str(identifier_answers(report)[0][1])


def test_the_answer_leaves_the_value_out() -> None:
    """What the tests below stand on: no listed row holds the value."""
    for report, reader in (
        (document(_signatures(SHELL)), CAPE),
        (per_task(_signatures(SHELL)), TRIAGE),
    ):
        answer = sandbox_signatures(report, normalised_by=reader)
        assert answer["indicators"] and KEY not in str(answer["indicators"])
        assert answer["indicators_left_out"]


class TestAValueOnlyAnotherProcessTouchedIsRefused:
    def test_though_an_analyst_read_it_from_the_raw_part(self) -> None:
        report = per_task(_signatures(SHELL))
        raw = raw_reads(report, KEY)
        assert all(KEY.replace("\\", "\\\\") in one.output for one in raw)

        for read in raw:
            built = _report([*pack_reads(report, TRIAGE), read], report, TRIAGE, held_in=[read.id])

            assert not publishes(_said(built))
            assert "outside the sample's process tree" in _said(built)
            assert KEY not in [r.value for r in built.consolidated_iocs if publishes(r.published)]
            assert KEY not in str(build_misp_attributes(built, owner="t"))
            stix = [
                str(getattr(o, "pattern", "")) for o in ExtendedSTIXRenderer().render(built).objects
            ]
            assert not any("ExampleVendor7731" in one for one in stix)

    def test_as_it_is_where_the_row_is_listed(self) -> None:
        few = document({"Touches a key": [mark(SHELL, KEY)]})
        listed = _report(pack_reads(few, CAPE), few, CAPE, held_in=["ev_0033"])
        many = document(_signatures(SHELL))
        left_out = _report(pack_reads(many, CAPE), many, CAPE, held_in=["ev_0033"])

        assert _said(left_out) == _said(listed)
        assert _said(listed).startswith("no: ")

    def test_in_a_further_detonation(self) -> None:
        own = document({"Quiet": []})
        report = document(_signatures(SHELL))
        record = further(report, CAPE)
        reads = [
            one.model_copy(update={"id": f"ev_01{n}"})
            for n, one in enumerate(pack_reads(report, CAPE, record.stated()))
        ]
        ledger = [*pack_reads(own, CAPE), *reads]

        built = _report(ledger, own, CAPE, held_in=["ev_0033"], later=[record])

        assert not publishes(_said(built))
        (one,) = [r for r in built.dynamic.indicator_records if r.value == KEY]
        assert [m.detonation for m in one.observed_in] == ["d2"]

    def test_the_judge_is_told_of_it(self) -> None:
        report = document(_signatures(SHELL))
        ask = judge_sandbox_facts(
            pack_reads(report, CAPE), {}, report, SAMPLE_IDENTITY, sandbox_normalised_by=CAPE
        )
        assert "outside the sample's process tree" in ask("registry", KEY)


class TestAValueTheSamplesTreeSet:
    @pytest.mark.parametrize("pids", [(OWN,), (OWN, SHELL)])
    def test_stays_published(self, pids: tuple[int, ...]) -> None:
        marks = [mark(pid, KEY) for pid in pids]
        report = document({"Touches many keys": [*filler(), *marks]})
        built = _report(pack_reads(report, CAPE), report, CAPE, held_in=["ev_0033"])

        assert publishes(_said(built))
        assert "ev_0033" in _said(built)

    def test_a_refusal_says_the_report_holds_it(self) -> None:
        report = document(_signatures(OWN))
        built = _report(pack_reads(report, CAPE), report, CAPE, held_in=[])

        assert _said(built) == (
            "no: its whole value is in none of the entries it cites; the sandbox's report holds "
            "it in an indicator of a signature that names a process of the sample's process tree, "
            "which no signatures answer of this run lists"
        )

    @pytest.mark.parametrize(
        ("build", "reader", "section"),
        [(document, CAPE, "signatures"), (per_task, TRIAGE, "channels")],
    )
    def test_what_is_said_of_it_holds_where_an_analyst_read_the_raw_part(
        self, build: Any, reader: Any, section: str
    ) -> None:
        report = build(_signatures(OWN))
        ledger = [*pack_reads(report, reader), *raw_reads(report, KEY, section=section)]
        fact = judge_sandbox_facts(
            ledger, {}, report, SAMPLE_IDENTITY, sandbox_normalised_by=reader
        )("registry", KEY)

        assert "which no signatures answer of this run lists" in fact
        assert "ev_0033" in fact and "no answer of this run" not in fact

    def test_the_judge_is_told_and_its_keep_publishes(self) -> None:
        report = document(_signatures(OWN))
        ledger = pack_reads(report, CAPE)
        fact = judge_sandbox_facts(ledger, {}, report, SAMPLE_IDENTITY, sandbox_normalised_by=CAPE)(
            "registry", KEY
        )
        assert fact == (
            "the sandbox records it only in an indicator of a signature that names a process of "
            "the sample's process tree, which no signatures answer of this run lists"
        )
        built = _report(ledger, report, CAPE, held_in=[])
        built.judge_indicators = [JudgeIndicator(kind="registry", value=KEY)]

        said = judge_value_answer(built, "registry", KEY, corroborating_values(built))

        assert fact in said and "no second source records it" not in said


class TestWhatIsNotAtHand:
    def test_the_listed_rows_decide_as_before_and_the_reason_says_so(self) -> None:
        report = document(_signatures(SHELL))
        ledger = pack_reads(report, CAPE)
        count = ledger[1].structured["indicators_left_out"][0]["left_out"]
        note = (
            "who touched it was read only from the indicators the signatures answers list; "
            f"the sandbox's report counts {count} more that no signatures answer lists"
        )

        held = _report(ledger, None, None, held_in=["ev_0033"])
        assert publishes(_said(held)) and _said(held).endswith(note)
        assert _said(_report(ledger, None, None, held_in=[])).endswith(note)
        held.judge_indicators = [JudgeIndicator(kind="registry", value=KEY)]
        judge_s = judge_value_answer(held, "registry", KEY, corroborating_values(held))
        assert (
            f"(the sandbox's report counts {count} indicators that no signatures answer lists)"
            in judge_s
        )

    def test_nothing_is_said_where_every_row_is_listed_or_the_report_is_read(self) -> None:
        few = document({"Touches a key": [mark(OWN, KEY)]})
        many = document(_signatures(OWN))
        for ledger, report in ((pack_reads(few, CAPE), None), (pack_reads(many, CAPE), many)):
            built = _report(ledger, report, CAPE, held_in=["ev_0033"])
            assert "indicators_unread" not in built.dynamic.model_dump()
            assert "who touched it" not in _said(built)

    def test_a_report_that_names_no_process_refuses_nothing(self) -> None:
        report = document(_signatures(SHELL))
        report["behavior"]["processes"] = []
        for value in (report, document({"Touches": [*filler(), mark(None, KEY)]})):
            built = _report(pack_reads(value, CAPE), value, CAPE, held_in=["ev_0033"])
            assert publishes(_said(built))

    def test_a_report_of_a_reader_nobody_declared(self) -> None:
        report = document(_signatures(SHELL))
        built = _report(pack_reads(report, None), report, None, held_in=["ev_0033"])
        assert publishes(_said(built))

    def test_an_item_answer_s_rows_are_listed_under_its_signature_s_name(self) -> None:
        report = document({"Touches many keys": filler(10)})
        view = read_view("sandbox_signatures", report, CAPE)
        view["indicators"] = view["indicators"][:7]
        items = sandbox_items(report, "signatures", normalised_by=CAPE)
        assert len(items["items"][0]["indicators"]) == 10

        assert indicator_records([entry(15, "sandbox_signatures", view)])[1] == 3
        both = [entry(15, "sandbox_signatures", view), entry(16, "sandbox_items", items)]
        assert indicator_records(both)[1] == 0


def _other_ids(signatures: dict[str, list[Any]]) -> Any:
    """:func:`document`, with the numbers of the tree's child and the other process swapped."""
    swapped = {OWN: SHELL, SHELL: OWN}
    report = document(signatures)
    for row in report["behavior"]["processes"]:
        for key in ("process_id", "pid"):
            if row.get(key) in swapped:
                row[key] = swapped[row[key]]
    return report


class TestADetonationWhoseReadsTheLedgerDoesNotHold:
    """Its report is at hand and its process list is in no answer: it is placed nowhere."""

    @pytest.mark.parametrize("pid", [OWN, SHELL])
    def test_its_record_is_not_placed_in_the_job_s_own_tree(self, pid: int) -> None:
        own = document({"Quiet": []})
        later = [further(_other_ids(_signatures(pid)), CAPE)]
        built = _report(pack_reads(own, CAPE), own, CAPE, held_in=["ev_0033"], later=later)

        assert built.dynamic.detonation_trees == {}
        assert publishes(_said(built))
        assert not unlisted_of_the_tree(built, ("registry",), KEY)
        again = MalwareReport.model_validate(built.model_dump(mode="json"))
        assert _said(again) == _said(built)

    def test_nor_in_the_report_of_a_stopped_run(self) -> None:
        own = document({"Quiet": []})
        container = SimpleNamespace(
            detonations=[further(_other_ids(_signatures(SHELL)), CAPE)],
            sandbox_normalised=CAPE,
            sample_uploads=[],
        )
        state = {
            "file_hash": SHA256,
            "file_name": SAMPLE,
            "sandbox_report": own,
            "evidence_ledger": [one.model_dump(mode="json") for one in pack_reads(own, CAPE)],
        }
        built = MalwareReport.model_validate(_deterministic_report(state, container))

        (one,) = [r for r in built.dynamic.indicator_records if r.value == KEY]
        assert [m.detonation for m in one.observed_in] == ["d2"]
        assert "unattributed" not in sandbox_host_kwargs(built, "registry", KEY)


class TestAReportOfMoreIndicatorsThanAreKept:
    """At most ``UNLISTED_RECORDS_KEPT`` are kept, and no value is refused for the rest."""

    def _built(self, signatures: dict[str, list[Any]], **over: Any) -> MalwareReport:
        report = document(signatures)
        return _report(pack_reads(report, CAPE), report, CAPE, **{"held_in": ["ev_0033"], **over})

    def test_the_rest_are_counted_and_said(self) -> None:
        built: list[MalwareReport] = []
        assert_under(
            lambda: built.append(self._built({"wide": filler(25_000)})), CPU_SECONDS_FOR_25000
        )
        records = built[0].dynamic.indicator_records
        kept = sum(one.unlisted for one in records)
        listed = len(records) - kept

        assert 0 < kept <= UNLISTED_RECORDS_KEPT
        assert built[0].dynamic.indicators_unread == 25_000 - listed - kept
        assert _said(built[0]).endswith(
            "who touched it was read from the indicators the signatures answers list and a part "
            f"of the others; {25_000 - listed - kept} more that no signatures answer lists were "
            "not read"
        )

    def test_a_refused_value_is_refused_though_the_tree_touched_thousands(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "UNLISTED_RECORDS_KEPT", 50)
        built = self._built(_signatures(SHELL))

        assert built.dynamic.indicators_unread and not publishes(_said(built))

    @pytest.mark.parametrize("bound", [1, 5, 50, 350])
    @pytest.mark.parametrize("first", [SHELL, OWN])
    def test_no_value_is_refused_for_the_part_that_was_left_out(
        self, monkeypatch: pytest.MonkeyPatch, bound: int, first: int
    ) -> None:
        """Each value is touched by both processes, under names and keys the values share."""
        other = OWN if first == SHELL else SHELL
        paths = [f"C:\\d{n}\\note{n % 7}.txt" for n in range(120)]
        keys = [f"HKEY_CURRENT_USER\\Software\\K{n % 9}\\v{n} = 1" for n in range(120)]
        marks = [mark(first, value) for value in [KEY, *paths, *keys]]
        marks += [mark(other, value) for value in [*keys, *paths, KEY]]
        whole = self._built({"wide": marks})
        monkeypatch.setattr(module, "UNLISTED_RECORDS_KEPT", bound)
        built = self._built({"wide": marks})

        assert sum(one.unlisted for one in built.dynamic.indicator_records) <= bound
        refused = {key for key, why in _host_records(built).why.items() if why}
        assert refused <= {key for key, why in _host_records(whole).why.items() if why}
        assert publishes(_said(built))

    def test_a_write_another_process_made_keeps_the_records_that_lift_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "UNLISTED_RECORDS_KEPT", 1)
        report = document(_signatures(OWN))
        built = _report(
            [*pack_reads(report, CAPE), _written_by(SHELL)], report, CAPE, held_in=["ev_0016"]
        )

        assert built.dynamic.registry_mods
        assert sum(one.unlisted for one in built.dynamic.indicator_records) == 1
        assert "unattributed" not in sandbox_host_kwargs(built, "registry", KEY)

    @pytest.mark.parametrize("bound", [2, 40, 300])
    def test_so_it_does_where_the_records_of_its_name_do_not_fit(
        self, monkeypatch: pytest.MonkeyPatch, bound: int
    ) -> None:
        """The tree makes one file name in many folders, another process writes one of them."""
        monkeypatch.setattr(module, "UNLISTED_RECORDS_KEPT", bound)
        notes = [f"C:\\d{n}\\README.txt" for n in range(600)]
        report = document({"Touches many files": [mark(OWN, one, "File created") for one in notes]})
        write = {"dropped": [{"path": notes[-1], "name": "README.txt", "pids": [SHELL]}]}
        reads = [*pack_reads(report, CAPE), entry(16, "sandbox_dropped_files", write)]
        assert notes[-1].replace("\\", "\\\\") not in reads[1].output

        alone = _report([reads[0], reads[2]], None, None, held_in=["ev_0016"])
        assert "unattributed" in sandbox_host_kwargs(alone, "path", notes[-1])
        built = _report(reads, report, CAPE, held_in=["ev_0016"])
        assert 0 < sum(one.unlisted for one in built.dynamic.indicator_records) <= bound
        assert built.dynamic.indicators_unread
        assert "unattributed" not in sandbox_host_kwargs(built, "path", notes[-1])

    @pytest.mark.parametrize("bound", [0, 5, 100])
    def test_a_listed_refusal_stands_though_the_values_under_its_key_do_not_fit(
        self, monkeypatch: pytest.MonkeyPatch, bound: int
    ) -> None:
        """Another process alone touched the key an answer lists and hundreds of values under it."""
        monkeypatch.setattr(module, "UNLISTED_RECORDS_KEPT", bound)
        under = [mark(SHELL, f"{KEY}\\v{n} = 1", "Set value") for n in range(500)]
        built = self._built({"wide": [mark(SHELL, KEY), *under]})

        assert sum(one.unlisted for one in built.dynamic.indicator_records) == bound
        assert built.dynamic.indicators_unread and not publishes(_said(built))

    def test_a_later_render_reads_the_same_records(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(module, "UNLISTED_RECORDS_KEPT", 50)
        built = self._built(_signatures(SHELL))
        monkeypatch.undo()
        again = MalwareReport.model_validate(built.model_dump(mode="json"))

        # ``registry_acts`` is read by the rule drafts of the build alone and in no dump.
        assert again.dynamic.model_dump() == built.dynamic.model_dump()
        assert _said(again) == _said(built)


def test_one_indicator_that_no_signatures_answer_lists_is_said_in_the_singular() -> None:
    said = judge_only_reason("", unread=1)
    assert "counts 1 indicator that no signatures answer lists)" in said


def test_the_cost_is_linear() -> None:
    from malspark.providers.detonation import reports_at_hand

    def _reports(size: int) -> Any:
        return reports_at_hand(document({"s": filler(size)}), CAPE)

    assert_scales(_reports, 500, lambda reports: indicator_records([], reports))


def test_a_report_that_cannot_be_read_leaves_the_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    from malspark.providers import sandbox_tools

    def _broken(*_args: Any) -> Any:
        raise ValueError("unreadable")

    report = document(_signatures(SHELL))
    ledger = pack_reads(report, CAPE)
    monkeypatch.setattr(sandbox_tools, "indicators_view", _broken)

    built = _report(ledger, report, CAPE, held_in=["ev_0033"])

    assert built.dynamic.indicators_unread > 0
    assert publishes(_said(built)) and "who touched it" in _said(built)
