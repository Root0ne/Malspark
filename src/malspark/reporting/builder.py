"""Assemble the deterministic part of a ``MalwareReport``.

The builder used to call an extractor per section: one re-parsed the PE, one
re-read the sandbox report for behaviour, one for network, one for
persistence. Every one of them worked from the same inputs the agents had and
reached its own conclusions, so a report could describe an import table no
analyst had looked at and a Run key no analyst had mentioned.

It builds from the evidence ledger now. ``sections`` come from what the tools
returned and what the agents established; the typed blocks (``static``,
``dynamic``, ``network``, ``persistence``) are projections of the same ledger,
kept because several layers still read them and empty whenever the matching
tool was never called. The only file the builder still opens is the sample
itself, for the hashes and size a report cannot be without.

``build_deterministic()`` is the entry point used by ``report_node``. The
narrative LLM pass and detection-rule auto-generator are applied by
companion modules (``narrative_agent.py``, ``detection_signatures.py``)
after this deterministic phase.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from malspark.analysis.run_summary import NOT_APPLICABLE
from malspark.analysis.technique_ids import TECHNIQUE_WORD_RE
from malspark.core.logger import logger
from malspark.core.reputation import LEDGER_ONLY, reputation_of
from malspark.extractors.attribution import build_family_attribution
from malspark.extractors.capability_matrix import (
    build_capability_matrix,
    rule_tactic_names,
    unmapped_behaviours,
)
from malspark.memory.attck_defense import defense_for, release_for
from malspark.pipeline.outcome import (
    INCONCLUSIVE_VERDICT,
    normalise_verdict,
)
from malspark.reporting import tool_kinds
from malspark.reporting.asked_names import AskedNames
from malspark.reporting.dedupe import (
    REGISTRY_KINDS,
    MergeTally,
    indicator_fingerprint,
    registry_record,
)
from malspark.reporting.ledger_projection import (
    analyst_listed_values,
    answers_kept_apart,
    directed_text_from_ledger,
    dynamic_from_ledger,
    identity_from_ledger,
    network_from_ledger,
    persistence_from_ledger,
    static_from_ledger,
    tool_sightings,
)
from malspark.reporting.ledger_report import build_sections
from malspark.reporting.models import (
    AttckDefenseRow,
    AttckLink,
    ConsolidatedIOC,
    DefensiveRecommendation,
    EvidenceIndexRow,
    ExternalReference,
    JudgeIndicator,
    KeyFinding,
    MalwareReport,
    ObservedIn,
    ReportFrontMatter,
    ReputationAnswer,
    SeverityAssessment,
    VersionHistoryEntry,
)
from malspark.reporting.section_servers import index_of, source_server
from malspark.reporting.technique_evidence import (
    technique_absence_ids,
    technique_evidence_ids,
    technique_sandbox_items,
)
from malspark.schemas.judgement import SEVERITY_RATINGS
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY, side_words
from malspark.tools.strings import URL_MAY_END_EARLIER

if TYPE_CHECKING:
    from malspark.providers.detonation import DetonationRecord
    from malspark.reporting.detection_signatures import OwnSample
    from malspark.schemas.evidence import LedgerEntry

# How the reason for an absent summary begins, so the key-findings section can
# find it among the degradation reasons and print it where the summary would be.
NO_SUMMARY_REASON = "the report model wrote no summary"


# Words a family field holds when no family was resolved, beside the rule-name placeholders.
_FAMILY_PLACEHOLDERS = frozenset({"generic", "unknown family", "-"})

# The label the report prints for each platform a sample's identity can record.
_PLATFORM_LABELS = {
    "windows": "Windows",
    "linux": "Linux",
    "macos": "macOS",
    "android": "Android",
    "ios": "iOS",
}


class MalwareReportBuilder:
    """Stateful builder — instantiate per analysis run, call ``build_*`` methods.

    Typical lifecycle inside ``report_node``::

        builder = MalwareReportBuilder(...)
        report = builder.build_deterministic()
        if not is_mock:
            report = builder.apply_narrative(narrative_output)
        builder.render_extended_stix(report)  # mutates report.stix_bundle_extended
        report.consolidated_iocs = build_consolidated_iocs(report)  # reads the export
        report.misp_attributes = build_misp_attributes(report, owner=job_id)  # published rows
        report = builder.attach_detection_signatures(report, sample)  # published rows only
    """

    def __init__(
        self,
        *,
        file_hash: str | None,
        file_name: str | None,
        sample_path: str | None,
        sandbox_report: dict[str, Any] | None,
        reports: dict[str, str] | None,
        isr_reports: dict[str, Any] | None,
        stix_output: dict[str, Any] | None,
        run_summary: dict[str, Any] | None,
        discussion_history: list[dict[str, Any]] | None,
        final_decision: str,
        overall_confidence: float | None = None,
        judge_assessment: Any | None = None,
        malware_category: str | None = None,
        degraded_mode: bool = False,
        degradation_reasons: list[str] | None = None,
        operator_choices: list[str] | None = None,
        sample_platform: str | None = None,
        sample_file_type: str | None = None,
        evidence_ledger: list[LedgerEntry] | None = None,
        job_id: str | None = None,
        evidence_corpus: Any = None,
        sandbox_normalised_by: Sequence[str] | None = None,
        sample_uploads: Sequence[Mapping[str, Any]] | None = None,
        later_detonations: Sequence[DetonationRecord] | None = None,
    ) -> None:
        self.file_hash = file_hash
        self.file_name = file_name
        self.sample_path = sample_path
        self.sandbox_report = sandbox_report or {}
        # The reader of the job's report, as the job's record holds it
        # (``sandbox_tools.normalised_by_of``): the report's own read of the
        # sandbox's views is read with it.
        self.sandbox_normalised_by = sandbox_normalised_by
        # The further detonations whose report is at hand
        # (``providers.detonation.later_reports``): who touched a host value is
        # read from each whole report, beside the job's own.
        self.later_detonations = list(later_detonations or [])
        self.reports = reports or {}
        self.isr_reports = isr_reports or {}
        self.stix_output = stix_output or {}
        self.run_summary = run_summary or {}
        self.discussion_history = discussion_history or []
        self.final_decision = final_decision
        self.overall_confidence = overall_confidence
        # The judge's severity / category / family, or ``None`` when the judge
        # produced none. Nothing here computes a replacement: a report that
        # cannot say what the judge decided says "not assessed".
        self.judge_assessment = judge_assessment
        self.malware_category = malware_category
        self.degraded_mode = degraded_mode
        # A reason that is the operator's choice is listed apart whoever
        # handed it in (``pipeline.operator_choice``): never a degradation.
        from malspark.pipeline.operator_choice import split_operator_choices

        self.degradation_reasons, chosen = split_operator_choices(degradation_reasons or [])
        self.operator_choices = list(dict.fromkeys([*(operator_choices or []), *chosen]))
        self.sample_platform = sample_platform
        self.sample_file_type = sample_file_type
        # Every tool call the run made, in the order the ids were issued. The
        # report's sections and its typed blocks are both built from this and
        # from the agents' own artifacts; an empty ledger means an empty
        # report body, which is the honest outcome for a run that gathered
        # nothing.
        self.evidence_ledger = list(evidence_ledger or [])
        # The job the report is built for: what its MISP attributes' uuids are
        # derived from. A build with none (the command line, a test) uses the
        # report's own number.
        self.job_id = job_id
        # What the run saw of each answer (``agents.run_evidence_corpus``),
        # which the evidence byte budget never blanks: the record of how each
        # entry stands to a value taken from the file's text reads it where
        # the stored answer is gone. ``None``: the stored answers alone.
        self.evidence_corpus = evidence_corpus
        # The run's upload records of the sample (``container.sample_uploads``),
        # which name the members of an archive the platform's launcher wrote.
        # ``None``: read from the run summary's disclosure, as a rebuild from a
        # stored run does.
        self.sample_uploads = None if sample_uploads is None else list(sample_uploads)

    # ------------------------------------------------------------------
    # Deterministic build
    # ------------------------------------------------------------------

    def build_deterministic(self) -> MalwareReport:
        """Build a deterministic ``MalwareReport`` out of the evidence ledger."""
        from malspark.pipeline.evidence_summary import yara_rule_strings
        from malspark.providers.detonation import reports_at_hand
        from malspark.reporting.renderers.stix_renderer import (
            confirmed_only_by_undeclared,
            emulation_from_ledger,
            exported_indicator_values,
            reads_as_held,
            recovered_network_values,
            second_source_reads,
            stated_verdict,
            with_cuts_from_the_file,
        )

        # What the calls answered. A repeat the guard answered from an earlier
        # entry holds a note, not an answer, and is in the index alone.
        ledger = [e for e in self.evidence_ledger if not getattr(e, "repeated_of", None)]
        # What decides a value's source, standing or publication reads a
        # capture without the names and requests its conversations carried.
        names = AskedNames(self.evidence_ledger)
        deciding = names.ledger
        deciding_corpus = names.corpus(self.evidence_corpus)
        identity = identity_from_ledger(
            ledger,
            sample_path=self.sample_path,
            file_name=self.file_name,
            file_hash=self.file_hash,
            file_type=self.sample_file_type or "unknown",
            platform=self.sample_platform or "unknown",
        )
        # The typed blocks are projections, not a second analysis: each is
        # filled from the tools that were actually called, and each stays
        # empty otherwise. The network block also reads which values the
        # analysts listed, which it states and never publishes on alone.
        static = static_from_ledger(ledger)
        if static is not None:
            # A path or a registry key the sweep cut out of a longer token of
            # the sample, recorded as such from the sample's own text.
            with_cuts_from_the_file(static.interesting_strings, self.sample_path)
        directed = directed_text_from_ledger(ledger)
        detonations = list(
            reports_at_hand(self.sandbox_report, self.sandbox_normalised_by, self.later_detonations)
        )
        dynamic = dynamic_from_ledger(ledger, detonations)
        # What only a recovering tool read. Each domain, address and URL in it
        # is a candidate row of its own, whether or not a model named it: a
        # C2 URL FLOSS and the static decoder both recovered once had no row
        # anywhere, not even a refused one, while the record gave it standing.
        emulated = emulation_from_ledger(ledger, self.sample_path)
        # Each decoded text the code passes whole to an API argument of a known
        # role, with the chain that binds it: such a value is an indicator row
        # of its own, published with that chain on every surface.
        from malspark.reporting.call_bindings import bound_values_from_ledger

        bound = bound_values_from_ledger(ledger)
        # What the sandbox extracted by itself, each item once over every
        # detonation: its addresses are rows, its note is printed from here.
        from malspark.reporting.extracted_record import extracted_from_ledger

        extracted, extracted_left_out = extracted_from_ledger(ledger)
        # Each 32-bit value the sample stores that a decoder or a hash resolver
        # read and named: what a drafted YARA rule matches the file's own bytes on.
        from malspark.reporting.code_constants import code_constants_from_ledger

        constants = code_constants_from_ledger(ledger)
        # Where the run's tools saw each value an analyst listed: a listed
        # value stands on the answer that holds it, and "no tool saw it" is
        # said only when this search of the whole ledger found none.
        # The judge's indicator values too: a value it names and no row
        # publishes is said to be the judge's alone only after this search.
        searched_for = [
            *analyst_listed_values(self.isr_reports),
            *((value.kind, value.value) for value in exported_indicator_values(self.stix_output)),
        ]
        searched_in = [e for e in deciding if not getattr(e, "repeated_of", None)]
        kept_apart, not_searched = answers_kept_apart(searched_in, deciding_corpus)
        sightings, queries = tool_sightings(searched_in, searched_for, kept_apart)
        network = network_from_ledger(
            ledger,
            self.isr_reports,
            sandbox_report=self.sandbox_report,
            recovered=recovered_network_values(emulated),
            sightings=sightings,
            normalised_by=self.sandbox_normalised_by,
        )
        persistence = persistence_from_ledger(ledger)
        cells, mappings = build_capability_matrix(
            stix_output=self.stix_output,
            isr_reports=self.isr_reports,
            # The routed minimum, which is what the analyst loop and the
            # judge's bundle check were given: a technique from a domain this
            # sample cannot host is kept in the matrix and left unpublished.
            sample={"platform": self.sample_platform, "file_type": self.sample_file_type},
            # Every call, repeats included: a statement citing a repeat cites
            # the entry that holds its answer, and its roots are that entry's.
            ledger=self.evidence_ledger,
            corpus=self.evidence_corpus,
            # The verdict as every surface of the report reads it: the judge's,
            # stated with a confidence, else not stated. Under Benign no
            # technique is published.
            verdict=stated_verdict(
                {
                    "verdict": self._verdict_literal(self.final_decision),
                    "overall_confidence": self.overall_confidence,
                }
            ),
        )
        severity = self._severity_from_judge(static, dynamic, identity)
        verdict = self._verdict_literal(self.final_decision)
        attribution = build_family_attribution(
            judge_family=getattr(self.judge_assessment, "family", None),
            sandbox_report=self.sandbox_report,
        )

        negotiation_summary = self._negotiation_summary(self.run_summary, self.overall_confidence)

        references = self._build_references(mappings, identity.hashes)

        defense = attck_defense_rows(mappings)
        report = MalwareReport(
            verdict=verdict,
            verdict_not_given=str(self.run_summary.get("verdict_not_given") or "") or None,
            overall_confidence=self.overall_confidence,
            malware_category=self.malware_category,
            severity=severity,
            degraded_mode=self.degraded_mode,
            degradation_reasons=self.degradation_reasons,
            operator_choices=self.operator_choices,
            identity=identity,
            static=static,
            directed_text=directed,
            dynamic=dynamic,
            network=network,
            persistence=persistence,
            capability_matrix=cells,
            ttp_mappings=mappings,
            tactic_names=rule_tactic_names(
                str(hit.get("technique_id") or "")
                for hit in (static.api_technique_hits if static else [])
            ),
            unmapped_behaviours=unmapped_behaviours(self.stix_output),
            attck_defense=defense,
            attck_defense_version=release_for(r.technique_id for r in defense),
            attribution=attribution,
            executive_summary="",  # filled by NarrativeAgent
            defensive_recommendations=[],  # filled by NarrativeAgent
            detection_signatures=[],  # filled by detection_signatures.py
            run_summary=self.run_summary,
            negotiation_summary=negotiation_summary,
            stix_bundle_extended=self.stix_output,
            judge_indicators=[
                JudgeIndicator(
                    kind=value.kind,
                    value=value.value,
                    algorithm=value.algorithm,
                    indicator_patterns=list(value.indicator_patterns),
                    indicator_types=list(value.indicator_types),
                )
                for value in exported_indicator_values(self.stix_output)
            ],
            rule_match_strings=yara_rule_strings(ledger),
            emulated_strings=emulated,
            bound_values=bound,
            extracted=extracted,
            extracted_left_out=extracted_left_out,
            code_constants=constants,
            tool_sightings=sightings,
            tool_queries=queries,
            answers_not_searched=not_searched,
            peers_asked=names.asked_for(sightings, searched_for),
            references=references,
        )
        # The sections the report is actually made of, and the index of the
        # calls behind them. Built last so a section builder can never affect
        # the verdict, the severity or the STIX bundle above it.
        merges = MergeTally()
        report.sections = build_sections(
            ledger,
            self.isr_reports,
            identity.file_type,
            str(identity.platform),
            merges=merges,
            # The one validated list, so the Findings table can say which of
            # the ids it prints this run did not publish. An analyst carries
            # technique ids on its findings as well as on its claims, and the
            # findings' were the ones no surface ever questioned.
            published_techniques=frozenset(
                str(mapping.technique_id or "").strip().upper()
                for mapping in mappings
                if str(mapping.technique_id or "").strip()
            ),
        )
        # What the run said twice and the report says once. The bundle's own
        # indicator merge happened in the judge, long before this, and is
        # counted by the integrity pass; both are the same act on the same
        # run, so the summary states one number for it.
        self.run_summary["dedupe"] = merges.as_dict(
            extra_indicators=_indicators_merged_in_the_bundle(self.run_summary)
        )
        report.evidence_index = evidence_index_rows(self.evidence_ledger)
        for index_row, entry in zip(report.evidence_index, self.evidence_ledger, strict=True):
            index_row.of_another_file = _looks_up_another_file(entry, report.identity.hashes)
        # The program's own functions and which of them an agent had listed, for the
        # printed table alone.
        from malspark.agents.own_code import own_code_of_ledger
        from malspark.reporting.program_functions import own_functions

        report.own_functions = own_functions(ledger, own_code_of_ledger(ledger).listed)
        # The texts only those functions refer to, for the YARA draft alone.
        from malspark.reporting.own_texts import own_texts
        from malspark.reporting.platform_names import uploads_of

        uploads = (
            uploads_of(self.run_summary) if self.sample_uploads is None else self.sample_uploads
        )
        report.own_texts = own_texts(
            ledger, [str(upload.get("launch_arguments") or "") for upload in uploads]
        )
        # What the run's records hold, for the Sigma and Suricata drafts alone.
        from malspark.reporting.recorded_events import RunRecords

        report.run_records = RunRecords(ledger, detonations)
        # How each task of a further detonation ran the sample, for its printed processes.
        from malspark.reporting.further_detonations import launches_by_task

        report.launch_by_task = launches_by_task(ledger)
        # The published techniques a further detonation observed, marked with
        # the detonations that did: by the sandbox signatures that tag them and
        # by the reads behind them, which the evidence index marks.
        from malspark.reporting.detonation_marks import with_technique_marks

        with_technique_marks(report.ttp_mappings, report)
        index = index_of(report.evidence_index)
        for section in report.sections:
            section.source_server = source_server(section, index)
        report.reputation = _reputation_answers(self.evidence_ledger)
        # How each entry stands to the values asked as the file's text, read
        # entry by entry: the one record the IOC table, the feed and the
        # export decide a string row's second source from.
        report.second_source_reads = second_source_reads(report, deciding, deciding_corpus)
        # Each value a further detonation's launch text supplies, with the
        # entries that hold it beside the reads of the detonations launched
        # with it: what the publish rule asks before it publishes a value only
        # those detonations observed. Nothing on a run with one detonation.
        from malspark.reporting.launch_echo import launch_record

        report.launch_values = launch_record(report, deciding, deciding_corpus)
        # Each name the platform's launcher gave a member of an archive the run
        # submitted, with the entries that hold it beside the reads of the
        # detonations the archives were for: what the publish rule asks before
        # it publishes a file or stream value of that name. Nothing on a run that
        # submitted no such archive.
        from malspark.reporting.platform_names import given_names_record

        report.platform_given_names = given_names_record(
            report, deciding, deciding_corpus, self.sample_uploads
        )

        # Deterministic front-matter, version history,
        # and consolidated IOC table (the professional-report scaffolding the
        # Composer's prose sits inside). All derived from already-built fields.
        report.front_matter = self._build_front_matter(report)
        report.tlp = report.front_matter.tlp
        report.version_history = _build_version_history(report.front_matter)
        report.consolidated_iocs = build_consolidated_iocs(report)
        # The entries that hold each value no other record ties to one: found
        # here, where the ledger is, and read from the report ever after.
        from malspark.reporting.row_entries import row_entries

        report.row_entries = row_entries(
            report, report.consolidated_iocs, deciding, deciding_corpus
        )
        # Read again with the record: the host of a URL the record refuses is asked on its own.
        report.consolidated_iocs = build_consolidated_iocs(report)
        _names_read_by_their_form(report)
        # A form row is exported as the text its entry holds: each read of
        # another entry records its value as that entry spells it.
        if report.second_source_reads:
            report.second_source_reads = reads_as_held(
                report.second_source_reads,
                _form_row_values(report),
                deciding,
                deciding_corpus,
            )
        # How many values only a cited entry of a tool that declares no kind
        # confirmed: such a tool is used at full strength, and the count says
        # what it alone put in the table, so an operator can declare it.
        report.run_summary["undeclared_confirmations"] = sum(
            1 for row in report.consolidated_iocs if confirmed_only_by_undeclared(row.published)
        )
        # The MISP attributes of the table's published rows and the published
        # techniques, so the console's MISP export and the job package carry them.
        from malspark.reporting.misp import build_misp_attributes, misp_owner

        report.misp_attributes = build_misp_attributes(
            report, owner=misp_owner(report, self.job_id)
        )
        logger.info(
            "MalwareReportBuilder: deterministic build complete "
            "(verdict=%s, severity=%s, TTPs=%d, persistence=%d, IOCs=%d, "
            "sections=%d, evidence=%d)",
            report.verdict,
            report.severity.rating if report.severity else "not assessed",
            len(report.ttp_mappings),
            len(report.persistence),
            _ioc_count(report),
            len(report.sections),
            len(report.evidence_index),
        )
        return report

    @staticmethod
    def _negotiation_summary(
        run_summary: dict[str, Any], overall_confidence: float | None
    ) -> dict[str, Any]:
        """The compact projection of the run summary's negotiation block.

        ``final_confidence`` is present only where the mediator stated one. A
        debate that measured no agreement — it did not apply, or its mediation
        failed — has none to project: the key is absent, and neither the
        verdict's own confidence nor a 0.0 is put in its place.
        """
        negotiation = run_summary.get("negotiation", {}) or {}
        summary: dict[str, Any] = {
            "rounds_completed": negotiation.get("rounds_completed", 0),
            "termination_reason": negotiation.get("termination_reason", "unknown"),
            "confidence_history": negotiation.get("confidence_history", []),
            "sycophancy_events": negotiation.get("sycophancy_events", 0),
        }
        # The mediator's own last number, where it stated one. The verdict's
        # confidence is not borrowed for it, and no 0.0 stands in for none.
        final = negotiation.get("final_confidence")
        if negotiation.get("termination_reason") != NOT_APPLICABLE and final is not None:
            summary["final_confidence"] = final
        return summary

    # ------------------------------------------------------------------
    # Narrative + detection attachment (called by report_node)
    # ------------------------------------------------------------------

    @staticmethod
    def apply_narrative(report: MalwareReport, narrative: dict[str, Any]) -> MalwareReport:
        """Merge an ``NarrativeOutput`` dict into the report, as the model wrote it."""
        report.executive_summary = str(narrative.get("executive_summary") or "")
        findings: list[KeyFinding] = []
        for item in narrative.get("key_findings") or []:
            try:
                findings.append(
                    item if isinstance(item, KeyFinding) else KeyFinding.model_validate(item)
                )
            except Exception:  # noqa: BLE001
                continue
        report.key_findings = findings
        rec_raw = narrative.get("defensive_recommendations") or []
        recs: list[DefensiveRecommendation] = []
        for item in rec_raw:
            if isinstance(item, DefensiveRecommendation):
                recs.append(item)
                continue
            if isinstance(item, dict):
                try:
                    recs.append(DefensiveRecommendation.model_validate(item))
                except Exception:  # noqa: BLE001
                    continue
        valid_tids = {m.technique_id for m in report.ttp_mappings if m.technique_id}
        # A fresh row per recommendation rather than an edit in place. The
        # technique id is read out of the model's own sentence — it wrote
        # "block T1547 autorun" and left the structured field empty — so this
        # moves a value the LLM supplied into the field it belongs in rather
        # than choosing one on its behalf. The category is the model's own:
        # the prompt names the vocabulary, and the report prints what it chose.
        report.defensive_recommendations = [
            rec.model_copy(
                update={
                    "technique_id": rec.technique_id
                    or _first_report_technique(
                        f"{rec.action} {rec.rationale} {rec.detection or ''}", valid_tids
                    ),
                }
            )
            for rec in recs
        ]
        return report

    @staticmethod
    def attach_detection_signatures(
        report: MalwareReport, sample: OwnSample | None = None
    ) -> MalwareReport:
        """Populate ``report.detection_signatures`` with template-generated rules.

        Calls into :mod:`malspark.reporting.detection_signatures` which produces
        up to three rules (YARA / Sigma / Suricata) keyed by the report's
        IOCs. Missing evidence in any of the three input domains results in
        that format being skipped (never an empty rule); a format skipped for
        want of a value to match on is recorded with why
        (``report.drafts_not_built``), which the report prints. Generation is
        deterministic — no LLM involvement. ``sample`` is the file the YARA
        draft is run against once it compiles.
        """
        from malspark.reporting.detection_signatures import (
            build_detection_rules,
            drafts_not_built,
        )

        report.detection_signatures = build_detection_rules(report, sample)
        report.drafts_not_built = drafts_not_built(report, report.detection_signatures)
        return report

    @staticmethod
    def apply_fallback_narrative(
        report: MalwareReport, why: str = "no report model ran"
    ) -> MalwareReport:
        """Say that no summary was written, and write none.

        Used when no LLM is available (mock mode) or the narrative round failed.
        It used to fill the summary, the capability paragraphs and a
        recommendation from a template, and the report printed them where the
        model's words go, so a reader could not tell the platform's sentence
        from the model's. The prose fields stay empty now; the reason is
        recorded once among the degradation reasons, and the report's key
        findings section says it and lists the verdict's facts itself.
        """
        reason = f"{NO_SUMMARY_REASON}: {why}"
        if not any(
            str(existing).startswith(NO_SUMMARY_REASON) for existing in report.degradation_reasons
        ):
            report.degradation_reasons.append(reason)
        return report

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _verdict_literal(decision: str) -> Any:
        """The decision as the report's own enum, through the one reading of it.

        The prefix rule this used to hold itself is now
        ``pipeline.outcome.normalise_verdict``, which the verdict statement is
        read with as well: two readings of one word is how a judge that wrote
        "Benign (legitimate utility)" was published as Malware while the
        renderer two layers down would have called it Benign. A word neither
        can read falls to ``Suspicious``, which is what the pipeline has
        already decided for it by the time this runs.
        """
        return normalise_verdict(decision) or INCONCLUSIVE_VERDICT

    def _severity_from_judge(
        self,
        static: Any | None,
        dynamic: Any | None,
        identity: Any | None,
    ) -> SeverityAssessment | None:
        """The judge's rating, or ``None`` when the judge did not give one.

        What this replaces was a CVSS-shaped sum — a baseline anchored to the
        verdict confidence, plus 0.5 per persistence entry, plus 0.3 per
        suspicious domain, plus 0.2 per obfuscation indicator — presented in the
        report header as a severity score out of ten. Every constant in it was
        chosen here, by a builder that had read no evidence. The score that
        replaced it was read off the rating through a fixed table, which is the
        rating said twice in a precision nobody has, and it is gone too.
        """
        verdict = getattr(self.judge_assessment, "severity", None)
        rating = str(getattr(verdict, "rating", "") or "")
        if rating not in SEVERITY_RATINGS:
            logger.info("MalwareReportBuilder: the judge assessed no severity.")
            return None
        return SeverityAssessment(
            rating=rating,  # type: ignore[arg-type]
            business_impact=str(getattr(verdict, "rationale", "") or ""),
            affected_platforms=self._guess_platforms(static, dynamic, identity),
            likely_targets=[],
        )

    def _guess_platforms(
        self, static: Any | None, dynamic: Any | None, identity: Any | None = None
    ) -> list[str]:
        # What the sample says it was built for comes first: its recorded
        # platform, its PE header, an ELF section. A sandbox process tree names
        # Windows only for a sample that says nothing of its own, so an ELF or
        # an APK that ran is not reported as a Windows threat.
        platforms: list[str] = []
        recorded = str(getattr(identity, "platform", "") or "").lower()
        if recorded in _PLATFORM_LABELS:
            platforms.append(_PLATFORM_LABELS[recorded])

        # file_type "PE" or the MS-download MIME is a definitive Windows signal.
        if identity is not None and not platforms:
            file_type = str(getattr(identity, "file_type", "") or "").upper()
            mime = str(getattr(identity, "mime_type", "") or "").lower()
            if file_type == "PE" or "msdownload" in mime or "x-dosexec" in mime:
                platforms.append("Windows")

        if not platforms and static is not None and static.sections:
            if any(s.characteristics == "ELF" for s in static.sections):
                platforms.append("Linux")

        if not platforms and dynamic is not None and dynamic.process_tree:
            platforms.append("Windows")  # the sandbox guest is Windows
        if not platforms:
            platforms.append("Unknown")
        return platforms

    def _build_references(self, mappings: list[Any], hashes: Any) -> list[ExternalReference]:
        """The report's references: the sample lookups of the sources the run used, then ATT&CK.

        A source links its declared lookups (``reference_urls``) only when
        the run recorded an entry from it, and the operator's own templates
        (``reporting.reference_urls``) are linked on every report
        (``reporting.references``). A run that asked no service links none.
        """
        from malspark.core.config import get_settings
        from malspark.reporting.references import declared_references

        operator: list[Any] = []
        try:
            operator = list(get_settings().reporting.reference_urls)
        except Exception as exc:  # noqa: BLE001 — a reference is never worth a report
            logger.debug(
                "MalwareReportBuilder: no operator references read (%s).", type(exc).__name__
            )
        try:
            refs = declared_references(self.evidence_ledger, hashes, operator=operator)
        except Exception as exc:  # noqa: BLE001 — a reference is never worth a report
            logger.warning(
                "MalwareReportBuilder: the sample lookups were not read (%s).", type(exc).__name__
            )
            refs = []
        # One ExternalReference per technique produced
        # the "MITRE ATT&CK" source label repeated 7×. Emit a single grouped
        # ATT&CK reference (pointing at the matrix landing page) whose note lists
        # the techniques, plus deduped per-technique links keyed by technique id.
        seen_tids: set[str] = set()
        tech_notes: list[str] = []
        for mapping in mappings:
            tid = mapping.technique_id
            if not tid or tid in seen_tids:
                continue
            seen_tids.add(tid)
            tech_notes.append(f"{tid} {mapping.technique_name}".strip())
        if tech_notes:
            refs.append(
                ExternalReference(
                    source="MITRE ATT&CK",
                    url="https://attack.mitre.org/matrices/enterprise/",
                    note="; ".join(tech_notes),
                )
            )
        return refs

    def _build_front_matter(self, report: MalwareReport) -> ReportFrontMatter:
        """Deterministic report cover / TLP block (reference §1).

        Report number is ``{prefix}{YYYYMMDD}-{sha6}`` — deterministic (no DB
        counter) yet unique per sample. TLP escalates to AMBER when the report
        carries live network IOCs (real C2 = more sensitive to share), mirroring
        the reference's rationale; otherwise the configured default.
        """
        from datetime import UTC, datetime

        from malspark.core.config import get_settings

        rc = get_settings().reporting
        sha = report.identity.hashes.sha256 or ""
        now = datetime.now(UTC)
        report_number = f"{rc.report_number_prefix}{now:%Y%m%d}-{sha[:6]}" if sha else None

        tlp = rc.default_tlp
        net = report.network
        has_live_c2 = bool(net and (net.domains or net.ips or net.urls))
        if has_live_c2 and tlp == "CLEAR":
            tlp = "AMBER"

        # The family the run resolved names the malware, when the verdict is not
        # benign and the family has a source behind it; otherwise the category.
        # "Unknown", "generic" and the like are no name.
        from malspark.reporting.detection_signatures import _PLACEHOLDER_NAMES, is_benign
        from malspark.reporting.export_gate import family_names_nothing

        family = report.attribution.family if report.attribution else None
        family = family.strip() if isinstance(family, str) else ""
        family_named = bool(
            family
            and family.lower() not in _PLACEHOLDER_NAMES | _FAMILY_PLACEHOLDERS
            and not is_benign(report)
            and not family_names_nothing(report)
        )
        # Without a family, the category names the sample, title-cased, unless the judge
        # states it as none (``category_words``).
        from malspark.reporting.category_words import category_name, stated_none

        name = family if family_named else category_name(report.malware_category)
        subtitle = None
        if (
            report.identity.platform
            and report.malware_category
            and not stated_none(report.malware_category)
        ):
            subtitle = f"{report.malware_category} targeting {report.identity.platform.title()}"

        return ReportFrontMatter(
            publisher=rc.publisher,
            product_type=rc.product_type,
            malware_name=name or None,
            subtitle=subtitle,
            version="1.0",
            report_date=f"{now:%Y-%m-%d}",
            report_number=report_number,
            team=rc.author_team,
            tlp=tlp,
            copyright=f"© {now:%Y} {rc.publisher}",
        )


def _reputation_answers(ledger: list[LedgerEntry]) -> list[ReputationAnswer]:
    """Every reputation answer of the ledger that established something, in ledger order.

    Each is the record its lookup's declaration read when the entry was
    written (``core.reputation.reputation_of``), from any server.
    """
    out: list[ReputationAnswer] = []
    for entry in ledger:
        answer = reputation_of(entry)
        if answer is not None and answer.says_something():
            held = answer.model_dump(exclude=set(LEDGER_ONLY))
            out.append(ReputationAnswer(entry_id=entry.id, tool=entry.tool, **held))
    return out


def _indicators_merged_in_the_bundle(run_summary: dict[str, Any]) -> int:
    """How many indicators the STIX integrity pass folded, from the summary it wrote."""
    truncation = run_summary.get("truncation")
    if not isinstance(truncation, dict):
        return 0
    dropped = truncation.get("integrity_dropped")
    if not isinstance(dropped, dict):
        return 0
    try:
        return int(dropped.get("duplicate_indicator", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _build_version_history(front_matter: ReportFrontMatter) -> list[VersionHistoryEntry]:
    """Single deterministic revision-history row (reference §2)."""
    return [
        VersionHistoryEntry(
            version=front_matter.version,
            date=front_matter.report_date or "",
            authors=front_matter.team or front_matter.publisher,
            description="Automated multi-agent analysis — initial report.",
        )
    ]


@dataclasses.dataclass
class _RegistryWrite:
    """What the sandbox and the persistence records say of one registry path."""

    # The key the path stands under, itself where no record names a value there.
    key: str
    path: str
    # Each operation recorded, in the order it was first met.
    operations: dict[str, None] = dataclasses.field(default_factory=dict)
    data: str = ""
    # Whether a persistence mechanism names it.
    run: bool = False


def _written_words(op: Mapping[str, Any]) -> str:
    """Who wrote a file, as its row states it; where the row does not say, only that it was."""
    if op.get(SAMPLE_TREE_KEY) is True:
        return "written by the sample"
    side = side_words(op)
    return f"written by a process {side}" if side else "written during the run"


def build_consolidated_iocs(
    report: MalwareReport, *, word: Callable[[str], str] = str
) -> list[ConsolidatedIOC]:
    """Every indicator the report holds, typed, deduplicated and live, in one table.

    Host indicators first — the sample's own hashes, then carved and dropped
    files, paths, directories, registry keys, mutexes, named pipes, scheduled
    tasks, services and command lines — then the network indicators. Each row
    carries who recorded it and the one publish rule's answer
    (:func:`~malspark.reporting.renderers.stix_renderer.publish_answer`), asked
    with the arguments ``/reports/{id}/iocs`` and the STIX export ask it with.
    Values are stored live; the human-readable renderings defang them by kind.
    The report's lookups are built once for the whole table (``one_reading``).
    ``word`` writes each value of the sample, a tool or a sandbox a row's
    context names, as recorded unless a renderer writes it by its own rule.
    """
    from malspark.reporting.renderers.stix_renderer import one_reading

    with one_reading(report):
        return _build_consolidated_iocs(report, word)


def ioc_table(
    report: MalwareReport, *, raise_unread: bool = False, word: Callable[[str], str] = str
) -> list[ConsolidatedIOC]:
    """The IOC table the report's §9 prints and ``/reports/{id}/iocs`` serves, from one source.

    Rebuilt from the stored report by the current rule
    (:func:`build_consolidated_iocs`), so a report stored before a row kind or
    an answer's wording existed reads the same in §9, in the feed's analyst
    rows, in a cell's publish state and in the composer's checks
    (``narrative_agent.published_answers``). The stored rows that carry a
    kind are read only when the rebuild fails; with ``raise_unread`` and no
    such row, the rebuild's error is raised, so a caller that fails closed
    can tell a table it could not read from a table with no rows. ``word``
    writes each value a row's context names (:func:`build_consolidated_iocs`).
    """
    try:
        return build_consolidated_iocs(report, word=word)
    except Exception:  # noqa: BLE001 — the stored rows are the fallback
        stored = [row for row in report.consolidated_iocs if row.kind]
        if raise_unread and not stored:
            raise
        logger.exception("builder: the IOC table could not be rebuilt; the stored rows are read.")
        try:
            return with_record(stored, report)
        except Exception:  # noqa: BLE001 — the rows as stored, record and all
            return stored


def full_ioc_list(report: MalwareReport) -> list[ConsolidatedIOC]:
    """The full indicator list an export serves: the IOC table and each refused identifier row.

    The table's rows (:func:`ioc_table`), then each identifier row the rule
    refuses (``stated_host_values.identifier_answers``) as an unpublished row:
    its answer the refusal the identifier table prints, under source
    ``analysis``, typed by the rule's label or, for a row of no vocabulary
    kind, by the kind as the analysis wrote it; only where no row of the table
    holds its value, and once per type and value. A row of the table holds a
    value equal to its own under that row's kind's spelling (``value_key``: a
    URL's path keeps its case, a path reads one separator either way round);
    a row of no kind holds only its value as written. A value that is empty
    or dots alone names nothing and is not listed. Each carries
    the record every unpublished row carries (:func:`with_record`): role
    ``listed``, no indicator type. The table itself holds none of them: §9,
    the exports and every reader of the table read the table alone, and the
    published rows are the table's alone.
    """
    from malspark.reporting.detonation_marks import entry_marks
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import one_reading, publishes
    from malspark.reporting.stated_host_values import ANALYSIS_SOURCE, identifier_answers

    rows = ioc_table(report)
    try:
        with one_reading(report):
            answers = identifier_answers(report)
    except Exception:  # noqa: BLE001 — the table is served without them
        logger.exception("builder: the identifier rows could not be read; the table is listed.")
        return rows
    index = {row.id: at for at, row in enumerate(report.evidence_index)}
    # Each row of the table's value, spelled as its own kind spells one.
    held_values: dict[str, set[str]] = {}
    for row in rows:
        if row.kind:
            held_values.setdefault(row.kind, set()).add(value_key(row.kind, row.value))
    written = {row.value.strip() for row in rows if not row.kind}
    listed: set[tuple[str, str]] = set()
    added: list[ConsolidatedIOC] = []
    for stated, answer in answers:
        value = str(stated.value or "").strip()
        kind = stated.table_kind
        label = stated.label or stated.written_kind
        # An empty or dots-only value names nothing, and a value whose key is
        # empty would hold one slot for every such value of its type.
        if publishes(answer) or not value.strip(".") or not value_key(kind, value):
            continue
        if value in written or any(
            value_key(held, value) in keys for held, keys in held_values.items()
        ):
            continue
        slot = (label, value_key(kind, value))
        if slot in listed:
            continue
        listed.add(slot)
        held = [*stated.holders]
        added.append(
            ConsolidatedIOC(
                type=label,
                kind=kind,
                value=value,
                source=ANALYSIS_SOURCE,
                context="stated by the analysis",
                description="stated by the analysis",
                published=answer,
                evidence_ids=_in_the_index(held, index),
                observed_in=entry_marks(held, report),
            )
        )
    return [*rows, *with_record(added, report)]


def _build_consolidated_iocs(
    report: MalwareReport, word: Callable[[str], str] = str
) -> list[ConsolidatedIOC]:
    from malspark.extractors.network_extractor import url_host
    from malspark.reporting.call_bindings import BOUND_SOURCE, binding_context
    from malspark.reporting.detonation_marks import entry_marks
    from malspark.reporting.ledger_projection import listed_non_network_values, value_key
    from malspark.reporting.ledger_report import artifact_sections, listed_headings, listed_rows
    from malspark.reporting.renderers.stix_renderer import (
        SETTING_REASON,
        UNATTRIBUTED_CAPTURE_VALUE,
        bound_kwargs,
        catalogue_registry_reason,
        corroborating_values,
        digest_label,
        emulation_kwargs,
        emulation_record,
        judge_names_none_of,
        kind_as_recorded,
        listed_value_sightings,
        mentioned_kwargs,
        only_indicators_kwargs,
        path_names_a_file,
        publishes,
        recovered_by_words,
        recovered_entries,
        sandbox_host_kwargs,
        set_apart,
        stated_verdict,
    )
    from malspark.reporting.renderers.stix_renderer import publish_answer as _publish_answer
    from malspark.reporting.stated_host_values import ANALYSIS_SOURCE, identifier_answers

    # Every row is asked the one rule under the verdict the judge stated, so the
    # verdict's table reads every row alike, whoever recorded it.
    verdict = stated_verdict(report)

    def publish_answer(
        kind: str, value: str, source: Any, *args: Any, report: Any, **kwargs: Any
    ) -> str:
        return _publish_answer(
            kind, value, source, *args, report=report, **{**kwargs, "verdict": verdict}
        )

    rows: list[ConsolidatedIOC] = []
    seen: set[tuple[str, str]] = set()
    judged = {
        indicator_fingerprint(item.kind, item.value) for item in report.judge_indicators or []
    }
    corroborating = corroborating_values(report)
    # What the run's FLOSS entry recovered by emulation and the static decoder
    # read out of the file's bytes: a network value it holds is a source of
    # its own under the one rule.
    emulated = emulation_record(report)
    # The run's ledger as the report indexes it: a row carries only ids it holds.
    index = {row.id: at for at, row in enumerate(report.evidence_index)}
    # Each row by its key, with every read that put its value on the table:
    # its mark is theirs as one (``detonation_marks.entry_marks``).
    added: dict[tuple[str, str], ConsolidatedIOC] = {}
    reads: dict[tuple[str, str], list[str]] = {}

    def _slot(ioc_type: str, kind: str, value: str) -> tuple[str, str]:
        # Two spellings of one value share a row; two values that differ in a
        # case that means something (a URL's path, a mutex) are two rows.
        return (ioc_type, indicator_fingerprint(kind, value)[1])

    def _add(
        ioc_type: str,
        kind: str,
        value: str,
        source: str | None,
        context: str = "",
        *,
        published: str | None = None,
        is_network: bool = False,
        evidence: Iterable[str] = (),
    ) -> None:
        value = (value or "").strip()
        if not value:
            return
        if kind_as_recorded(report, kind, value) != kind:
            # A path the sandbox recorded as a value is that value, whoever reads it as a key.
            kind = "registry_value"
            ioc_type = _EXPORTED_TYPE_LABELS[kind]
        key = _slot(ioc_type, kind, value)
        evidence = [*evidence]
        if key in seen:
            # The first adder's row stands; this adder's reads join its mark.
            held = added.get(key)
            if held is not None and evidence:
                reads[key] = [*reads.get(key, ()), *evidence]
                held.observed_in = entry_marks(reads[key], report)
            return
        seen.add(key)
        reads[key] = evidence
        rows.append(
            ConsolidatedIOC(
                type=ioc_type,
                kind=kind,
                value=value,
                source=source,
                context=context,
                description=context,
                published=published,
                is_network=is_network,
                evidence_ids=_in_the_index(evidence, index),
                # The detonations the reads it rests on observed, where a
                # further one is among them (``detonation_marks.entry_marks``).
                observed_in=entry_marks(evidence, report),
            )
        )
        added[key] = rows[-1]

    def _from_strings(kind: str, value: str) -> str:
        # A value the judge's indicator names is the judge's, whichever
        # row holds it: the sweep did not bring it alone.
        judge_s = indicator_fingerprint(kind, value) in judged
        answer = publish_answer(
            kind,
            value,
            "strings",
            report=report,
            corroborating=corroborating,
            judge_s_value=judge_s,
            **{
                **emulation_kwargs(report, kind, value, emulated),
                **mentioned_kwargs(report, kind, value, corroborating),
            },
        )
        if not judge_s and not publishes(answer):
            return answer
        # A value signatures' indicators alone hold, each of another process, and
        # no second source records is asked as the export asks the judge's.
        whose = only_indicators_kwargs(report, kind, value)
        if not whose:
            return answer
        return publish_answer(kind, value, "sandbox", report=report, **whose)

    # The sample's own identity, established by the router, each digest asked
    # the rule by its class (``identity_rows``): its own bytes' digests are
    # published under every verdict, its similarity digests as the verdict's
    # table says.
    for identity in identity_rows(report.identity.hashes, verdict, report=report):
        _add(
            identity.type,
            "hash",
            identity.value,
            "identity",
            "the sample",
            published=identity.published,
        )

    static = report.static
    dynamic = report.dynamic
    strings = list(static.interesting_strings) if static else []
    file_ops = [op for op in (dynamic.file_operations if dynamic else []) if isinstance(op, dict)]

    # A file, a digest, a key or a mutex the sandbox recorded is published
    # only as an indicator the judge names: one a record attributes to the
    # sample's tree on that keep, one no record attributes only when the judge
    # kept it when asked with that fact, as an unattributed flow is
    # (``stix_renderer.sandbox_host_kwargs``). Every other is withheld with
    # the reason.
    def _sandbox_host(kind: str, value: str) -> str:
        return publish_answer(
            kind, value, "sandbox", report=report, **sandbox_host_kwargs(report, kind, value)
        )

    def _digest_type(value: str) -> str:
        # A digest is named by its length; any other length names none.
        return digest_label(value) or "Hash"

    if static:
        for res in static.embedded_resources:
            if res.get("carved") and res.get("sha256"):
                carved = str(res["sha256"])
                _add(
                    _digest_type(carved),
                    "hash",
                    carved,
                    "static",
                    f"carved at {word(str(res.get('id')))}",
                )
    for op in file_ops:
        if op.get("operation") == "write" and op.get("sha256"):
            name = str(op.get("path") or op.get("name") or "")
            digest = str(op["sha256"])
            _add(
                _digest_type(digest),
                "hash",
                digest,
                "sandbox",
                f"dropped {word(name)}".strip() if name.strip() else "dropped",
                published=_sandbox_host("hash", digest),
            )

    # A decoded text the code passes whole to an API argument of its role: the
    # binding's row, before any other row of its value, with the chain as its
    # reason (``call_bindings``). A user agent is a network row, added there.
    def _add_bound(network: bool) -> None:
        for bound in report.bound_values:
            if (bound.kind in _BOUND_NETWORK_KINDS) != network:
                continue
            if bound.kind == "path":
                label = "File path" if path_names_a_file(bound.value) else "Directory"
            else:
                label = _BOUND_LABELS.get(bound.kind, bound.kind)
            _add(
                label,
                bound.kind,
                bound.value,
                BOUND_SOURCE,
                binding_context(bound, word),
                published=publish_answer(
                    bound.kind,
                    bound.value,
                    BOUND_SOURCE,
                    report=report,
                    **bound_kwargs(report, bound.kind, bound.value),
                ),
                is_network=network,
                evidence=[bound.entry] if bound.entry else [],
            )

    _add_bound(network=False)

    for op in file_ops:
        if op.get("operation") == "write" and op.get("path"):
            written_path = str(op["path"])
            _add(
                "File path",
                "path",
                written_path,
                "sandbox",
                _written_words(op),
                published=_sandbox_host("path", written_path),
            )
    for s in strings:
        if s.kind == "path" and not _is_pipe(s.value):
            ioc_type = "File path" if path_names_a_file(s.value) else "Directory"
            _add(ioc_type, "path", s.value, "strings", word(s.notes) if s.notes else "")

    # A record that names a value is that value's row, its whole path the row's
    # value; a key has a row only where a record names it and no value
    # (``stix_renderer.registry_places``). Each is attributed by the pids of
    # the calls that wrote it, where the sandbox kept them
    # (``RegistryMod.pids``). What a persistence mechanism names is a row of
    # source ``persistence``, with the sandbox's writes to it in its context;
    # one that names a key alone says nothing more of the values recorded
    # under that key than that they are run at a start.
    written: dict[str, _RegistryWrite] = {}

    def _write(at: str, name: str | None, said: str, data: str | None, run: bool) -> None:
        key, _called, path = registry_record(at, name)
        if not path:
            return
        held = written.setdefault(value_key("registry", path), _RegistryWrite(key, path))
        held.run = held.run or run
        held.data = held.data or str(data or "").strip()
        if said:
            held.operations[said] = None

    for mod in dynamic.registry_mods if dynamic else []:
        if mod.operation in ("create", "modify"):
            said = (
                f"{mod.operation} value {word(mod.value_name)}" if mod.value_name else mod.operation
            )
            _write(mod.key, mod.value_name, said, mod.new_value, False)
    runs = [mech for mech in report.persistence if mech.kind == "registry_run"]
    for mech in runs:
        if mech.value_name:
            _write(mech.target, mech.value_name, "", mech.payload, True)
    under: dict[str, list[_RegistryWrite]] = {}
    for held_write in written.values():
        if held_write.key != held_write.path:
            under.setdefault(value_key("registry", held_write.key), []).append(held_write)
    for mech in runs:
        if mech.value_name:
            continue
        named_under = under.get(value_key("registry", mech.target), [])
        for held_write in named_under:
            held_write.run = True
        if not named_under:
            _write(mech.target, None, "", mech.payload, True)

    for wrote in sorted(written.values(), key=lambda one: one.run):
        kind = kind_as_recorded(report, "registry", wrote.path)
        context = [*(["run key"] if wrote.run else []), *wrote.operations]
        if kind == "registry_value" and catalogue_registry_reason("registry", wrote.key):
            # What the value starts or sets, which its path does not say.
            shared = "written under a key every host has"
        elif kind == "registry_value" and (why := catalogue_registry_reason(kind, wrote.path)):
            shared = (
                "written to a setting of Windows itself"
                if why == SETTING_REASON
                else "written to a value every host has"
            )
        else:
            shared = ""
        if shared:
            context.append(f"{shared}: {word(wrote.data)}" if wrote.data else shared)
        source = "persistence" if wrote.run else "sandbox"
        _add(
            _EXPORTED_TYPE_LABELS[kind],
            kind,
            wrote.path,
            source,
            "; ".join(context),
            published=publish_answer(
                kind,
                wrote.path,
                source,
                report=report,
                **sandbox_host_kwargs(report, kind, wrote.path),
            ),
        )
    for s in strings:
        if s.kind == "registry":
            _add("Registry key", "registry", s.value, "strings", word(s.notes) if s.notes else "")

    for op in file_ops:
        if op.get("operation") == "mutex" and op.get("name"):
            mutex = str(op["name"])
            _add(
                "Mutex",
                "mutex",
                mutex,
                "sandbox",
                "created at run time",
                published=_sandbox_host("mutex", mutex),
            )
    for s in strings:
        if s.kind == "mutex":
            _add("Mutex", "mutex", s.value, "strings", word(s.notes) if s.notes else "")

    for s in strings:
        if s.kind == "path" and _is_pipe(s.value):
            _add("Named pipe", "path", s.value, "strings", word(s.notes) if s.notes else "")

    for mech in report.persistence:
        if mech.kind == "scheduled_task" and mech.target:
            _add(
                "Scheduled task",
                "scheduled_task",
                mech.target,
                "persistence",
                word(mech.payload) if mech.payload else mech.payload,
            )
    for mech in report.persistence:
        if mech.kind in ("service", "systemd_service") and mech.target:
            _add(
                "Service",
                "service",
                mech.target,
                "persistence",
                word(mech.payload) if mech.payload else mech.payload,
            )

    for node in _spawned(dynamic.process_tree if dynamic else []):
        if node.command_line:
            _add("Command line", "command", node.command_line, "sandbox", f"process {node.pid}")
    for s in strings:
        if s.kind == "command":
            _add("Command line", "command", s.value, "strings", word(s.notes) if s.notes else "")

    # Credentials and wallet addresses: no export carries them, and a
    # responder still needs to see them.
    for s in strings:
        if s.kind == "secret":
            _add(
                "Leaked credential", "secret", s.value, "strings", word(s.notes) if s.notes else ""
            )
        elif s.kind == "crypto_wallet":
            _add(
                "Cryptocurrency address",
                "crypto_wallet",
                s.value,
                "strings",
                word(s.notes) if s.notes else "",
            )

    # Every row is asked the one rule: a string row as the string sweep's,
    # with the run's second-source record, and a row the sandbox, a
    # persistence record or a static carve recorded under the source that
    # recorded it — the export carries the ones it publishes (a dropped
    # file's digest, a path, a key, a mutex), and refuses a command line, a
    # task and a service, for which it has no object.
    for row in rows:
        if row.published is not None:
            continue
        if row.source == "strings":
            row.published = _from_strings(row.kind or "", row.value)
        else:
            row.published = publish_answer(row.kind or "", row.value, row.source, report=report)

    # The host values the analysis states (the report model's identifier
    # table) that the one rule publishes, each under source ``analysis`` with
    # the cited entries code found it in, once per (kind, value): after
    # every tool row, so a value a tool's row publishes keeps that row; a tool's
    # row of the same kind and value that the rule refused becomes the
    # analysis's row, so every surface reads one answer for it. A row the rule
    # refuses is printed with its reason in the identifier table, not here
    # (``stated_host_values.identifier_answers``). A registry path is one value
    # whether a row calls it a key or a value: its text does not tell which.

    def _by_kind(kind: str, value: str) -> tuple[str, Any]:
        kind = "registry" if kind in REGISTRY_KINDS else kind
        return (kind, value_key(kind, value))

    by_key: dict[tuple[str, Any], ConsolidatedIOC] = {}
    for row in rows:
        at = _by_kind(row.kind or "", row.value)
        if at not in by_key or not publishes(by_key[at].published):
            by_key[at] = row
    by_type = {_slot(row.type, row.kind or "", row.value): row for row in rows}
    # A value an entry holds whole before one that stands only inside a longer run: of two
    # rows of one value the whole one gives the answer, whichever is stated first.
    for stated, answer in sorted(identifier_answers(report), key=lambda read: not read[0].held_in):
        if not publishes(answer):
            continue
        kind = kind_as_recorded(report, stated.table_kind, stated.value)
        slot = _by_kind(kind, stated.value)
        held_row = by_key.get(slot)
        if held_row is not None and publishes(held_row.published):
            if held_row.source == ANALYSIS_SOURCE and not stated.held_in:
                # The entries that hold it inside a run stay beside those that hold it whole.
                holders = [*(held_row.evidence_ids or ()), *stated.holders]
                held_row.evidence_ids = _in_the_index(holders, index)
                held_key = _slot(held_row.type, held_row.kind or "", held_row.value)
                reads[held_key] = [*reads.get(held_key, ()), *stated.holders]
                held_row.observed_in = entry_marks(reads[held_key], report)
            continue
        if held_row is None:
            # A refused row printed under the same type and value (a strings
            # sweep's named pipe is a ``path`` row) is the same row too.
            held_row = by_type.get(_slot(stated.label, stated.table_kind, stated.value))
            if held_row is not None and publishes(held_row.published):
                continue
        if held_row is not None:
            held_key = _slot(held_row.type, held_row.kind or "", held_row.value)
            if held_row.kind in REGISTRY_KINDS:
                held_row.type = _EXPORTED_TYPE_LABELS[kind]
            held_row.kind = kind
            held_row.source = ANALYSIS_SOURCE
            held_row.published = answer
            held_row.context = held_row.description = "stated by the analysis"
            held_row.evidence_ids = _in_the_index(stated.holders, index)
            # The replaced row's reads stay behind its mark.
            reads[held_key] = [*reads.get(held_key, ()), *stated.holders]
            held_row.observed_in = entry_marks(reads[held_key], report)
            by_key[slot] = held_row
            continue
        before = len(rows)
        _add(
            stated.label,
            stated.table_kind,
            stated.value,
            ANALYSIS_SOURCE,
            "stated by the analysis",
            published=answer,
            evidence=[*stated.holders],
        )
        if len(rows) > before:
            by_key[slot] = rows[-1]

    # What the analysts listed that no tool recorded: each value its own row,
    # in the analyst's name and with the rule's refusal, after every tool row
    # so a value a tool recorded keeps the tool's row. A value the judge names
    # is the judge's row.
    for kind, section in artifact_sections(report.sections):
        headings = listed_headings(section)
        for analyst, cited, cells in listed_rows(section):
            for ioc_kind, value, _payload in listed_non_network_values(kind, [cells], headings):
                if indicator_fingerprint(ioc_kind, value) in judged:
                    continue
                as_published = (
                    by_key.get(_by_kind(ioc_kind, value)) if ioc_kind in REGISTRY_KINDS else None
                )
                if as_published is not None and publishes(as_published.published):
                    # Published as a value: a key of the same path is no second row.
                    at_row = _slot(as_published.type, as_published.kind or "", as_published.value)
                    reads[at_row] = [*reads.get(at_row, ()), *cited.split(",")]
                    as_published.observed_in = entry_marks(reads[at_row], report)
                    continue
                listed = f"an artifact of the {analyst} analyst" if analyst else ""
                sighted, searched = listed_value_sightings(report, ioc_kind, value)
                _add(
                    _LISTED_LABELS.get(ioc_kind, ioc_kind)
                    if ioc_kind != "path"
                    else ("File path" if path_names_a_file(value) else "Directory"),
                    ioc_kind,
                    value,
                    "analyst",
                    f"listed by the {word(analyst)} analyst" if analyst else "listed by an analyst",
                    published=publish_answer(
                        ioc_kind,
                        value,
                        "analyst",
                        report=report,
                        listed_by=listed,
                        seen_in=sighted,
                        tool_search=searched,
                        asked_in="" if sighted else set_apart(report, ioc_kind, value),
                        judge_names_none=judge_names_none_of(report, ioc_kind, value),
                    ),
                    evidence=cited.split(","),
                )

    net = report.network
    reputations: dict[str, Any] = {}

    # A fingerprint and a user agent are read out of the sandbox's capture,
    # which names no process beside them: each is refused as an unattributed
    # flow is, on every surface, and STIX has no object for one either.
    def _captured(kind: str, value: str) -> str:
        return publish_answer(
            kind, value, "sandbox", report=report, unattributed=UNATTRIBUTED_CAPTURE_VALUE
        )

    # The network block's record of each name whose row it wrote, so a form
    # row's context is written again without the block's reading of it as a host.
    named: dict[tuple[str, str], Any] = {}
    if net:
        for d in net.domains:
            reputations[d.fqdn.strip().lower().rstrip(".")] = d.reputation
            slot = _slot("Domain", "domain", d.fqdn)
            if slot not in seen:
                named[slot] = d
            _add(
                "Domain",
                "domain",
                d.fqdn,
                d.source,
                _domain_context(d, word),
                published=publish_answer(
                    "domain",
                    d.fqdn,
                    d.source,
                    d.reputation,
                    report=report,
                    corroborating=corroborating,
                    **emulation_kwargs(report, "domain", d.fqdn, emulated),
                ),
                is_network=True,
            )
        for ip in net.ips:
            answer = publish_answer(
                "ip",
                ip.address,
                ip.source,
                ip.reputation,
                report=report,
                corroborating=corroborating,
                **emulation_kwargs(report, "ip", ip.address, emulated),
            )
            where = [
                f"port {ip.port}" if ip.port else "",
                ip.transport or "",
                f"AS {word(ip.asn)}" if ip.asn else "",
                "public DNS resolver" if ip.public_resolver else "",
                _process_tree_words(ip, word, answer) if ip.source == "sandbox" else "",
            ]
            _add(
                "IPv6" if ":" in ip.address else "IPv4",
                "ip",
                ip.address,
                ip.source,
                "; ".join(part for part in [*where, word(ip.geo) if ip.geo else ""] if part),
                published=answer,
                is_network=True,
            )
        for u in net.urls:
            # ``or "strings"`` exactly as the export and the feed read it: a URL
            # that records no source is the weakest claim there is.
            source = u.source or "strings"
            _add(
                "URL",
                "url",
                u.url,
                source,
                "; ".join(
                    part
                    for part in (
                        word(u.method) if u.method else "",
                        f"HTTP {u.status}" if u.status else "",
                    )
                    if part
                ),
                published=publish_answer(
                    "url",
                    u.url,
                    source,
                    reputations.get(url_host(u.url)),
                    report=report,
                    corroborating=corroborating,
                    **emulation_kwargs(report, "url", u.url, emulated),
                ),
                is_network=True,
            )
        _add_bound(network=True)
        for label, kind, values in (
            ("User-Agent", "user_agent", net.user_agents),
            ("JA3", "ja3", net.ja3_fingerprints),
            ("JA3S", "ja3s", net.ja3s_fingerprints),
        ):
            for value in values:
                _add(
                    label,
                    kind,
                    value,
                    "sandbox",
                    published=_captured(kind, value),
                    is_network=True,
                )
    else:
        _add_bound(network=True)

    labels = {"url": "URL", "domain": "Domain", "email": "Email"}
    for s in strings:
        if s.kind in ("url", "domain", "ip", "email"):
            label = labels.get(s.kind) or ("IPv6" if ":" in s.value else "IPv4")
            _add(
                label,
                s.kind,
                s.value,
                "strings",
                word(s.notes) if s.notes else "",
                published=_from_strings(s.kind, s.value),
                is_network=True,
            )

    rows = _with_the_extracted(rows, report, word)
    table = _with_the_hosts_of_published_urls(_with_the_judge_s_values(rows, report), report, word)
    # Which tool recovered each network value the sample hid, and where: the
    # table states it on every row the record holds, whoever recorded the row.
    out: list[ConsolidatedIOC] = []
    for row in table:
        said = recovered_by_words(emulated, row.kind or "", row.value, word)
        if said:
            recovered = recovered_entries(emulated, row.kind or "", row.value)
            row = row.model_copy(
                update={
                    "recovered_by": said,
                    "evidence_ids": _in_the_index([*row.evidence_ids, *recovered], index),
                }
            )
        out.append(row)
    out = _form_rows_said_as_text(report, out, named, word)
    # The entries that hold each published value no record above names one for.
    from malspark.reporting.row_entries import with_their_entries

    out = with_their_entries(out, report)
    # Each value a further detonation an agent asked for observed, marked with
    # every detonation that observed it (``detonation_marks``).
    from malspark.reporting.detonation_marks import with_value_marks

    return with_record(with_value_marks(out, report), report)


def _form_rows_said_as_text(
    report: MalwareReport,
    rows: list[ConsolidatedIOC],
    named: Mapping[tuple[str, str], Any],
    word: Callable[[str], str],
) -> list[ConsolidatedIOC]:
    """The table with each form row's context free of the network block's reading of it as a host.

    A form row (``reporting.string_row_form``) is exported as text nothing in
    the run reads as a host, so its context carries no suspicion reason and no
    generated-name score; everything else the block records stays. Its value
    is each text its entries hold it as (``string_row_form.written_texts``),
    one row per text, never the case the network block folded a host's to;
    a text an earlier row of the same type already holds is not added again.
    Every other row is as written, and so is every row where the forms
    cannot be read: each export then serves the row under its own kind as
    well.
    """
    from malspark.reporting.string_row_form import exported_form, string_row_forms, written_texts

    try:
        forms = string_row_forms(report, rows)
    except Exception:  # noqa: BLE001 — the rows are kept as written
        logger.exception("builder: the IOC table's form rows could not be read.")
        return rows
    if not forms:
        return rows
    held = {(row.type, row.value) for row in rows}
    out: list[ConsolidatedIOC] = []
    for row in rows:
        if not exported_form(row, forms):
            out.append(row)
            continue
        record = named.get((row.type, indicator_fingerprint(row.kind, row.value)[1]))
        if record is not None:
            context = _domain_context(record, word, as_a_host=False)
            row = row.model_copy(update={"context": context, "description": context})
        for text in written_texts(report, row):
            if text != row.value and (row.type, text) in held:
                continue
            held.add((row.type, text))
            out.append(row if text == row.value else row.model_copy(update={"value": text}))
    return out


def _names_read_by_their_form(report: MalwareReport) -> None:
    """Take the reading as a host off each name of the network block the table reads as text.

    Such a name (a form row, ``reporting.string_row_form``) is written as its
    entry holds it, in its own letter case, with no suspicion reason and no
    generated-name score, as the table writes it. Its row stays, so every
    lookup, which folds the case, still finds it.
    """
    from malspark.reporting.string_row_form import exported_form, string_row_forms, written_texts

    names = report.network.domains if report.network else []
    if not any(name.source == "strings" for name in names):
        return
    try:
        rows = report.consolidated_iocs
        forms = string_row_forms(report, rows)
        written = {
            indicator_fingerprint("domain", row.value)[1]: written_texts(report, row)[0]
            for row in reversed(rows)
            if row.kind == "domain" and exported_form(row, forms)
        }
    except Exception:  # noqa: BLE001 — the block is kept as projected
        logger.exception("builder: the network block's form rows could not be read.")
        return
    for name in names:
        text = written.get(indicator_fingerprint("domain", name.fqdn)[1])
        if name.source == "strings" and text is not None:
            name.fqdn = text
            name.is_suspicious, name.reason, name.dga_score = False, None, None


def _form_row_values(report: MalwareReport) -> list[str]:
    """The values of the IOC table's form rows (``reporting.string_row_form``), none if unread."""
    from malspark.reporting.string_row_form import exported_form, string_row_forms

    try:
        forms = string_row_forms(report, report.consolidated_iocs)
    except Exception:  # noqa: BLE001 — the reads are kept as recorded
        logger.exception("builder: the IOC table's form rows could not be read.")
        return []
    return [row.value for row in report.consolidated_iocs if exported_form(row, forms)]


def with_record(rows: Iterable[ConsolidatedIOC], report: Any) -> list[ConsolidatedIOC]:
    """``rows`` each with its role and indicator type, read off its publish answer.

    The one place a row gains them (``stix_renderer.table_row_record``), so the
    export, ``/iocs``, MISP and §9 read the same record.
    """
    from malspark.reporting.renderers.stix_renderer import published_keys, table_row_record

    rows = list(rows)
    published = published_keys(rows)
    out: list[ConsolidatedIOC] = []
    for row in rows:
        role, indicator_type = table_row_record(row, report, published)
        out.append(row.model_copy(update={"role": role, "indicator_type": indicator_type}))
    return out


def identity_rows(hashes: Any, verdict: Any, report: Any = None) -> list[ConsolidatedIOC]:
    """The sample's own digests as the IOC table lists them, each with the rule's answer.

    In the table's order (``stix_renderer.SAMPLE_DIGESTS``); a digest the
    identity does not hold is no row. ``verdict`` is the one the rule is asked
    under (``stix_renderer.stated_verdict``); ``report`` the report they are
    of, which the rule is handed as every row's is.
    """
    from malspark.reporting.renderers.stix_renderer import (
        SAMPLE_DIGESTS,
        publish_answer,
        sample_digest_role,
    )

    out: list[ConsolidatedIOC] = []
    for label, field in SAMPLE_DIGESTS:
        value = str(getattr(hashes, field, None) or "").strip()
        if not value:
            continue
        out.append(
            ConsolidatedIOC(
                type=label,
                kind="hash",
                value=value,
                source="identity",
                context="the sample",
                description="the sample",
                published=publish_answer(
                    "hash",
                    value,
                    "identity",
                    verdict=verdict,
                    digest=sample_digest_role(label),
                    report=report,
                ),
            )
        )
    return out


_DIGEST_RE = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)


def _looks_up_another_file(entry: Any, hashes: Any) -> bool:
    """Whether a reputation lookup's arguments name digests and none is the sample's.

    Said only where each digest is of a kind the sample's own is known in; an
    argument of any other form says nothing of the file.
    """
    if not tool_kinds.is_of(entry, "markdown._REPUTATION_TOOLS"):
        return False
    own = {str(getattr(hashes, kind, "") or "").lower() for kind in ("md5", "sha1", "sha256")}
    asked = {
        str(value).strip().lower()
        for value in (entry.args or {}).values()
        if _DIGEST_RE.fullmatch(str(value).strip())
    }
    known = {len(digest) for digest in own if digest}
    return bool(asked) and not asked & own and {len(digest) for digest in asked} <= known


def evidence_index_row(entry: Any) -> EvidenceIndexRow:
    """One ledger entry as the report's evidence index lists it, without its output.

    An entry that lost a part of its answer is marked: its text, or the structure
    the budget dropped beside it (``entry_reading.structure_dropped``). A further
    detonation's read carries the detonation and its launch
    (``ledger_projection.observed_mark``); every other entry carries none. A step
    the run made no call for says so.
    """
    from malspark.reporting.ledger_projection import later_detonation, observed_mark
    from malspark.schemas.entry_reading import structure_dropped
    from malspark.schemas.evidence import step_not_run

    return EvidenceIndexRow(
        id=entry.id,
        agent=entry.agent,
        server=entry.server,
        tool=entry.tool,
        ok=entry.ok,
        duration_ms=entry.duration_ms,
        truncated=entry.truncated or structure_dropped(entry),
        repeated_of=entry.repeated_of or None,
        source=entry.source,
        facts=entry.facts,
        agent_role=entry.agent_role,
        agent_tab=entry.agent_tab,
        observed_in=[observed_mark(entry)] if later_detonation(entry) else [],
        not_run=step_not_run(entry),
    )


def evidence_index_rows(ledger: Iterable[Any]) -> list[EvidenceIndexRow]:
    """The report's evidence index over ``ledger``, one row per entry (:func:`evidence_index_row`).

    A further detonation's read whose answer the ledger holds no more states no
    launch of its own: it is marked with the detonation its call asked for, as
    that detonation's other reads are.
    """
    from malspark.analysis.detonation_reads import asked_detonation_name

    entries = list(ledger)
    rows = [evidence_index_row(entry) for entry in entries]
    launches: dict[str, ObservedIn] = {}
    for row in rows:
        for mark in row.observed_in:
            launches.setdefault(mark.detonation, mark)
    for entry, row in zip(entries, rows, strict=True):
        asked = asked_detonation_name(entry)
        if asked in launches:
            row.observed_in = [launches[asked]]
    return rows


def _in_the_index(ids: Iterable[str], index: Mapping[str, int]) -> list[str]:
    """``ids`` the evidence index holds, each once, in the index's order."""
    held = {str(i).strip() for i in ids} & set(index)
    return sorted(held, key=lambda i: index[i])


# The table's type for each kind a bound value can be, and the kinds that are
# network rows.
_BOUND_LABELS = {"mutex": "Mutex", "user_agent": "User-Agent"}
_BOUND_NETWORK_KINDS = frozenset({"user_agent"})


# The table's type for each non-network kind an analyst's table lists.
_LISTED_LABELS = {
    "mutex": "Mutex",
    "registry": "Registry key",
    "scheduled_task": "Scheduled task",
    "service": "Service",
}


# The table's type for each kind a judge indicator can name.
_EXPORTED_TYPE_LABELS = {
    "domain": "Domain",
    "url": "URL",
    "email": "Email",
    "path": "File path",
    "registry": "Registry key",
    "registry_value": "Registry value",
    "mutex": "Mutex",
    "command": "Command line",
}


def _with_the_extracted(
    rows: list[ConsolidatedIOC], report: MalwareReport, word: Callable[[str], str] = str
) -> list[ConsolidatedIOC]:
    """The table with a row for each address the sandbox extracted by itself.

    A value another row holds stays that row where the rule publishes it; one
    the rule refused there and publishes as the extraction's becomes the
    extraction's row, keeping what the record said of it. Its entries join the
    row's with the others that hold the value (``row_entries``).
    """
    from malspark.reporting.extracted_record import EXTRACTED_SOURCE, extracted_addresses
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import extracted_answer, publishes

    found = extracted_addresses(report)
    if not found:
        return rows
    out = list(rows)
    held: dict[tuple[str, Any], int] = {}
    for at, row in enumerate(out):
        held.setdefault((row.kind or "", value_key(row.kind or "", row.value)), at)
    for one in found:
        answer = extracted_answer(report, one)
        context = one.context(word)
        at = held.get((one.kind, value_key(one.kind, one.value)), -1)
        if at >= 0:
            if publishes(answer) and not publishes(out[at].published):
                said = "; ".join(part for part in (context, out[at].context) if part)
                out[at] = out[at].model_copy(
                    update={
                        "source": EXTRACTED_SOURCE,
                        "context": said,
                        "description": said,
                        "published": answer,
                    }
                )
            continue
        if one.kind == "ip":
            label = "IPv6" if ":" in one.value else "IPv4"
        elif one.kind == "crypto_wallet":
            label = "Cryptocurrency address"
        else:
            label = _EXPORTED_TYPE_LABELS.get(one.kind, one.kind)
        out.append(
            ConsolidatedIOC(
                type=label,
                kind=one.kind,
                value=one.value,
                source=EXTRACTED_SOURCE,
                context=context,
                description=context,
                published=answer,
                is_network=one.kind != "crypto_wallet",
            )
        )
    return out


def _with_the_judge_s_values(
    rows: list[ConsolidatedIOC], report: MalwareReport
) -> list[ConsolidatedIOC]:
    """The table with the values the judge's indicators name, each with the rule's answer.

    The export asks the one publish rule of every judge indicator before it
    carries one (``stix_renderer.judge_value_answer``); this table asks the same
    rule of the same values, so it prints what the export decided: a judge
    value the rule publishes is ``yes``, and one it refuses — a host only the
    file's strings carry — is ``no:`` with the reason, and is not exported. A
    value the table already has a row for keeps that row: its answer is the
    same one, asked of the same source. A run once exported two C2 names the
    judge read out of decoded strings while this table listed four hashes.
    """
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import (
        judge_indicator_rows,
        judge_values_given_a_row,
    )

    judged = judge_indicator_rows(report)
    if not judged:
        return rows
    out = list(rows)
    held = {
        (row.kind or "", value_key(row.kind or "", row.value)): str(row.published or "")
        for row in out
    }
    given = judge_values_given_a_row(judged, held, report)
    for item, answer in judged:
        wanted = indicator_fingerprint(item.kind, item.value)
        if (item.kind, value_key(item.kind, item.value)) not in given:
            # Named only jointly, by an indicator the export does not carry.
            continue
        same = [
            index
            for index, row in enumerate(out)
            if indicator_fingerprint(row.kind, row.value) == wanted
        ]
        if same:
            # The row was asked the rule under the source that recorded it,
            # with the judge's keep where the rule reads one: the same answer
            # the judge's indicator for the value gets.
            continue
        if item.kind == "hash":
            label = item.algorithm or "Hash"
        elif item.kind == "ip":
            label = "IPv6" if ":" in item.value else "IPv4"
        else:
            label = _EXPORTED_TYPE_LABELS.get(item.kind, item.kind)
        network = item.kind in ("domain", "ip", "url", "email")
        row = ConsolidatedIOC(
            type=label,
            kind=item.kind,
            value=item.value,
            source="judge",
            context="the judge's indicator",
            description="the judge's indicator",
            published=answer,
            is_network=network,
        )
        if network:
            out.append(row)
            continue
        last_host = max(
            (index for index, existing in enumerate(out) if not existing.is_network), default=-1
        )
        out.insert(last_host + 1, row)
    return out


def _with_the_hosts_of_published_urls(
    rows: list[ConsolidatedIOC], report: MalwareReport, word: Callable[[str], str] = str
) -> list[ConsolidatedIOC]:
    """The table with a Domain row for the host of each URL it publishes.

    A published URL's host follows the URL's decision
    (``stix_renderer.published_url_hosts``): one live run published two C2
    URLs and neither of their names, because the judge wrote URL indicators
    only and nothing carried a URL's host to a row. A host the table already
    has a row for keeps that row, asked the same rule.
    """
    from malspark.reporting.renderers.stix_renderer import (
        emulation_kwargs,
        publish_answer,
        published_url_hosts,
        stated_verdict,
    )

    hosts = published_url_hosts(report)
    if not hosts:
        return rows
    verdict = stated_verdict(report)
    out = list(rows)
    listed = {row.value.strip().lower().rstrip(".") for row in out if row.kind == "domain"}
    for host, (url, source) in hosts.items():
        if host in listed:
            continue
        out.append(
            ConsolidatedIOC(
                type="Domain",
                kind="domain",
                value=host,
                source=source,
                context=f"the host of {word(url)}",
                description=f"the host of {word(url)}",
                published=publish_answer(
                    "domain",
                    host,
                    source,
                    report=report,
                    **{**emulation_kwargs(report, "domain", host), "verdict": verdict},
                ),
                is_network=True,
            )
        )
    return out


_PIPE_PREFIXES = ("\\\\.\\pipe\\", "//./pipe/")


def _is_pipe(value: str) -> bool:
    """Whether a path names a Windows named pipe."""
    return str(value or "").lower().startswith(_PIPE_PREFIXES)


def _spawned(roots: list[Any]) -> list[Any]:
    """Every process below the roots: the ones the sample started."""
    out: list[Any] = []
    for root in roots:
        for child in root.children:
            out.append(child)
            out.extend(_spawned([child]))
    return out


def _process_tree_words(ip: Any, word: Callable[[str], str] = str, answer: str = "") -> str:
    """What the sandbox report says about which process reached an address.

    An address the publish rule places in no tree is said in the sentence of
    its own publish answer, built by the one function that decides it
    (``stix_renderer.address_flow_reason``), so the cell never states another
    fact than the answer beside it. That no flow row holds the address names
    no process: a refusal (``answer``) that says it says it alone. ``word``
    writes each process and sandbox name (:func:`build_consolidated_iocs`).
    """
    if ip.sample_process_tree is True:
        return "reached by the sample's process tree"
    if ip.sample_process_tree is False:
        outside = ip.outside_processes
        named = f" ({', '.join(map(word, outside))})" if outside else ""
        whose = "processes" if len(outside) > 1 else "a process"
        return f"reached by {whose} outside the sample's process tree{named}"
    from malspark.reporting.renderers import stix_renderer

    said = stix_renderer.address_flow_reason(ip, word)
    reading = ip.flow_reading
    held = reading is None or bool(reading.processes or reading.unnamed)
    return said if held or stix_renderer.publishes(answer) or said not in answer else ""


def _domain_context(d: Any, word: Callable[[str], str] = str, *, as_a_host: bool = True) -> str:
    """What else the network block knows about a name, for the IOC table's context cell.

    ``word`` writes each value the record holds (:func:`build_consolidated_iocs`).
    Without ``as_a_host`` the block's suspicion reason and generated-name
    score, its readings of the name as a host, are not said.
    """
    notes = [word(d.reason)] if d.reason and as_a_host else []
    if as_a_host and isinstance(d.dga_score, int | float) and d.dga_score > 0:
        notes.append(f"DGA score {float(d.dga_score):.2f}")
    if d.is_punycode:
        target = f" resembling {word(d.homograph_target)}" if d.homograph_target else ""
        notes.append(f"punycode{target}")
    if d.resolved_ips:
        notes.append("resolved to " + ", ".join(map(word, d.resolved_ips[:4])))
    if getattr(d, "resolved_ips_partial", False):
        notes.append(
            f"some addresses withheld for size ({d.resolved_ips_withheld} of its DNS "
            "request's answers not read)"
        )
    if d.queried_pids:
        # Which process asked: when a dropped child resolves the C2 rather
        # than the parent, this is the whole story.
        notes.append("queried by pid " + ", ".join(str(p) for p in d.queried_pids[:6]))
    return "; ".join(notes)


def attck_defense_rows(mappings: list[Any]) -> list[AttckDefenseRow]:
    """ATT&CK's own defence for each published technique, in the report's technique order.

    Deterministic and offline: read from the cached bundles
    (``memory.attck_defense``). A technique ATT&CK lists nothing for, and a
    run with no cached bundle, add no row.
    """
    published = [m for m in mappings if str(m.technique_id or "").strip()]
    found = defense_for(m.technique_id for m in published)
    rows: list[AttckDefenseRow] = []
    for mapping in published:
        defense = found.get(str(mapping.technique_id).strip().upper())
        if defense is None:
            continue
        rows.append(
            AttckDefenseRow(
                technique_id=mapping.technique_id,
                technique_name=mapping.technique_name,
                mitigations=[AttckLink(**vars(o)) for o in defense.mitigations],
                detection_strategies=[AttckLink(**vars(o)) for o in defense.detection_strategies],
                data_components=[AttckLink(**vars(o)) for o in defense.data_components],
                evidence_ids=technique_evidence_ids(mapping) or [],
                sandbox_items=technique_sandbox_items(mapping),
                absence_sources=technique_absence_ids(mapping),
            )
        )
    return rows


def _first_report_technique(text: str, valid_tids: set[str]) -> str | None:
    """Return the first T#### in ``text`` that the report publishes, else ``None``.

    An id the prose names and the report's ATT&CK table does not carry is not
    moved into the technique column: it would print as the technique the
    action acts on, with nothing behind it.
    """
    for tid in TECHNIQUE_WORD_RE.findall(text or ""):
        if tid in valid_tids:
            return str(tid)
    return None


def _ioc_count(report: MalwareReport) -> int:
    """Total network-flavoured IOC count.

    Also count network IOCs recovered from static
    strings (``static.interesting_strings`` with kind domain/ip/url), so a
    hard-coded C2 domain like ``888kafa.com`` is no longer reported as "0
    domains" just because the sandbox never observed it on the wire. A URL
    given in two readings is counted once.
    """
    total = 0
    if report.network is not None:
        total += len(report.network.domains) + len(report.network.ips) + len(report.network.urls)
    if report.static is not None:
        total += sum(
            1
            for s in report.static.interesting_strings
            if getattr(s, "kind", None) in {"domain", "ip", "url"}
            and s.notes != URL_MAY_END_EARLIER
        )
    return total
