"""Report service — business logic for report retrieval and export."""

import asyncio
import re
import string
import uuid
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, NamedTuple

from arq import ArqRedis
from malspark.pipeline.outcome import INCONCLUSIVE_VERDICT
from malspark.reporting.builder import full_ioc_list, ioc_table
from malspark.reporting.detection_signatures import analyst_print_gate, rule_standing
from malspark.reporting.models import ConsolidatedIOC, DetectionRule
from malspark.reporting.renderers.stix_renderer import SAMPLE_DIGESTS, publishes, stated_verdict
from malspark.reporting.run_diff import RunRecord, diff_runs
from malspark.reporting.stated_host_values import listed_only
from malspark.reporting.string_row_form import exported_form, string_row_forms
from malspark.schemas.judgement import BENIGN_INDICATOR_TYPE, UNKNOWN_INDICATOR_TYPE
from malspark.schemas.stix_models import tlp_name, with_current_property_names
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import settings
from app.database import end_read_transaction
from app.logging_config import get_logger
from app.logsafe import log_safe
from app.models.job import AnalysisJob
from app.models.report import AgentFinding, AnalysisReport
from app.models.sample import Sample
from app.models.user import User
from app.services.audit_chain import record_report_deletion
from app.services.render_pool import run_render

if TYPE_CHECKING:  # pragma: no cover — import cycle-free typing only
    from malspark.reporting.models import MalwareReport

logger = get_logger("service.report")

# Download names are derived from attacker-controlled file names, so everything
# outside this set is collapsed to "-" before it reaches a Content-Disposition
# header — a quote or a newline there is a header-injection primitive.
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

# Digest prefix length used in download names — long enough to stay unique
# across a corpus, short enough to read.
_HASH_NAME_CHARS = 16


class EnrichmentEnqueueError(RuntimeError):
    """Raised when the ARQ enqueue for enrichment fails (503 to the client)."""


class RenderedReport(NamedTuple):
    """A rendered export plus the download name derived from the sample."""

    content: bytes
    filename: str


def _export_filename(report: "MalwareReport", extension: str) -> str:
    """Build a safe, informative download name for a rendered report."""
    stem = (report.identity.file_name or "").strip()
    if not stem:
        stem = (report.identity.hashes.sha256 or "report")[:_HASH_NAME_CHARS]
    stem = _shorten_hash_like(stem)
    stem = _UNSAFE_FILENAME_RE.sub("-", stem).strip("-.") or "report"
    return f"malspark-{stem[:60]}.{extension}"


def _shorten_hash_like(stem: str) -> str:
    """Collapse a hash-shaped file name to a readable prefix.

    Malware pipelines routinely store a sample under its own digest, and this
    one is no exception — the live corpus is full of ``<sha256>.exe``. Left
    alone that produced ``malspark-<60 chars of hash>.pdf``: truncated mid-digest,
    so it neither identified the sample nor kept the original extension. Keeping
    a short prefix plus the extension says strictly more in a quarter the width.
    """
    base, dot, ext = stem.rpartition(".")
    if not dot:
        base, ext = stem, ""
    if len(base) < 32 or not all(c in string.hexdigits for c in base):
        return stem
    short = base[:_HASH_NAME_CHARS]
    return f"{short}.{ext}" if ext else short


def _typed_report(mr: dict) -> Any:
    """The stored report as the model the IOC table is built from, or ``None``.

    A report that will not validate has no table to rebuild; the feed then
    serves the rows the report stored, and says so in the log.
    """
    from malspark.reporting.models import MalwareReport

    try:
        return MalwareReport.model_validate(mr)
    except Exception as exc:  # noqa: BLE001 — a feed answers, and says what broke
        logger.error(
            "the stored report could not be read as a report model; the feed serves the IOC "
            "rows it stored (%s: %s)",
            type(exc).__name__,
            log_safe(exc),
        )
        return None


def _validated(mr: dict, export: str) -> "MalwareReport | None":
    """The stored document as the model an export renders, or ``None`` if unusable.

    Read in sorted key order (``key_ordered``), as the job package renders
    it, so the served exports and the package's ``report.md`` agree.
    """
    from malspark.reporting.models import MalwareReport, key_ordered

    try:
        return MalwareReport.model_validate(key_ordered(mr))
    except Exception as exc:  # noqa: BLE001
        logger.warning("get_malware_report_%s: validation failed (%s).", export, exc)
        return None


def _feed_value(kind: str, ioc_type: str, value: str) -> str:
    """A row's value as the feed has always written it: a digest after its algorithm."""
    if kind != "hash":
        return value
    algorithm = ioc_type.strip().lower().replace("-", "")
    return f"{algorithm}:{value}" if algorithm and algorithm != "hash" else value


def _network_rows(mr: dict) -> dict[tuple[str, str], dict]:
    """The network block's domain and address rows, by kind and folded value."""
    network = mr.get("network") or {}
    found: dict[tuple[str, str], dict] = {}
    for kind, rows, key in (("domain", "domains", "fqdn"), ("ip", "ips", "address")):
        for row in network.get(rows) or []:
            if isinstance(row, dict) and row.get(key):
                found.setdefault((kind, str(row[key]).strip().lower().rstrip(".")), row)
    return found


def _identity_rows(mr: dict) -> list[ConsolidatedIOC]:
    """The sample's own digests as the IOC table lists them, read from the stored identity.

    Built by the table's own rule (``builder.identity_rows``) under the verdict
    the report states, each with its role and type (``builder.with_record``).
    """
    from malspark.reporting.builder import identity_rows, with_record

    identity = mr.get("identity")
    hashes = identity.get("hashes") if isinstance(identity, dict) else None
    if not isinstance(hashes, dict):
        return []
    held = SimpleNamespace(**{field: hashes.get(field) for _label, field in SAMPLE_DIGESTS})
    return with_record(identity_rows(held, stated_verdict(mr)), mr)


# The kinds a feed another system reads carries only when asked for by name: a
# leaked credential and a wallet address are a responder's to see in the
# report, not values to hand every consumer of ``include=all``.
_ASKED_FOR_BY_NAME = frozenset({"secret", "crypto_wallet"})


def ioc_feed_rows(mr: dict, kind: str | None = None) -> list[dict]:
    """Every row of the report's IOC table, as ``/reports/{id}/iocs`` serves it.

    Built from the one table the report's §9 prints (``builder.ioc_table``:
    rebuilt from the stored report by the current rule), so the feed and the
    table cannot diverge: each row carries the table's kind, source, publish
    answer and recovery note, and ``published`` is that answer's decision.
    After the table's rows, each identifier row the rule refuses whose value
    no row of the table holds is listed unpublished with its refusal
    (``builder.full_ioc_list``), so the default list is the table's published
    rows alone.
    ``is_suspicious`` is true where a detector or a reputation source flagged
    the value in the network block (not on a form row), or the table
    publishes the row under a type that claims activity (any but ``benign``
    or ``unknown``, or none) and not as listed only (:func:`_claims_activity`).
    A domain or an address keeps the network block's reason as its note. A
    row of the file's strings that nothing in the run reads as its kind (a
    form row, ``reporting.string_row_form``) is served as its form: the form
    as its ``kind`` (which a ``kind`` filter reads), the type §9 prints as
    its ``type``, and no note. A stored report
    the model cannot read serves the rows it stored.
    The sample's own digests, which the router established and no rule
    decides, are served even when the table cannot be read at all. A
    ``secret`` or ``crypto_wallet`` row is served only to a ``kind`` filter
    that names its kind. Every row carries the report's TLP level (``tlp``)
    and the ledger ids the table ties to it (``evidence_ids``).
    """
    typed = _typed_report(mr)
    forms: dict[tuple[str, str], str] = {}
    if typed is not None:
        table = full_ioc_list(typed)
        forms = _forms(typed)
    else:
        table = []
        for stored in mr.get("consolidated_iocs") or []:
            try:
                table.append(ConsolidatedIOC.model_validate(stored))
            except Exception:  # noqa: BLE001, S112 — a row that will not read is no row
                continue
    if not any(row.source == "identity" for row in table):
        table = [*_identity_rows(mr), *table]
    network = _network_rows(mr)
    # The report's level as it stored it, which the cover prints.
    tlp = tlp_name(str(mr.get("tlp") or ""))
    out: list[dict] = []
    for row in table:
        row_kind = str(row.kind or "")
        formed = exported_form(row, forms)
        served_kind = formed[0] if formed else row_kind
        if not row.value or (kind and kind != served_kind):
            continue
        if row_kind in _ASKED_FOR_BY_NAME and kind != row_kind:
            continue
        # A form row is no domain, so the network block's flag and reason,
        # read of it as one, do not stand on it.
        listed = {} if formed else network.get((row_kind, row.value.strip().lower().rstrip(".")))
        listed = listed or {}
        out.append(
            {
                "kind": served_kind,
                "value": _feed_value(row_kind, row.type, row.value),
                "is_suspicious": bool(listed.get("is_suspicious")) or _claims_activity(row),
                # An analyst's mutex, path, key, task or service carries the
                # rule's refusal as its note, as it always has.
                "notes": listed.get("reason")
                or (row.published if row.source == "analyst" and not row.is_network else None),
                "source": row.source,
                "published": publishes(row.published),
                "publish_answer": row.published,
                # What the row is and the type an export carries it under, as
                # the table records them (``ConsolidatedIOC``).
                "role": row.role,
                "indicator_type": row.indicator_type,
                "recovered_by": row.recovered_by or None,
                "evidence_ids": list(row.evidence_ids),
                "tlp": tlp,
                # Under which detonations a further detonation observed it
                # (``reporting.detonation_marks``); absent for the job's own alone.
                **_observed_in(row),
                # What an identifier row the rule refuses is (``builder.full_ioc_list``),
                # and the form a form row has, as §9 prints it.
                **({"type": row.type} if _refused_identifier(row) else {}),
                **({"type": formed[1]} if formed else {}),
            }
        )
    return out


# The export types that claim no activity: the sample's own word under a
# Benign verdict, and the vocabulary's word for a claim nobody is making.
_NO_ACTIVITY_TYPES = frozenset({BENIGN_INDICATOR_TYPE, UNKNOWN_INDICATOR_TYPE})


def _claims_activity(row: ConsolidatedIOC) -> bool:
    """Whether the table publishes ``row`` under a type that claims activity.

    Read from the one record that decides the row's publication (its publish
    answer and the type the table set with it), whatever case or surrounding
    space the type was written with: ``benign`` and ``unknown`` claim none,
    every other type and a published row with no type do. A row the answer
    publishes as listed only (``stated_host_values.listed_only``, the test
    every export that makes matchers asks) claims none by its publication.
    A feed row's flag is this or the network block's flag (a detector or a
    reputation source flagged the value), so a row published under a type
    that claims activity, and not as listed only, is never served as not
    suspicious, and a flag the network block holds is never lost by a
    withholding.
    """
    written = str(row.indicator_type or "").strip().lower()
    return (
        publishes(row.published)
        and not listed_only(row.published)
        and written not in _NO_ACTIVITY_TYPES
    )


def _forms(report: Any) -> dict[tuple[str, str], str]:
    """The form rows of the report's IOC table (``string_row_form``); ``{}`` where unread.

    Read over the table §9 prints (``builder.ioc_table``), so an export
    names the form §9 prints. A table whose forms cannot be read is served
    with each row's own kind, and the log says so.
    """
    try:
        return string_row_forms(report, ioc_table(report))
    except Exception as exc:  # noqa: BLE001 — the rows are then served with their own kinds
        logger.error(
            "the IOC table's form rows could not be read; each row is served with its kind "
            "(%s: %s)",
            type(exc).__name__,
            log_safe(exc),
        )
        return {}


def _served_row(row: ConsolidatedIOC, forms: dict[tuple[str, str], str]) -> dict[str, Any]:
    """One row of the IOC table as the console is served it: a form row as its form."""
    dumped = row.model_dump(mode="json")
    formed = exported_form(row, forms)
    if formed:
        dumped.update(kind=formed[0], type=formed[1], is_network=False)
    return dumped


def _refused_identifier(row: Any) -> bool:
    """Whether a row is an identifier row the rule refuses: unpublished, of source ``analysis``."""
    from malspark.reporting.stated_host_values import ANALYSIS_SOURCE

    return row.source == ANALYSIS_SOURCE and not publishes(row.published)


def _observed_in(row: Any) -> dict[str, Any]:
    """A feed row's ``observed_in``, where a further detonation observed it; ``{}`` else."""
    from malspark.reporting.detonation_marks import observed_property

    marks = observed_property(list(getattr(row, "observed_in", None) or []))
    return {"observed_in": marks} if marks else {}


# The line comment of each rule kind's own syntax: the download's name and
# standing lines must not break the file a rule engine or converter reads.
_RULE_COMMENT = {"yara": "//", "sigma": "#", "suricata": "#", "snort": "#"}


def signature_download(signatures: list[dict], kind: str, include: str = "printed") -> str:
    """The drafted rules of one ``kind`` as one file of that kind's syntax.

    Each rule is preceded by its name in a comment line of the kind's own
    syntax (``//`` YARA, ``#`` Sigma, Suricata and Snort). Sigma documents are
    joined as a YAML multi-document stream (``---``); the others by a blank
    line. ``printed`` (the default) serves the rules that passed the analyst report's
    check (``analyst_print_gate``), so a rule that does not compile is never in it;
    ``all`` serves every draft, each with its standing (``rule_standing``) in
    a second comment line. A stored rule the model cannot read is served only
    to ``all``, with no standing. An empty string when no rule is served.
    """
    mark = _RULE_COMMENT.get(kind, "#")
    every = include == "all"
    parts: list[str] = []
    for stored in signatures:
        if stored.get("kind") != kind:
            continue
        try:
            rule: DetectionRule | None = DetectionRule.model_validate(stored)
        except Exception:  # noqa: BLE001 — a rule that will not read has no standing
            rule = None
        printed = rule is not None and analyst_print_gate(rule) is None
        if not (printed or every):
            continue
        lines = [f"{mark} {_one_line(stored.get('name') or 'rule')}"]
        if every and rule is not None:
            lines.append(f"{mark} {_one_line(rule_standing(rule)[1])}")
        lines.append(str(stored.get("body") or "").rstrip("\n"))
        parts.append("\n".join(lines))
    if not parts:
        return ""
    return ("\n---\n" if kind == "sigma" else "\n\n").join(parts) + "\n"


def _one_line(text: str) -> str:
    """A value on one comment line: its whitespace runs, line breaks among them, as one space."""
    return " ".join(str(text).split())


# What a report stored before the current publish rule is told about its
# export: the bundle is the one stored, and is not re-rendered when served:
# it is what its consumers already hold, and a bundle stored before the export
# derived its ids carries other ids than a render under today's rules.
OLD_RULE_STIX_NOTE = (
    "This report was stored before its IOC table, /iocs and MISP attributes were built by "
    "the current publish rule. They are rebuilt by that rule when served; the STIX bundle "
    "is served as it was rendered when the report was stored, and may carry fewer "
    "indicators than the table publishes."
)


def _lacks_standing(stored: Any) -> bool:
    """Whether a stored rule lacks what the report says of it (``printed``, ``standing``)."""
    return isinstance(stored, dict) and (
        stored.get("printed") is None or stored.get("standing") is None
    )


def _with_standing(stored: Any, report: Any) -> Any:
    """A stored rule with a missing ``printed``/``standing`` filled by ``rule_standing``, as
    ``report`` prints it, and whether it passed the check.

    The server's default download reads the standing of every rule the same way,
    so the console's rule card and the file agree. A rule the model cannot read
    is served as stored.
    """
    if not _lacks_standing(stored):
        return stored
    try:
        rule = DetectionRule.model_validate(stored)
    except Exception:  # noqa: BLE001 — a rule that will not read has no standing
        return stored
    printed, standing = rule_standing(rule, report)
    return {
        "passed_check": analyst_print_gate(rule) is None,
        **stored,
        "printed": stored["printed"] if stored.get("printed") is not None else printed,
        "standing": stored["standing"] if stored.get("standing") is not None else standing,
    }


def with_current_iocs(mr: Any, owner: str) -> tuple[Any, str | None]:
    """The stored report as served: its IOC table rebuilt, and MISP attributes when it has none.

    The table is the one ``/iocs`` and §9 read (``builder.ioc_table``), so the
    console's indicator panel shows the rows the feed serves; a form row is
    served as the feed serves it, its form as its ``kind`` and ``type``, and
    not marked a network value. The MISP attributes are built from the
    table's own rows. Its flagged
    statements carry, after the stored ones, the sentences the exports mark
    against what the run published (``prose_decisions``), each as the report's
    render prints it (``markdown.served_statements``): a mark the render drops
    is not served, and a served label is the render's. A report stored
    before MISP attributes were built has them built here, their uuids derived
    from ``owner`` (the report's id). A drafted rule stored before ``printed``
    and ``standing`` existed has them filled from ``rule_standing``, so the
    console and the default download agree. The second value is the note a report
    stored under the earlier rule carries about its STIX bundle, else
    ``None``. A report the model cannot read is served as stored.
    """
    if not isinstance(mr, dict):
        return mr, None
    typed = _typed_report(mr)
    if typed is None:
        return mr, None
    from malspark.reporting.misp import build_misp_attributes
    from malspark.reporting.prose_decisions import with_decided_statements
    from malspark.reporting.renderers.markdown import served_statements

    table = ioc_table(typed)
    forms = _forms(typed)
    served = {**mr, "consolidated_iocs": [_served_row(row, forms) for row in table]}
    # The marks the report prints: each stored mark read again against the served table as
    # the render reads it (``markdown.served_statements``), so the console shows no mark the
    # report drops and the label the report prints.
    flagged = served_statements(
        typed, with_decided_statements(list(typed.flagged_statements), typed), table
    )
    if flagged != list(typed.flagged_statements):
        served["flagged_statements"] = [row.model_dump(mode="json") for row in flagged]
    stored_rules = mr.get("detection_signatures")
    if isinstance(stored_rules, list) and any(_lacks_standing(rule) for rule in stored_rules):
        served["detection_signatures"] = [_with_standing(rule, typed) for rule in stored_rules]
    note = None
    if mr.get("misp_attributes") is None:
        served["misp_attributes"] = build_misp_attributes(typed, table, owner=owner)
        note = OLD_RULE_STIX_NOTE
    return served, note


def why_not_given() -> Any:
    """A row's ``run_summary.verdict_not_given``: why no judge gave its verdict, or ``NULL``.

    Asked only of a row whose verdict is the word published in place of one: a
    stored summary holds the whole run's record, and a list or a count that opened
    every row's would unpack them all for one word of a few.
    """
    return case(
        (
            AnalysisReport.verdict == INCONCLUSIVE_VERDICT,
            AnalysisReport.run_summary["verdict_not_given"].astext,
        )
    )


def run_record(report: AnalysisReport) -> RunRecord:
    """A stored report as the run diff reads it, every value as stored."""
    job = report.job
    sample = job.sample if job is not None else None
    duration = job.duration_seconds if job is not None else None
    return RunRecord(
        report_id=str(report.id),
        job_id=str(report.job_id),
        created_at=report.created_at.isoformat() if report.created_at else None,
        verdict=report.verdict,
        overall_confidence=report.overall_confidence,
        malware_category=report.malware_category,
        malware_report=report.malware_report,
        run_summary=report.run_summary,
        # A bundle stored before the rename reads under the current property
        # names, as the bundle endpoint serves it.
        stix_bundle=with_current_property_names(report.stix_bundle),
        agent_findings=[
            {
                "agent_name": f.agent_name,
                "status": f.status,
                "final_confidence": f.final_confidence,
                "revision_rounds": f.revision_rounds,
                "claims": f.claims,
            }
            for f in (report.agent_findings or [])
        ],
        sample_sha256=sample.sha256 if sample is not None else None,
        sample_file_name=sample.original_filename if sample is not None else None,
        duration_seconds=float(duration) if duration is not None else None,
    )


class ReportService:
    """Handles report retrieval, STIX export, and MITRE mapping."""

    def __init__(
        self, db: AsyncSession, client_left: Callable[[], Awaitable[object]] | None = None
    ) -> None:
        """``client_left`` returns once the caller has gone; an export nobody waits for ends."""
        self.db = db
        self._client_left = client_left
        self._arq_redis: ArqRedis | None = None

    async def _get_arq_redis(self) -> ArqRedis:
        """Lazy-initialize ARQ Redis connection for job enqueueing."""
        if self._arq_redis is None:
            from arq.connections import create_pool

            from app.worker.queues import build_redis_settings

            self._arq_redis = await create_pool(build_redis_settings(settings.redis_url))
        return self._arq_redis

    async def list_reports(
        self,
        user: User,
        page: int = 1,
        page_size: int = 20,
    ) -> dict:
        """List all reports for the user's jobs with pagination."""
        owned = AnalysisJob.created_by == user.id
        count_result = await self.db.execute(
            select(func.count())
            .select_from(AnalysisReport)
            .join(AnalysisJob, AnalysisReport.job_id == AnalysisJob.id)
            .where(owned)
        )
        total = count_result.scalar() or 0

        # The columns the list answers with, and no report row: a row brings its
        # stored report, its findings and its whole transcript with it.
        findings_count = (
            select(func.count())
            .select_from(AgentFinding)
            .where(AgentFinding.report_id == AnalysisReport.id)
            .correlate(AnalysisReport)
            .scalar_subquery()
        )
        page_rows = await self.db.execute(
            select(
                AnalysisReport.id,
                AnalysisReport.job_id,
                Sample.original_filename,
                AnalysisReport.verdict,
                AnalysisReport.overall_confidence,
                AnalysisReport.malware_category,
                AnalysisReport.created_at,
                AnalysisReport.mitre_techniques,
                AnalysisReport.incomplete_reason,
                why_not_given().label("verdict_not_given"),
                findings_count.label("findings_count"),
            )
            .join(AnalysisJob, AnalysisReport.job_id == AnalysisJob.id)
            .outerjoin(Sample, AnalysisJob.sample_id == Sample.id)
            .where(owned)
            .order_by(AnalysisReport.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )

        items: list[dict] = []
        for row in page_rows.all():
            mitre = row.mitre_techniques
            items.append(
                {
                    "id": str(row.id),
                    "job_id": str(row.job_id),
                    "sample_filename": (
                        "unknown" if row.original_filename is None else row.original_filename
                    ),
                    "verdict": row.verdict,
                    "overall_confidence": row.overall_confidence,
                    "malware_category": row.malware_category,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                    "techniques_count": len(mitre) if isinstance(mitre, list) else 0,
                    "findings_count": row.findings_count,
                    # A report kept from a job that failed after it was built
                    # says so in the list too; ``None`` for a completed run.
                    "incomplete_reason": row.incomplete_reason,
                    # Why no judge gave ``verdict``, where none did.
                    "verdict_not_given": row.verdict_not_given,
                }
            )

        return {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
        }

    async def get_report(
        self,
        report_id: uuid.UUID,
        user: User,
        *,
        for_delete: bool = False,
    ) -> AnalysisReport | None:
        """Get a report by ID, scoped to the requesting user's jobs.

        ``for_delete`` locks the row for the caller's transaction and reads it
        as it stands once the lock is held; one deleted meanwhile is ``None``.
        """
        query = (
            select(AnalysisReport)
            .options(
                selectinload(AnalysisReport.agent_findings),
                selectinload(AnalysisReport.transcript),
            )
            .join(AnalysisJob, AnalysisReport.job_id == AnalysisJob.id)
            .where(
                AnalysisReport.id == report_id,
                AnalysisJob.created_by == user.id,
            )
        )
        if for_delete:
            query = query.with_for_update(of=AnalysisReport).execution_options(
                populate_existing=True
            )
        result = await self.db.execute(query)
        return result.scalar_one_or_none()

    async def get_report_for_diff(
        self,
        run_id: uuid.UUID,
        user: User,
        *,
        by: str = "report",
    ) -> AnalysisReport | None:
        """One report the caller may read, with its job and sample loaded.

        The same ownership rule as ``get_report`` and ``get_report_by_job``:
        the report's job must belong to the caller, and anything else is
        ``None``. ``by="job"`` looks the run up by its job id, which is the id
        the console's analysis pages carry.
        """
        match = AnalysisReport.job_id == run_id if by == "job" else AnalysisReport.id == run_id
        result = await self.db.execute(
            select(AnalysisReport)
            .options(
                selectinload(AnalysisReport.agent_findings),
                selectinload(AnalysisReport.job).selectinload(AnalysisJob.sample),
            )
            .join(AnalysisJob, AnalysisReport.job_id == AnalysisJob.id)
            .where(match, AnalysisJob.created_by == user.id)
        )
        return result.scalar_one_or_none()

    async def diff_reports(
        self,
        run_a: uuid.UUID,
        run_b: uuid.UUID,
        user: User,
        *,
        by: str = "report",
    ) -> dict[str, Any] | None:
        """What changed between two stored runs, or ``None`` when either is not readable.

        Both runs must be readable by the caller; one that is not answers
        exactly as a missing one does, so the route's 404 says nothing about
        whether someone else's run exists. The comparison itself is pure and
        linear in the two records, and runs on a worker thread because two
        large reports and their bundles are real work.
        """
        report_a = await self.get_report_for_diff(run_a, user, by=by)
        if report_a is None:
            return None
        report_b = await self.get_report_for_diff(run_b, user, by=by)
        if report_b is None:
            return None
        return await asyncio.to_thread(diff_runs, run_record(report_a), run_record(report_b))

    async def delete_report(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> bool:
        """Delete a report owned by ``user``. Returns False when not found.

        Scoped through the owning job exactly like
        ``get_report`` so one user can never delete another's report.
        ``AnalysisReport.agent_findings`` and ``.transcript`` are both
        declared with ``cascade="all, delete-orphan"``, so the findings and
        the stored conversation go with it. The deletion is first written onto
        the audit chain in this transaction; when that append does not land,
        ``audit_chain.DeletionNotChained`` propagates and nothing is deleted.
        The row is locked before the chain is, as everything that writes to
        both takes them.
        """
        report = await self.get_report(report_id, user, for_delete=True)
        if report is None:
            return False
        await record_report_deletion(self.db, report, user_id=user.id)
        await self.db.delete(report)
        await self.db.flush()
        logger.info(
            "Report deleted: id=%s",
            log_safe(report_id),
            extra={"user_id": log_safe(user.id)},
        )
        return True

    async def get_report_by_job(
        self,
        job_id: uuid.UUID,
        user: User,
    ) -> AnalysisReport | None:
        """Get the report for a specific job."""
        result = await self.db.execute(
            select(AnalysisReport)
            .options(
                selectinload(AnalysisReport.agent_findings),
                selectinload(AnalysisReport.transcript),
            )
            .join(AnalysisJob, AnalysisReport.job_id == AnalysisJob.id)
            .where(
                AnalysisReport.job_id == job_id,
                AnalysisJob.created_by == user.id,
            )
        )
        return result.scalar_one_or_none()

    async def get_stix_bundle(
        self,
        report_id: uuid.UUID,
        user: User,
        source: str = "export",
    ) -> dict | None:
        """Extract the STIX 2.1 bundle from a report.

        ``source="judge"`` answers with the judge's own bundle and the map from
        its labels to the published ids — the bundle every export decline row
        says the object is unchanged in — or ``None`` for a report stored
        before it was kept.
        """
        report = await self.get_report(report_id, user)
        if not report:
            return None
        if source == "judge":
            return report.judge_stix_bundle
        return report.stix_bundle

    async def get_mitre_techniques(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> list | None:
        """Extract MITRE ATT&CK techniques from a report.

        Each description is the text the analyst report's ATT&CK table prints for the
        technique, read off the stored report as the served report renders it, at every
        request (``technique_descriptions.described``), on a worker thread. A report that
        holds no published technique list serves the column as stored; one whose words
        cannot be read (it does not validate, or its render raises) serves the column as
        stored, and the log says why.
        """
        report = await self.get_report(report_id, user)
        if not report:
            return None
        from app.services.technique_descriptions import described

        rows, why = await asyncio.to_thread(
            described, report.mitre_techniques, report.malware_report
        )
        if why is not None:
            logger.warning("get_mitre_techniques: the descriptions are served as stored (%s).", why)
        served: list | None = rows
        return served

    async def get_malware_report(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> dict | None:
        """Return the full ``MalwareReport`` JSON document, as served (:meth:`served_document`).

        Returns ``None`` when the row exists but predates the feature (the
        column is ``NULL``); the caller distinguishes that from a missing
        report via ``get_report``.
        """
        report = await self.get_report(report_id, user)
        if not report:
            return None
        served: dict | None = await self.served_document(report)
        return served

    async def served_document(self, report: Any) -> Any:
        """A report row's stored document, given what a report of this build states in it.

        Each process of a tree stored before its rows stated their side states
        it (:meth:`_with_process_sides`), whatever else can be read.

        A document stored before an address row recorded what the publish rule
        read in the flow rows to it (``NetworkIP.flow_reading``) takes the
        words of the rule's sentence from the job's stored network entries
        (``ledger_projection.with_flow_readings``), as the pack's capture line
        does; every decision stays the stored row's, and nothing stored
        changes. Where the job's entries cannot be read the document is served
        as stored, and each such row says what is true without them.
        """
        from malspark.reporting.ledger_projection import lacks_flow_readings

        mr = await self._with_process_sides(report.malware_report)
        if not lacks_flow_readings(mr):
            return mr
        from malspark.reporting.follow_up import stored_ledger
        from malspark.reporting.ledger_projection import with_flow_readings

        from app.models.evidence import EvidenceEntry
        from app.schemas.evidence import EvidenceEntryResponse

        try:
            found = await self.db.execute(
                select(EvidenceEntry)
                .where(EvidenceEntry.job_id == report.job_id)
                .order_by(EvidenceEntry.seq)
            )
            orm_rows = list(found.scalars().all())
        except Exception as exc:  # noqa: BLE001 — the stored document is served as stored
            logger.warning(
                "the job's evidence entries could not be read; the report is served as stored "
                "(%s: %s)",
                type(exc).__name__,
                log_safe(exc),
            )
            return mr

        def _derive() -> Any:
            rows = [
                EvidenceEntryResponse.model_validate(row).model_dump(mode="json", exclude_none=True)
                for row in orm_rows
            ]
            return with_flow_readings(mr, stored_ledger(rows)[0])

        return await asyncio.to_thread(_derive)

    async def _with_process_sides(self, document: Any) -> Any:
        """The document, its process trees stating each process's side.

        ``ledger_projection.with_process_sides``, in a thread: its work grows
        with the trees. A document whose trees cannot be read is served as
        stored, and the log says why.
        """
        from malspark.reporting.ledger_projection import with_process_sides

        try:
            return await asyncio.to_thread(with_process_sides, document)
        except Exception as exc:  # noqa: BLE001 — the stored document is served as stored
            logger.warning(
                "the report's process trees could not be read; they are served as stored (%s: %s)",
                type(exc).__name__,
                log_safe(exc),
            )
            return document

    async def get_malware_report_markdown(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> str | None:
        """Return the markdown rendering of the comprehensive report."""
        # The renderer stores its output on the pipeline ``state`` rather than
        # inside the MalwareReport itself — we re-render here so the API path
        # stays consistent with newer reports whose markdown was not persisted.
        mr = await self.get_malware_report(report_id, user)
        if not mr:
            return None
        from malspark.reporting.renderers import MarkdownRenderer

        layout = await self.report_layout()
        return await self._export(
            mr, "markdown", lambda loaded: str(MarkdownRenderer(layout=layout).render(loaded))
        )

    async def get_malware_report_html(
        self,
        report_id: uuid.UUID,
        user: User,
        *,
        nonce: str | None = None,
    ) -> RenderedReport | None:
        """Render the comprehensive report as a standalone HTML document.

        ``nonce`` is forwarded to ``HtmlRenderer`` for the report's CSP nonce;
        it is ``None`` by default so existing callers are unaffected.
        """
        mr = await self.get_malware_report(report_id, user)
        if not mr:
            return None
        from malspark.reporting.renderers import HtmlRenderer

        layout = await self.report_layout()
        return await self._export(
            mr,
            "html",
            lambda loaded: RenderedReport(
                content=HtmlRenderer(layout=layout).render(loaded, nonce=nonce).encode("utf-8"),
                filename=_export_filename(loaded, "html"),
            ),
        )

    async def get_evidence_bundle_html(
        self,
        report_id: uuid.UUID,
        user: User,
        *,
        nonce: str | None = None,
    ) -> RenderedReport | None:
        """Render the evidence bundle behind the analyst report as one HTML document.

        Every section the single-file report prints, the analyst report's
        citation notes, and an anchor for each evidence id, note and section
        the analyst report links to (``renderers/bundle.py``).
        """
        mr = await self.get_malware_report(report_id, user)
        if not mr:
            return None
        from malspark.reporting.renderers import HtmlRenderer
        from malspark.reporting.renderers.layout import BUNDLE, BUNDLE_HTML

        return await self._export(
            mr,
            "evidence bundle",
            lambda loaded: RenderedReport(
                content=HtmlRenderer(layout=BUNDLE).render(loaded, nonce=nonce).encode("utf-8"),
                # Saved under the name the analyst report links to, so its links
                # resolve beside a downloaded report.
                filename=BUNDLE_HTML,
            ),
        )

    async def get_evidence_bundle_json(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> RenderedReport | None:
        """The evidence bundle as JSON: the notes, the evidence index and every section."""
        mr = await self.get_malware_report(report_id, user)
        if not mr:
            return None
        from malspark.reporting.renderers.bundle import bundle_json
        from malspark.reporting.renderers.layout import BUNDLE_JSON

        return await self._export(
            mr,
            "evidence bundle",
            lambda loaded: RenderedReport(
                content=bundle_json(loaded).encode("utf-8"), filename=BUNDLE_JSON
            ),
        )

    async def report_layout(self) -> str:
        """The layout the served report prints, by ``reporting.full_report_in_one_file``.

        Read from the store as it stands now (``effective_core_settings``). A
        store that cannot be read prints the layout the process's own settings
        name, and the log says why.
        """
        from malspark.reporting.renderers.layout import report_layout

        from app.services.settings_service import effective_core_settings

        try:
            return report_layout(await effective_core_settings(self.db))
        except Exception as exc:  # noqa: BLE001 — the export answers, in the process's layout
            logger.warning(
                "the stored settings could not be read; the report renders in the layout the "
                "process's own settings name (%s: %s)",
                type(exc).__name__,
                log_safe(exc),
            )
            return report_layout()

    async def get_malware_report_pdf(
        self,
        report_id: uuid.UUID,
        user: User,
        *,
        bundle_location: str | None = None,
    ) -> RenderedReport | None:
        """Render the comprehensive report as PDF.

        The analyst report's PDF reads alone: it ends with its notes and their
        evidence ids, and names the bundle's API path ``bundle_location`` as text:
        no setting names the address a reader reaches the API at, so no link is built.

        Raises:
            PdfUnavailableError: WeasyPrint is not loadable on this host; the
                router turns that into a 503 rather than a 500, because the
                report itself is fine and every other export still works.
        """
        mr = await self.get_malware_report(report_id, user)
        if not mr:
            return None
        from malspark.reporting.renderers import HtmlRenderer, PdfRenderer

        layout = await self.report_layout()

        def _print(loaded: "MalwareReport") -> RenderedReport:
            html_doc = HtmlRenderer(
                layout=layout, self_contained=True, bundle_location=bundle_location
            ).render(loaded)
            return RenderedReport(
                content=PdfRenderer.render_html(html_doc), filename=_export_filename(loaded, "pdf")
            )

        return await self._export(mr, "pdf", _print)

    async def _export[T](
        self, mr: dict, export: str, render: Callable[["MalwareReport"], T]
    ) -> T | None:
        """``render`` of the stored document ``mr``, or ``None`` if it is unusable.

        Read into the model and rendered in one slot, one after the other: an
        export waiting its turn holds the stored document, never a model of it.
        """

        def _in_the_slot() -> T | None:
            loaded = _validated(mr, export)
            return None if loaded is None else render(loaded)

        return await self._render(_in_the_slot)

    async def _render[T](self, render: Callable[[], T]) -> T:
        """``render()`` in one of the API's render slots (``render_pool``).

        The reads are finished by then: the session gives its connection back
        first, so exports waiting for a slot never use up the database pool.
        """
        await end_read_transaction(self.db)
        return await run_render(render, self._client_left)

    async def get_malware_report_misp_event(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> dict | None:
        """The report as one MISP event (``misp.build_misp_event``), or ``None`` for no report.

        Its attributes are the ones the report serves (``with_current_iocs``):
        the stored ones, or the current rule's for a report stored before
        them. The event's uuid is derived from what its attributes' are: the
        report's job for the attributes the pipeline built, the report's own
        id for those built when served. A report the model cannot read has no
        event: ``None``.
        """
        from malspark.reporting.misp import build_misp_event, misp_owner

        report = await self.get_report(report_id, user)
        if report is None or not isinstance(report.malware_report, dict):
            return None
        mr = await self.served_document(report)
        report_id, job_id = report.id, report.job_id
        del report  # A wait for a slot holds the document, not the row with its transcript.

        def _event() -> dict | None:
            typed = _typed_report(mr)
            if typed is None:
                return None
            # One owner for the event and its attributes: an event uuid from the
            # job beside attributes rebuilt under the report's id would be two.
            built = mr.get("misp_attributes") is not None
            owner = misp_owner(typed, job_id) if built else str(report_id)
            served, _note = with_current_iocs(mr, owner)
            return build_misp_event(typed, served.get("misp_attributes") or [], owner=owner)

        return await self._render(_event)

    async def get_malware_report_iocs(
        self,
        report_id: uuid.UUID,
        user: User,
        kind: str | None = None,
        include: str = "published",
    ) -> list[dict] | None:
        """The report's IOC table as a flat list, filtered by kind and by publication.

        ``kind`` is a row kind of the table (``hash``, ``domain``, ``ip``,
        ``url``, ``email``, ``user_agent``, ``ja3``, ``ja3s``, ``path``,
        ``registry``, ``mutex``, ``scheduled_task``, ``service``, ``command``,
        ...), or the form a form row is served as (``dotted_name``, ...). None
        returns every kind.

        ``include`` decides what a consumer gets. This is a feed another system
        acts on, so the default is what the platform would *publish*: the rows
        of the report's IOC table whose answer is ``yes``, the answer the STIX
        export is built from (:func:`ioc_feed_rows`). ``all`` returns every
        row and ``unpublished`` only the withheld ones, each carrying its
        ``source`` and its ``published`` flag, for a reader who is triaging
        rather than acting.
        """
        mr = await self.get_malware_report(report_id, user)
        if not mr:
            return None
        rows = await self._render(lambda: ioc_feed_rows(mr, kind))
        wanted = str(include or "published").strip().lower()
        if wanted == "all":
            return rows
        keep = wanted != "unpublished"
        return [row for row in rows if row["published"] is keep]

    async def get_malware_report_signature(
        self,
        report_id: uuid.UUID,
        user: User,
        kind: str,
        include: str = "printed",
    ) -> str | None:
        """Return the rule bodies of a single signature ``kind`` as one file of that kind.

        ``kind`` is one of ``yara``, ``sigma``, ``suricata``, ``snort``;
        ``include`` is ``printed`` (the rules that passed the report's check) or ``all``
        (every draft, each with its standing). See ``signature_download``.

        Distinguishes "report missing" (``None`` -> caller raises 404) from
        "report exists but no bodies of this kind" (empty string -> caller
        returns 200 with an empty body). The previous behaviour collapsed
        both into ``None`` which made the UI treat an empty Suricata set
        as a missing report.
        """
        mr = await self.get_malware_report(report_id, user)
        if not mr:
            return None
        return signature_download(mr.get("detection_signatures") or [], kind, include)

    async def enqueue_enrichment(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> str | None:
        """Enqueue an ARQ threat-intel enrichment job for ``report_id``.

        Returns the ARQ job id, ``None`` when ARQ refused (already queued —
        unique key collision) or raises :class:`EnrichmentEnqueueError`
        when the Redis connection itself failed.

        Authorization is delegated to ``get_report`` — a 404 here means the
        caller does not own the report.
        """
        report = await self.get_report(report_id, user)
        if not report:
            return None
        try:
            from app.worker.enrich_worker import enqueue_enrichment

            pool = await self._get_arq_redis()
            # One place knows the task's name and the queue it belongs on, so
            # the operator's button and the automatic path cannot drift apart.
            return await enqueue_enrichment(pool, report_id)
        except Exception as exc:  # noqa: BLE001
            logger.error("enrich enqueue failed: %s", exc)
            raise EnrichmentEnqueueError(str(exc)) from exc

    async def get_negotiation_timeline(
        self,
        report_id: uuid.UUID,
        user: User,
    ) -> dict[str, Any] | None:
        """Build a timeline of the multi-agent negotiation for visualization.

        Returns structured data suitable for rendering a debate timeline
        showing how agents' positions evolved through negotiation rounds.
        """
        report = await self.get_report(report_id, user)
        if not report:
            return None

        negotiation = report.negotiation_log or {}
        discussion = negotiation.get("discussion_history", [])
        confidence_history = negotiation.get("confidence_history", [])

        # Group arguments by round
        agents_per_round: dict[int, list] = {}

        for i, arg in enumerate(discussion):
            # Approximate round assignment based on agent cycling
            round_num = i  # Simple sequential for now
            if round_num not in agents_per_round:
                agents_per_round[round_num] = []
            agents_per_round[round_num].append(arg)

        return {
            "total_rounds": negotiation.get("iteration_count", 0),
            # ``None`` when consensus did not apply: fewer than two analysts
            # produced claims, so there was no agreement to reach or miss.
            "reached_consensus": negotiation.get("is_consensus", False),
            "consensus_applicable": negotiation.get("consensus_applicable", True),
            "confidence_curve": confidence_history,
            "discussion_timeline": discussion,
            "agent_findings": [
                {
                    "agent_name": f.agent_name,
                    "domain": f.domain,
                    "final_confidence": f.final_confidence,
                    "revision_rounds": f.revision_rounds,
                    "claims_count": len(f.claims or []),
                    "dissent_count": len(f.dissent_items or []),
                    "status": getattr(f, "status", "complete"),
                    "status_reason": getattr(f, "status_reason", None),
                }
                for f in (report.agent_findings or [])
            ],
        }
