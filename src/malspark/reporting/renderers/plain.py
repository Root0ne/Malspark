"""The report as a plain page, for a report the Markdown renderer could not write.

The report's main facts and nothing that could fail with them: no table, no
link, no figure, no lookup of the run's indicators. Every value is one line of
text with Markdown's own characters escaped and every mark an address could
hold bracketed (``defang.inert_text``), so no value is live and none becomes
structure. The JSON report holds the whole.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from malspark.reporting.defang import inert_text

if TYPE_CHECKING:
    from malspark.reporting.models import MalwareReport

# The characters Markdown reads structure from, wherever they stand on a line.
_META_RE = re.compile(r"([\\`*_\[\]<>|~#])")


def _line(value: Any) -> str:
    """One value on one line, its control characters blanks, escaped and inert."""
    text = "".join(c if c.isprintable() else " " for c in str(value or ""))
    return inert_text(_META_RE.sub(r"\\\1", " ".join(text.split())))


def plain_report(report: MalwareReport, failure: BaseException) -> str:
    """The plain page of ``report``, naming the class of the ``failure`` it stands in for.

    A part that cannot be read says so in its place and costs no other part.
    """
    out = [
        "# Malware analysis report",
        "",
        f"This report could not be rendered in full ({type(failure).__name__}): this page holds "
        "its main facts, with every address written so that it cannot be followed. The JSON "
        "report holds every section.",
        "",
    ]
    for title, read in _PARTS:
        try:
            lines = [_line(text) for text in read(report)]
        except Exception as exc:  # noqa: BLE001 — one part never costs the page
            lines = [f"This part could not be read ({type(exc).__name__})."]
        lines = [line for line in lines if line]
        if lines:
            out += [f"## {title}", "", *(f"- {line}" for line in lines), ""]
    return "\n".join(out).rstrip() + "\n"


def _sample(report: MalwareReport) -> Iterable[str]:
    ident = report.identity
    yield f"SHA-256: {ident.hashes.sha256 or 'unknown'}"
    yield f"File type: {ident.file_type}"
    yield f"Size: {ident.file_size_bytes} bytes"


def _verdict(report: MalwareReport) -> Iterable[str]:
    if report.verdict_not_assessed:
        yield f"Verdict: not assessed ({report.verdict_not_assessed})"
        return
    yield f"Verdict: {report.verdict_as_published()}"
    confidence = report.overall_confidence
    yield f"Confidence: {'not assessed' if confidence is None else f'{confidence:.0%}'}"
    yield f"Severity: {report.severity.rating if report.severity else 'not assessed'}"
    yield f"Family: {report.attribution.family or 'none attributed'}"


def _summary(report: MalwareReport) -> Iterable[str]:
    return report.executive_summary.splitlines()


def _findings(report: MalwareReport) -> Iterable[str]:
    for finding in report.key_findings:
        cited = f" ({', '.join(finding.evidence_ids)})" if finding.evidence_ids else ""
        yield f"{finding.text}{cited}"


def _techniques(report: MalwareReport) -> Iterable[str]:
    return [f"{row.technique_id} {row.technique_name}" for row in report.ttp_mappings]


def _network(report: MalwareReport) -> Iterable[str]:
    net = report.network
    if net is None:
        return
    yield from (f"Domain: {row.fqdn}" for row in net.domains)
    yield from (f"Address: {row.address}" for row in net.ips)
    yield from (f"URL: {row.url}" for row in net.urls)


def _reasons(report: MalwareReport) -> Iterable[str]:
    return report.degradation_reasons


_PARTS: tuple[tuple[str, Callable[[MalwareReport], Iterable[str]]], ...] = (
    ("Sample", _sample),
    ("Verdict", _verdict),
    ("Summary", _summary),
    ("Key findings", _findings),
    ("ATT&CK techniques published", _techniques),
    ("Network values recorded", _network),
    ("What limited this run", _reasons),
)
