"""The run's last writing step gives a report, whatever a value does to the writing of it."""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.nodes import _written_report
from malspark.reporting.models import (
    FileHashes,
    KeyFinding,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    NetworkURL,
    SampleIdentity,
)
from malspark.reporting.renderers import HtmlRenderer, MarkdownRenderer, markdown

HOST = "evil-site.example"
SUMMARY = f"It contacts http://{HOST}/gate and ops@{HOST}, then <b>stops</b>."


def _report(**fields: Any) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_type="pe"),
        verdict="Malware",
        executive_summary=fields.pop("executive_summary", SUMMARY),
        key_findings=[KeyFinding(text=f"Beacons to {HOST}", evidence_ids=["ev_0001"])],
        network=NetworkIOCs(
            domains=[NetworkDomain(fqdn=HOST)], urls=[NetworkURL(url=f"http://{HOST}/gate")]
        ),
        **fields,
    )


@pytest.mark.parametrize("layout", ["full", "analyst", "bundle"])
def test_a_look_alike_of_a_recorded_host_is_rendered(layout: str) -> None:
    look_alike = HOST.replace("i", "\u0131")
    report = _report(executive_summary=f"The build path is C:\\{look_alike}\\x.pdb.")
    said = MarkdownRenderer(layout=layout).render(report)
    assert "rendering failed" not in said and look_alike not in said
    assert "rendering failed" not in HtmlRenderer(layout=layout).render(report)


def test_a_report_that_renders_is_written_as_before_and_records_nothing() -> None:
    report = _report()
    assert _written_report(report) == MarkdownRenderer().render(report)
    assert report.degradation_reasons == []


def test_a_section_whose_addresses_cannot_be_told_is_written_by_the_strict_rule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unlinked = markdown._hand_links_unlinked

    def _one_section_fails(text: str, keep: Any) -> str:
        if "Beacons to" in text:
            raise KeyError("odd")
        return unlinked(text, keep)

    monkeypatch.setattr(markdown, "_hand_links_unlinked", _one_section_fails)
    report = _report()
    said = _written_report(report)
    assert "Beacons to" in said and "could not be told from its other text (KeyError)" in said
    assert HOST not in said and "http://" not in said
    (reason,) = report.degradation_reasons
    assert "section(s) of the Markdown report" in reason


def test_a_report_that_cannot_be_rendered_is_written_as_the_plain_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(*_a: Any, **_k: Any) -> Any:
        raise KeyError(HOST)

    monkeypatch.setattr(MarkdownRenderer, "render", _boom)
    report = _report()
    said = _written_report(report)
    assert "Verdict: Malware" in said and "a" * 64 in said and "ev\\_0001" in said
    assert "Beacons to evil-site[.]example" in said
    assert HOST not in said and "http://" not in said and "ops@" not in said
    assert "\\<b\\>" in said
    (reason,) = report.degradation_reasons
    assert "(KeyError)" in reason and HOST not in reason


def test_a_part_the_plain_page_cannot_read_costs_no_other_part() -> None:
    from malspark.reporting.renderers.plain import plain_report

    report = _report().model_copy(update={"key_findings": 5})
    said = plain_report(report, KeyError("x"))
    assert "This part could not be read (TypeError)." in said
    assert "Verdict: Malware" in said and "Domain: evil-site[.]example" in said


@pytest.mark.asyncio
async def test_the_node_returns_the_plain_page_and_records_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    import malspark.pipeline.analyst_mode as analyst_mode
    from malspark.pipeline.nodes import make_report_node
    from tests.stages import paper_profile
    from tests.unit.pipeline.test_what_is_served_is_the_final_report import _state

    def _boom(*_a: Any, **_k: Any) -> Any:
        raise KeyError("odd")

    container = MagicMock()
    container.agent_registry.list_agents.return_value = ["static"]
    container.analyst_keys.return_value = ["static"]
    container.agent_role.side_effect = lambda n: n
    container.is_mock = False
    container.config.reporting.enabled = True
    container.active_profile.return_value = paper_profile(["static"], parallel=False)
    container.get_narrative_agent.return_value = None
    container.get_report_composer.return_value = None
    container.get_static_provider.return_value.capabilities.provides_evidence = False
    monkeypatch.setattr(
        analyst_mode,
        "resolve_reporter_mode",
        lambda _config: SimpleNamespace(parallel=False, at_once=None, reason="one slot"),
    )
    monkeypatch.setattr(MarkdownRenderer, "render", _boom)
    stage = next(s for s in container.active_profile().stages if s.kind == "report")

    result = await make_report_node(container, stage=stage, announces=False)(_state())

    assert "report_error" not in result
    assert result["malware_report_markdown"].startswith("# Malware analysis report")
    assert any(
        "could not be rendered (KeyError)" in reason
        for reason in result["malware_report"]["degradation_reasons"]
    )
