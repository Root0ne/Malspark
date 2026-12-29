"""A Sigma draft selects only on whole values a log records, or says why there is none.

Two stored runs drafted Sigma rules that could match nothing. One selected on a
sandbox signature's description cut at 80 characters ("…runs once for…",
"…again when the guest…"): a cut value matches no log. The next ones held the
descriptions whole, and still matched nothing: a signature's name or
description is the sandbox's reading of what it saw, not a field of any process
or registry event. A selection is now built only from the registry keys and
images a sandbox watched or the run publishes, each whole; the signatures move
to the rule's description; and with no such value left there is no Sigma draft,
and the report and the bundle say why. A key a sandbox watched is held to the
catalogue as a stated one is: a key every Windows installation has (an autorun
key) would match every host's own writes, and is never selected on.
"""

from __future__ import annotations

from typing import Any

import pytest
import yaml

from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    MalwareReport,
    RegistryMod,
    SampleIdentity,
    SandboxSignature,
)
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.utils.marked_cut import CUT_MARK

# A sandbox's signatures as a stored run carries them, the words made up: the most severe first,
# two of them longer than the 80 characters a selection value was once cut at
# (103 and 101 characters).
LONG_SIGNATURES = [
    ("Example loader, second build", "Example loader, second build", 10),
    ("Known family: Example loader", "Example is a loader the made-up sandbox knows.", 10),
    (
        "Starts with the user's session: Active Setup",
        "The program entered a component under Active Setup, which Windows runs once for each "
        "user who signs in.",
        8,
    ),
    ("No signature on the PE file", "The file carries no Authenticode data.", 3),
    (
        "Calls the task scheduler through COM",
        "A program that calls this interface can have itself started again when the guest boots "
        "or at an hour.",
        0,
    ),
]
# The three a later run's sandbox recorded.
SHORT_SIGNATURES = LONG_SIGNATURES[:2] + LONG_SIGNATURES[3:4]
# The autorun key every Windows installation has.
RUN_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
# A key the sandbox watched, longer than 80 characters.
WATCHED_KEY = (
    "Software\\ExampleVendor\\ExampleProduct\\Components\\{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}"
    "\\StubPath"
)


def _report(
    signatures: list[tuple[str, str, int]],
    keys: list[str] | None = None,
    verdict: str = "Malware",
    value_name: str | None = "x",
) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="d" * 64)),
        verdict=verdict,
        malware_category="loader",
        dynamic=DynamicBehavior(
            sandbox_signatures=[
                SandboxSignature(name=name, description=text, severity=severity)
                for name, text, severity in signatures
            ],
            registry_mods=[
                RegistryMod(hive="HKLM", key=key, value_name=value_name, operation="create")
                for key in keys or []
            ],
        ),
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return MalwareReportBuilder.attach_detection_signatures(report)


def _sigma(report: MalwareReport) -> Any:
    return next((r for r in report.detection_signatures if r.kind == "sigma"), None)


def _values(node: Any) -> list[str]:
    if isinstance(node, dict):
        return [v for key, item in node.items() if key != "condition" for v in _values(item)]
    if isinstance(node, list):
        return [v for item in node for v in _values(item)]
    return [str(node)]


class TestASelection:
    def test_names_no_signature(self) -> None:
        rule = _sigma(_report(LONG_SIGNATURES, keys=[WATCHED_KEY]))

        assert rule is not None
        detection = yaml.safe_load(rule.body)["detection"]
        assert set(detection) == {"selection_registry", "condition"}
        assert not any(text in _values(detection) for _, text, _ in LONG_SIGNATURES)

    def test_no_detection_value_carries_a_cut_mark(self) -> None:
        rule = _sigma(_report(LONG_SIGNATURES, keys=[WATCHED_KEY]))

        values = _values(yaml.safe_load(rule.body)["detection"])
        assert values == [f"\\{WATCHED_KEY}\\x"]
        assert not any(CUT_MARK in value for value in values)

    def test_the_signatures_are_named_whole_in_the_description(self) -> None:
        rule = _sigma(_report(LONG_SIGNATURES, keys=[WATCHED_KEY]))

        description = yaml.safe_load(rule.body)["description"]
        assert CUT_MARK not in description
        for _, text, _ in LONG_SIGNATURES:
            assert text in description

    def test_a_draft_with_no_signature_keeps_its_description(self) -> None:
        rule = _sigma(_report([], keys=[WATCHED_KEY]))

        assert yaml.safe_load(rule.body)["description"] == "Auto-generated for sha256 dddddddddddd"

    def test_a_built_draft_leaves_nothing_unsaid(self) -> None:
        assert _report(LONG_SIGNATURES, keys=[WATCHED_KEY]).drafts_not_built == []


class TestNoValueALogRecords:
    @pytest.mark.parametrize(
        ("signatures", "count"),
        [(LONG_SIGNATURES, "the 5 signatures"), (SHORT_SIGNATURES, "the 3 signatures")],
    )
    def test_makes_no_sigma_draft_and_says_why(
        self, signatures: list[tuple[str, str, int]], count: str
    ) -> None:
        report = _report(signatures)

        assert _sigma(report) is None
        (item,) = report.drafts_not_built
        assert item.kind == "sigma"
        assert "no registry key, image path, file, folder" in item.why
        assert f"{count} the sandbox recorded are its reading of what it saw" in item.why

    def test_one_signature_is_said_in_the_singular(self) -> None:
        (item,) = _report(LONG_SIGNATURES[3:4]).drafts_not_built

        assert "the signature the sandbox recorded is its reading" in item.why

    def test_no_signature_says_only_what_is_missing(self) -> None:
        (item,) = _report([]).drafts_not_built

        assert item.why == (
            "no registry key, image path, file, folder, stream, scheduled task, service or named "
            "pipe that this run publishes or a sandbox watched is left to select on"
        )

    @pytest.mark.parametrize("layout", [BUNDLE, ANALYST])
    def test_the_report_says_why(self, layout: Any) -> None:
        text = MarkdownRenderer(layout=layout).render(_report(SHORT_SIGNATURES))

        assert "No Sigma draft: no registry key, image path, file, folder" in text
        assert "selection_sandbox" not in text

    def test_a_benign_verdict_says_why_on_its_own(self) -> None:
        assert _report(SHORT_SIGNATURES, verdict="Benign").drafts_not_built == []

    def test_the_record_dumps_as_before_when_empty(self) -> None:
        report = _report([], keys=[WATCHED_KEY])

        assert "drafts_not_built" not in report.model_dump()


class TestAKeyEveryInstallationHas:
    def test_a_watched_autorun_key_alone_makes_no_draft_and_says_why(self) -> None:
        # A record naming neither the value written nor its data.
        report = _report([], keys=[RUN_KEY], value_name=None)

        assert _sigma(report) is None
        (item,) = report.drafts_not_built
        assert item.why == (
            "no registry key, image path, file, folder, stream, scheduled task, service or named "
            "pipe that this run publishes or a sandbox watched is left to select on; the value a "
            "sandbox watched or the run publishes is never selected on: a registry key or value "
            "every Windows installation has"
        )

    def test_a_vendor_key_beside_it_is_selected_alone(self) -> None:
        rule = _sigma(_report([], keys=[RUN_KEY, WATCHED_KEY], value_name=None))

        assert yaml.safe_load(rule.body)["detection"] == {
            "selection_registry": {"TargetObject|endswith": ["\\" + WATCHED_KEY]},
            "selection_registry_key": {"TargetObject|contains": ["\\" + WATCHED_KEY + "\\"]},
            "condition": "1 of selection_*",
        }
