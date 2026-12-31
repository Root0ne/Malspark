"""One value stands in one state: one row, one answer, and words that are true of its row."""

from __future__ import annotations

import json
from typing import Any

import pytest

from malspark.pipeline.validation import EntryTexts
from malspark.reporting.builder import ioc_table
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    EvidenceSection,
    FileHashes,
    HostIdentifier,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
    StringIOC,
    TechnicalAnalysis,
)
from malspark.reporting.renderers.stix_renderer import pattern_values, publishes, report_types_for
from malspark.reporting.stated_host_values import (
    GENERIC_NOTE,
    NO_STIX_OBJECT_LISTED,
    with_held_in,
)
from malspark.schemas.judgement import (
    VERDICT_VALUES,
    indicator_type_for,
    publication_for,
    verdict_word,
)

START = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\RelayAgent"
HELD = json.dumps({"written": [START, "Updater", "Relay_update"]}).lower()


def _report(rows: list[Any], **over: Any) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="6" * 64)),
        verdict="Malware",
        overall_confidence=0.9,
        technical_analysis=TechnicalAnalysis(
            host_identifiers=with_held_in(rows, EntryTexts(texts={"ev_0001": HELD}))
        ),
        **over,
    )


def _stated(kind: str, value: str) -> HostIdentifier:
    return HostIdentifier(kind=kind, value=value, use="creates/writes", evidence_refs=["ev_0001"])


def _listed(value: str) -> EvidenceSection:
    return EvidenceSection(
        key="artifact_iocs",
        title="Indicators",
        kind="table",
        columns=["Label", "Value"],
        rows=[["registry", value]],
        source="artifact:static",
    )


@pytest.mark.parametrize("spelled", [START, START.replace("HKCU", "HKEY_CURRENT_USER")])
def test_a_registry_value_the_analysis_publishes_is_not_refused_as_a_key_beside_it(
    spelled: str,
) -> None:
    rows = ioc_table(_report([_stated("registry value", START)], sections=[_listed(spelled)]))

    (row,) = [row for row in rows if "RelayAgent" in row.value]
    assert (row.kind, row.source) == ("registry_value", "analysis")
    assert publishes(row.published)


def test_a_key_the_sweep_read_is_the_value_the_analysis_publishes() -> None:
    static = StaticAnalysis(interesting_strings=[StringIOC(kind="registry", value=START)])
    rows = ioc_table(_report([_stated("registry value", START)], static=static))

    (row,) = [row for row in rows if "RelayAgent" in row.value]
    assert (row.type, row.kind, row.source) == ("Registry value", "registry_value", "analysis")
    assert publishes(row.published)


def test_a_key_nothing_publishes_keeps_its_own_row() -> None:
    other = START + "2"
    rows = ioc_table(_report([_stated("registry value", START)], sections=[_listed(other)]))

    assert {row.value: publishes(row.published) for row in rows if "Relay" in row.value} == {
        START: True,
        other: False,
    }


def test_a_listed_name_does_not_say_a_rule_draft_carries_it() -> None:
    report = _report([_stated("scheduled task", "Updater"), _stated("folder", "Relay_update")])
    said = {row.value: str(row.published) for row in ioc_table(report)}

    assert GENERIC_NOTE in said["Updater"]
    assert NO_STIX_OBJECT_LISTED in said["Updater"] and "Sigma" not in said["Updater"]
    assert "no STIX object for a folder not written from a drive or a share" in said["Relay_update"]
    assert "carried by /iocs, MISP and Sigma" in said["Relay_update"]
    report.consolidated_iocs = ioc_table(report)
    assert "Updater" in json.dumps(build_misp_attributes(report, owner="t"), default=str)


@pytest.mark.parametrize("spell", [str, str.lower, str.upper, lambda word: f" {word} "])
def test_a_verdict_publishes_the_same_whatever_its_case(spell: Any) -> None:
    for word in VERDICT_VALUES:
        assert verdict_word(spell(word)) == word
        assert publication_for(spell(word)) == publication_for(word)
        assert indicator_type_for(spell(word)) == indicator_type_for(word)
        assert report_types_for(spell(word)) == report_types_for(word)


@pytest.mark.parametrize("unstated", [None, "", "Undecided", "malware-like"])
def test_no_other_word_is_a_verdict(unstated: Any) -> None:
    assert verdict_word(unstated) == str(unstated or "")
    assert report_types_for(unstated) == ["threat-report"]
    assert publication_for(unstated) == publication_for("")


@pytest.mark.parametrize(
    ("path", "algorithm"),
    [("hashes.MD5", "MD5"), ("hashes.'MD5'", "MD5"), ("hashes.md5", "MD5")],
)
def test_a_digest_is_read_whether_or_not_its_key_is_quoted(path: str, algorithm: str) -> None:
    (value,) = pattern_values(f"[file:{path} = '{'d' * 32}']")

    assert (value.kind, value.value, value.algorithm) == ("hash", "d" * 32, algorithm)
