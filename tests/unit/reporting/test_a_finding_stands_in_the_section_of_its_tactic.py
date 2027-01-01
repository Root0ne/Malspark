"""One table says which section a tactic belongs to, for every ATT&CK matrix.

It places the statements folded into the sections and says which section a technique opens,
so a Mobile or ICS finding stands where an Enterprise one of the same tactic does.
"""

from __future__ import annotations

import logging

import pytest

from malspark.extractors.capability_matrix import _TACTIC_TABLE, _resolve_tactic
from malspark.memory import attck_loader
from malspark.reporting import tactic_sections
from malspark.reporting.composer import _PROSE_SECTIONS, nothing_to_say, section_bundle
from malspark.reporting.composer_pro import statements_to_fold
from malspark.reporting.evidence_bundles import _OWN_SECTION, _is_about
from malspark.reporting.models import (
    CapabilityCell,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    StaticAnalysis,
    TTPMapping,
)
from malspark.reporting.tactic_sections import (
    FALLBACK_SECTION,
    TACTIC_SECTIONS,
    section_of,
    section_to_fold_into,
    sections_about,
)
from malspark.schemas.isr_models import AgentISR, ClaimEvidence

_TECHNIQUES, _TACTICS = attck_loader._technique_table()
_PLAIN = "It does what the routine at 0x3a24 says."

# Where an Enterprise finding stood before the table: by its first tactic where a statement
# was folded, by any of its tactics where a technique opened a section.
_FOLDED_BEFORE = {
    "persistence": "persistence_detail",
    "privilege-escalation": "evasion_antiforensics",
    "stealth": "evasion_antiforensics",
    "defense-impairment": "evasion_antiforensics",
    "discovery": "discovery",
    "exfiltration": "command_and_control",
    "command-and-control": "command_and_control",
}
_OPENED_BEFORE = {s: p for s, p in _FOLDED_BEFORE.items() if s != "privilege-escalation"}


def _report(**given: object) -> MalwareReport:
    identity = SampleIdentity(hashes=FileHashes(sha256="a" * 64))
    return MalwareReport(identity=identity, verdict="Malware", **given)


def _with_a_statement(technique: str, tactic: str | None = None) -> MalwareReport:
    """A report with one statement on ``technique``, its row made as the matrix makes it:
    under the technique's first tactic."""
    entry = _TECHNIQUES.get(technique)
    if tactic is None:
        assert entry is not None
        tactic = _resolve_tactic(entry.tactics[0], entry.domain)[0]
    hit = {"technique_id": technique, "matched_apis": ["a"], "resolved_apis": ["a"]}
    cell = CapabilityCell(
        tactic=tactic,
        tactic_name="A tactic",
        technique_id=technique,
        technique_name="A technique",
        statements=[f"static: {_PLAIN}"],
    )
    return _report(static=StaticAnalysis(api_technique_hits=[hit]), capability_matrix=[cell])


def _folded(technique: str, tactic: str | None = None) -> str:
    """The one section a statement on ``technique`` is folded into."""
    folded = statements_to_fold(_with_a_statement(technique, tactic))
    ((section, (claim,)),) = folded.items()
    assert claim["claim"] == _PLAIN
    return section


def _opened(technique: str) -> set[str]:
    claim = ClaimEvidence(
        claim=_PLAIN, evidence_ref="ev_0003", confidence=0.7, technique_id=technique
    )
    isr = {"static": AgentISR(agent_id="static", domain="static", claims=[claim])}
    report = _report(ttp_mappings=[TTPMapping(technique_id=technique, technique_name="A name")])
    return {
        section
        for section in _PROSE_SECTIONS
        if not nothing_to_say(section, section_bundle(section, report, isr), report, isr)
    }


def test_every_tactic_of_every_matrix_has_a_row() -> None:
    assert set(_TACTICS) == {"enterprise", "mobile", "ics"}
    slugs = {slug for columns in _TACTICS.values() for slug in columns}
    slugs |= {slug for _tid, slug, _name in _TACTIC_TABLE}
    assert slugs == set(TACTIC_SECTIONS)
    # Each is a section whose writer is asked for the statements given to it.
    assert set(TACTIC_SECTIONS.values()) <= set(_PROSE_SECTIONS)
    assert set(TACTIC_SECTIONS) >= tactic_sections._YIELDING


@pytest.mark.parametrize("domain", sorted(_TACTICS))
def test_every_tactic_id_is_placed_as_its_slug(domain: str) -> None:
    for slug, column in _TACTICS[domain].items():
        assert section_to_fold_into(column.tactic_id) == TACTIC_SECTIONS[slug]


@pytest.mark.parametrize(
    ("technique", "section"),
    [
        ("T1624.001", "persistence_detail"),
        ("T1418", "discovery"),
        ("T1628.001", "evasion_antiforensics"),
        ("T1437.001", "command_and_control"),
        ("T1646", "command_and_control"),
        ("T0889", "persistence_detail"),
        ("T0846", "discovery"),
        ("T0872", "evasion_antiforensics"),
        ("T0885", "command_and_control"),
    ],
)
def test_a_mobile_or_ics_finding_stands_where_an_enterprise_one_does(
    technique: str, section: str
) -> None:
    assert _folded(technique) == section
    assert _opened(technique) == {section}


@pytest.mark.parametrize(
    ("technique", "section"),
    [
        ("T1059.003", "payloads"),
        ("T1072", "payloads"),
        ("T1623.001", "payloads"),
        ("T0874", "evasion_antiforensics"),
        ("T1053.005", "persistence_detail"),
        ("T1546.003", "persistence_detail"),
        ("T1548.002", "evasion_antiforensics"),
        ("T1659", "command_and_control"),
    ],
)
def test_a_tactic_that_yields_places_a_finding_no_other_tactic_does(
    technique: str, section: str
) -> None:
    assert _folded(technique) == section


@pytest.mark.parametrize(
    "technique",
    ["T1059.003", "T1106", "T1053.005", "T1068", "T1021.002", "T1490", "T1623.001", "T0872"],
)
def test_the_section_a_statement_is_given_to_is_written_and_is_shown_it_once(
    technique: str,
) -> None:
    report = _with_a_statement(technique)
    section = _folded(technique)
    bundle = section_bundle(section, report, {})
    assert not nothing_to_say(section, bundle, report, {})
    assert [claim["claim"] for claim in bundle["claims"]] == [_PLAIN]


@pytest.mark.parametrize("technique", ["T1548.002", "T1068", "T1404", "T0890"])
def test_privilege_escalation_alone_opens_the_evasion_section(technique: str) -> None:
    assert _opened(technique) == {"evasion_antiforensics"}


def test_privilege_escalation_beside_persistence_opens_persistence_alone() -> None:
    assert _opened("T1546.003") == _opened("T1543.003") == {"persistence_detail"}


@pytest.mark.parametrize(
    "technique",
    ["T1021.002", "T1490", "T1003.001", "T1113", "T1190", "T1595", "T0814", "T0836", "T1059.003"],
)
def test_a_tactic_without_a_prose_section_of_its_own_opens_none(technique: str) -> None:
    assert _opened(technique) == set()


def test_enterprise_findings_stand_where_they_stood_but_for_the_named_ones() -> None:
    moved: dict[tuple[str, str, tuple[str, ...]], int] = {}
    newly_opened: set[tuple[str, tuple[str, ...]]] = set()
    for tid, entry in _TECHNIQUES.items():
        if entry.domain != "enterprise":
            continue
        before = _FOLDED_BEFORE.get(entry.tactics[0], FALLBACK_SECTION)
        now = _folded(tid)
        if now != before:
            key = (before, now, entry.tactics)
            moved[key] = moved.get(key, 0) + 1
        if tid.partition(".")[0] in _OWN_SECTION:
            continue
        opened = {section for section in _PROSE_SECTIONS if _is_about(section, tid)}
        stood = {_OPENED_BEFORE[slug] for slug in entry.tactics if slug in _OPENED_BEFORE}
        assert stood <= opened
        newly_opened |= {(section, entry.tactics) for section in opened - stood}
    assert set(moved) == {
        (
            "payloads",
            "persistence_detail",
            ("execution", "persistence", "privilege-escalation"),
        ),
        ("payloads", "command_and_control", ("initial-access", "command-and-control")),
        (
            "evasion_antiforensics",
            "persistence_detail",
            ("privilege-escalation", "persistence"),
        ),
    }
    assert newly_opened == {("evasion_antiforensics", ("privilege-escalation",))}


def test_the_channel_rows_are_shown_what_the_prose_beside_them_is() -> None:
    for tid in _TECHNIQUES:
        assert _is_about("communications", tid) == _is_about("command_and_control", tid)


@pytest.fixture
def warned(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    tactic_sections._log_unplaced.cache_clear()
    caplog.set_level(logging.WARNING, logger=tactic_sections.__name__)
    return caplog


def test_an_unknown_tactic_falls_back_and_is_logged_once(
    warned: pytest.LogCaptureFixture,
) -> None:
    assert section_of("a-new-tactic") == section_of("a-new-tactic") == FALLBACK_SECTION
    assert sections_about(["a-new-tactic"]) == ()
    assert len(warned.records) == 1 and "a-new-tactic" in warned.text
    assert _folded("T1055", tactic="TA9999") == _folded("T1055", tactic="TA9999") == "payloads"
    assert len(warned.records) == 2 and "TA9999" in warned.text


@pytest.mark.parametrize("none", ["", "TA0000"])
def test_a_row_without_a_tactic_falls_back_unsaid(
    warned: pytest.LogCaptureFixture, none: str
) -> None:
    assert _folded("T9999", tactic=none) == FALLBACK_SECTION
    assert not warned.records


def test_without_a_catalogue_an_enterprise_finding_is_placed_all_the_same(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(attck_loader, "_technique_table_cache", ({}, {}))
    assert _folded("T1055", tactic="TA0005") == "evasion_antiforensics"
    assert _folded("T1543.003", tactic="TA0003") == "persistence_detail"
