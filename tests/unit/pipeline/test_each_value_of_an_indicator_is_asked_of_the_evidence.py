"""Every value an indicator names is asked of the evidence, and an absence is only as good as it.

A file name is searched by its path and by its last component. Each alternative
of an ``OR`` or an ``IN`` list is asked on its own; one the run did not see is a
question, and never costs the one it did. In a pattern whose values hold together an
unseen one refuses it. An absence over a partial record drops
no object, whatever kind of hash or serial number the value is. A category that
says what malware poses as is not told that it denies the verdict.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.agents.run_evidence_corpus import CorpusState
from malspark.pipeline.validation import (
    assessment_conflict_violations,
    drop_ungrounded_indicators,
    validate_verdict_bundle,
)
from malspark.schemas.judgement import JudgeAssessment, SeverityVerdict
from malspark.schemas.stix_models import Bundle, Indicator, Malware

HELD = "0123456789abcdef" * 4
MISSED = "fedcba9876543210" * 4
SEEN = [
    "resolved real.example-c2.net and 45.9.9.9; wrote c:\\users\\public\\stage.exe "
    f"with sha256 {HELD}"
]
WHOLE = CorpusState()
PARTIAL = CorpusState(complete=False, missing_answers=2, why="ceiling")


def _found(pattern: str, state: CorpusState = WHOLE) -> tuple[Bundle, list[Any]]:
    bundle = Bundle(objects=[Indicator(pattern=pattern)])  # type: ignore[list-item]
    found = validate_verdict_bundle(bundle, set(), searched=SEEN, corpus_state=state)
    return bundle, [v for v in found if v.code == "stix.ungrounded_indicator"]


@pytest.mark.parametrize(
    "pattern",
    [
        "[file:name = 'invented.exe']",
        "[file:name = 'C:\\\\Windows\\\\Temp\\\\invented.exe']",
        "[ipv4-addr:value = '45.9.9.8' OR file:name = 'invented.exe']",
    ],
)
def test_a_file_name_the_run_never_saw_is_asked_about(pattern: str) -> None:
    bundle, (violation,) = _found(pattern)
    assert not violation.advisory
    drop_ungrounded_indicators(bundle, [violation])
    assert not bundle.objects


@pytest.mark.parametrize(
    "pattern",
    [
        "[file:name = 'stage.exe']",
        "[file:name = 'C:\\\\Users\\\\Public\\\\stage.exe']",
        "[domain-name:value = 'real.example-c2.net' OR ipv4-addr:value = '45.9.9.9']",
    ],
)
def test_a_value_the_run_saw_is_not(pattern: str) -> None:
    assert _found(pattern)[1] == []


@pytest.mark.parametrize(
    "pattern",
    [
        "[domain-name:value = 'real.example-c2.net' OR domain-name:value = 'invented-host.top']",
        "[domain-name:value IN ('real.example-c2.net', 'invented-host.top')]",
    ],
)
def test_an_alternative_beside_a_seen_value_is_asked_about_and_costs_nothing(pattern: str) -> None:
    bundle, (violation,) = _found(pattern)
    assert "invented-host.top" in violation.message
    assert "real.example-c2.net" not in violation.message
    assert violation.advisory
    drop_ungrounded_indicators(bundle, [violation])
    assert len(bundle.objects) == 1


# Each reads its value by a branch of its own; the other value was seen.
DOMAIN = "domain-name:value = 'real.example-c2.net'"
UNSEEN = {
    "invented.exe": "file:name = 'invented.exe'",
    MISSED: f"file:hashes.'SHA-256' = '{MISSED}'",
    "invented-host.top": "url:value = 'http://invented-host.top/a'",
    "Place": "directory:path = 'C:\\\\Invented\\\\Place'",
    "invented-shape": "domain-name:value LIKE '%invented-shape%'",
}


@pytest.mark.parametrize("named", sorted(UNSEEN))
def test_an_unseen_value_of_any_kind_never_costs_the_seen_one(named: str) -> None:
    for pattern in (f"[{DOMAIN} OR {UNSEEN[named]}]", f"[{UNSEEN[named]} OR {DOMAIN}]"):
        bundle, (violation,) = _found(pattern)
        assert named in violation.message
        assert "real.example-c2.net" not in violation.message
        assert violation.advisory
        drop_ungrounded_indicators(bundle, [violation])
        assert len(bundle.objects) == 1
        # Without the seen value beside it the same absence costs the object.
        assert not _found(f"[{UNSEEN[named]}]")[1][0].advisory


def test_every_unseen_alternative_is_named() -> None:
    pattern = f"[{DOMAIN} OR {UNSEEN['invented.exe']} OR {UNSEEN[MISSED]}]"
    _bundle, (violation,) = _found(pattern)
    assert "invented.exe" in violation.message
    assert MISSED in violation.message


def test_a_list_of_file_names_is_asked_name_by_name() -> None:
    bundle, (violation,) = _found("[file:name IN ('stage.exe', 'invented.exe')]")
    assert "invented.exe" in violation.message
    assert violation.advisory
    drop_ungrounded_indicators(bundle, [violation])
    assert len(bundle.objects) == 1


def test_a_file_name_that_holds_together_with_a_seen_hash_is_answered_by_it() -> None:
    assert _found(f"[file:name = 'update.exe' AND file:hashes.'SHA-256' = '{HELD}']")[1] == []


@pytest.mark.parametrize("named", sorted(set(UNSEEN) - {"invented.exe"}))
def test_an_unseen_value_a_pattern_requires_refuses_it(named: str) -> None:
    for pattern in (f"[{DOMAIN} AND {UNSEEN[named]}]", f"[{UNSEEN[named]} AND {DOMAIN}]"):
        bundle, (violation,) = _found(pattern)
        assert named in violation.message
        assert not violation.advisory
        drop_ungrounded_indicators(bundle, [violation])
        assert not bundle.objects


def test_a_refusal_that_is_no_absence_is_not_softened_by_a_seen_value() -> None:
    bundle, (violation,) = _found(f"[{DOMAIN} OR url:value = 'http://pypi.org/a']")
    assert not violation.advisory
    drop_ungrounded_indicators(bundle, [violation])
    assert not bundle.objects


@pytest.mark.parametrize(
    "path",
    ["x509-certificate:hashes.'SHA-1'", "x509-certificate:serial_number", "file:hashes.'SHA-1'"],
)
def test_an_absence_over_a_partial_record_drops_no_hash_and_no_serial(path: str) -> None:
    pattern = f"[{path} = '{'0123456789' * 4}']"
    bundle, (violation,) = _found(pattern, PARTIAL)
    assert violation.advisory
    drop_ungrounded_indicators(bundle, [violation])
    assert len(bundle.objects) == 1
    # Over the whole record the same absence is one.
    assert not _found(pattern)[1][0].advisory


def _category(category: str) -> list[str]:
    bundle = Bundle(
        objects=[Malware(id=f"malware--{'a' * 8}-0000-4000-8000-{'b' * 12}", name="loader")],
        x_malspark_assessment=JudgeAssessment(
            verdict="Malware",
            malware_category=category,
            severity=SeverityVerdict(rating="High", rationale="stated by the judge"),
        ),
    )
    return [v.message for v in assessment_conflict_violations(bundle)]


@pytest.mark.parametrize(
    "category",
    [
        "trojanized legitimate installer",
        "infostealer masquerading as clean software",
        "dropper disguised as a legitimate utility",
        "abuse of legitimate remote admin tool",
        "not legitimate",
    ],
)
def test_a_category_naming_what_malware_poses_as_is_not_called_a_denial(category: str) -> None:
    for message in _category(category):
        assert "which says it is not" not in message
        assert "keep both" in message


@pytest.mark.parametrize("category", ["legitimate-utility", "clean signed software"])
def test_a_category_that_says_only_benign_is(category: str) -> None:
    (message,) = _category(category)
    assert "which says it is not" in message
