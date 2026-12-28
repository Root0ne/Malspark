"""A Suricata draft's rule ids lie in the range local rules are numbered in.

Suricata asks that every rule's id is its own, and https://sidallocation.org
reserves 1000000 to 1999999 for local rules. The ids were numbered from one of
100,000 places outside that range, so the drafts of two samples met often.
"""

from __future__ import annotations

import hashlib
import re

import pytest

from malspark.reporting import detection_signatures as ds
from malspark.reporting.models import (
    ConsolidatedIOC,
    FileHashes,
    MalwareReport,
    SampleIdentity,
)

LOCAL = range(1_000_000, 2_000_000)


def _sids(sha256: str, each: int = 12) -> list[int]:
    """The rule ids of a draft over ``each`` published values of every kind."""
    values = [
        value
        for n in range(each)
        for value in (
            ("domain", f"c{n}.vendor7731.example"),
            ("ip", f"203.0.113.{n + 1}"),
            ("url", f"http://u{n}.vendor7731.example/p{n}"),
            ("user_agent", f"Agent7731/{n}.0"),
        )
    ]
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256=sha256)),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="trojan",
        consolidated_iocs=[
            ConsolidatedIOC(type=kind, kind=kind, value=value, source="sandbox", published="yes: x")
            for kind, value in values
        ],
    )
    rule = ds._build_suricata(report)
    assert rule is not None and rule.compile_error is None
    return [int(sid) for sid in re.findall(r"\bsid:(\d+);", rule.body)]


@pytest.mark.parametrize("sha256", ["0" * 64, "f" * 64, "7" * 64])
def test_every_id_is_its_own_and_in_the_local_range(sha256: str) -> None:
    sids = _sids(sha256)

    assert len(sids) == 37 == len(set(sids))
    assert all(sid in LOCAL for sid in sids)


def test_the_largest_draft_ends_inside_the_range_wherever_it_starts() -> None:
    places = len(LOCAL) - ds._MOST_SURICATA_SIDS + 1

    assert len(_sids("7" * 64)) == ds._MOST_SURICATA_SIDS
    assert LOCAL[places - 1] + ds._MOST_SURICATA_SIDS - 1 == LOCAL[-1]


def test_a_draft_keeps_its_ids_on_every_render() -> None:
    assert _sids("7" * 64) == _sids("7" * 64)


def test_two_samples_seldom_start_at_one_id() -> None:
    first = [_sids(hashlib.sha256(str(n).encode()).hexdigest(), 1)[0] for n in range(1_000)]

    # 1,000 samples over 100,000 places meet about five times, over the whole
    # range about once in two such sets.
    assert len(set(first)) >= 998
