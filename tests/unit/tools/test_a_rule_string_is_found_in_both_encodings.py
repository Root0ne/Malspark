"""A string of the built-in rules is found as ASCII and as UTF-16LE, by engine and fallback."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from malspark.analysis.yara_layer import YaraLayer, YaraTTPRule
from malspark.tools import rules as tool

_RULESET = """
rules:
  - id: alone
    technique_id: T1059.001
    confidence: 0.8
    description: a string on its own
    patterns:
      - powershell.exe
  - id: together
    technique_id: T1547.001
    confidence: 0.8
    description: two strings together
    patterns: []
    all_of:
      - FirstHalf
      - SecondHalf
"""


@pytest.fixture(params=["engine", "fallback"])
def ruleset(
    request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[str]:
    if request.param == "fallback":
        monkeypatch.setattr("malspark.analysis.yara_layer._YARA_AVAILABLE", False)
        monkeypatch.setattr("malspark.analysis.yara_layer.yara", None)
    path = tmp_path / "rules.yaml"
    path.write_text(_RULESET, encoding="utf-8")
    tool.reset_rule_caches()
    yield str(path)
    tool.reset_rule_caches()


def _scan(tmp_path: Path, data: bytes, ruleset: str) -> list[dict[str, Any]]:
    target = tmp_path / "s.bin"
    target.write_bytes(data)
    return tool.yara_scan(path=str(target), ruleset=ruleset)["matches"]


@pytest.mark.parametrize("encoding", ["ascii", "utf-16-le"])
def test_a_string_is_found_where_it_stands(tmp_path: Path, ruleset: str, encoding: str) -> None:
    held = "PowerShell.exe".encode(encoding)
    (row,) = _scan(tmp_path, b"\x90" * 7 + held + b"\x00\x00\xff", ruleset)
    assert row["rule"] == "alone"
    (string,) = row["strings"]
    assert string["offset"] == 7
    assert string["length"] == len(held)
    assert bytes.fromhex(string["data_hex"]) == held


def test_a_group_may_be_held_in_both_encodings(tmp_path: Path, ruleset: str) -> None:
    first, second = b"FirstHalf", "SecondHalf".encode("utf-16-le")
    (row,) = _scan(tmp_path, first + b"\x01" + second, ruleset)
    assert row["rule"] == "together"
    assert _scan(tmp_path, second, ruleset) == []


def test_every_built_in_string_is_found_wide() -> None:
    layer = YaraLayer.from_default_rules()
    assert layer.rule_count
    for rule in layer._rules:
        for text in (*rule.patterns, " ".join(rule.all_of), " ".join(rule.several_of)):
            if text:
                held = text.encode("utf-8").decode("latin-1").encode("utf-16-le")
                assert rule.id in {m.rule_id for m in layer.scan(held)}, text


def test_the_two_paths_agree_on_a_non_ascii_string(monkeypatch: pytest.MonkeyPatch) -> None:
    rule = YaraTTPRule.from_dict(
        {
            "id": "accented",
            "technique_id": "T1059",
            "confidence": 0.8,
            "description": "a string outside ASCII",
            "patterns": ["d\u00e9j\u00e0"],
        }
    )
    held = b"".join(bytes((byte, 0)) for byte in "d\u00e9j\u00e0".encode())
    blobs = (held, "d\u00e9j\u00e0".encode(), b"nothing")
    engine = [bool(YaraLayer([rule]).scan(data)) for data in blobs]
    monkeypatch.setattr("malspark.analysis.yara_layer._YARA_AVAILABLE", False)
    monkeypatch.setattr("malspark.analysis.yara_layer.yara", None)
    fallback = YaraLayer([rule])
    assert engine == [True, True, False]
    assert [bool(tool._yara_regex_matches(fallback, data)) for data in blobs] == engine


def test_a_string_in_many_places_is_listed_at_the_first_and_counted(
    tmp_path: Path, ruleset: str
) -> None:
    total = tool.MATCHES_PER_STRING + 6
    (row,) = _scan(tmp_path, b"powershell.exe\x00" * total, ruleset)
    assert [string["offset"] for string in row["strings"]] == [
        15 * place for place in range(tool.MATCHES_PER_STRING)
    ]
    assert row["strings_cut"] == [
        {"identifier": "$0", "listed": tool.MATCHES_PER_STRING, "total": total}
    ]


def test_a_string_listed_everywhere_it_stands_says_nothing_of_a_cut(
    tmp_path: Path, ruleset: str
) -> None:
    (row,) = _scan(tmp_path, b"powershell.exe\x00" * tool.MATCHES_PER_STRING, ruleset)
    assert len(row["strings"]) == tool.MATCHES_PER_STRING
    assert "strings_cut" not in row
