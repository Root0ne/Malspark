"""A Sigma modifier is evaluated as the specification says, or its rule is named as not evaluated.

A part of a rule the engine does not evaluate is unknown. A rule it leaves
undecided is neither a match nor a negative, and a ``not`` around it never
makes a match.
"""

from __future__ import annotations

import base64
import textwrap
from pathlib import Path
from typing import Any

import pytest

from malspark.analysis.sigma_layer import EventContext, SigmaLayer, SigmaScan
from malspark.pipeline.triage_pack import _sigma
from malspark.tools import rules as tool

_PROC = EventContext(frozenset({"process_creation"}))


def _rule(detection: str, title: str = "Rule") -> str:
    head = f"""\
        title: {title}
        id: 0f000000-0000-4000-8000-000000000001
        logsource: {{category: process_creation, product: windows}}
        detection:
    """
    return textwrap.dedent(head) + textwrap.indent(textwrap.dedent(detection).strip("\n"), "    ")


def _layer(tmp_path: Path, *bodies: str) -> SigmaLayer:
    directory = tmp_path / "sigma"
    directory.mkdir(exist_ok=True)
    for number, body in enumerate(bodies):
        (directory / f"r{number}.yml").write_text(body, encoding="utf-8")
    return SigmaLayer.from_rules_dir(directory)


def _test_of(field: str, value: str) -> str:
    return _rule(f"selection:\n    {field}: {value}\ncondition: selection")


def _fires(layer: SigmaLayer, event: dict[str, str]) -> bool:
    scan = layer.scan([event])
    assert scan.not_evaluated == []
    assert scan.rule_errors == 0
    return bool(scan.hits)


def _reasons(scan: SigmaScan) -> list[tuple[str, ...]]:
    return [why for _r, why in scan.not_evaluated]


@pytest.mark.parametrize(
    ("field", "value", "event", "fires"),
    [
        ("CommandLine|windash|contains", "' -enc '", {"CommandLine": "a -enc b"}, True),
        ("CommandLine|windash|contains", "' -enc '", {"CommandLine": "a /enc b"}, True),
        ("CommandLine|windash|contains", "' -enc '", {"CommandLine": "a \u2013enc b"}, True),
        ("CommandLine|windash|contains", "' -enc '", {"CommandLine": "a +enc b"}, False),
        ("DestinationIp|cidr", "10.0.0.0/8", {"DestinationIp": "10.2.3.4"}, True),
        ("DestinationIp|cidr", "10.0.0.0/8", {"DestinationIp": "11.2.3.4"}, False),
        ("DestinationIp|cidr", "10.0.0.0/8", {"DestinationIp": "host.example"}, False),
        ("DestinationIp|cidr", "'2001:db8::/32'", {"DestinationIp": "2001:DB8::1"}, True),
        ("DestinationIp|cidr", "'2001:db8::/32'", {"DestinationIp": "10.2.3.4"}, False),
        ("Size|gte", "10", {"Size": "10"}, True),
        ("Size|gte", "10", {"Size": "9"}, False),
        ("Size|gt", "10", {"Size": "10"}, False),
        ("Size|gt", "10", {"Size": "10.5"}, True),
        ("Size|lt", "10", {"Size": "9"}, True),
        ("Size|lte", "10", {"Size": "10"}, True),
        ("Size|lte", "10", {"Size": "unknown"}, False),
        ("User|exists", "true", {"User": ""}, True),
        ("User|exists", "true", {"Image": "a"}, False),
        ("User|exists", "false", {"Image": "a"}, True),
        ("User|exists", "false", {"User": "a"}, False),
        ("Image|fieldref", "ParentImage", {"Image": "C:\\A", "ParentImage": "c:\\a"}, True),
        ("Image|fieldref", "ParentImage", {"Image": "C:\\A", "ParentImage": "c:\\b"}, False),
        ("Image|fieldref", "ParentImage", {"Image": "C:\\A"}, False),
        ("Image|fieldref|endswith", "Name", {"Image": "C:\\A.exe", "Name": "a.exe"}, True),
        ("Image|fieldref|startswith", "Name", {"Image": "C:\\A.exe", "Name": "a.exe"}, False),
        ("Image|re", "'\\s-k\\s'", {"Image": "curl -k x"}, True),
        ("Image|re", "'\\s-k\\s'", {"Image": "curl -K x"}, False),
        ("Image|re|i", "'\\s-k\\s'", {"Image": "curl -K x"}, True),
        ("Image|contains|cased", "AbC", {"Image": "xAbCx"}, True),
        ("Image|contains|cased", "AbC", {"Image": "xabcx"}, False),
        ("Image|contains", "AbC", {"Image": "xabcx"}, True),
        ("Elevated", "true", {"Elevated": "True"}, True),
    ],
)
def test_a_modifier_reads_as_the_specification_says(
    tmp_path: Path, field: str, value: str, event: dict[str, str], fires: bool
) -> None:
    assert _fires(_layer(tmp_path, _test_of(field, value)), event) is fires


@pytest.mark.parametrize("lead", ["", "a", "ab"])
def test_a_base64_value_is_found_at_every_offset(tmp_path: Path, lead: str) -> None:
    layer = _layer(tmp_path, _test_of("CommandLine|base64offset|contains", "'http://'"))
    held = base64.b64encode(f"{lead}http://host/".encode()).decode()
    assert _fires(layer, {"CommandLine": f"x {held}"})
    assert not _fires(layer, {"CommandLine": "x aGVsbG8="})


def test_all_with_several_ways_to_write_each_value_needs_each_value(tmp_path: Path) -> None:
    layer = _layer(tmp_path, _test_of("CommandLine|windash|contains|all", "[' -a ', ' -b ']"))
    assert _fires(layer, {"CommandLine": "x /a -b y"})
    assert not _fires(layer, {"CommandLine": "x /a y"})


def test_a_keyword_is_looked_for_in_every_field(tmp_path: Path) -> None:
    keywords = "keywords:\n    - whoami\n    - 'net*view'\ncondition: keywords"
    layer = _layer(tmp_path, _rule(keywords))
    assert _fires(layer, {"Image": "a", "CommandLine": "cmd /c WHOAMI /all"})
    assert _fires(layer, {"CommandLine": "cmd /c net  view"})
    assert not _fires(layer, {"CommandLine": "dir"})


def test_an_excluded_network_or_keyword_excludes(tmp_path: Path) -> None:
    layer = _layer(
        tmp_path,
        _rule(
            """
            selection:
                Image|endswith: '.exe'
            local:
                DestinationIp|cidr: 10.0.0.0/8
            words:
                - harmless
            condition: selection and not local and not words
            """
        ),
    )
    assert _fires(layer, {"Image": "a.exe", "DestinationIp": "192.0.2.1"})
    assert not _fires(layer, {"Image": "a.exe", "DestinationIp": "10.0.0.1"})
    assert not _fires(layer, {"Image": "a.exe", "CommandLine": "a harmless word"})


# A part the engine does not evaluate, by a rule that would hold it.
_PLACEHOLDER = "User|expand: '%admins%'"
_HOUR = "UtcTime|hour: 3"


@pytest.mark.parametrize(
    ("part", "named"),
    [(_PLACEHOLDER, "a placeholder no list was given for"), (_HOUR, "a part of a time (hour)")],
)
class TestAPartTheEngineDoesNotEvaluate:
    def _layer(self, tmp_path: Path, part: str, condition: str) -> SigmaLayer:
        return _layer(
            tmp_path,
            _rule(
                f"known:\n    Image|endswith: 'a.exe'\npart:\n    {part}\ncondition: {condition}"
            ),
        )

    @pytest.mark.parametrize("contexts", [None, [_PROC]])
    @pytest.mark.parametrize("condition", ["part", "not part", "known and not part"])
    def test_names_the_rule_and_never_decides_it(
        self, tmp_path: Path, part: str, named: str, condition: str, contexts: Any
    ) -> None:
        layer = self._layer(tmp_path, part, condition)
        scan = layer.scan([{"Image": "a.exe", "User": "x", "UtcTime": "y"}], contexts=contexts)
        assert scan.hits == []
        assert scan.rule_errors == 0
        assert scan.not_evaluable == {}
        assert _reasons(scan) == [(named,)]

    def test_leaves_a_rule_the_rest_decides_as_it_is(
        self, tmp_path: Path, part: str, named: str
    ) -> None:
        hit = self._layer(tmp_path, part, "known or part").scan([{"Image": "a.exe"}])
        assert len(hit.hits) == 1
        assert hit.not_evaluated == []
        miss = self._layer(tmp_path, part, "known and part").scan([{"Image": "b.exe"}])
        assert miss.hits == []
        assert miss.not_evaluated == []

    def test_is_not_a_hit_for_one_event_either(self, tmp_path: Path, part: str, named: str) -> None:
        layer = self._layer(tmp_path, part, "not part")
        ((_r, evaluator),) = layer._evaluators
        assert evaluator.evaluate({"Image": "a.exe"}) is None


@pytest.mark.parametrize(
    ("event", "named"),
    [
        # The part cannot decide it: what is missing is the field not collected.
        ({"Image": "b.exe", "User": "x"}, False),
        # The part decides it.
        ({"Image": "a.exe", "User": "x"}, True),
        ({"Image": "a.exe", "User": "x", "CommandLine": "none"}, True),
    ],
)
def test_an_undecided_rule_is_filed_under_what_leaves_it_open(
    tmp_path: Path, event: dict[str, str], named: bool
) -> None:
    detection = (
        "seen:\n    CommandLine|contains: 'x'\nknown:\n    Image|endswith: 'a.exe'\n"
        f"part:\n    {_PLACEHOLDER}\ncondition: seen or (known and part)"
    )
    scan = _layer(tmp_path, _rule(detection)).scan([event], contexts=[_PROC])
    assert scan.hits == []
    if named:
        assert _reasons(scan) == [("a placeholder no list was given for",)]
        assert scan.not_evaluable == {}
    else:
        assert scan.not_evaluated == []
        ((_position, fields),) = scan.not_evaluable[0]
        assert fields == ("CommandLine",)


def test_a_field_not_collected_is_unknown_to_every_modifier(tmp_path: Path) -> None:
    for number, (field, value) in enumerate(
        [
            ("DestinationIp|cidr", "10.0.0.0/8"),
            ("DestinationIp|exists", "false"),
            ("Size|gt", "1"),
            ("Image|fieldref", "ParentImage"),
        ]
    ):
        directory = tmp_path / str(number)
        directory.mkdir()
        layer = _layer(
            directory, _rule(f"selection:\n    {field}: {value}\ncondition: not selection")
        )
        scan = layer.scan([{"Image": "C:\\a.exe"}], contexts=[_PROC])
        assert scan.hits == [], field
        assert list(scan.not_evaluable) == [0], field


_UNREAD = _rule("selection:\n    Image|nosuchmodifier: a\ncondition: selection", "Unread Detection")
_RETIRED = _rule("selection:\n    Image: a\ncondition: selection | count() > 5", "Retired Syntax")
_NAMES_NONE = _rule("selection:\n    Image: a\ncondition: 1 of other_*", "Names No Detection")
_CORRELATION = """\
title: Many Logons
id: 0f000000-0000-4000-8000-0000000000aa
correlation:
    type: event_count
    rules: [0f000000-0000-4000-8000-000000000001]
    group-by: [User]
    timespan: 5m
    condition: {gte: 10}
"""
_METADATA = "id: 0f000000-0000-4000-8000-0000000000bb\ndescription: a corpus's own file\n"


class TestTheAnswerNamesTheRulesLeftOut:
    @pytest.fixture()
    def corpus(self, tmp_path: Path) -> Any:
        directory = tmp_path / "sigma"
        directory.mkdir()
        good = _rule("selection:\n    Image|endswith: 'a.exe'\ncondition: selection", "Good")
        bodies = {
            "correlation.yml": good + "\n---\n" + _CORRELATION,
            "unread.yml": _UNREAD,
            "retired.yml": _RETIRED,
            "none.yml": _NAMES_NONE,
            "metadata.yml": _METADATA,
            "broken.yml": "title: [unclosed\n",
        }
        for name, body in bodies.items():
            (directory / name).write_text(body, encoding="utf-8")
        tool.reset_rule_caches()
        yield str(directory)
        tool.reset_rule_caches()

    def test_by_why_and_title(self, corpus: str) -> None:
        answer = tool.sigma_match([{"Image": "C:\\a.exe"}], ruleset=corpus)
        assert [m["title"] for m in answer["matches"]] == ["Good"]
        left = answer["not_evaluated"]
        assert "not a negative" in left["note"]
        assert left["rules"] == 4
        assert {(row["titles"][0], row["rules"]) for row in left["rows"]} == {
            ("Many Logons", 1),
            ("Unread Detection", 1),
            ("Retired Syntax", 1),
            ("Names No Detection", 1),
        }
        assert {row["why"].split(" (")[0] for row in left["rows"]} == {
            "a correlation of other rules",
            "a detection that cannot be read",
            "an error",
            "a condition that names no detection of the rule",
        }
        assert [row["file"] for row in answer["files_not_loaded"]] == ["broken.yml"]

    def test_the_pack_line_counts_them(self, corpus: str) -> None:
        report = {"behavior": {"processes": [{"pid": 4, "process_name": "a.exe"}]}}
        line = _sigma(tool.sigma_match_sandbox(report, ruleset=corpus))
        assert "4 rules not evaluated (" in line
        assert "1 for a correlation of other rules" in line

    def test_no_event_leaves_nothing_unevaluated(self, corpus: str) -> None:
        assert "not_evaluated" not in tool.sigma_match_sandbox({}, ruleset=corpus)

    def test_a_long_row_says_how_many_titles_it_leaves_out(self, tmp_path: Path) -> None:
        class Named:
            title = "T"

        left = [(Named(), ("why",))] * (tool._TITLES_NAMED + 3)
        (row,) = tool._not_evaluated(left)
        assert row["rules"] == tool._TITLES_NAMED + 3
        assert len(row["titles"]) == tool._TITLES_NAMED
        assert row["titles_left_out"] == 3
