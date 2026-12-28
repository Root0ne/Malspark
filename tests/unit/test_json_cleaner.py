"""Unit tests for JSON cleanup utilities."""

from __future__ import annotations

import json

import pytest

from malspark.utils.json_cleaner import (
    extract_json,
    json_decode_error,
    repair_json,
    safe_parse_json,
)
from tests.linear_cost import assert_scales_grown


class TestExtractJson:
    """Tests for markdown and JSON extraction."""

    def test_extracts_from_json_code_block(self):
        text = 'Some text\n```json\n{"a": 1}\n```\nMore text'
        assert extract_json(text) == '{"a": 1}'

    def test_extracts_from_plain_code_block(self):
        text = '```\n{"b": 2}\n```'
        assert extract_json(text) == '{"b": 2}'

    def test_falls_back_to_first_json_object(self):
        text = 'Here is the result: {"c": 3} and more'
        assert extract_json(text) == '{"c": 3}'

    def test_falls_back_to_first_json_array(self):
        text = "Results: [1, 2, 3] end"
        assert extract_json(text) == "[1, 2, 3]"

    def test_returns_original_when_no_json(self):
        text = "No json here"
        assert extract_json(text) == "No json here"


class TestRepairJson:
    """Tests for JSON repair heuristics."""

    def test_removes_trailing_comma_before_brace(self):
        raw = '{"a": 1,}'
        assert repair_json(raw) == '{"a": 1}'

    def test_removes_trailing_comma_before_bracket(self):
        raw = "[1, 2, 3,]"
        assert repair_json(raw) == "[1, 2, 3]"

    def test_replaces_single_quotes(self):
        raw = "{'key': 'value'}"
        assert repair_json(raw) == '{"key": "value"}'

    def test_removes_single_line_comments(self):
        raw = '{\n  "a": 1, // comment\n  "b": 2\n}'
        repaired = repair_json(raw)
        assert "//" not in repaired
        assert '"a": 1' in repaired
        assert '"b": 2' in repaired

    def test_removes_multi_line_comments(self):
        raw = '{\n  /* comment */\n  "a": 1\n}'
        repaired = repair_json(raw)
        assert "/*" not in repaired
        assert '"a": 1' in repaired

    def test_escapes_inner_double_quotes(self):
        raw = "{'say': 'hello \"world\"'}"
        repaired = repair_json(raw)
        assert '\\"world\\"' in repaired


class TestSafeParseJson:
    """Tests for the full safe_parse_json pipeline."""

    def test_parses_clean_json(self):
        result = safe_parse_json('{"key": "value", "num": 42}')
        assert result == {"key": "value", "num": 42}

    def test_parses_markdown_wrapped_json(self):
        text = '```json\n{"wrapped": true}\n```'
        result = safe_parse_json(text)
        assert result == {"wrapped": True}

    def test_repairs_trailing_commas(self):
        text = '{"items": [1, 2, 3,],}'
        result = safe_parse_json(text)
        assert result == {"items": [1, 2, 3]}

    def test_repairs_single_quotes(self):
        text = "{'status': 'ok'}"
        result = safe_parse_json(text)
        assert result == {"status": "ok"}

    def test_returns_none_for_garbage(self):
        assert safe_parse_json("not json at all") is None

    def test_returns_none_for_incomplete_json(self):
        assert safe_parse_json('{"incomplete": ') is None

    def test_parses_nested_object(self):
        text = '{\n  "data": {\n    "count": 5,\n  },\n}'
        result = safe_parse_json(text)
        assert result == {"data": {"count": 5}}

    def test_parses_array_of_objects(self):
        text = '[{"a": 1,}, {"b": 2,},]'
        result = safe_parse_json(text)
        assert result == [{"a": 1}, {"b": 2}]

    def test_handles_realistic_llm_output(self):
        text = (
            "Here is the STIX bundle:\n\n"
            "```json\n"
            '{\n  "type": "bundle",\n  "id": "bundle--1",\n  "objects": [\n'
            '    {"type": "malware", "name": "evil.exe"},\n'
            "  ],\n}"
            "\n```"
        )
        result = safe_parse_json(text)
        assert result is not None
        assert result["type"] == "bundle"
        assert len(result["objects"]) == 1


def test_the_judge_says_how_an_unread_answer_is_built_without_quoting_it() -> None:
    from malspark.agents.judge_agent import _not_json_shape

    said = _not_json_shape('The bundle follows. {"type": "bundle", "objects": [secret-value}')
    assert "first opener at 20" in said and "decoder:" in said
    assert "secret-value" not in said and "bundle follows" not in said


@pytest.mark.parametrize(
    "value",
    [
        "see http://example.test/a, then [b]",
        "a comma,] and one more,}",
        "a /* kept */ b",
        "it's 'quoted' twice",
        'an escaped \\" quote // and on',
    ],
)
def test_a_string_is_read_as_the_model_wrote_it(value: str) -> None:
    raw = f'{{"text": "{value}", "n": [1, 2]}}'
    assert safe_parse_json(raw) == json.loads(raw)
    # The same string beside a fault the repair is for keeps its characters.
    assert safe_parse_json(raw.replace("[1, 2]", "[1, 2,]")) == json.loads(raw)
    assert safe_parse_json(raw.replace("[1, 2]", "[1, /* x */ 2]")) == json.loads(raw)


def test_a_comment_marker_in_a_single_quoted_string_is_text() -> None:
    assert safe_parse_json("{'url': 'http://example.test/a', 'n': 1,}") == {
        "url": "http://example.test/a",
        "n": 1,
    }


def test_a_comma_before_a_comment_and_a_bracket_is_a_trailing_one() -> None:
    assert safe_parse_json("[1, 2, // the last\n]") == [1, 2]


@pytest.mark.parametrize("unit", ['\\"', "\\'", "/*", "'", '"', "/* ", ", ", "*", "'\\a"])
@pytest.mark.parametrize("head", ["", '"', "'", "/*"])
def test_the_repair_stays_linear(head: str, unit: str) -> None:
    assert_scales_grown(lambda n: head + unit * n, 200_000, repair_json)


def test_a_marker_in_the_prose_is_never_taken_for_a_payload_that_does_not_close() -> None:
    cut = '{"verdict": "Malware", "objects": [{"type": "note"'

    for prose in ("As [1] says: ", "See [0, 1] and {the rest}: "):
        assert extract_json(prose + cut) == cut
        assert safe_parse_json(prose + cut) is None
        said = json_decode_error(prose + cut)
        assert said is not None and said[2] == cut
        # What the answer lacks at its very end is added as it is without the prose.
        ended = prose + '{"verdict": "Malware"'
        assert safe_parse_json(ended, ended=True) == {"verdict": "Malware"}


def test_a_list_of_numbers_stands_before_an_opener_of_the_prose() -> None:
    assert safe_parse_json("Keep [0, 2] and {the rest") == [0, 2]
    assert safe_parse_json("Keep [0, 2], [see below") == [0, 2]
