r"""An answer whose JSON has one reading is read; one that has two is asked about.

A model writes prose into JSON strings and leaves some of its characters
unescaped: a line break between two paragraphs, the quotes around a product's
name, the backslash of a path. JSON takes none of them, although most can be
read in one way only. Each is taken as the character the writer wrote, and
only where nothing else fits: a quote that could end its string, a key or the
item before it, quotes that do not pair up, and a single backslash beside
escapes that may be a path's other backslashes are never decided here.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from malspark.utils.json_cleaner import json_decode_error, safe_parse_json
from tests.linear_cost import assert_scales_grown


class TestAControlCharacterInAString:
    @pytest.mark.parametrize("held", ["\n", "\r\n", "\t", "\n\n  ", "\x0b", "\x00"])
    def test_it_is_the_character_the_writer_wrote(self, held: str) -> None:
        said = f"first{held}second"

        assert safe_parse_json(f'{{"text": "{said}", "refs": ["a", "b"]}}') == {
            "text": said,
            "refs": ["a", "b"],
        }

    def test_an_escaped_one_beside_it_keeps_its_meaning(self) -> None:
        assert safe_parse_json('{"a": "one\ntwo\\nthree\\tfour"}') == {"a": "one\ntwo\nthree\tfour"}

    def test_prose_after_the_answer_does_not_matter(self) -> None:
        text = 'Here it is:\n{"text": "one\ntwo"}\nThat is "all" of it [1].'

        assert safe_parse_json(text) == {"text": "one\ntwo"}

    def test_a_string_left_open_at_a_line_s_end_is_not_read(self) -> None:
        assert safe_parse_json('{"a": "one,\n "b": "two"}') is None
        assert safe_parse_json('{"a": "one\n}') is None
        assert safe_parse_json('["one,\n "two", "three"]') is None


class TestAQuoteInAString:
    @pytest.mark.parametrize(
        "said",
        [
            'a file named "Example Tool", version 2',
            '"Example Tool" is its name',
            'its name is "Example Tool"',
            'the menu entry "Open", then "Close", then nothing',
            'fields split by "," and by "; "',
            'the list ["one", "two"] in the text',
            'the "first"\nand the "second" line',
        ],
    )
    def test_a_pair_of_them_is_text(self, said: str) -> None:
        for text in (
            f'{{"body": "{said}", "refs": ["a"]}}',
            f'{{"refs": ["a"], "body": "{said}"}}',
            f'{{"refs":["a"],"body":"{said}"}}',
            f'{{"rows": [{{"body": "{said}"}}, {{"body": "x"}}]}}',
        ):
            read = safe_parse_json(text)
            assert read is not None, text
            assert said in json.dumps(read, ensure_ascii=False).replace('\\"', '"').replace(
                "\\n", "\n"
            )

    def test_the_value_is_the_text_as_written(self) -> None:
        text = '{"body": "it names "Example Tool", then stops", "refs": ["a", "b"]}'

        assert safe_parse_json(text) == {
            "body": 'it names "Example Tool", then stops',
            "refs": ["a", "b"],
        }

    def test_an_item_of_a_list_is_read_the_same_way(self) -> None:
        text = '["the "first" item", "the second", "a "third" one"]'

        assert safe_parse_json(text) == ['the "first" item', "the second", 'a "third" one']

    def test_one_escaped_and_one_left_bare_pair_up(self) -> None:
        text = r'{"body": "the key L\"SOFTWARE\\Example\\0" with access 0x20019"}'

        assert safe_parse_json(text) == {
            "body": r'the key L"SOFTWARE\Example\0" with access 0x20019'
        }

    def test_a_comma_left_before_a_bracket_is_still_the_repair_s(self) -> None:
        text = '{"body": "the "first" one", "refs": ["a", "b",],}'

        assert safe_parse_json(text) == {"body": 'the "first" one', "refs": ["a", "b"]}

    @pytest.mark.parametrize(
        "text",
        [
            # A quote with no partner: which of the two is text is not said.
            '{"a": "the "first one", "b": 1}',
            '{"a": "a 5" disk", "b": 1}',
            '{"a": "he wrote "", "b": 1}',
            # The end of a string is missing, and the next key stands in the text.
            '{"a": "one, "b": "two", "c": "three"}',
            '{"a": "one, "b": 1}',
            '{"a":"one,"b":"two,"c":"three"}',
            '{"a": "one "b": "two", "c": 3}',
            # The same in a list.
            '["one, "two", "three"]',
            '["one,"two,"three"]',
            # A piece of JSON in the text.
            '{"a": "the row {"key": "value", "other": "x"} in the file", "b": 1}',
            '{"a": "the row {"key": 1} in the file", "b": 1}',
            '{"a": "one\ntwo, the marker "}" in the file", "b": 1}',
            # A key is never mended.
            '{"a "b" c": 1, "d": "x "y" z"}',
        ],
    )
    def test_one_that_may_be_something_else_is_asked_about(self, text: str) -> None:
        assert safe_parse_json(text) is None
        assert json_decode_error(text) is not None

    def test_text_after_the_answer_that_could_go_on_with_it_is_asked_about(self) -> None:
        assert safe_parse_json('{"a": "x "y" z"} and "b": 1}') is None
        assert safe_parse_json('{"a": "x "y" z"}\nThat is all.\n') == {"a": 'x "y" z'}


class TestABackslashInAString:
    @pytest.mark.parametrize(
        "held",
        [
            r"C:\Windows\System32\drivers",
            r"init -z=%s\%s",
            r"C:\users\Public",
            r"\d+\.\w+",
        ],
    )
    def test_one_that_begins_no_escape_is_a_backslash(self, held: str) -> None:
        assert safe_parse_json(f'{{"value": "{held}", "n": 1}}') == {"value": held, "n": 1}

    def test_escaped_quotes_beside_it_are_quotes(self) -> None:
        assert safe_parse_json(r'{"value": "init -z=\"%s\%s\""}') == {"value": r'init -z="%s\%s"'}

    @pytest.mark.parametrize(
        "text",
        [
            # The other backslashes may be a path's as well: a tab, a line
            # break, one backslash of the two a share's name begins with.
            r'{"a": "C:\Windows\temp"}',
            r'{"a": "C:\Program Files\nginx"}',
            r'{"a": "\\server\share"}',
            r'{"a": "C:\data\ubeef"}',
            r'{"a": "^https?:\/\/[\w.]+"}',
            r'{"a": "C:\Windows", "b": "C:\temp"}',
            # The end of a path, or an escaped quote.
            r'{"a": "C:\Windows\", "b": 1}',
            r'{"a": "C:\Windows\"}',
        ],
    )
    def test_one_beside_other_escapes_is_asked_about(self, text: str) -> None:
        assert safe_parse_json(text) is None
        assert json_decode_error(text) is not None


class TestAnAnswerThatIsJsonKeepsEveryCharacter:
    @pytest.mark.parametrize(
        "value",
        [
            {"a": 'said "x", "b": 1', "c": ["d", 'e "f"']},
            {"a": "C:\\temp\\new", "b": "line\nline"},
            [{"a": "}"}, {"b": '"]'}],
        ],
    )
    def test_it_is_read_as_json(self, value: Any) -> None:
        assert safe_parse_json(json.dumps(value)) == value
        assert safe_parse_json(f"```json\n{json.dumps(value, indent=2)}\n```") == value


class TestAnAnswerItsWriterEnded:
    def test_what_is_left_open_at_its_very_end_is_closed(self) -> None:
        for text, value in (
            ('{"a": {"b": "c"}, "d": []', {"a": {"b": "c"}, "d": []}),
            ('{"a": {"b": "c"', {"a": {"b": "c"}}),
            ('{"rows": [{"a": "b"}', {"rows": [{"a": "b"}]}),
            ('```json\n{"a": {"b": "c"}\n```\n', {"a": {"b": "c"}}),
        ):
            assert safe_parse_json(text) is None, text
            assert safe_parse_json(text, ended=True) == value

    @pytest.mark.parametrize(
        "text",
        [
            '{"a": "b", ',
            '{"a": "b", "c"',
            '{"a": "b", "c": ',
            '{"a": "b", "c": 1',
            '{"a": "b", "c": [',
            '{"a": "b", "c": "d',
            '{"a": ["b"}',
        ],
    )
    def test_one_that_stops_in_the_middle_is_not(self, text: str) -> None:
        assert safe_parse_json(text, ended=True) is None


class TestWhatIsSaid:
    def test_the_complaint_is_about_what_could_not_be_read(self) -> None:
        text = '{"a": "one\ntwo", "b": "the "first one", "c": 1}'
        found = json_decode_error(text)

        assert found is not None
        complaint, position, document = found
        assert complaint == "Expecting ',' delimiter"
        assert document[position:].startswith('first one"')

    def test_a_mended_reading_is_said_in_the_log_without_its_text(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.INFO, logger="malspark.utils.json_cleaner"):
            safe_parse_json('{"a": "one\ntwo "private" words"}')

        (record,) = caplog.records
        said = record.getMessage()
        assert "1 control character" in said and "2 quotes" in said
        assert "private" not in said

    def test_json_read_as_it_is_says_nothing(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.INFO, logger="malspark.utils.json_cleaner"):
            safe_parse_json('{"a": "b",}')

        assert not caplog.records


@pytest.mark.parametrize(
    ("head", "unit"),
    [
        ('{"a": "', '"'),
        ('{"a": "', '", "'),
        ('{"a": "', '",\n"a'),
        ('{"a": "', '"\\"'),
        ('{"a": "', "\\x"),
        ('["', "\n"),
        ('["', '", "'),
        ('["', '" '),
        ('{"a": ["x "', '["'),
    ],
)
def test_the_reading_stays_linear(head: str, unit: str) -> None:
    assert_scales_grown(lambda n: head + unit * n, 20_000, safe_parse_json)
