r"""An answer whose JSON has one reading is read; one that has two is asked about.

A model writes prose into JSON strings and leaves some of its characters
unescaped: a line break between two paragraphs, the quotes around a product's
name, the backslash of a path. JSON takes none of them, although most can be
read in one way only. Each is taken as the character the writer wrote, and
only where nothing else fits: a quote that could end its string, a key or the
item before it, quotes that do not pair up around a word, a single backslash
beside escapes that may be a path's other backslashes, and an escape that may
itself be a path's are never decided here. Whatever an answer leaves
unescaped, it is read as its writer meant it or not at all.
"""

from __future__ import annotations

import json
import logging
import random
from typing import Any

import pytest

from malspark.utils.json_cleaner import extract_json, json_decode_error, safe_parse_json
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
        text = '{"a": "One\ntwo.\\n\\nThree:\\n- four\\r\\n\\t(5)"}'

        assert safe_parse_json(text) == {"a": "One\ntwo.\n\nThree:\n- four\r\n\t(5)"}

    def test_prose_after_the_answer_does_not_matter(self) -> None:
        text = 'Here it is:\n{"text": "one\ntwo"}\nThat is "all" of it [1].'

        assert safe_parse_json(text) == {"text": "one\ntwo"}

    @pytest.mark.parametrize(
        "text",
        [
            # The end was a bracket in the text, and a field would be lost.
            '{"n": 1, "body": "{guid}\n"}\nkey="v"", "m": "x"}',
            '["one\ntwo"]\n, "three"]',
            '{"n": 1, "body": "{guid}\n"}\nkey="v", "m": "x',
            # Two documents, or a field left outside.
            '{"a": "one\ntwo"}\n{"b": 2}',
            '{"a": "one\ntwo"}\n"b": 1',
            '["one\ntwo"]\n, 3',
        ],
    )
    def test_more_json_after_the_answer_is_asked_about(self, text: str) -> None:
        assert safe_parse_json(text) is None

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
            'the list ["one", "two"] in the text',
            'the "first"\nand the "second" line',
            'a wide string L"Example" and a flag --name="Example"',
            'the calls "CreateFile"() and ("ReadFile")',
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

    @pytest.mark.parametrize(
        "text",
        [
            # The comma between two of them is missing.
            '{"refs": ["ev_0001" "ev_0002"], "n": 1}',
            '{"refs": ["ev_0001""ev_0002"], "n": 1}',
            '[\n "one"\n "two",\n "three"\n]',
            '{"a": "one" "two", "b": 1}',
            '{"a": "one"b: "two"}',
            # They are joined as in a programming language.
            '{"a": "one" + "two", "b": 1}',
            '{"a": "one"+" two", "b": 1}',
            '{"a": "one"." two", "b": 1}',
            # A list without its brackets.
            '{"refs": "ev_0001", "ev_0002", "n": 1}',
            # The next key stands in no quotes, or in single ones.
            '{"a": "one", b: "two"}',
            '{"a": "one ", b: "two"}',
            """{"a": "one", 'b': "two\nthree"}""",
            # A comment stands between them.
            '["one", // first\n "two\nthree"]',
            '["one"// first\n, "two\nthree"]',
            '["one"/* first */, "two\nthree"]',
            # Three quotes around one, or two.
            '{"a": """one""", "b": 1}',
            '{"a": "one"", "b": 1}',
            # A quoted separator, which is what stands between two strings.
            '{"a": "split by "," and by "; ", then", "b": 1}',
        ],
    )
    def test_two_strings_are_never_read_as_one(self, text: str) -> None:
        assert safe_parse_json(text) is None

    @pytest.mark.parametrize("folder", ["D:", r"D:\data", r"D:\\data"])
    def test_an_escaped_one_that_may_be_a_path_s_end_is_asked_about(self, folder: str) -> None:
        assert safe_parse_json(rf'{{"a": "the folder "{folder}\" on it"}}') is None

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

    @pytest.mark.parametrize(
        "text",
        [
            r"""{"a": "it\'s a path"}""",
            r"""{"a": "[file:name = \'x.exe\']"}""",
            r'{"a": "run \`x\`"}',
            '{"a": "one \\\ntwo"}',
        ],
    )
    def test_another_language_s_escape_is_asked_about(self, text: str) -> None:
        assert safe_parse_json(text) is None
        assert json_decode_error(text) is not None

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


class TestAnEscapeBesideAnotherFault:
    @pytest.mark.parametrize(
        "held",
        [
            r"C:\temp",
            r"C:\new\run",
            r"D:\bin",
            r"C:\ubeef",
            r"%TEMP%\Name\nt",
            r"..\tools",
            r".\run",
            r"\temp\x",
            r"system32\ntdll.dll",
            r"CORP\nAdmin",
            r"\\server\new",
            r"\\server",
            r"a line\rand another",
        ],
    )
    def test_one_that_may_be_a_path_s_is_asked_about(self, held: str) -> None:
        for text in (
            f'{{"a": "the "loader" in {held}", "b": 1}}',
            f'{{"a": "first\nthen {held}"}}',
            f'{{"a": "the "loader"", "b": "{held}"}}',
        ):
            assert safe_parse_json(text) is None, text
            assert json_decode_error(text) is not None

    @pytest.mark.parametrize(
        "text",
        [
            # What stands in the bare quotes is written as it is, escapes too.
            r'{"a": "it sends "GET %s HTTP/1.1\r\nHost: %s" to it"}',
            r'{"a": "the format "%s\t%d" is used"}',
            r'{"a": "it prints "%s.\n" and ends"}',
            r'{"a": "the name holds "\u202e" before its end"}',
            r'{"a": "it sends \"GET %s\r\nHost: %s" to it"}',
            # A tab that parts nothing.
            r'{"a": "the "loader" in <dir>\t1.exe"}',
        ],
    )
    def test_one_in_a_text_left_as_it_is_is_asked_about(self, text: str) -> None:
        assert safe_parse_json(text) is None
        assert json_decode_error(text) is not None

    @pytest.mark.parametrize(
        ("held", "said"),
        [
            (r"The first.\n\nThe second", "The first.\n\nThe second"),
            (r"Two columns: \t%d and\n\t(5)", "Two columns: \t%d and\n\t(5)"),
            (r"The rows:\n- one,\n- two", "The rows:\n- one,\n- two"),
            (r"The steps.\n1. Open\n\n**Then**", "The steps.\n1. Open\n\n**Then**"),
            (r"It ends [ev_0001].\r\nThe next", "It ends [ev_0001].\r\nThe next"),
            (r"C:\\temp\\new", r"C:\temp\new"),
            (r"a caf\u00e9 \/ bar", "a caf\u00e9 / bar"),
        ],
    )
    def test_one_that_can_be_nothing_else_is_what_json_says(self, held: str, said: str) -> None:
        assert safe_parse_json(f'{{"a": "the "loader". {held}"}}') == {"a": f'the "loader". {said}'}
        assert safe_parse_json(f'{{"a": "one\ntwo. {held}"}}') == {"a": f"one\ntwo. {said}"}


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
    @pytest.mark.parametrize(
        ("text", "value"),
        [
            ('{"a": {"b": "c"}, "d": []', {"a": {"b": "c"}, "d": []}),
            ('{"a": {"b": "c"}, "d": "e"\n', {"a": {"b": "c"}, "d": "e"}),
            ('{"a": {"b": "c\nd"}', {"a": {"b": "c\nd"}}),
            ('```json\n{"a": {"b": "c"}\n```\n', {"a": {"b": "c"}}),
            # Nothing else is wrong with it: its escapes are what JSON says.
            (r'{"a": {"b": "one\ntwo"}', {"a": {"b": "one\ntwo"}}),
        ],
    )
    def test_the_one_brace_missing_at_its_end_is_added(self, text: str, value: Any) -> None:
        assert safe_parse_json(text) is None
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
            # More than the last brace is missing.
            '{"a": {"b": "c"',
            '{"rows": [{"a": "b"}',
            '[{"a": "b"}',
            # The end may be the text's own.
            '{"a": "the "b"',
        ],
    )
    def test_one_that_stops_in_the_middle_is_not(self, text: str) -> None:
        assert safe_parse_json(text, ended=True) is None


class TestATextThatIsToBeTheJsonAlone:
    @pytest.mark.parametrize(
        "text", ['{"a": 1}', ' \n{"a": 1,}\n', '{"a": "one\ntwo"}\n', '{"a": "x "y" z"}']
    )
    def test_it_is_read_as_any_other(self, text: str) -> None:
        assert safe_parse_json(text) is not None
        assert safe_parse_json(text, alone=True) == safe_parse_json(text)

    @pytest.mark.parametrize(
        "text",
        [
            '{"a": 1}\n{"a": 2}',
            '{"a": "one\ntwo"}\nThat is all.',
            'Here: {"a": 1}',
            'Here: {"a": "one\ntwo"}',
            '{"a": "x "}" y"}',
        ],
    )
    def test_anything_beside_it_leaves_it_unread(self, text: str) -> None:
        assert safe_parse_json(text) is not None
        assert safe_parse_json(text, alone=True) is None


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


def test_a_number_of_too_many_digits_is_no_crash() -> None:
    text = '{"a": ' + "9" * 5_000 + "}"

    assert safe_parse_json(text) is None
    assert safe_parse_json(text.replace("}", ', "b": "x\ny"}')) is None
    assert json_decode_error(text) is None


# What the strings of a report hold.
_SAID = (
    ['the "loader"', '"Example Tool"', 'L"Example"', "it stops", "[ev_0001]", ", then", ".", ":"]
    + ["\n", "\n\n", "\n- ", "\t", " ", "5", "}", "{guid}", "(row 3)", "it's", "The next"]
    + [r"C:\Windows\System32", r"C:\temp\new.exe", r"%TEMP%\run.bat", r"..\bin", r"HKLM\nt"]
    + [r"\\server\share", r"%s\%s"]
)


def _left_unescaped(written: str, chance: random.Random) -> str:
    """``written`` with some of its escapes taken back to the character they stand for."""
    out, at = [], 0
    left = {'"': '"', "n": "\n", "t": "\t", "\\": "\\"}
    while at < len(written):
        pair = written[at : at + 2]
        if pair[0] == "\\" and chance.random() < 0.5:
            out.append(left[pair[1]])
            at += 2
        else:
            size = 2 if pair[0] == "\\" else 1
            out.append(written[at : at + size])
            at += size
    return "".join(out)


def _is_json(text: str) -> bool:
    try:
        json.loads(extract_json(text))
    except json.JSONDecodeError:
        return False
    return True


def test_an_answer_is_read_as_its_writer_meant_it_or_not_at_all() -> None:
    chance = random.Random(1226)
    read = 0
    for _ in range(6_000):

        def said() -> str:
            return " ".join(chance.choice(_SAID) for _ in range(chance.randint(1, 5)))

        meant = {"title": said(), "refs": [said(), "ev_0002"], "rows": [{"body": said()}], "n": 1}
        text = _left_unescaped(json.dumps(meant, indent=chance.choice([None, 1])), chance)
        if _is_json(text):
            continue  # whatever it says now
        found = safe_parse_json(text)
        assert found is None or found == meant, text
        read += found is not None
    assert read > 100


@pytest.mark.parametrize(
    ("head", "unit"),
    [
        ('{"a": "', '"'),
        ('{"a": "', '"x" '),
        ('{"a": "', "\\n\\t"),
        ('{"a": "', "\n.\\n"),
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
