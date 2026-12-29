"""Which texts of the file read like options of its own command line, and where they stand.

Read from the pack's strings answers and its function index by their declared
kinds. A usage line opens alone; without one, one function or one answer holds
two options at least. Every value is made up.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.linear_cost import assert_scales_grown

from malspark.analysis.option_texts import OptionNames, option_texts
from malspark.schemas.evidence import LedgerEntry

BASE = 0x140000000


def strings_entry(*texts: str, entry_id: str = "ev_0005", tool: str = "strings") -> LedgerEntry:
    rows = [{"offset": i, "enc": "ascii", "text": t} for i, t in enumerate(texts)]
    return LedgerEntry(
        id=entry_id, seq=5, agent="pipeline", tool=tool, structured={"strings": rows}
    )


def index_entry(
    functions: dict[int, list[str]], own: tuple[int, ...] = (), tables: Any = None
) -> LedgerEntry:
    """The pack's function index: each function's texts, sorted as the index sorts them."""
    rows = [
        {
            "function": hex(BASE + at),
            "direct": len(texts),
            "plain_strings": [
                {"text": t, "at": hex(BASE + 0x100000 + at * 64 + i)}
                for i, t in enumerate(sorted(texts))
            ],
            "text_tables": (tables or {}).get(at, []),
        }
        for at, texts in functions.items()
    ]
    data: dict[str, Any] = {"image_base": hex(BASE), "total": len(rows), "rows": rows}
    if own:
        data["own_functions"] = {hex(BASE + at): 64 for at in own}
    return LedgerEntry(
        id="ev_0024", seq=24, agent="pipeline", tool="function_index", structured=data
    )


class TestWhatCounts:
    @pytest.mark.parametrize(
        "text", ["-k", "--key", "/key", "/?", "  -k word   the word", "--key=WORD", "-o{folder}"]
    )
    def test_an_option_beside_another(self, text: str) -> None:
        found = option_texts([strings_entry(text, "--other")])
        assert found.texts == (text.strip(), "--other") and found.entries == ("ev_0005",)

    @pytest.mark.parametrize(
        "text",
        ["-inf", "-nan(ind)", "- item", "-----BEGIN", "--marker--", "/a/path", "a -k", "-1", "k"],
    )
    def test_no_option(self, text: str) -> None:
        assert option_texts([strings_entry(text, "--other")]).texts == ()

    def test_a_name_after_a_slash_counts_where_the_platform_starts_programs_so(self) -> None:
        pack = [strings_entry("/tmp", "/proc", "-a", "--b")]
        assert option_texts(pack).texts == ("/tmp", "/proc", "-a", "--b")
        assert option_texts(pack, slash=False).texts == ("-a", "--b")

    def test_one_option_alone_may_be_anything(self) -> None:
        assert not option_texts([strings_entry("/data", "text")])

    @pytest.mark.parametrize("line", ["Usage: prog [options] file", "usage of prog:", "USAGE:"])
    def test_a_usage_line_opens_alone(self, line: str) -> None:
        assert option_texts([strings_entry(f"\n{line}\n  text")]).texts == (line,)

    def test_a_text_that_only_speaks_of_usage_is_none(self) -> None:
        assert not option_texts([strings_entry("memory usage: high", "usage counter")])

    def test_each_line_of_a_help_text_is_read(self) -> None:
        found = option_texts([strings_entry("Usage: prog\n  -a  first\n  -b  second\nend")])
        assert found.texts == ("Usage: prog", "-a  first", "-b  second")

    def test_no_entry_of_another_kind_and_no_failed_one_is_read(self) -> None:
        failed = strings_entry("--one", "--two").model_copy(update={"ok": False})
        other = strings_entry("--one", "--two", tool="read_any")
        assert not option_texts([failed, other]) and not option_texts([])


class TestWhichTextNamesAnOption:
    NAMES = OptionNames(["--log", "-q", "/quiet", "/?", "place"])

    @pytest.mark.parametrize(
        ("text", "named"),
        [
            ("it takes --log=FILE, -q and /quiet.", {"log", "q", "quiet"}),
            ("(--log)", {"log"}),
            ('{"text": "usage\\n--log\\t/quiet"}', {"log", "quiet"}),
            ('{"text": "/quiet\\n/?\\r\\n"}', {"?", "quiet"}),
            ('{"path": "/quiet\\\\new"}', set()),
            ("prog /?", {"?"}),
            ("""the words "log" and 'place' and `quiet`""", {"log", "place", "quiet"}),
            ('{\\"value\\": \\"place\\"}', {"place"}),
            ("--logger --log-file x--log ---log --LOG", set()),
            ("https://quiet /quiet/x C:/quiet a/quiet \\\\/quiet /quieter /?x", set()),
            ("the log of a quiet place", set()),
            ('{"log": 1, "place" : 2}', set()),
            ("cmp al, 'q'", set()),
        ],
    )
    def test_with_its_sign_as_a_whole_token_or_quoted(self, text: str, named: set[str]) -> None:
        assert self.NAMES.named_in(text) == named

    @pytest.mark.parametrize(
        ("output", "held"),
        [
            ('{"scope": "log", "type": "quiet"}', set()),
            ('{"kinds": ["log", "quiet", "place"]}', {"place"}),
            ('{"text": "--log\\n/quiet", "kind": "place"}', {"log", "place", "quiet"}),
        ],
    )
    def test_the_quotes_of_a_structured_answer_mark_no_option(
        self, output: str, held: set[str]
    ) -> None:
        assert self.NAMES.named_in_answer(output) == held

    @pytest.mark.parametrize("piece", ["--log", "/a", "/a ", '"a', '"log" ', "-", "\\n--log ", " "])
    def test_the_cost_is_linear(self, piece: str) -> None:
        assert_scales_grown(lambda n: piece * n, 5_000, self.NAMES.named_in, most=80_000)


class TestTheIndex:
    def test_the_program_s_own_functions_come_first(self) -> None:
        index = index_entry({0x10: ["Usage: lib", "--lib"], 0x20: ["--mine", "--too"]}, own=(0x20,))
        found = option_texts([strings_entry("--file", "--wide"), index])
        assert found.texts[:2] == ("--mine", "--too")
        assert found.functions == (BASE + 0x20, BASE + 0x10)
        assert found.entries == ("ev_0024", "ev_0005")

    def test_a_runtime_s_messages_are_not_the_program_s_options(self) -> None:
        texts = {0x10: ["-byte limit", "-thread limit"], 0x20: ["hello"]}
        assert not option_texts([index_entry(texts, own=(0x20,))])
        assert option_texts([index_entry(texts)]).functions == (BASE + 0x10,)

    def test_a_table_of_texts_is_read_too(self) -> None:
        table = {"at": hex(BASE + 0x9000), "entries": 2, "texts": ["--one", "--two"]}
        found = option_texts([index_entry({0x10: []}, tables={0x10: [table]})])
        assert found.texts == ("--one", "--two")

    def test_names_a_parser_declares_are_read_beside_a_usage_line_filled_in_at_run_time(
        self,
    ) -> None:
        main = ["word", "place", "quiet", "the place to work on", "say nothing", "wait a while"]
        texts = {0x10: ["Usage of %s:"], 0x20: main, 0x30: ["one", "two words"]}
        found = option_texts([index_entry(texts, own=(0x20, 0x30))])
        assert found.declared_in == BASE + 0x20
        assert found.texts == ("place", "quiet", "word", "Usage of %s:")

        # No function is known to be the program's own, or the usage line names its options.
        assert option_texts([index_entry(texts)]).declared_in is None
        texts[0x10] = ["Usage: prog -a"]
        assert option_texts([index_entry(texts, own=(0x20, 0x30))]).declared_in is None

    def test_an_index_that_is_no_map_leaves_the_strings(self) -> None:
        gone = index_entry({}).model_copy(update={"structured": None, "truncated": True})
        assert option_texts([gone, strings_entry("--one", "--two")]).entries == ("ev_0005",)


@pytest.mark.parametrize("piece", ["-a", " ", "usage ", "a b ", "-a-", "\n-a"])
def test_the_cost_is_linear_in_the_text(piece: str) -> None:
    def build(size: int) -> list[Any]:
        text = piece * size
        return [
            index_entry({0x10: ["Usage of %s:"], 0x20: [text, "x", "y", "z"]}, own=(0x20,)),
            strings_entry(text),
        ]

    assert_scales_grown(build, 5_000, option_texts, most=80_000)
