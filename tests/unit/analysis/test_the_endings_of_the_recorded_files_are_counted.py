"""The endings recorded files carry behind a complete file name are counted, and said once.

Files renamed by one run carry an ending behind their whole name, one for all
of them or each its own. Read from the names alone: how many files carry one,
how many different ones there are and how often the most frequent occurs. The
dropped-files answer says it in one line before its rows, over the whole list
whatever page is shown, and the pack's line says it too. An ordinary file
type's extension is no appended ending.

Every value is synthetic.
"""

from __future__ import annotations

from typing import Any

import pytest
from tests.linear_cost import assert_scales, repeated

from malspark.analysis.appended_endings import (
    APPENDED_ENDINGS_KEY,
    appended_ending,
    endings_of,
)
from malspark.pipeline.triage_pack import _sandbox_dropped
from malspark.providers.sandbox_tools import sandbox_dropped_files

OWN = [f"C:\\Data\\example{n}.docx.q{n:03d}zx" for n in range(12)]
ONE = [f"C:\\Data\\example{n}.docx.qzxwvu" for n in range(12)]
PLAIN = ["C:\\Data\\readme.txt", "C:\\Data\\setup.exe"]


@pytest.mark.parametrize(
    ("name", "ending"),
    [
        ("C:\\Data\\report.docx.QzXw", "qzxw"),
        ("/srv/data/report.docx.qzxw", "qzxw"),
        ("picture.svg.0123456789abcdef", "0123456789abcdef"),
        ("report.docx", ""),
        ("setup.exe.log", ""),
        ("archive.tar.gz", ""),
        ("library-1.2.qzxw", ""),
        (".hidden.qzxw", ""),
        ("report.docx.", ""),
        ("/usr/lib/libexample.so.1", ""),
        ("access.log.12", ""),
        ("Example.Service.Helper", ""),
        ("com.example.agent.plist", ""),
        ("example.timer.service", ""),
        ("report.final.docx", ""),
        ("setup.x64.exe", ""),
        ("", ""),
    ],
)
def test_an_ending_stands_behind_a_name_with_an_extension_of_its_own(
    name: str, ending: str
) -> None:
    assert appended_ending(name) == ending


class TestWhatIsSaid:
    def test_many_different_endings_say_none_is_common(self) -> None:
        assert endings_of([*OWN, *PLAIN]).sentence() == (
            "12 of the 14 files listed carry an ending appended to a complete file name: 12 "
            "different endings, the most frequent on one file, so no one ending is common to the "
            "files"
        )

    def test_one_ending_is_said_to_be_common_to_all(self) -> None:
        assert endings_of([*ONE, *PLAIN]).sentence() == (
            "12 of the 14 files listed carry an ending appended to a complete file name: one "
            "ending (.qzxwvu), common to all of them"
        )

    def test_a_dominant_ending_is_not_called_uncommon(self) -> None:
        said = endings_of([*ONE, OWN[0]])
        assert said.sentence().endswith("2 different endings, the most frequent on 12 files")
        assert not said.differs(ONE[0]) and not said.differs(OWN[0])
        assert said.shares(ONE[0]) and not said.shares(OWN[0])

    @pytest.mark.parametrize("names", [[], PLAIN, OWN[:9], ONE[:9]])
    def test_a_few_carriers_say_nothing(self, names: list[str]) -> None:
        assert endings_of(names).sentence() == ""

    def test_an_ending_of_other_characters_is_counted_and_not_named(self) -> None:
        said = endings_of([f"a{n}.docx.x`y" for n in range(10)]).sentence()
        assert "`" not in said and said.endswith("one ending, common to all of them")


class TestTheDroppedFilesAnswer:
    def _answer(self, paths: list[str], **page: Any) -> dict[str, Any]:
        rows = [{"name": path.rsplit("\\", 1)[-1], "filepath": path} for path in paths]
        return sandbox_dropped_files({"dropped": rows}, **page)

    def test_the_line_stands_before_the_rows_and_counts_the_whole_list(self) -> None:
        answer = self._answer([*OWN, *PLAIN], limit=1)

        assert list(answer)[:2] == [APPENDED_ENDINGS_KEY, "dropped"]
        assert len(answer["dropped"]) == 1
        assert answer[APPENDED_ENDINGS_KEY] == endings_of([*OWN, *PLAIN]).sentence()

    def test_a_list_without_such_files_answers_as_before(self) -> None:
        assert APPENDED_ENDINGS_KEY not in self._answer(PLAIN)

    def test_the_pack_s_line_says_it_after_the_count(self) -> None:
        said = _sandbox_dropped(self._answer(ONE))

        assert said.startswith("12 files; 12 of the 12 files listed carry an ending")
        assert _sandbox_dropped(self._answer(PLAIN)) == "2 files"


def test_many_and_long_names_are_read_in_linear_time() -> None:
    assert_scales(lambda n: [f"a{i}.docx.q{i}z" for i in range(n)], 4000, endings_of)

    def _long(size: int) -> Any:
        name = "a." * size
        return repeated(lambda: appended_ending(name), 200)

    assert_scales(_long, 100_000)
