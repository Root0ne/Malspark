"""The endings recorded files carry behind a complete file name are counted, and said once.

Files renamed by one run carry an ending behind their whole name, one for all
of them or each its own. Read from the names alone: how many files carry one,
how many different ones there are and how often the most frequent occurs. The
dropped-files answer says it in one line before its rows, over the whole list
whatever page is shown, and the pack's line says it too. An ordinary file
type's extension is no appended ending. One found behind a known type is
counted behind every other type too, since no list of types is complete; one
found nowhere else is not, however like them it is written.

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
LETTERS = [f"C:\\Data\\example{n}.docx.{'abcdefghijkl'[n]}qzxwv" for n in range(12)]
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
        ("server.key.qzxw", "qzxw"),
        ("example.ini.old", "old"),
        ("example.old", ""),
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


class TestAnEndingBehindATypeNoListKnows:
    @pytest.mark.parametrize("inner", ["data", "kdbx", "wprp"])
    @pytest.mark.parametrize("known", [OWN, ONE])
    def test_it_is_counted_where_a_known_type_carries_it(
        self, inner: str, known: list[str]
    ) -> None:
        unknown = [name.replace(".docx.", f".{inner}.") for name in known]
        said = endings_of([*known, *unknown, *PLAIN])

        assert (said.files, said.carrying) == (26, 24)
        assert len(said.counts) == len(endings_of(known).counts)
        assert said.differs(unknown[0]) is (known is OWN)

    @pytest.mark.parametrize(
        "name",
        [
            # Written like the endings beside them, and names of the sample's own.
            "cache7731.data.q777zx",
            "HOW.TO.DECRYPT",
            "example.update.zqzxwv",
            "setup.log.202612",
            "Example.Service.Helper",
        ],
    )
    @pytest.mark.parametrize("known", [OWN, LETTERS, ONE])
    def test_one_found_behind_no_known_type_is_not(self, known: list[str], name: str) -> None:
        said = endings_of([*known, name])

        assert said.carrying == 12
        assert not said.differs(name) and not said.shares(name)

    @pytest.mark.parametrize(
        "name",
        [
            "Example7731.Service.Helper",
            "com.example.agent",
            "/usr/lib/libexample.so.1",
            "example.log.20261228",
            "example.tar.gz",
            "example.final.docx",
            "example.x64.exe",
            "example.data",
            "q001zx",
        ],
    )
    @pytest.mark.parametrize("known", [OWN, LETTERS, ONE])
    def test_an_ordinary_name_beside_them_is_not(self, name: str, known: list[str]) -> None:
        said = endings_of([*known, name])

        assert said.carrying == 12
        assert not said.differs(name) and not said.shares(name)

    @pytest.mark.parametrize("ending", ["lock", "key", "old", "part"])
    def test_a_type_many_files_carry_behind_a_whole_name_is_appended(self, ending: str) -> None:
        names = [f"C:\\Data\\example{n}.docx.{ending}" for n in range(40)]

        assert endings_of([*names, *PLAIN]).sentence() == (
            "40 of the 42 files listed carry an ending appended to a complete file name: one "
            f"ending (.{ending}), common to all of them"
        )
        assert endings_of(names).shares(names[0])
        assert not endings_of([*names[:1], *PLAIN]).shares(names[0])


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

        assert said.startswith(
            "12 files; all with no process read; 12 of the 12 files listed carry an ending"
        )
        assert _sandbox_dropped(self._answer(PLAIN)) == "2 files; all with no process read"


def test_many_and_long_names_are_read_in_linear_time() -> None:
    assert_scales(lambda n: [f"a{i}.docx.q{i}z" for i in range(n)], 4000, endings_of)

    def _long(size: int) -> Any:
        name = "a." * size
        return repeated(lambda: appended_ending(name), 200)

    assert_scales(_long, 100_000)
