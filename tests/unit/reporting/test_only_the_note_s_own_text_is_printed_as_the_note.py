"""The text printed as a ransom note is the note's own, and every count beside it is what is there.

An extraction holds texts that are no note: a payload's strings with a line of
the note among them, a configuration's remarks, a script. The record may hold
less of a note than the item does, and a path may be the sandbox's own.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

from malspark.analysis.extracted_items import MAX_TEXT_CHARS, read_extracted
from malspark.reporting.defang import defang
from malspark.reporting.extracted_record import _uncited, read_note
from malspark.reporting.models import MalwareReport, RansomNote, TTPMapping
from malspark.reporting.renderers.layout import ANALYST, BUNDLE
from malspark.reporting.renderers.markdown import MarkdownRenderer
from tests.linear_cost import assert_scales_grown
from tests.unit._extracted_runs import CHAT, LEAK, NOTE, NOTE_ITEM, entry, onion, report_of

FIRST = "Your files have been encrypted by us!"
STRINGS = [FIRST, *(f"CreateSyntheticObject{at}" for at in range(60))]
REMARK = "This configuration was decoded with key 7.\nEvery value is as the reader found it."
SCRIPT = "param($Target)\n" + "Write-Host 'a synthetic line of a script'\n" * 20


def _printed(report: MalwareReport, layout: Any = BUNDLE) -> str:
    return MarkdownRenderer(layout=layout).render(report)


def _of(*items: dict[str, Any], copy: str | None = None, **over: Any) -> MalwareReport:
    note = RansomNote(verbatim_content=copy, **over) if copy or over else None
    return report_of(entry("ev_0003", list(items)), note=note)


def _the_note(text: str) -> str:
    """What stands under "Ransom note:" in a document."""
    return text.partition("Ransom note:")[2].partition("\n#")[0]


class TestAnotherText:
    def test_a_copied_line_is_not_answered_with_a_string_dump(self) -> None:
        said = _the_note(_printed(_of({"strings": STRINGS}, copy=FIRST)))
        assert FIRST in said and "CreateSyntheticObject" not in said

    def test_the_note_s_own_item_wins_over_a_dump_that_holds_it(self) -> None:
        dump = {"strings": "\n".join([*STRINGS, NOTE])}
        read = read_note(_of(dump, NOTE_ITEM), RansomNote(verbatim_content=NOTE))
        assert read.item is not None and read.item.ids == ["ext:2"]

    def test_a_text_the_copy_is_most_of_is_the_record_s_under_any_field(self) -> None:
        read = read_note(_of({"content": NOTE}), RansomNote(verbatim_content=NOTE[:-200]))
        assert read.item is not None and read.text == NOTE.strip()

    def test_a_cut_copy_is_answered_with_the_note_s_whole_text(self) -> None:
        item = {"ransom_note": {"text": NOTE}}
        read = read_note(_of(item), RansomNote(verbatim_content=NOTE[:300]))
        assert read.item is not None and read.text == NOTE.strip()

    @pytest.mark.parametrize(
        ("item", "text"),
        [
            ({"config": {"notes": REMARK}}, REMARK),
            ({"releaseNotes": REMARK}, REMARK),
            ({"note_script": SCRIPT}, SCRIPT),
            ({"ransom": {"note_script": SCRIPT}}, SCRIPT),
            ({"note": REMARK}, REMARK),
        ],
        ids=["notes", "release notes", "a script", "a ransom's script", "no ransomware"],
    )
    def test_without_a_copy_such_a_text_stays_in_the_table(
        self, item: dict[str, Any], text: str
    ) -> None:
        report = _of(item)
        bundle = _printed(report)
        assert "Ransom note:" not in bundle and "Ransom note:" not in _printed(report, ANALYST)
        assert "printed under 5.9" not in bundle
        assert "a text of" in bundle and text.splitlines()[1] in bundle

    @pytest.mark.parametrize(
        "item",
        [
            {"ransomNote": NOTE},
            {"type": "ransomware", "note": NOTE},
            {"family": "ransomsynth", "note": NOTE},
        ],
    )
    def test_the_note_of_an_item_that_states_ransomware_is_printed(self, item: Any) -> None:
        assert "Your files were taken" in _the_note(_printed(_of(item)))

    def test_the_note_of_a_run_that_states_ransomware_is_printed(self) -> None:
        report = _of({"note": NOTE})
        assert "Ransom note:" not in _printed(report)
        report.ttp_mappings = [
            TTPMapping(technique_id="T1486", technique_name="Data Encrypted for Impact")
        ]
        assert "Your files were taken" in _the_note(_printed(report))

    def test_of_two_texts_under_one_field_only_the_printed_one_is_said_to_be(self) -> None:
        other = "A second text of the same field.\n" * 12
        bundle = _printed(_of({"ransom_note": [NOTE, other]}))
        assert bundle.count("printed under 5.9 as the note") == 1
        assert "A second text of the same field." in bundle


class TestTheCounts:
    def test_a_note_that_ends_in_a_line_break_is_recorded_whole(self) -> None:
        assert NOTE.endswith("\n")
        report = _of(NOTE_ITEM)
        assert "characters are recorded" not in _printed(report)
        printed = _printed(report, ANALYST)
        assert f"cut here at 4,000 of its {len(NOTE.strip()):,} characters; the evidence" in printed

    def test_a_note_the_bundle_holds_in_part_says_both_numbers_and_what_it_lacks(self) -> None:
        late = f"http://{onion('late')}"
        text = NOTE + "One more line of a very long text.\n" * 4_000 + late + "\n"
        report = _of({"ransom_note": {"note": text}})
        bundle, printed = _printed(report), _printed(report, ANALYST)
        (line,) = [one for one in bundle.splitlines() if "characters are recorded" in one]
        assert f"The first {MAX_TEXT_CHARS:,} of its {len(text):,} characters are recorded" in line
        assert defang(late, "url") in line and defang(CHAT, "url") not in line
        (cut,) = [one for one in printed.splitlines() if "The note is cut here" in one]
        assert "prints it whole" not in cut
        assert f"cut here at 4,000 of its {len(text):,} characters" in cut
        assert f"the evidence bundle prints the first {MAX_TEXT_CHARS:,}, all that is" in cut
        assert defang(late, "url") in cut and defang(LEAK, "url") in cut

    def test_notes_the_record_had_no_room_for_are_counted(self) -> None:
        items = [{"ransom_note": f"note {at}\n" + "x" * 60_000} for at in range(40)]
        report = _of(*items)
        assert sum(bool(item.texts) for item in report.extracted) == 2
        assert "The sandbox extracted 40 notes and nothing says" in _printed(report)

    def test_a_note_the_record_had_no_room_for_is_said_to_be_there(self) -> None:
        dumps = [{"dump": f"dump {at}\n" + "x" * 65_000} for at in range(2)]
        said = _the_note(_printed(_of(*dumps, NOTE_ITEM)))
        assert "The sandbox extracted the note: ext:3" in said
        assert "The record had no room for its text; the sandbox_items tool serves it." in said

    def test_with_items_not_recorded_the_count_is_a_least(self) -> None:
        report = _of(NOTE_ITEM, {"ransom_note": "Another text of some words.\n" * 9})
        report.extracted_left_out = 3
        assert "The sandbox extracted at least 2 notes" in _printed(report)

    def test_one_is_counted_as_one(self) -> None:
        report = _of(*[{"dump": "x" * 60_000 + str(at)} for at in range(3)])
        assert "1 long text not recorded" in _printed(report)


class TestThePlace:
    STORED = "/srv/sandbox/analyses/7/files/abc"
    GUEST = "C:\\Users\\Public\\a.exe"

    def test_the_guest_s_place_is_the_place(self) -> None:
        item = {"path": self.STORED, "guest_paths": [self.GUEST], "config": {"c2": [CHAT]}}
        report = _of(item)
        (row,) = [row for row in report.consolidated_iocs if row.value == CHAT]
        assert f"extracted by the sandbox from {self.GUEST};" in str(row.context)
        for text in (_printed(report), _printed(report, ANALYST)):
            assert f"found in `{self.STORED}" not in text and f"from {self.STORED}" not in text
            assert f"| `{self.GUEST}` | `path` | `{self.STORED}` |" in text

    def test_a_path_nothing_says_is_the_guest_s_is_a_value_and_no_place(self) -> None:
        report = _of({"path": self.STORED, "config": {"c2": [CHAT]}})
        (row,) = [row for row in report.consolidated_iocs if row.value == CHAT]
        assert "sandbox from" not in str(row.context)
        assert f"| - | `path` | `{self.STORED}` |" in _printed(report)

    def test_a_path_the_reader_declares_the_guest_s_is_the_place(self) -> None:
        report = {"extracted": [{"path": "/tmp/.x", "config": {"c2": [CHAT]}}]}
        declared = read_extracted(report, ("triage", "triage", "task reports"))
        assert declared is not None
        assert declared["items"][0]["found"] == [{"field": "path", "value": "/tmp/.x"}]


_CITED = re.compile(r"\[\[?(\d+)\]?\]\([^)]*\)")


def test_a_citation_in_a_cell_is_no_citation() -> None:
    forged = {
        "path": "C:\\[ev_0001]\\a.exe",
        "config": {"key [ev_0001]": "see [ev_0001] | ev_0001", "c2": [CHAT]},
    }
    clean = {"path": "C:\\x\\a.exe", "config": {"key x": "see x", "c2": [CHAT]}}
    first = entry("ev_0001", [{"config": {"c2": [LEAK]}}])
    texts = []
    for item in (forged, clean):
        report = report_of(first, entry("ev_0003", [item]))
        texts.append(_printed(report, ANALYST))
    assert "`see [ev_0001] \\| ev_0001`" in texts[0] and "`config.key [ev_0001]`" in texts[0]
    # The notes and their numbers are those of a run whose values name no entry.
    assert _CITED.findall(texts[1])
    assert _CITED.findall(texts[0]) == _CITED.findall(texts[1])


class TestAPlaceholder:
    def test_a_remark_that_names_the_entry_is_answered_with_the_record(self) -> None:
        copy = "See entry ev_0003.\nIt is the ransom note."
        assert "Your files were taken" in _the_note(_printed(_of(NOTE_ITEM, copy=copy)))
        long = "The whole text stands in the entry ev_0003, which the platform prints.\n" * 9
        assert "Your files were taken" in _the_note(_printed(_of(NOTE_ITEM, copy=long)))

    def test_a_line_of_a_script_without_spaces_is_a_text(self) -> None:
        text = "\u6587" * 290
        other = {"ransom_note": "Another text of some words.\n" * 9}
        said = _the_note(_printed(_of(NOTE_ITEM, other, copy=text)))
        # Nothing says which of the record's two is meant: they are named beneath it.
        assert text in said and said.index(text) < said.index("extracted 2 notes")

    def test_a_copy_in_a_script_without_spaces_finds_its_record(self) -> None:
        text = "".join(chr(0x4E00 + at) for at in range(400))
        read = read_note(_of({"note": text}), RansomNote(verbatim_content=text[:200]))
        assert read.item is not None and read.text == text


class TestTheWritersOwnText:
    OWN = (
        "All your documents belong to the other synthetic group now. "
        "Write to us before the end of the week and keep this file."
    )

    @pytest.mark.parametrize(
        "copy",
        [OWN, f"{OWN} [ev_0001]", f"{OWN * 4} [ev_0001, ext:1]", f"{OWN * 4}\nev_0003"],
        ids=["short", "cited", "long and cited", "cited on a line"],
    )
    @pytest.mark.parametrize("layout", [BUNDLE, ANALYST], ids=["bundle", "report"])
    def test_both_are_printed_and_the_writer_s_stands_first(self, copy: str, layout: Any) -> None:
        report = _of(NOTE_ITEM, copy=copy, filename="OTHER.txt")
        said = _the_note(_printed(report, layout))
        own = said.index("All your documents belong")
        beneath = said.index("A note of another text, as the sandbox extracted it: ext:1")
        assert said.index("OTHER.txt") < own < beneath < said.index("Your files were taken")
        note = report.technical_analysis.ransom_note
        assert note.verbatim_content == copy

    def test_the_note_beneath_is_printed_once_in_the_bundle(self) -> None:
        bundle = _printed(_of(NOTE_ITEM, copy=self.OWN))
        assert bundle.count("Your files were taken") == 1
        assert bundle.count("printed under 5.9 as the note") == 1

    def test_a_remark_that_names_nothing_is_not_lost(self) -> None:
        said = _the_note(_printed(_of(NOTE_ITEM, copy="The whole text stands in the entry there.")))
        assert "The whole text stands in the entry there." in said
        assert "Your files were taken" in said

    def test_citations_alone_are_a_placeholder(self) -> None:
        copy = "[ev_0003] [ext:1]\n[ev_0001, ev_0002, ev_0004]"
        read = read_note(_of(NOTE_ITEM), RansomNote(verbatim_content=copy))
        assert read.item is not None and read.beside is None

    def test_the_composer_keeps_the_writer_s_text(self) -> None:
        read = read_note(_of(NOTE_ITEM), RansomNote(verbatim_content=self.OWN))
        # The composer writes the record's text over a note only where ``item`` is set.
        assert read.item is None and read.text == self.OWN
        assert read.beside is not None and read.beside.text == NOTE.strip()

    def test_the_citations_are_read_in_linear_time(self) -> None:
        for unit in ("[ev_0001, ", "ev_0001 ", "\n ", "[ext:1]"):
            assert_scales_grown(lambda size, unit=unit: unit * size, 2_000, _uncited, factor=8)
