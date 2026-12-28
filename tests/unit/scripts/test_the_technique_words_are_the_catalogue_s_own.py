"""The words vendored per technique are the ones the catalogue's own text uses for how it is done.

They are read from a technique's description and the analytics of the strategies
that detect it, and kept where few technique families write them. No word comes
from who used the technique, from another technique's sentence, from what a text
says is not meant, or from a citation or a link.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.validation import DESCRIPTION_MAX_FAMILIES, PROCEDURE_WORD_MAX_FAMILIES

_SCRIPT = (
    Path(__file__).resolve().parents[3]
    / "scripts"
    / "knowledge"
    / "prepare_attck_malware_fixtures.py"
)


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("prepare_attck_words_under_test", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


script = _load()


def _technique(tid: str, description: str = "", name: str = "", **extra: Any) -> dict[str, Any]:
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{tid}",
        "name": name or tid,
        "description": description,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        **extra,
    }


def _named(kind: str, name: str, external_id: str = "S9999", **extra: Any) -> dict[str, Any]:
    return {
        "type": kind,
        "id": f"{kind}--{name}",
        "name": name,
        "external_references": [{"source_name": "mitre-attack", "external_id": external_id}],
        **extra,
    }


def _detected_by(tid: str, *analytics: str) -> list[dict[str, Any]]:
    """A detection strategy of ``tid`` with one analytic per text."""
    refs = [f"x-mitre-analytic--{tid}-{n}" for n in range(len(analytics))]
    strategy = f"x-mitre-detection-strategy--{tid}"
    return [
        {"type": "x-mitre-detection-strategy", "id": strategy, "x_mitre_analytic_refs": refs},
        {
            "type": "relationship",
            "id": f"relationship--{tid}",
            "relationship_type": "detects",
            "source_ref": strategy,
            "target_ref": f"attack-pattern--{tid}",
        },
        *(
            {"type": "x-mitre-analytic", "id": ref, "description": text}
            for ref, text in zip(refs, analytics, strict=True)
        ),
    ]


def _rows(*objects: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    return script.technique_words(list(objects), script._build_index(list(objects)))


def _row(description: str, *others: dict[str, Any]) -> dict[str, list[str]]:
    return _rows(_technique("T9001", description), *others)["T9001"]


class TestWhatIsRead:
    def test_every_active_technique_has_a_row_and_no_other_object(self) -> None:
        rows = _rows(
            _technique("T9001", "It wipes a volume."),
            _technique("T9002"),
            _technique("T9003", "It hides a payload.", revoked=True),
            _technique("T9004", "It hides a payload.", x_mitre_deprecated=True),
            _named("tool", "Frob"),
        )

        assert set(rows) == {"T9001", "T9002"}
        assert rows["T9002"] == {"names": [], "words": []}

    def test_the_description_and_every_analytic_of_its_strategies_are_read(self) -> None:
        described = _technique("T9001", "It wipes a volume.")
        rows = _rows(
            described, *_detected_by("T9001", "A burst of unlink calls.", "Raw overwrites.")
        )

        assert {"wipes", "volume", "burst", "unlink", "raw", "overwrites"} <= set(
            rows["T9001"]["words"]
        )

    def test_the_technique_s_own_detection_field_is_read_where_a_release_fills_it(self) -> None:
        rows = _rows(_technique("T9001", "It wipes.", x_mitre_detection="Monitor for unlink."))

        assert "unlink" in rows["T9001"]["words"]

    def test_what_someone_did_with_it_is_no_text_of_the_technique(self) -> None:
        used = {
            "type": "relationship",
            "relationship_type": "uses",
            "source_ref": "malware--Zorble",
            "target_ref": "attack-pattern--T9001",
            "description": "Zorble used a frobnicator.",
        }

        assert "frobnicator" not in _row("It wipes a volume.", used)["words"]


class TestWhatIsLeftOut:
    @pytest.mark.parametrize(
        "text",
        [
            "It wipes a volume.(Citation: Quux (Plugh) 2020)",
            "It wipes a volume, see https://quux.example/plugh for more.",
            "It wipes a volume as in [Plugh Zorking](https://attack.mitre.org/techniques/T9002).",
            "It wipes a volume. [Quux](https://attack.mitre.org/groups/G9999) wrote a plugh.",
            "It wipes a volume. A plugh was dropped by Quux.",
            "It wipes a volume. A plugh was dropped by Quuxling.",
            "It wipes a volume. A plugh was dropped by zork-7. Zork-7 left a plugh.",
            "It wipes a volume as malware such as Plugh did.",
            "It wipes a volume, like known malware (Plugh, Quuxor).",
            "It wipes a volume, as seen in the Plugh/Zorkbot family of malware.",
            "It wipes a volume. In the Plugh Dam incident a zorkmid was seen.",
            "It wipes a volume. A group left a plugh in a campaign between 2011 and 2013.",
            "It wipes a volume. Documented in Plugh with a zorkmid.",
            "It wipes a volume. It is distinct from "
            "[Data Loss](https://attack.mitre.org/techniques/T9002), which has a plugh.",
            "It wipes a volume without a plugh.",
            "It wipes a volume rather than a plugh.",
        ],
        ids=[
            "citation",
            "address",
            "another technique's name",
            "a linked group",
            "a group by its name",
            "a program by its alias",
            "a name written with a capital first",
            "malware the bundle has no object for",
            "malware named in brackets",
            "malware named before the word",
            "a named incident",
            "a dated campaign",
            "where it was documented",
            "what another technique is",
            "what is denied",
            "what is not meant",
        ],
    )
    def test_no_word_of_it_is_kept(self, text: str) -> None:
        row = _row(
            text,
            _named("intrusion-set", "Quux", "G9999"),
            _named("malware", "Corge", x_mitre_aliases=["Corge", "Quuxling"]),
            _named("malware", "zork-7"),
        )

        assert {"wipes", "volume"} <= set(row["words"])
        kept = {word.lower() for word in row["words"] + row["names"]}
        assert not {w for w in kept if "quux" in w or "plugh" in w or "zork" in w}, row

    def test_a_name_that_is_an_ordinary_word_of_the_texts_leaves_the_sentence(self) -> None:
        row = _row("A page is patched. Page tables are walked.", _named("malware", "Page"))

        assert {"patched", "tables", "walked"} <= set(row["words"])

    def test_a_name_only_the_analytics_write_in_small_letters_is_left_out_alone(self) -> None:
        rows = _rows(
            _technique("T9001", "It wipes a volume."),
            *_detected_by(
                "T9001", "A `quux`, `frob zork` or `frobctl` burst; a quuxish profile.quux"
            ),
            _named("malware", "Quux"),
            _named("malware", "Frob Zork"),
        )

        assert rows["T9001"]["words"] == [
            "burst",
            "frobctl",
            "profile",
            "quux",
            "quuxish",
            "volume",
            "wipes",
        ]

    def test_a_year_that_dates_no_incident_leaves_the_sentence(self) -> None:
        linked = "[Plugh](https://attack.mitre.org/techniques/T9002)"
        row = _row(f"On Windows Server 2008 and later, {linked} walks the registry.")

        assert "walks" in row["words"]

    def test_the_word_a_link_to_another_page_shows_is_the_text_s_own(self) -> None:
        assert "volume" in _row("It wipes a [volume](https://docs.example/volume).")["words"]


class TestTheNames:
    def test_an_identifier_a_program_and_a_command_line_are_names(self) -> None:
        row = _row(
            "It calls <code>FrobVolume</code>, runs frobctl.exe, <code>zapctl erase --all</code> "
            "and vssadmin."
        )

        assert row["names"] == ["frobctl", "FrobVolume", "vssadmin", "zapctl erase"]

    def test_a_program_the_text_links_is_a_name(self) -> None:
        text = "It runs [Frobctl](https://attack.mitre.org/software/S9999) on a volume."

        assert _row(text, _named("tool", "Frobctl"))["names"] == ["Frobctl"]

    def test_a_program_and_its_switch_are_a_command_line_outside_code_too(self) -> None:
        assert "schtasks create" in _row("It runs schtasks.exe /create once.")["names"]
        assert "schtasks once" not in _row("It runs schtasks.exe once.")["names"]

    def test_a_first_word_of_code_many_families_write_leads_no_command_line(self) -> None:
        shared = [
            _technique(f"T91{n:02d}", "A sample is seen.") for n in range(DESCRIPTION_MAX_FAMILIES)
        ]

        assert _row("It writes <code>sample erase</code>.")["names"] == ["sample erase"]
        assert _row("It writes <code>sample erase</code>.", *shared)["names"] == []


class TestTheTwoCuts:
    def _with(self, count: int, text: str) -> dict[str, dict[str, list[str]]]:
        return _rows(*(_technique(f"T92{n:02d}", text) for n in range(count)))

    def test_a_content_word_of_more_families_than_its_cut_is_left_out(self) -> None:
        few = self._with(DESCRIPTION_MAX_FAMILIES, "It frobnicates.")
        many = self._with(DESCRIPTION_MAX_FAMILIES + 1, "It frobnicates.")

        assert all(row["words"] == ["frobnicates"] for row in few.values())
        assert not any(row["words"] for row in many.values())

    def test_a_name_of_more_families_than_its_cut_is_left_out_wherever_it_stands(self) -> None:
        few = self._with(PROCEDURE_WORD_MAX_FAMILIES, "It calls FrobVolume.")
        many = self._with(PROCEDURE_WORD_MAX_FAMILIES + 1, "It calls FrobVolume.")

        assert all(row["names"] == ["FrobVolume"] for row in few.values())
        assert not any(row["names"] for row in many.values())

    def test_a_parent_and_its_sub_techniques_are_one_family(self) -> None:
        rows = _rows(
            *(
                _technique(f"T9001.{n:03d}", "It frobnicates.")
                for n in range(DESCRIPTION_MAX_FAMILIES + 3)
            )
        )

        assert all(row["words"] == ["frobnicates"] for row in rows.values())

    def test_a_word_is_kept_in_the_shortest_form_the_text_writes(self) -> None:
        assert _row("Encoded, encoding, encodes and an encode.")["words"] == ["encode"]


class TestTheShortForm:
    def test_the_short_form_of_the_technique_s_own_name_is_kept(self) -> None:
        text = "It abuses Frob Volume Interfaces (FVI) and the Zap Log Queue (ZLQ)."
        rows = _rows(_technique("T9001", text, name="Frob Volume Interface"))

        assert rows["T9001"]["short"] == ["FVI"]

    def test_every_content_word_of_the_text_is_kept_beside_it(self) -> None:
        text = "It abuses a Frob Volume Interface (FVI). FVI queries walk."
        shared = [_technique(f"T91{n:02d}", "It queries.") for n in range(9)]
        row = _rows(_technique("T9001", text, name="Frob Volume Interface"), *shared)["T9001"]

        assert "queries" not in row["words"]
        assert row["beside"] == ["abuses", "frob", "interface", "queries", "volume", "walk"]

    def test_a_technique_whose_text_gives_none_has_no_such_field(self) -> None:
        rows = _rows(_technique("T9001", "A Zap Log Queue (ZLQ).", name="Frob Volume Interface"))

        assert not {"short", "beside"} & set(rows["T9001"])


class TestTheFile:
    def _prepared(self, tmp_path: Path, **over: Any) -> Path:
        bundles = {
            domain: {
                "objects": [
                    {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "7.1"},
                    _technique(tid, "It frobnicates a volume."),
                ]
            }
            for domain, tid in (("enterprise", "T9001"), ("mobile", "T9401"), ("ics", "T9801"))
        }
        script.prepare(
            **{
                "valid_ids_out": tmp_path / "valid.json",
                "retired_out": tmp_path / "retired.json",
                "techniques_out": tmp_path / "table.json",
                "labeled_out": None,
                "cache_dir": None,
                "fetcher": lambda url, cache_dir, domain="enterprise": bundles[domain],
                **over,
            }
        )
        return tmp_path / script.WORDS_FILE_NAME

    def test_it_is_written_beside_the_table_for_the_same_techniques_and_release(
        self, tmp_path: Path
    ) -> None:
        words = json.loads(self._prepared(tmp_path).read_text(encoding="utf-8"))
        table = json.loads((tmp_path / "table.json").read_text(encoding="utf-8"))

        assert words["_meta"]["attck_version"] == table["_meta"]["attck_version"] == "7.1"
        assert "THIRD-PARTY-NOTICES.md" in words["_meta"]["about"]
        rows = {tid: row for tid, row in words.items() if tid != "_meta"}
        assert set(rows) == {tid for tid in table if not tid.startswith("_")}
        assert all(row["words"] == ["frobnicates", "volume"] for row in rows.values())

    def test_the_same_bundles_write_the_same_bytes(self, tmp_path: Path) -> None:
        written = self._prepared(tmp_path)
        first = written.read_bytes()

        assert self._prepared(tmp_path).read_bytes() == first

    def test_it_goes_where_it_is_asked_to(self, tmp_path: Path) -> None:
        beside = self._prepared(tmp_path, words_out=tmp_path / "elsewhere.json")

        assert (tmp_path / "elsewhere.json").exists() and not beside.exists()

    def test_without_the_table_no_words_are_written(self, tmp_path: Path) -> None:
        assert not self._prepared(tmp_path, techniques_out=None).exists()
