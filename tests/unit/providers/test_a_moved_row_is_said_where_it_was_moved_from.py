"""An answer about a part the platform moved rows out of says how many, and to which channel.

A signature seen only in the generated launcher's processes is moved to a
channel of its own. The signatures view, the item reader, a section read by its
name, the section index and the pack's lines of them say so, so an emptied part is never read as one
the sandbox recorded nothing in. A report nothing was moved in answers as it
always did. Every value is made up.
"""

from __future__ import annotations

from typing import Any

from malspark.analysis.sandbox_sections import section_index
from malspark.pipeline.triage_pack import (
    SERVICE_S_NAMES,
    _sandbox_sections,
    _sandbox_signatures,
)
from malspark.providers.sandbox_tools import (
    sandbox_channels,
    sandbox_items,
    sandbox_report_section,
    sandbox_signatures,
)
from malspark.schemas.sandbox_document import (
    LAUNCHER_SIGNATURES_CHANNEL,
    MOVED_KEY,
    MOVED_TO,
    moved_rows,
    sandbox_document,
)
from malspark.schemas.sandbox_report import (
    LINEAGE_KEY,
    LINEAGE_LAUNCHER,
)
from tests.unit.pipeline.test_a_launcher_run_is_read_as_the_launcher_s import (
    _attributed,
    _overview,
    _report,
)

BY = ("triage", "triage")


def _only_the_launcher_s() -> dict[str, Any]:
    """A launcher run whose one signature fired on the script host alone."""
    overview = _overview()
    del overview["signatures"][1:]
    return sandbox_document(_attributed(overview=overview))


def test_the_signatures_view_of_an_emptied_part_says_the_move() -> None:
    answer = sandbox_signatures(_only_the_launcher_s())
    assert answer["signatures"] == [] and answer["total"] == 0
    assert answer[MOVED_KEY] == {LAUNCHER_SIGNATURES_CHANNEL: 1}
    assert answer["moved_statement"] == (
        "Not counted here: 1 row the platform moved to the channel `launcher.signatures`, "
        "seen only in the processes of its own launcher."
    )


def test_a_part_that_keeps_rows_says_it_too() -> None:
    document = sandbox_document(_attributed())
    answer = sandbox_signatures(document)
    assert answer["total"] == 2 and answer[MOVED_KEY] == {LAUNCHER_SIGNATURES_CHANNEL: 1}


def test_the_section_read_by_its_name_says_it() -> None:
    document = _only_the_launcher_s()
    answer = sandbox_report_section(document, "signatures")
    assert answer["rows"] == [] and answer["total"] == 0
    assert answer[MOVED_KEY] == {LAUNCHER_SIGNATURES_CHANNEL: 1}
    assert answer["moved_statement"] == sandbox_signatures(document)["moved_statement"]
    assert MOVED_KEY not in sandbox_report_section(document, "processes")


def test_the_indicators_asked_for_by_a_moved_signature_s_name_say_it() -> None:
    document = _only_the_launcher_s()
    (moved,) = document["channels"][LAUNCHER_SIGNATURES_CHANNEL]
    answer = sandbox_signatures(document, normalised_by=BY, signature=moved["name"])
    assert answer["matched"] == 0 and answer[MOVED_KEY] == {LAUNCHER_SIGNATURES_CHANNEL: 1}
    assert answer["moved_statement"] == sandbox_signatures(document)["moved_statement"]
    # What cannot be read counts nothing, and a report nothing was moved in says nothing.
    assert set(sandbox_signatures(document, normalised_by=BY, process="x")) == {"error"}
    plain = sandbox_document(_report())
    assert MOVED_KEY not in sandbox_signatures(plain, normalised_by=BY, signature="any")


def test_the_count_is_the_channel_s_own() -> None:
    document = _only_the_launcher_s()
    channel = sandbox_channels(document, LAUNCHER_SIGNATURES_CHANNEL)
    assert channel["total"] == sum(sandbox_signatures(document)[MOVED_KEY].values())


def test_the_items_and_the_index_say_it() -> None:
    document = _only_the_launcher_s()
    items = sandbox_items(document, "signatures", normalised_by=BY)
    assert items["matched"] == 0 and items[MOVED_KEY] == {LAUNCHER_SIGNATURES_CHANNEL: 1}
    assert "launcher.signatures" in items["moved_statement"]
    row = section_index(document, BY)["sections"]["signatures"]
    assert row == {"items": 0, "prefix": "sig", MOVED_KEY: {LAUNCHER_SIGNATURES_CHANNEL: 1}}


def test_the_pack_s_lines_say_it() -> None:
    document = _only_the_launcher_s()
    words = (
        "1 more moved to the channel `launcher.signatures`, seen only in the launcher's processes"
    )
    assert _sandbox_signatures(sandbox_signatures(document)) == f"0 signatures; {words}"
    assert f"`signatures` 0, {words};" in _sandbox_sections(section_index(document, BY))


def test_every_kind_the_platform_moves_is_in_the_one_table() -> None:
    assert MOVED_TO == {"signatures": LAUNCHER_SIGNATURES_CHANNEL}
    document = {"channels": {name: [{LINEAGE_KEY: LINEAGE_LAUNCHER}] for name in MOVED_TO.values()}}
    for part, channel in MOVED_TO.items():
        assert moved_rows(document, part) == {channel: 1}
    assert moved_rows(document, "processes") == {}


def test_nothing_moved_answers_as_before() -> None:
    document = sandbox_document(_report())
    assert MOVED_KEY not in sandbox_signatures(document)
    assert "moved_statement" not in sandbox_signatures(document)
    assert MOVED_KEY not in sandbox_items(document, "signatures", normalised_by=BY)
    assert MOVED_KEY not in sandbox_report_section(document, "signatures")
    assert MOVED_KEY not in section_index(document, BY)["sections"]["signatures"]
    kept = {"signatures": [{"name": "any"}]}
    assert _sandbox_signatures(sandbox_signatures(kept)) == f"1 signatures{SERVICE_S_NAMES} (any)"


def test_rows_without_the_platform_s_mark_are_no_move() -> None:
    document = {"signatures": [], "channels": {LAUNCHER_SIGNATURES_CHANNEL: [{"name": "x"}]}}
    assert sandbox_signatures(document) == {"signatures": [], "total": 0}
