"""A program a server opened for a job is the job's to close, whatever followed the open.

The server holds the program from its open's answer on. A select or an
analysis that is refused, that raises, or that a cancel ends leaves it open
there, so the job's teardown is told its name as soon as the open is answered.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from malspark.core.config import SampleOpenConfig
from malspark.providers.sample_open import SampleNotes, SampleOpener, close_job_programs

SERVER = "invented"
PATH = "/samples/a.bin"
SPEC = SampleOpenConfig(
    open_tool="open_thing",
    path_argument="where",
    name_field="handle",
    select_tool="pick",
    select_argument="handle",
    analyse_tool="study",
    analyse_argument="handle",
    close_tool="shut",
    close_argument="handle",
)


def _answers(failing: str, how: str) -> Any:
    def call(tool: str, _arguments: dict[str, Any]) -> str:
        if tool == failing:
            if how == "raises":
                raise RuntimeError("the connection went")
            if how == "cancelled":
                raise asyncio.CancelledError
            return json.dumps({"error": "refused"})
        return json.dumps({"opened": True, "handle": "h1"})

    return call


def _open(notes: SampleNotes, call: Any, how: str) -> None:
    opener = SampleOpener(SERVER, SPEC, notes)
    if how == "refused":
        opener.open(PATH, call)
        return
    with pytest.raises((RuntimeError, asyncio.CancelledError)):
        opener.open(PATH, call)


def _aopen(notes: SampleNotes, call: Any, how: str) -> None:
    opener = SampleOpener(SERVER, SPEC, notes)

    async def awaited(tool: str, arguments: dict[str, Any]) -> str:
        return str(call(tool, arguments))

    async def run() -> None:
        try:
            await opener.aopen(PATH, awaited)
        except (RuntimeError, asyncio.CancelledError):
            assert how != "refused"

    asyncio.run(run())


@pytest.mark.parametrize("opened", [_open, _aopen])
@pytest.mark.parametrize("failing", ["pick", "study"])
@pytest.mark.parametrize("how", ["refused", "raises", "cancelled"])
def test_the_teardown_closes_a_program_whose_open_was_not_completed(
    opened: Any, failing: str, how: str
) -> None:
    notes = SampleNotes()
    opened(notes, _answers(failing, how), how)

    assert notes.current(SERVER) is None, "it is no program the job reads by default"
    assert notes.get(SERVER, PATH) is None, "and a later open of it asks the server again"
    closed: list[tuple[str, dict[str, Any]]] = []

    def shut(tool: str, arguments: dict[str, Any]) -> str:
        closed.append((tool, arguments))
        return json.dumps({"closed": True})

    close_job_programs(SERVER, SPEC, notes, shut)
    assert closed == [("shut", {"handle": "h1"})]


def test_an_open_that_was_refused_leaves_nothing_to_close() -> None:
    notes = SampleNotes()
    _open(notes, _answers("open_thing", "refused"), "refused")
    assert notes.take_owned(SERVER) == []
