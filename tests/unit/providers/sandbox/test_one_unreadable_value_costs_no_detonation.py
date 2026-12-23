"""One value a sandbox report writes unreadably leaves the rest of the detonation read.

A sample chooses the Host header a sandbox records, so an address whose port or
bracket cannot be read is a value it can put there. That request alone is left
out of the requests, kept whole and counted, and the run says so.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.nodes import informational_reasons
from malspark.pipeline.sandbox_status import unread_addresses_reason
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import sandbox_channels
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import TRIAGE_UNREAD_URLS_CHANNEL, SandboxReport

LIVE = Path(__file__).resolve().parents[3] / "fixtures" / "sandbox" / "triage_live"
UNREADABLE = ["http://evil.test:99999/a", "http://evil.test:abc/", "http://[evil/"]
# What a JSON report can hold where a number, a text or a list was expected.
ODD: list[Any] = [
    float("inf"),
    float("nan"),
    "\u00b2",
    "9" * 5000,
    "192.0.2.1:\u00b2",
    "http://[x",
    7,
    True,
    None,
    [1],
    {"a": 1},
]


def _json(name: str) -> dict[str, Any]:
    return json.loads((LIVE / name).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _read(task: dict[str, Any], overview: dict[str, Any] | None = None) -> SandboxReport:
    return required_reader("triage").read(
        overview or _json("overview.json"),
        provider="triage",
        task_id="s1",
        task_reports={"behavioral1": task},
    )


def _with_requests(urls: list[str]) -> dict[str, Any]:
    task = _json("behavioral1.json")
    for index, url in enumerate(urls):
        row = {"flow": 900 + index, "index": 1}
        task["network"]["requests"] += [
            {**row, "http_request": {"method": "GET", "url": url}},
            {**row, "http_response": {"status": "404"}},
        ]
    return task


@pytest.mark.parametrize("url", UNREADABLE)
def test_the_request_is_left_out_and_everything_else_stands(url: str) -> None:
    before, after = _read(_json("behavioral1.json")), _read(_with_requests([url]))
    assert after.network == before.network
    assert after.processes == before.processes and after.signatures == before.signatures
    held = sandbox_channels(sandbox_document(after), TRIAGE_UNREAD_URLS_CHANNEL)
    assert held["total"] == 1
    assert held["rows"][0]["http_request"]["url"] == url
    assert held["rows"][0]["http_response"] == {"status": "404"}


def test_the_run_says_how_many_addresses_were_not_read() -> None:
    said = unread_addresses_reason(sandbox_document(_read(_with_requests(UNREADABLE))))
    assert said is not None and "the address of 3 web requests" in said
    assert TRIAGE_UNREAD_URLS_CHANNEL in said and "evil" not in said
    one = unread_addresses_reason(sandbox_document(_read(_with_requests(UNREADABLE[:1]))))
    assert one is not None and "the address of 1 web request in" in one


def test_it_is_a_note_wherever_a_run_s_reasons_are_read() -> None:
    said = unread_addresses_reason(sandbox_document(_read(_with_requests(UNREADABLE))))
    one = unread_addresses_reason(sandbox_document(_read(_with_requests(UNREADABLE[:1]))))
    notes = [said, one, f"detonation d2: {said}"]
    assert informational_reasons({}, [*notes, "no sandbox ran"]) == notes


def test_a_report_with_none_says_nothing() -> None:
    assert unread_addresses_reason(sandbox_document(_read(_json("behavioral1.json")))) is None
    assert unread_addresses_reason(None) is None
    assert unread_addresses_reason({"channels": {TRIAGE_UNREAD_URLS_CHANNEL: 5}}) is None


def _places(value: Any, at: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    """Every place of ``value``, the first item standing for each list."""
    if at:
        yield at
    if isinstance(value, dict):
        for key, held in value.items():
            yield from _places(held, (*at, key))
    elif isinstance(value, list) and value:
        yield from _places(value[0], (*at, 0))


def _put(value: Any, at: tuple[Any, ...], odd: Any) -> Any:
    if not at:
        return odd
    out = copy.copy(value)
    out[at[0]] = _put(value[at[0]], at[1:], odd)
    return out


@pytest.mark.parametrize("name", ["behavioral1.json", "overview.json"])
def test_an_odd_value_in_any_place_is_read_past(name: str) -> None:
    overview, task = _json("overview.json"), _json("behavioral1.json")
    whole = {"overview.json": overview, "behavioral1.json": task}
    raised: list[str] = []
    for at in _places(whole[name]):
        for odd in ODD:
            changed = {**whole, name: _put(whole[name], at, odd)}
            try:
                sandbox_document(_read(changed["behavioral1.json"], changed["overview.json"]))
            except Exception as exc:  # noqa: BLE001 — every place that raises is listed
                raised.append(f"{'.'.join(map(str, at))} = {str(odd)[:20]}: {type(exc).__name__}")
    assert raised == []
