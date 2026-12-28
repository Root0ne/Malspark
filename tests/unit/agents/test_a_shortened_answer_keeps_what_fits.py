"""A shortened answer loses what the limit asks for, and no more.

Whatever the shape of an answer over its limit (one long text, a batch of
them, a list whose rows are larger than the room, a list of texts, a list of
lists), what is kept fills the limit, every part that was cut has its row, and
what the row counts is what is there.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from functools import partial
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.agents import output_shortening
from malspark.agents.output_shortening import BOOKKEEPING_KEY, shorten_json_document
from tests.linear_cost import assert_scales

LIMIT = 60_000


def _code(chars: int) -> str:
    line = 'int f(void) {\n\tputs("a");\n}\n'
    return (line * (chars // len(line) + 1))[:chars]


def _at(document: Any, path: str) -> Any:
    for part in path.split("/")[1:]:
        document = document[int(part)] if isinstance(document, list) else document[part]
    return document


SHAPES: dict[str, dict[str, Any]] = {
    "one long text": {"file": "a", "code": _code(95_000)},
    "a batch of texts": {
        f"0x{0x401000 + n:x}": _code(size) for n, size in enumerate((95_000, 20_000, 9_000))
    },
    "a first row over the limit": {"rows": [{"name": "a", "code": _code(95_000)}, {"name": "b"}]},
    "rows of half the limit": {"rows": [{"n": n, "code": _code(28_000)} for n in range(5)]},
    "a text inside one content block": {"content": [{"type": "text", "text": _code(95_000)}]},
    "a list of texts": {"lines": [_code(90_000), "b"]},
    "a list of lists": {"table": [[f"value {n}" for n in range(30_000)], ["b"]]},
    "many small elements": {"offsets": list(range(150_000))},
    "characters the view escapes": {"text": "\u2028ab" * 40_000},
    "characters outside the first plane": {"text": "\U0001f600x" * 60_000},
    "nothing but marks": {"text": "\u0301" * 200_000},
}


@pytest.mark.parametrize("shape", SHAPES)
def test_what_is_kept_fills_the_limit_and_every_cut_is_counted(shape: str) -> None:
    whole = SHAPES[shape]

    result = shorten_json_document(json.dumps(whole), LIMIT)

    assert result.shortened
    assert LIMIT * 0.99 <= len(result.text) <= LIMIT
    kept = json.loads(result.text)
    assert set(whole) <= set(kept)
    assert kept[BOOKKEEPING_KEY]
    for path, row in kept[BOOKKEEPING_KEY].items():
        here, before = _at(kept, path), _at(whole, path)
        held, left = (
            (row["kept"], row["omitted"])
            if isinstance(before, list)
            else (row["kept_chars"], row["omitted_chars"])
        )
        assert len(here) == held and left > 0 and held + left == len(before), path


def test_a_limit_missed_by_a_little_costs_a_little() -> None:
    body = _code(95_000)
    answer = json.dumps({"0x401000": body, "0x402000": _code(60_000)}, separators=(",", ":"))

    kept = json.loads(shorten_json_document(answer, len(answer) - 12_000).text)

    assert body.startswith(kept["0x401000"])
    assert len(body) - len(kept["0x401000"]) < 13_000
    assert kept["0x402000"] == _code(60_000)


def test_a_small_row_is_kept_whole_or_not_at_all() -> None:
    rows = [{"name": f"f{n}", "calls": list(range(40))} for n in range(3_000)]

    kept = json.loads(shorten_json_document(json.dumps({"rows": rows}), 6_000).text)

    assert kept["rows"] == rows[: len(kept["rows"])]
    assert set(kept[BOOKKEEPING_KEY]) == {"/rows"}


def test_a_row_is_whole_again_where_nothing_worth_keeping_was_left_of_it() -> None:
    calls = [{f"key_{n:03d}": n for n in range(350)}]
    rows = [{"name": f"f{n}", "calls": calls} for n in range(6)]
    # Room is left aside for a row of the map for each of these; none is cut, so the rows get it.
    answer = {"rows": rows, **{f"small_{n:02d}": [n] for n in range(40)}}
    text = json.dumps(answer)

    for limit in range(3_000, 30_000, 97):
        kept = json.loads(shorten_json_document(text, limit).text)

        assert kept["rows"] == rows[: len(kept["rows"])], limit


def test_a_row_that_reports_an_error_is_never_cut() -> None:
    rows = [{"error": {"code": "x", "message": "m" * 30_000}, "log": _code(90_000)}]

    kept = json.loads(shorten_json_document(json.dumps({"rows": rows}), 20_000).text)

    assert kept["rows"] == []


def test_a_text_no_encoder_takes_is_shortened_to_one_it_does() -> None:
    answer = json.dumps({"text": "\udc80\u00e9" * 40_000})

    result = shorten_json_document(answer, LIMIT)

    assert result.shortened and LIMIT * 0.99 <= len(result.text) <= LIMIT
    result.text.encode("utf-8")
    assert json.loads(result.text)["text"].startswith("\udc80\u00e9")


def test_time_that_runs_out_over_the_room_left_costs_no_more_than_that_room(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now, measured = [0.0], []
    monkeypatch.setattr(output_shortening, "time", SimpleNamespace(monotonic=lambda: now[0]))
    written, kept_within = output_shortening._written_within, output_shortening._kept_within

    def written_late(*args: Any) -> str | None:
        text = written(*args)
        now[0] = 60.0
        return text

    def noted(*args: Any) -> int:
        measured.append(now[0])
        return kept_within(*args)

    monkeypatch.setattr(output_shortening, "_written_within", written_late)
    monkeypatch.setattr(output_shortening, "_kept_within", noted)

    result = shorten_json_document(json.dumps(SHAPES["a batch of texts"]), LIMIT)

    assert result.shortened and not result.timed_out
    assert set(json.loads(result.text)) >= set(SHAPES["a batch of texts"])
    assert measured and max(measured) == 0.0, "nothing is measured once the time is out"


def _nested(levels: int) -> dict[str, Any]:
    process: dict[str, Any] = {"command": "c" * 500}
    for _ in range(levels):
        process = {"command": "c" * 500, "children": [process]}
    return process


@pytest.mark.parametrize(
    ("build", "part"),
    [
        (lambda n: {"code": _code(n * 100)}, 2),
        (lambda n: {"rows": [{"code": _code(n * 100)}]}, 2),
        (lambda n: {"rows": [{"n": i, "calls": [i]} for i in range(n * 3)]}, 2),
        (lambda n: {f"k{i}": ["m" * 300] for i in range(n // 5)}, 20),
        (lambda n: _nested(n // 100), 2),
    ],
    ids=["one text", "one row", "many rows", "many lists, all cut", "lists in lists"],
)
def test_the_cost_grows_with_the_answer(build: Callable[[int], dict[str, Any]], part: int) -> None:
    def run(size: int) -> Callable[[], Any]:
        text = json.dumps(build(size))
        call = partial(shorten_json_document, text, len(text) // part, budget_seconds=60.0)
        assert call().shortened
        return call

    assert_scales(run, 5_000, factor=8)
