"""Whole sources next to each other that fit one chunk are joined, even beside a split source.

Each chunk is a full tool loop. Joining used to be all or nothing: one split
source anywhere kept every source apart. Whole sources are now joined in order
while the next still fits. The pieces of one split source are never joined:
the chunker cut them apart because together they do not fit, which this pins
over every domain's boundaries, with and without overlap.

Every value is synthetic.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from malspark.core.config import ChunkingConfig
from malspark.loaders.binary_chunker import (
    CHUNK_CHARS,
    SIZED_BY,
    SIZED_BY_ROOM,
    SOURCE_SEPARATOR,
    BinaryChunker,
    count_line_chars,
    header_chars,
    joined_when_it_fits,
)
from tests.linear_cost import assert_ratio
from tests.unit._chunking_doubles import _chunk, _room


def _room_for(content: int, chunks: list[Any]) -> Any:
    """A room that holds ``content`` characters behind a header and the count of the calls."""
    count = len(chunks) + sum(chunk.char_count for chunk in chunks)
    room = content + count_line_chars()
    # The header states the chunk's size: one of ten times this room is no narrower.
    return _room(room + header_chars("triage", count, 10 * room))


class TestJoining:
    def test_whole_sources_beside_a_split_one_join_where_they_fit(self) -> None:
        head = _chunk("H" * 100)
        pieces = [_chunk("A" * 1_000, 0, 2), _chunk("A" * 400, 1, 2)]
        tail = [_chunk("B" * 300), _chunk("C" * 300)]
        sources = [head, *pieces, *tail]

        joined = joined_when_it_fits(sources, ChunkingConfig(), _room_for(602, sources))

        assert [c.content for c in joined] == [
            "H" * 100,
            "A" * 1_000,
            "A" * 400,
            "B" * 300 + SOURCE_SEPARATOR + "C" * 300,
        ]
        assert (joined[-1].index, joined[-1].total) == (0, 1)

    def test_whole_sources_join_while_the_next_still_fits(self) -> None:
        chunks = [_chunk("a" * 400), _chunk("b" * 400), _chunk("c" * 400)]
        joined = joined_when_it_fits(chunks, ChunkingConfig(), _room_for(802, chunks))
        assert [c.char_count for c in joined] == [802, 400]

    def test_the_head_is_joined_with_the_whole_source_after_it(self) -> None:
        chunks = [
            _chunk("H" * 100),
            _chunk("B" * 100),
            _chunk("A" * 1_000, 0, 2),
            _chunk("A", 1, 2),
        ]
        joined = joined_when_it_fits(chunks, ChunkingConfig(), _room(1_000))
        head = "H" * 100 + SOURCE_SEPARATOR + "B" * 100
        assert [c.content for c in joined] == [head, "A" * 1_000, "A"]

    @pytest.mark.parametrize("domain", ["triage", "network", "static", "dynamic"])
    @pytest.mark.parametrize("room", [1_000, 7_919, 30_000])
    @pytest.mark.parametrize("overlap", [0, 200])
    def test_two_pieces_of_one_source_never_fit_one_chunk(
        self, domain: str, room: int, overlap: int
    ) -> None:
        text = "".join(f"PID: {i}\nFlow {i}:\nvoid f{i}(\n" + "z" * (i % 997) for i in range(400))
        chunks = BinaryChunker(ChunkingConfig(overlap_tokens=overlap)).chunk(
            domain, text, room=_room(room)
        )
        assert len(chunks) > 1
        for before, after in zip(chunks, chunks[1:], strict=False):
            cut_at = room - header_chars(domain, 10 * len(text), room)
            assert before.char_count + len(SOURCE_SEPARATOR) + after.char_count > cut_at
        assert joined_when_it_fits(chunks, ChunkingConfig(), _room(room)) is chunks

    def test_ten_times_the_sources_take_about_ten_times_as_long(self) -> None:
        taken = {"calls": 0, "inputs": 0}

        def joining(count: int, runs: int) -> Callable[[], object]:
            # Chunks of their own for every run: the first ``runs`` are made
            # before the measure; a coarse clock asks for more runs than that,
            # and each of those is made fresh, so no chunks are joined twice.
            def make() -> list[Any]:
                return [_chunk("s" * 50) for _ in range(count)]

            ready = [make() for _ in range(runs)]

            def join() -> None:
                # A join leaves the chunks it is given as they came: each
                # run's chunks are joined fourteen times so the small run is
                # measurable without millions of chunks.
                taken["calls"] += 1
                taken["inputs"] += 1
                chunks = ready.pop() if ready else make()
                for _ in range(14):
                    joined_when_it_fits(chunks, ChunkingConfig(), lambda text: len(text) // 7 + 60)

            return join

        # The small call runs once more than the large one, to warm up.
        assert_ratio(joining(2_000, 7), joining(20_000, 6), 20, what="20,000 sources")
        assert taken["inputs"] == taken["calls"] > 0, "every run had chunks of its own"


def test_a_join_near_the_room_leaves_room_for_its_header_and_no_sliver() -> None:
    # 15,000 + 10,752 fit the 25,832 room together but not behind a header:
    # joined there, the last pass cut them into a full piece and a sliver loop.
    room = 25_832
    sources = []
    for size, letter in ((15_000, "a"), (10_752, "b"), (5_000, "c")):
        source = _chunk(letter * size)
        source.metadata.update({SIZED_BY: SIZED_BY_ROOM, CHUNK_CHARS: room})
        sources.append(source)

    joined = joined_when_it_fits(sources, ChunkingConfig(overlap_tokens=0), _room(room))

    assert [c.content for c in joined] == [
        "a" * 15_000,
        "b" * 10_752 + SOURCE_SEPARATOR + "c" * 5_000,
    ]
    assert all(c.char_count + len(c.to_prompt_header()) + 2 <= room for c in joined)
