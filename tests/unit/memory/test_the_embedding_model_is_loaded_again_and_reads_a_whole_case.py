"""A failed load of the embedding model stands for a while, not for the process.

And a case is remembered and searched by its whole text: the model drops what is
past its 512 tokens, so a longer text is embedded in pieces.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.memory import embeddings
from malspark.memory.attck_case_index import AttckCaseIndex
from malspark.memory.in_memory_store import InMemoryStore
from malspark.memory.long_term_memory import StoredCase, similar_case_head
from tests import linear_cost

# The loader itself, kept before the unit tree stands it down for each test.
LOADER = embeddings._try_load_fastembed
# What the stand-in reads of one text, in characters: like the model's 512
# tokens, whatever is past it does not move the vector.
READ = 2_000


class _Vector(list):  # type: ignore[type-arg]
    def tolist(self) -> list[float]:
        return list(self)


class _Model:
    """A model that reads the opening of a text and nothing past it."""

    def __init__(self, **_kwargs: Any) -> None:
        self.asked: list[str] = []

    def embed(self, texts: list[str], batch_size: int | None = None) -> Any:
        self.asked.extend(texts)
        for text in texts:
            yield _Vector(embeddings._bow_projection(text[:READ]))


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The real loader on a host whose model download can fail, and its clock."""
    state = SimpleNamespace(now=1_000.0, down=True, loads=0)

    def _load(**kwargs: Any) -> _Model:
        state.loads += 1
        if state.down:
            raise OSError("the download failed")
        return _Model()

    monkeypatch.setitem(sys.modules, "fastembed", SimpleNamespace(TextEmbedding=_load))
    monkeypatch.setattr(embeddings, "_try_load_fastembed", LOADER)
    monkeypatch.setattr(embeddings, "_model", None)
    monkeypatch.setattr(embeddings, "_retry_at", None)
    monkeypatch.setattr(embeddings, "_fallback_warned", False)
    monkeypatch.setattr(embeddings, "time", SimpleNamespace(monotonic=lambda: state.now))
    return state


class TestAFailedLoad:
    def test_it_is_tried_again_after_the_pause_and_not_before(self, host: Any) -> None:
        assert embeddings.active_backend() == embeddings.FALLBACK_BACKEND
        host.down = False
        host.now += embeddings.RETRY_AFTER_SECONDS - 1
        assert embeddings.active_backend() == embeddings.FALLBACK_BACKEND
        assert host.loads == 1

        host.now += 1

        assert embeddings.active_backend() == embeddings.model_backend_id()
        assert embeddings.encode_with_backend("a b")[1] == embeddings.model_backend_id()
        assert host.loads == 2

    def test_a_load_that_fails_again_waits_again(self, host: Any) -> None:
        embeddings.active_backend()
        host.now += embeddings.RETRY_AFTER_SECONDS
        for _ in range(3):
            assert embeddings.active_backend() == embeddings.FALLBACK_BACKEND

        assert host.loads == 2

    def test_an_index_built_without_the_model_is_not_searched_with_it(self, host: Any) -> None:
        text = "encrypts files and drops a ransom note"
        index = AttckCaseIndex.from_records([{"sample_id": "s", "summary_text": text}])
        host.down = False
        host.now += embeddings.RETRY_AFTER_SECONDS
        assert embeddings.active_backend() == embeddings.model_backend_id()

        (found,) = index.search(text, top_k=1, min_score=0.0)

        assert found.score == pytest.approx(1.0)
        assert embeddings.encode_for(index._backend, text) == embeddings._bow_projection(text)

    def test_a_pause_that_ends_inside_a_list_leaves_one_kind_of_vector(self, host: Any) -> None:
        embeddings.active_backend()
        host.down = False
        reads = iter([0.0])  # the first look is inside the pause, every later one after it
        embeddings.time.monotonic = lambda: next(reads, host.now + embeddings.RETRY_AFTER_SECONDS)
        texts = ["encrypts files", "", "opens a socket"]

        vectors, by = embeddings.encode_batch_with_backend(texts)

        assert by == embeddings.FALLBACK_BACKEND
        assert vectors == [embeddings._bow_projection(text) for text in texts]
        assert host.loads == 1


class TestAWholeCase:
    @pytest.fixture(autouse=True)
    def _loaded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        model = _Model()
        monkeypatch.setattr(embeddings, "_try_load_fastembed", lambda: model)

    def test_a_later_agents_claims_move_the_vector(self) -> None:
        opening = "the sample reads the registry " * 200
        one, by = embeddings.encode_whole_with_backend(opening + "encrypts every document")
        two, _ = embeddings.encode_whole_with_backend(opening + "opens a reverse shell")

        assert by == embeddings.model_backend_id()
        assert one != two
        assert sum(v * v for v in one) == pytest.approx(1.0)

    def test_a_short_text_is_embedded_as_it_always_was(self) -> None:
        text = "encrypts files"

        assert embeddings.encode_whole_with_backend(text) == embeddings.encode_with_backend(text)

    def test_no_word_is_lost_between_two_pieces(self) -> None:
        text = " ".join(f"word{i}" for i in range(2_000)) + " " + "x" * 5_000

        pieces = embeddings._pieces(text)

        assert "".join(pieces).replace(" ", "") == text.replace(" ", "")
        assert max(len(piece) for piece in pieces) <= embeddings._PIECE_CHARS

    def test_a_search_says_how_close_each_case_is(self) -> None:
        store = InMemoryStore()
        store.store(StoredCase(sample_id="near", summary_text="encrypts files on disk"))
        store.store(StoredCase(sample_id="far", summary_text="opens a socket"))

        near, far = store.retrieve("encrypts files on disk", top_k=2)

        assert (near.sample_id, far.sample_id) == ("near", "far")
        assert near.similarity == pytest.approx(1.0)
        assert far.similarity is not None and far.similarity < 0.5
        assert "; similarity 1.00 of 1)" in similar_case_head(1, 2, near)


def test_a_case_no_search_ranked_is_written_as_before() -> None:
    case = StoredCase(sample_id="s", summary_text="t")

    assert "similarity" not in similar_case_head(1, 1, case)


def test_cutting_a_case_with_no_space_in_it_stays_linear() -> None:
    linear_cost.assert_scales(lambda size: "x" * size, 20_000_000, embeddings._pieces)
