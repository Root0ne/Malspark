"""What a capture's conversations asked their peers for decides nothing of a value.

A conversation lists the TLS server names and HTTP/1 requests its packets
carried (``analysis.pcap_summary``): the client's own text, which proves
nothing of who runs the address. The readers that decide a value's source, its
standing or its publication therefore read a capture entry without them, and
decide as they do where the capture lists none: the search of the run's
answers (``ledger_projection.tool_sightings``), the second source
(``stix_renderer.second_source_reads``) and the records of who else holds a
value (``launch_echo``, ``platform_names``). That holds of the stored answer
and of what the run read of it: whole, cut, or page by page. The entry itself
keeps the names, for its section of the report and for the checks that a
claim's value stands in the entry it cites and a judge's indicator in an answer
of the run. A value only they hold is recorded as that
(:meth:`AskedNames.asked_for`), so no search that left them out is said to have
found it nowhere.

Which entries hold them is read off their kind (``ASKED_PARTS_OF_KIND``). An
entry that lists none is the same entry, read as it is.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from malspark.agents.run_evidence_corpus import read_parts_of_entry
from malspark.agents.tool_answer_clearing import page_start
from malspark.analysis.pcap_summary import SUMMARY_HEADING, unasked_text
from malspark.core.builtin_declarations import ASKED_PARTS_OF_KIND
from malspark.reporting import tool_kinds
from malspark.schemas.answer_completeness import platform_cut
from malspark.schemas.evidence import LedgerEntry


def _asked_parts(entry: Any) -> tuple[str, ...] | None:
    """The parts of an entry's facts that list such names; ``None`` for a kind that lists none."""
    if not isinstance(entry, LedgerEntry):
        return None
    return ASKED_PARTS_OF_KIND.get(
        tool_kinds.kind_of(entry) or tool_kinds.stored_platform_kind(entry)
    )


def _is_facts(answer: str) -> bool:
    """Whether an answer, or its beginning, is a JSON object and no printed text."""
    return answer.lstrip().startswith("{")


def _is_printed(answer: str) -> bool:
    """Whether an answer, or its beginning, is the printed summary, which opens with its heading.

    A beginning cut inside the heading is read as far as it goes, and a corpus
    holds it in one letter case.
    """
    begun = answer.lstrip()[: len(SUMMARY_HEADING)].casefold()
    return bool(begun) and SUMMARY_HEADING.casefold().startswith(begun)


def _retold(entry: LedgerEntry) -> bool:
    """Whether an entry's answer is prose a model wrote in place of one over the output limit.

    Such prose may repeat a name a conversation carried with nothing to tell
    it by, so no value is read off it: the entry is read as one whose answer
    was not kept, which is what a search of the run then says of it. An answer
    the limit cut keeps its own beginning and says where it was cut; one
    shortened as a document is still a document. What was cut may be the text
    embedded beside the answer alone (``documents_dropped``): such an answer is
    whole and is read. An entry that does not record it is read where such a text
    stands beside its answer.
    """
    from malspark.agents.mcp_client import TRUNCATION_MARKER

    answer = entry.output
    beside = entry.documents_dropped
    return (
        platform_cut(entry) > (beside or 0)
        and (beside is not None or not entry.embedded_text)
        and entry.structured is None
        and TRUNCATION_MARKER not in answer
        and not _is_facts(answer)
        and not _is_printed(answer)
    )


def _unasked(text: str) -> str:
    return unasked_text(text, facts=_is_facts(text))


def without_asked(entry: Any) -> Any:
    """``entry`` without the names and requests its conversations carried; itself where none.

    Its facts lose the parts their kind declares and the words in the text
    printed from them; its texts lose the same, each read by itself, so one
    that was cut, or blanked by the byte budget, is read as far as it goes.
    """
    parts = _asked_parts(entry)
    if parts is None:
        return entry
    if _retold(entry):
        read = {"output": "", "embedded_text": _unasked(entry.embedded_text), "truncated": True}
        return entry.model_copy(update=read)
    from malspark.reporting.ledger_projection import without_record_parts

    facts = entry.structured
    if isinstance(facts, dict):
        facts = without_record_parts(facts, parts)
        if isinstance(facts.get("summary"), str):
            facts = {**facts, "summary": unasked_text(facts["summary"])}
    read = {
        "structured": facts,
        "output": _unasked(entry.output),
        "embedded_text": _unasked(entry.embedded_text),
    }
    changed = {name: held for name, held in read.items() if held != getattr(entry, name)}
    return entry.model_copy(update=changed) if changed else entry


class AskedNames:
    """A run's ledger and corpus as the readers that decide a value's row read them."""

    def __init__(self, ledger: Iterable[Any]) -> None:
        given = list(ledger or ())
        self.ledger: list[Any] = [without_asked(entry) for entry in given]
        self._retold = {
            str(entry.id) for entry in given if _asked_parts(entry) is not None and _retold(entry)
        }
        self._named = [
            entry
            for mine, entry in zip(self.ledger, given, strict=True)
            if mine is not entry and str(entry.id) not in self._retold
        ]
        # The entries the run may have read such names of, and whether their kind answers with
        # facts: the ones that hold some, and those stored cut or blank, which do not say.
        self._facts = {
            str(entry.id): bool(parts)
            for mine, entry in zip(self.ledger, given, strict=True)
            if (parts := _asked_parts(entry)) is not None
            and (mine is not entry or entry.truncated or not entry.output)
        }

    def corpus(self, corpus: Any) -> Any:
        """``corpus`` with every such entry read without the names, as :attr:`ledger` holds it."""
        return (
            _Corpus(corpus, self._facts, self._retold)
            if corpus is not None and self._facts
            else corpus
        )

    def asked_for(
        self, sightings: Mapping[str, Any], values: Iterable[tuple[str, str]]
    ) -> dict[str, list[tuple[str, str]]]:
        """Each of ``values`` that ``sightings`` holds no answer for and such a name does.

        Keyed and written as ``ledger_projection.tool_sightings`` writes them,
        whose search of :attr:`ledger` gave ``sightings``.
        """
        from malspark.reporting.ledger_projection import tool_sightings

        if not self._named:
            return {}
        held, _queries = tool_sightings(self._named, values)
        return {key: found for key, found in held.items() if found and not sightings.get(key)}


class _Corpus:
    """A corpus that reads the entries of such a kind without the names, else as the one it wraps.

    What it answers for one entry is read so (its answer, what stood beside
    it, its pages); the rest is the wrapped corpus's.
    """

    def __init__(self, corpus: Any, facts: Mapping[str, bool], retold: Iterable[str] = ()) -> None:
        self._corpus = corpus
        self._facts = facts
        self._retold = frozenset(retold)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._corpus, name)

    def _held(self, key: str) -> str:
        return str(getattr(self._corpus, "text_for", lambda _key: "")(key) or "")

    def text_for(self, key: str) -> str:
        """One text the corpus holds by its key: an entry's answer, or what stood beside it."""
        held = self._held(key)
        named = str(key or "").strip()
        if named in self._retold:
            return ""
        return _unasked(held) if named.split("&")[0] in self._facts else held

    def parts_of_entry(self, entry_id: str) -> tuple[str, ...]:
        """What was read of an entry as the texts it was handed, each without the names.

        A page that begins the answer says itself what it is, as every text
        does. A later one is a part of the answer whose beginning the corpus
        holds; where it holds none (an answer that was not shown and is known
        by a sentence that says so, or one it did not keep), the entry's kind
        says what its tool answers with.
        """
        key = str(entry_id or "").strip()
        parts = read_parts_of_entry(self._corpus, key)
        if key not in self._facts:
            return parts
        begun = self._held(key)
        facts = _is_facts(begun) or (self._facts[key] and not _is_printed(begun))
        read: list[str] = []
        for part in parts:
            start = page_start(part)
            if start is None:
                read.append("" if key in self._retold and part == begun else _unasked(part))
                continue
            line, _end, page = part.partition("\n")
            page = unasked_text(page, facts=facts, begins=False) if start else _unasked(page)
            read.append(f"{line}\n{page}")
        return tuple(part for part in read if part)

    def pages_of(self, entry_id: str) -> str:
        """The pages of :meth:`parts_of_entry`, joined."""
        parts = self.parts_of_entry(entry_id)
        return "\n".join(part for part in parts if page_start(part) is not None)

    def text_of_entry(self, entry_id: str) -> str:
        """The texts of :meth:`parts_of_entry`, joined."""
        return "\n".join(self.parts_of_entry(entry_id))
