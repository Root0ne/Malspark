"""What a capture's conversations asked their peers for decides nothing of a value.

A conversation lists the TLS server names and HTTP/1 requests its packets
carried (``analysis.pcap_summary``): the client's own text, which proves
nothing of who runs the address. The readers that decide a value's source, its
standing or its publication therefore read a capture entry without them, and
decide as they do where the capture lists none: the search of the run's
answers (``ledger_projection.tool_sightings``), the second source
(``stix_renderer.second_source_reads``) and the records of who else holds a
value (``launch_echo``, ``platform_names``). The entry itself keeps them, for
its section of the report and for the check that a claim's value stands in the
entry it cites.

Which entries hold them is read off their kind (``ASKED_PARTS_OF_KIND``). An
entry that lists none is the same entry, read as it is.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from malspark.analysis.pcap_summary import unasked_text
from malspark.core.builtin_declarations import ASKED_PARTS_OF_KIND
from malspark.reporting import tool_kinds
from malspark.schemas.evidence import LedgerEntry


def without_asked(entry: Any) -> Any:
    """``entry`` without the names and requests its conversations carried; itself where none.

    The facts lose the parts their kind declares and the text printed from
    them; the answer's text is then those facts, or, for an answer that is
    text alone, that text without the words. A text the byte budget blanked
    stays blank.
    """
    if not isinstance(entry, LedgerEntry):
        return entry
    parts = ASKED_PARTS_OF_KIND.get(
        tool_kinds.kind_of(entry) or tool_kinds.stored_platform_kind(entry)
    )
    if parts is None:
        return entry
    from malspark.reporting.ledger_projection import without_record_parts

    facts, output = entry.structured, entry.output
    if isinstance(facts, dict):
        facts = without_record_parts(facts, parts)
        if isinstance(facts.get("summary"), str):
            facts["summary"] = unasked_text(facts["summary"])
        if facts == entry.structured:
            return entry
        output = output and json.dumps(facts, ensure_ascii=False)
    else:
        output = unasked_text(output)
        if output == entry.output:
            return entry
    return entry.model_copy(update={"structured": facts, "output": output})


class AskedNames:
    """A run's ledger and corpus as the readers that decide a value's row read them."""

    def __init__(self, ledger: Iterable[Any]) -> None:
        given = list(ledger or ())
        self.ledger: list[Any] = [without_asked(entry) for entry in given]
        self._read_as = {
            str(mine.id): mine
            for mine, entry in zip(self.ledger, given, strict=True)
            if mine is not entry
        }

    def corpus(self, corpus: Any) -> Any:
        """``corpus`` with each entry that held such names read as :attr:`ledger` holds it."""
        return _Corpus(corpus, self._read_as) if corpus is not None and self._read_as else corpus


class _Corpus:
    """A corpus that answers for some entries with their own text, and else as the one it wraps."""

    def __init__(self, corpus: Any, read_as: dict[str, Any]) -> None:
        self._corpus = corpus
        self._read_as = read_as

    def __getattr__(self, name: str) -> Any:
        return getattr(self._corpus, name)

    def parts_of_entry(self, entry_id: str) -> tuple[str, ...]:
        """What was read of an entry: one whose names are left out is its whole answer without them.

        Where its stored answer is blank, its facts say it, or each text that
        was read says it without the words.
        """
        from malspark.agents.run_evidence_corpus import read_parts_of_entry

        read = read_parts_of_entry(self._corpus, entry_id)
        entry = self._read_as.get(str(entry_id or "").strip())
        if entry is None or not read:
            return read
        if isinstance(entry.structured, dict):
            return (json.dumps(entry.structured, ensure_ascii=False).lower(),)
        return (entry.output.lower(),) if entry.output else tuple(map(unasked_text, read))

    def text_of_entry(self, entry_id: str) -> str:
        """The texts of :meth:`parts_of_entry`, joined."""
        return "\n".join(self.parts_of_entry(entry_id))
