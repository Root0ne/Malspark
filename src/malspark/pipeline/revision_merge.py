"""A debate revision merged into the answer in force, claim by claim.

A revision used to stand as the analyst's whole answer: a claim it did not
write again was gone, and the platform only said how many claims it had
before and after. Here a revision changes only what it states:

- a claim it writes again replaces its predecessor;
- a claim it withdraws is removed, with the reason it gives: a
  ``WITHDRAW CLAIM <n>: <reason>`` line (``retry_merge.read_withdrawals``),
  or a claim block under the number of a claim in force whose heading or
  sentence declares the withdrawal ("CLAIM 5 (withdrawn): ..."). No reading
  of free prose withdraws a claim: a dispute in which the analyst rejects a
  claim of its own answer in force ("my own earlier claim 17 ... I reject
  this", ``retry_merge.read_own_withdrawals``) withdraws nothing (below);
- a claim in force that a blocking line of the round's mediation named, and
  that the revision neither wrote again nor withdrew, is withdrawn by rule,
  with the line as its reason: a challenged claim left unanswered never
  reaches the report as if it stood. A line names a claim by its number, in
  a list or inside a bounded range ("claims 32-34",
  ``debate_facts.read_claim_numbers``); a reference that names no claim (a
  longer range, or a number no analyst is read for) withdraws nothing and
  is stated, one sentence per reference (``unplaced_sentence``). A number
  written for no analyst names the claim of its owner where exactly one
  analyst the line may mean has a claim of that number sharing with the
  reference's clause a ledger id or an address no other claim of its answer
  writes; it is carried with the line, never withdrawn by rule, and that is
  stated (``owned_sentence``). A blocking line withdraws by rule only a
  claim it speaks to. Where a claim the line names, of any analyst, shares
  a ledger id or a value with the whole line, or has a run of four
  consecutive words of its sentence written on it, the line speaks only to
  those claims, and to each of them itself (:func:`anchored_lines`); where
  none does, it speaks to no claim itself, and its rule reaches every claim
  it names, except one it reaches only through a range or a list that
  shares no ledger id or address with the reference's clause. A claim a
  block restates is never withdrawn by rule, carried beside that block or
  not. A claim a line names without speaking to it is never withdrawn by
  rule by that line, keeps the address test and the line's mark, and the
  reference is stated (``not_spoken_sentence``);
- a claim it writes under a new number, or one that writes again no claim in
  force, is added;
- every other claim in force stays as the answer in force wrote it, marked
  as carried forward from that round (``ClaimEvidence.carried_since_round``),
  and, where a line named it and did not withdraw it, with that line
  (``ClaimEvidence.carried_contested_by``).

The identity is the claim block's place in the answer in force, counted from
1: the number the mediator, the questions and every summary name a claim by.
A revision whose every block writes a number, each of which either names a
claim in force the block restates (below) or lies after the last one, is
placed by those numbers, unless a block writes another claim in force than
the one its number names (below). Under its number a block also restates a
claim when their sentences share four fifths of their words, the values they
name aside: a short claim with one value corrected is that claim. Any other
revision is placed by what it states.

A revision block restates a claim in force when it states four fifths of the
claim's content words, or at least half of the claim's values that are no
mere small number (a value of three characters or more, or a technique id)
with at least one of them strong (four characters or more, or a technique
id), or a third of them with the claim's technique id. A technique id alone
identifies no claim: one that states no other such value is restated by its
words, or by a block that names the id and one of the values the claim is
about. Under the claim's own number the id and half of its words do; without
the number they leave the claim beside the block, marked, and so does the id
with fewer words under the number, where another block's number is confirmed
(:func:`_by_number`). One block restates a
claim, or none does: values and words are never pooled over blocks, since a
claim's helpers recurring across other claims of the revision say nothing of
the claim itself. What a claim is about are the values its sentence names
(:func:`_subject`), read by the one reader of them
(``claim_drops.claim_identity``): every address (``0x…`` of at least
:data:`LEAST_ADDRESS`, or in a decompiler's name), host, network address,
URL, path, file name, hash and quoted name. An address is stated by a
``0x…`` or a decompiler's name of at least :data:`LEAST_ADDRESS` (never a
decimal) that equals it or differs from it by a multiple of 64 KiB, either
way: a whole address and its offset under an image base are one address.
What a block without a number does to a claim it restates
(:func:`_by_statement`):

- one that writes another claim in force, and none of what tells this one
  from it, is that claim's block and does nothing to this one
  (:class:`_Siblings`), whichever way the revision is placed;
- one that names all the claim is about replaces it, and so does one that
  restates a claim about numbers alone or about no value. A path is named by
  its file name too, where no other path of the claim, of the block or of
  another claim it may write ends in that name;
- one that names all but one value, and in its place one of the same kind
  (a place on the network, a path or a file name, a quoted name, a hash)
  that the claim does not name, corrects the claim: it replaces it, and the
  merge records the old value and the new (:attr:`RevisionMerge.corrected`),
  wherever else the old one still stands. Only where that is the one block that may correct
  the claim, and the claim the one it may correct. A code address is no such
  kind: a block with another address writes of another place in the code;
- one that leaves out only values other blocks state, and names nothing the
  claim does not, is the claim split over blocks, and replaces it;
- any other leaves the claim in force beside it, and the merge says so,
  naming the values (``ClaimEvidence.carried_beside``,
  :func:`beside_sentence`): the two are shown as one claim in two versions,
  never as two findings, as long as both stand.

A claim a blocking line of the round's mediation speaks to itself is asked no
value, unless an own reference of the revision's disputes speaks for it: the
revision answers the line, so the block that restates it best replaces it
(:func:`_answered_by_a_block`). Every other claim a line names keeps the
tests above. A dispute item read as the author's
withdrawal of that claim leaves it so answered; it has no other effect, and
with no block restating the claim the claim stays in force. A revision
placed by its numbers asks no block for these values, nor does a block that
writes a claim's number in a revision that numbers only some of its blocks:
the number names the claim, and what the block changes is a correction. A
claim the revision withdraws in the same answer is no other claim a block may
write. A revision no claim can be read in, where claims are in force, leaves
them in force but those it withdraws, and the merge says so.
A revision that writes again or withdraws every claim in force merges
nothing: it stands as written, as it always did.

The rule reads only the lines of the mediation right before the round: a
claim a line of an earlier mediation contested, and that the mediator no
longer listed, is carried with its mark like any other. A claim a blocking
line named that the revision's disputes refer to in any way (its number, as
an own reference however the item reads, or a statement restating it,
:func:`_disputes_read`) is never withdrawn by rule: it is carried with that line.

Nothing here edits a claim's words; the merge only chooses which claims
stand, and :class:`RevisionMerge` records every choice.
"""

from __future__ import annotations

import bisect
import functools
import re
from collections import Counter
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import chain, islice
from types import MappingProxyType
from typing import Any, NamedTuple

from malspark.analysis.technique_ids import is_technique_id
from malspark.pipeline.claim_drops import (
    _DECOMPILER_NAME,
    _HEX,
    _IMAGE_BASE_ALIGNMENT,
    HASH,
    IN_PARTS,
    LEAST_ADDRESS,
    NAMED,
    ON_THE_HOST,
    ON_THE_NETWORK,
    _is_stated,
    _number_is_in,
    _refanged,
    _searched,
    _sought,
    claim_identity,
    content_words,
    defanged,
    file_names,
    measured_values,
    subject_kinds,
    subject_values,
    values_as_written,
    words_beside_values,
)
from malspark.pipeline.debate_facts import (
    RANGE_NOT_READ,
    ExpandedNaming,
    NamingClause,
    OwnedClaim,
    UnplacedClaims,
    claims_named_by_lines,
    line_tokens,
    read_claim_numbers,
    without_line_mark,
)
from malspark.pipeline.retry_merge import (
    _WITHDRAW_OR_RETRACT_RE,
    _WITHDRAW_WORD_RE,
    _WITHDRAWING_OPENER_RE,
    OwnWithdrawals,
    read_own_withdrawals,
    read_withdrawals,
)
from malspark.schemas.isr_models import (
    carried_beside_marker,
    carried_beside_number,
    revision_name,
)

# The share of a claim's values the revision must state to write it again.
RESTATED_SHARE = 0.5
# The share of a claim's content words one revision block must state to write
# it again, whatever values it states.
WORDED_SHARE = 0.8
# The share of a claim's values one block must state, beside its technique
# id, to write it again.
CORRECTED_SHARE = 0.34
# A value shorter than this is a small number that many claims state ("0",
# "17"): it is never counted.
TRIVIAL_LENGTH = 3
# A value this long, or a technique id, is one a match must include.
STRONG_LENGTH = 4
# A decimal number written in groups of digits ("757,440").
_IN_GROUPS = re.compile(r"\d[\d,]*,\d+")
# The share of a claim's values one block of a validation retry must state
# for the claim to be read as written again in other words, not left out.
REWRITTEN_SHARE = 2 / 3

# The claims or blocks a claim that holds no value is read against, those that
# share its rarest words: past this many, nothing is said to write it again.
_NEAR_READ = 64
# The characters a quoted value is looked up by.
_VALUE_KEY_LENGTH = 4

# One line of the round's mediation that named a claim: its number (from 1)
# and whether it blocks.
NamingLine = tuple[int, bool]


@dataclass
class _Block:
    """One claim block: its place (from 1) and every claim read from it."""

    number: int
    claims: list[Any] = field(default_factory=list)

    @functools.cached_property
    def sentence(self) -> str:
        return " ".join(str(getattr(self.claims[0], "claim", "") or "").split())

    # Read once each, at the first question, when the block is whole: a merge
    # asks them once per pair of claims.

    @functools.cached_property
    def words(self) -> frozenset[str]:
        """:func:`_words` of the sentence."""
        return _words(self.sentence)

    @functools.cached_property
    def counted(self) -> frozenset[str]:
        """:func:`_counted_values`."""
        return _counted_values(self)

    @functools.cached_property
    def subject(self) -> Mapping[str, str]:
        """:func:`_subject` of the sentence."""
        return _subject(self.sentence)

    @functools.cached_property
    def kinds(self) -> Mapping[str, str]:
        """``claim_drops.subject_kinds`` of the sentence."""
        return subject_kinds(self.sentence)

    @functools.cached_property
    def file_names(self) -> Mapping[str, str]:
        """``claim_drops.file_names`` of the sentence."""
        return file_names(self.sentence)

    @functools.cached_property
    def identity(self) -> Mapping[str, str]:
        """:func:`_identity` of the sentence."""
        return self.subject or _identity(self.sentence)


def _blocks(claims: Sequence[Any]) -> list[_Block]:
    """``claims`` by claim block, numbered by place (``validation.claim_block_indexes``)."""
    from malspark.pipeline.validation import claim_block_indexes

    blocks: list[_Block] = []
    for claim, index in zip(claims, claim_block_indexes(list(claims)), strict=True):
        if index == len(blocks):
            blocks.append(_Block(number=index + 1))
        blocks[index].claims.append(claim)
    return blocks


def _text_of(block: _Block) -> str:
    """Everything a revision block states: sentence, evidence and techniques."""
    parts: list[str] = [str(getattr(block.claims[0], "claim", "") or "")]
    parts.append(str(getattr(block.claims[0], "evidence_ref", "") or ""))
    parts.extend(str(getattr(c, "technique_id", "") or "") for c in block.claims)
    return "\n".join(parts)


def _techniques(block: _Block) -> frozenset[str]:
    return frozenset(
        str(getattr(c, "technique_id", "") or "").strip().upper()
        for c in block.claims
        if getattr(c, "technique_id", None)
    )


def _counted_values(block: _Block) -> frozenset[str]:
    """The values a claim states that a restatement is measured by: no small numbers."""
    values: set[str] = set()
    for claim in block.claims:
        values |= measured_values(
            str(getattr(claim, "claim", "") or ""), getattr(claim, "technique_id", None) or ""
        )
    return frozenset(v for v in values if is_technique_id(v) or len(v) >= TRIVIAL_LENGTH)


def _strong(value: str) -> bool:
    return is_technique_id(value) or len(value) >= STRONG_LENGTH


def _a_strong_one(got: Collection[str], reading: _Reading) -> bool:
    """Whether a value of ``got`` is one two claims about different things do not share.

    A number written in groups, in the claim or in the block, is none: a size or
    a count ("300 of 14,384 strings") stands in many claims.
    """
    return any(
        _strong(value)
        and not _IN_GROUPS.fullmatch(value)
        and _sought(value).number not in reading.searched.in_groups
        for value in got
    )


def _weight(values: Collection[str]) -> int:
    """How much of a claim ``values`` are: one each, a number in groups by its groups.

    Of those only the ones that are no small number count ("757,440" is two,
    "2,055" none), so that a claim that leaves a long number out is no nearer
    to being written again than one that leaves two short ones out.
    """
    return sum(
        sum(len(str(int(part))) >= TRIVIAL_LENGTH for part in value.split(","))
        if _IN_GROUPS.fullmatch(value)
        else 1
        for value in values
    )


@dataclass(frozen=True)
class _Reading:
    """What a revision block states, read once.

    ``highest`` is, per offset in 64 KiB, the highest address a decompiler's
    name in the block holds there: a number is stated by a name that holds
    it under an image base when that name is higher, so one lookup answers
    what ``claim_drops._is_stated`` asks of every name. ``sentence`` is the
    block's sentence, ``noted`` what its heading's note states, and ``names``
    the claim in force its number names where the revision numbers only some
    of its blocks (:func:`_partly_numbered`); ``adds`` says there that its
    number lies past the last claim in force, so it writes a new one, and
    ``near`` is the claim its number names that it states in too few words to
    replace it (:class:`_Numbered`).
    """

    searched: Any
    words: frozenset[str]
    techniques: frozenset[str]
    highest: Mapping[int, int] = field(default_factory=dict)
    sentence: str = ""
    noted: Any = None
    names: int | None = None
    adds: bool = False
    near: int | None = None

    @functools.cached_property
    def subject(self) -> Mapping[str, str]:
        """:func:`_subject` of the block's sentence."""
        return _subject(self.sentence)

    @functools.cached_property
    def kinds(self) -> Mapping[str, str]:
        """``claim_drops.subject_kinds`` of the block's sentence."""
        return subject_kinds(self.sentence)

    @functools.cached_property
    def file_names(self) -> Mapping[str, str]:
        """``claim_drops.file_names`` of the block's sentence."""
        return file_names(self.sentence)


def _reading(searched: Any, words: frozenset[str], techniques: frozenset[str]) -> _Reading:
    highest: dict[int, int] = {}
    for name in searched.names:
        offset = name % _IMAGE_BASE_ALIGNMENT
        if name > highest.get(offset, -1):
            highest[offset] = name
    return _Reading(searched=searched, words=words, techniques=techniques, highest=highest)


def _words(text: str) -> frozenset[str]:
    """The content words of ``text``, a defanged host read as the host."""
    return content_words(_refanged(text))


def _read(block: _Block) -> _Reading:
    text = _text_of(block)
    note = str(getattr(block.claims[0], "heading_note", "") or "")
    return replace(
        _reading(_searched(text), _words(text), _techniques(block)),
        sentence=block.sentence,
        noted=_searched(note) if note else None,
    )


def _is_stated_in(value: str, reading: _Reading) -> bool:
    """``claim_drops._is_stated`` of ``value`` in ``reading``, a number in one lookup."""
    sought = _sought(value)
    if (number := sought.number) is not None:
        if _number_is_in(sought, reading.searched):
            return True
        return reading.highest.get(number % _IMAGE_BASE_ALIGNMENT, -1) > number
    return _is_stated(value, reading.searched)


def _stated(values: frozenset[str], reading: _Reading) -> set[str]:
    return {v for v in values if _is_stated_in(v, reading)}


def _identifies(values: Collection[str]) -> bool:
    """Whether a value of ``values`` may identify a claim: a technique id alone never does."""
    return any(not is_technique_id(value) for value in values)


def _by_file_name(earlier: _Block, value: str, reading: _Reading) -> bool:
    """Whether the block writes ``value``, a path ``earlier`` names, by its file name alone.

    The same value written shorter: the block names the file, and no path that
    ends in that name, and the claim names no second path that does.
    """
    name = earlier.file_names.get(value)
    return (
        name is not None
        and name in reading.subject
        and name not in reading.file_names.values()
        and list(earlier.file_names.values()).count(name) == 1
    )


def _left_out(earlier: _Block, reading: _Reading) -> dict[str, str]:
    """What ``earlier`` is about that the block does not state: ``{value: as written}``."""
    return {
        value: written
        for value, written in earlier.subject.items()
        if not _says(value, reading) and not _by_file_name(earlier, value, reading)
    }


def _block_restates(earlier: _Block, reading: _Reading, by_id: bool = False) -> bool:
    """Whether one revision block, read as ``reading``, writes ``earlier`` again.

    A claim whose one counted value is its technique id is written again by
    its words, or by a block that states a value it is about beside the id: an
    id identifies no claim. ``by_id`` takes the id as enough, for a reader that
    only keeps a claim by it.
    """
    words = earlier.words
    if words and len(words & reading.words) / len(words) >= WORDED_SHARE:
        return True
    values = earlier.counted
    if not values:
        return False
    got = _stated(values, reading)
    if not _a_strong_one(got, reading):
        return False
    if (
        not by_id
        and not _identifies(values)
        and len(_left_out(earlier, reading)) == len(earlier.subject)
    ):
        return False
    share = _weight(got) / _weight(values)
    if share >= RESTATED_SHARE:
        return True
    return share >= CORRECTED_SHARE and bool(_techniques(earlier) & reading.techniques)


def _rarest(words: frozenset[str], held_by: Mapping[str, Sequence[int]]) -> list[str]:
    """The words of ``words`` of which any text that states four fifths of them states one.

    Those the fewest texts hold (``held_by``), as many as may be missing and
    one more.
    """
    may_miss = len(words) - next(
        n for n in range(len(words) + 1) if n >= WORDED_SHARE * len(words) - 1e-9
    )
    return sorted(words, key=lambda word: (len(held_by.get(word, ())), word))[: may_miss + 1]


def _lookup_key(value: str) -> str | int | None:
    """What a text that states ``value`` holds in every case, or ``None`` where nothing is sure.

    An id, a number as its offset in 64 KiB, or the first characters of a
    name as it is searched for (``claim_drops._sought``). A number in groups
    that may be a list is sure of nothing, as the text may write its parts, nor
    is a path on a drive, whose slashes it may write either way.
    """
    sought = _sought(value)
    if sought.listed or sought.on_a_drive:
        return None
    if sought.technique:
        return value
    for number in (sought.number, sought.address):
        if number is not None:
            return number % _IMAGE_BASE_ALIGNMENT
    text = sought.hash or sought.text
    return text[:_VALUE_KEY_LENGTH] if len(text) >= _VALUE_KEY_LENGTH else None


class Rewritings:
    """The blocks of a retry that write a first answer's claims again, each read once.

    ``others`` are the claims of the first answer the retry still states: a
    block that holds one is that claim's. The claims a block may hold, and the
    blocks that may write a claim that holds no value, are found by the words
    and values they would have to share, so an answer of many claims is not
    read against itself claim by claim.
    """

    def __init__(self, retried: Any, others: Sequence[Any] = ()) -> None:
        self._read = [
            (block, _read(block)) for block in _blocks(list(getattr(retried, "claims", None) or []))
        ]
        self._held = [_Block(number=0, claims=[other]) for other in others]
        self._holds: dict[int, bool] = {}

    @functools.cached_property
    def _worded(self) -> Mapping[str, Sequence[int]]:
        """The blocks that hold each content word, by place."""
        out: dict[str, list[int]] = {}
        for at, (_block, reading) in enumerate(self._read):
            for word in reading.words:
                out.setdefault(word, []).append(at)
        return out

    @functools.cached_property
    def _written(self) -> Mapping[str, Sequence[int]]:
        """The blocks that write each sentence, by place."""
        out: dict[str, list[int]] = {}
        for at, (block, _reading) in enumerate(self._read):
            out.setdefault(block.sentence, []).append(at)
        return out

    @functools.cached_property
    def _others(self) -> tuple[Mapping[str | int | None, Sequence[int]], Mapping[str, list[int]]]:
        """The other claims by a value, and by a word, a block that writes them holds."""
        valued: dict[str | int | None, list[int]] = {}
        worded: dict[str, list[int]] = {}
        for at, other in enumerate(self._held):
            for key in {_lookup_key(value) for value in other.counted if _strong(value)}:
                valued.setdefault(key, []).append(at)
            for word in _rarest(other.words, self._worded):
                worded.setdefault(word, []).append(at)
        return valued, worded

    def _near(self, reading: _Reading) -> Iterator[int]:
        """The other claims the block may write, each once: no other is one it writes."""
        valued, worded = self._others
        folded = reading.searched.folded
        keys = {
            None,
            *reading.techniques,
            *reading.searched.techniques,
            *(number % _IMAGE_BASE_ALIGNMENT for number in reading.searched.numbers),
            *(folded[i : i + _VALUE_KEY_LENGTH] for i in range(len(folded))),
        }
        seen: set[int] = set()
        for held in chain(
            (valued.get(key, ()) for key in keys), (worded.get(word, ()) for word in reading.words)
        ):
            for at in held:
                if at not in seen:
                    seen.add(at)
                    yield at

    def _holds_another(self, at: int, most: int | None = None) -> bool:
        """Whether block ``at`` writes one of the other claims, or may write over ``most``."""
        if at not in self._holds:
            reading = self._read[at][1]
            near = list(islice(self._near(reading), None if most is None else most + 1))
            if most is not None and len(near) > most:
                return True
            self._holds[at] = any(_block_restates(self._held[i], reading) for i in near)
        return self._holds[at]

    def _candidates(self, earlier: _Block) -> Sequence[int]:
        """The blocks that may write ``earlier``, which holds no value; none where too many may."""
        found = set(self._written.get(earlier.sentence, ()))
        for word in _rarest(earlier.words, self._worded):
            found.update(islice(self._worded.get(word, ()), _NEAR_READ + 1))
            if len(found) > _NEAR_READ:
                return ()
        return sorted(found)

    def states(self, claim: Any) -> bool:
        """Whether a block states a claim that no value identifies, in its words, whatever it adds.

        Four fifths of the claim's content words in one block that is no
        other claim's: such a claim has not left the answer.
        """
        earlier = _Block(number=0, claims=[claim])
        return any(
            _worded(earlier, self._read[at][1]) and not self._holds_another(at, _NEAR_READ)
            for at in self._candidates(earlier)
        )

    def of(self, claim: Any) -> int | None:
        """The block that writes ``claim`` again and nothing else (:func:`rewritten_in`)."""
        earlier = _Block(number=0, claims=[claim])
        words = earlier.words
        values = earlier.counted
        ids = _entry_ids(_text_of(earlier))
        whole = _read(earlier)
        found: int | None = None
        valued = _identifies(values)
        for at in range(len(self._read)) if valued else self._candidates(earlier):
            block, reading = self._read[at]
            got = _stated(values, reading) if values else set()
            if not (
                block.sentence == earlier.sentence
                or (words and len(words & reading.words) / len(words) >= WORDED_SHARE)
                or (
                    valued
                    and _a_strong_one(got, reading)
                    and _weight(got) / _weight(values) >= REWRITTEN_SHARE
                )
            ):
                continue
            if not block.counted <= values or not _entry_ids(_text_of(block)) <= ids:
                continue
            if not all(_says(value, whole) for value in subject_values(block.sentence)):
                continue
            if self._holds_another(at, None if valued else _NEAR_READ):
                continue
            if found is not None:
                return None
            found = block.number
        return found


def rewritten_in(claim: Any, retried: Any, others: Sequence[Any] = ()) -> int | None:
    """The block of ``retried`` that writes ``claim`` again and nothing else, or ``None``.

    The block, counted from 1, that writes the claim's sentence as it is, or
    the one block that states four fifths of the claim's content words, or
    two thirds of its values that are no mere small number with at least one
    of them strong and one no technique id. It must also add nothing: every
    value and every ledger id it writes is one of the claim's, and so is every
    host, path and name (``claim_drops.subject_values``). And it must write
    again none of ``others`` (the first answer's claims the retry still
    states): a block that holds another claim is that claim's. Two blocks that
    both qualify are no answer. For more than one claim of an answer,
    :class:`Rewritings` reads the retry once.
    """
    return Rewritings(retried, others).of(claim)


def _entry_ids(text: str) -> frozenset[str]:
    """The ledger ids ``text`` writes, lower-cased."""
    return frozenset(m.group(0).lower() for m in re.finditer(r"\bev_\d++\b", text, re.I))


def _hex_addresses(text: str) -> set[int]:
    """The addresses ``text`` writes: ``0x…`` or in a decompiler's name, none small, no decimal."""
    plain = _refanged(text)
    found = {int(m.group(1), 16) for m in _HEX.finditer(plain)}
    found |= {int(m.group(1), 16) for m in _DECOMPILER_NAME.finditer(plain)}
    return {a for a in found if a >= LEAST_ADDRESS}


def _stated_addresses(revision: Sequence[_Block]) -> frozenset[int]:
    """Each address the revision's blocks state, headings with them, as its offset in 64 KiB.

    Two addresses are one where they differ by a multiple of the image base
    alignment, either way: a whole address and its offset, or one address
    under two bases. Reduced to that offset, an address is stated when its
    own offset is in this set. The blocks only: an address the revision
    writes only in its prose or its disputes is in none of its claims, and
    no claim of it stands for the claim in force.
    """
    text = "\n".join(
        f"{getattr(block.claims[0], 'heading_note', '') or ''}\n{_text_of(block)}"
        for block in revision
    )
    return frozenset(a % _IMAGE_BASE_ALIGNMENT for a in _hex_addresses(text))


def _subject(sentence: str) -> Mapping[str, str]:
    """What a claim's sentence is about: ``{value: as a record writes it}``, sorted.

    Every address its sentence names, and every host, network address, URL,
    path, file name, hash and quoted name (``claim_drops.subject_values``).
    """
    found = {f"0x{a:x}": f"0x{a:x}" for a in sorted(_hex_addresses(sentence))}
    found.update(subject_values(sentence))
    return found


def _identity(sentence: str) -> Mapping[str, str]:
    """What tells a claim's sentence from another's: :func:`_subject`, or its numbers.

    The numbers only in a sentence that names nothing else.
    """
    return _subject(sentence) or {n: n for n in sorted(claim_identity(sentence).numbers)}


def _says(value: str, reading: _Reading) -> bool:
    """Whether a block or its heading's note states ``value``, an address under any base."""
    sought = _sought(value)
    if sought.hexadecimal and (address := sought.number or 0) >= LEAST_ADDRESS:
        return any(
            address % _IMAGE_BASE_ALIGNMENT in searched.offsets
            for searched in (reading.searched, reading.noted)
            if searched is not None
        )
    return _is_stated_in(value, reading) or (
        reading.noted is not None and _is_stated(value, reading.noted)
    )


@dataclass(frozen=True)
class _Change:
    """What a block that restates a claim changes in it.

    ``left`` is what the claim is about (:func:`_subject`) that the block does
    not state (:func:`_left_out`), ``new`` what the block's sentence is about
    that the claim does not state, each ``{value: as written}``. ``pairs`` are
    the values left out and the new ones, as written, per kind both have
    (``claim_drops.subject_kinds``): a code address is of none, and a quoted
    name is of one with no path or file name, nor with a list that holds one.
    """

    left: Mapping[str, str]
    new: Mapping[str, str]
    pairs: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = ()

    @property
    def corrects(self) -> bool:
        """Whether the block names all but one value, and one of its kind in its place."""
        return len(self.left) == 1 and [len(new) for _left, new in self.pairs] == [1]


def _change(
    earlier: _Block,
    whole: _Reading,
    reading: _Reading,
    doubted: Mapping[str, str] = MappingProxyType({}),
) -> _Change:
    """What the block read as ``reading`` changes in ``earlier``, itself read as ``whole``.

    ``doubted`` are values the block does not state for certain
    (:meth:`_Siblings.name_doubted`): it leaves them out.
    """
    left = {**_left_out(earlier, reading), **doubted}
    new = {v: w for v, w in reading.subject.items() if not _says(v, whole)}
    pairs = []
    if left and new:
        was, now = earlier.kinds, reading.kinds
        for kinds in ((ON_THE_NETWORK,), (ON_THE_HOST, NAMED, IN_PARTS), (HASH,)):
            old = {v: w for v, w in left.items() if was.get(v) in kinds}
            put = {v: w for v, w in new.items() if now.get(v) in kinds}
            if old and {was[v] for v in old} == {now[v] for v in put}:
                pairs.append((tuple(old.values()), tuple(put.values())))
    return _Change(left=left, new=new, pairs=tuple(pairs))


def _held_elsewhere(
    left: Mapping[str, str], stated: frozenset[int], readings: Sequence[_Reading]
) -> bool:
    """Whether a block of the revision states each value of ``left``.

    ``stated`` is :func:`_stated_addresses` of the revision, ``readings`` its
    blocks.
    """
    for value in left:
        address = int(value, 16) if re.fullmatch(r"0x[0-9a-f]+", value) else 0
        if address >= LEAST_ADDRESS:
            if address % _IMAGE_BASE_ALIGNMENT not in stated:
                return False
        elif not any(_says(value, reading) for reading in readings):
            return False
    return True


def _value_key(value: str) -> str:
    """An identity value as two claims share it: an address as its offset in 64 KiB.

    A decimal number as its digits, with or without separators, and a path on a
    drive with one kind of slash.
    """
    if re.fullmatch(r"0x[0-9a-f]+", value) and (address := int(value, 16)) >= LEAST_ADDRESS:
        return f"0x{address % _IMAGE_BASE_ALIGNMENT:x} "
    sought = _sought(value)
    if sought.on_a_drive:
        return sought.text
    return value if sought.number is None or sought.hexadecimal else str(sought.number)


class _Siblings:
    """Which claim in force a block of a revision writes when it does not write the one asked of.

    A block writes a claim when it is that claim's sentence, or restates it
    and names all it is about (:func:`_identity`). Two claims of one shape
    ("beacons to <host>", one host each) share most of their words: the block
    that writes one of them says nothing of the other. The claims a block may
    write are found by a value its sentence names, so a block is read against
    those alone.
    """

    def __init__(self, first: Sequence[_Block], readings: Sequence[_Reading]) -> None:
        self._first = first
        self._readings = readings
        self._sentences: dict[str, _Block] = {}
        for block in first:
            self._sentences.setdefault(block.sentence, block)
        self._holders: dict[str, list[_Block]] | None = None
        self._by_name: dict[str, list[tuple[str, _Block]]] | None = None
        self._written: dict[int, list[_Block]] = {}

    def _written_by(self, index: int) -> list[_Block]:
        """The claims in force block ``index`` writes, by the values its sentence names."""
        if self._holders is None:
            self._holders = {}
            for block in self._first:
                for key in {_value_key(value) for value in block.identity}:
                    self._holders.setdefault(key, []).append(block)
        if index not in self._written:
            reading = self._readings[index]
            named = {_value_key(value) for value in _identity(reading.sentence)}
            near = {b.number: b for key in named for b in self._holders.get(key, ())}
            self._written[index] = [
                block
                for _number, block in sorted(near.items())
                if {_value_key(value) for value in block.identity} <= named
                and _block_restates(block, reading)
            ]
        return self._written[index]

    def name_doubted(self, earlier: _Block, index: int) -> dict[str, str]:
        """The paths of ``earlier`` block ``index`` writes by a file name that may mean another's.

        ``{path: as written}`` of each such path (:func:`_by_file_name`) where
        another claim in force the block restates names another path that ends
        in the same name: the block does not say which of the two it writes.
        """
        reading = self._readings[index]
        found: dict[str, str] = {}
        for value, written in earlier.subject.items():
            if _says(value, reading) or not _by_file_name(earlier, value, reading):
                continue
            if self._by_name is None:
                self._by_name = {}
                for block in self._first:
                    for path, name in block.file_names.items():
                        self._by_name.setdefault(name, []).append((path, block))
            if any(
                path != value and block is not earlier and _block_restates(block, reading)
                for path, block in self._by_name[earlier.file_names[value]]
            ):
                found[value] = written
        return found

    def another(self, earlier: _Block, index: int) -> int | None:
        """The claim in force block ``index`` writes and not ``earlier``, by number, or ``None``.

        It writes that other claim, and states nothing ``earlier`` is about
        that the other is not; or, where ``earlier`` is about nothing the
        other is not, it is the other's own sentence and holds too few of
        ``earlier``'s words.
        """
        reading = self._readings[index]
        if earlier.sentence == reading.sentence:
            return None
        unsaid = [value for value in earlier.identity if not _says(value, reading)]
        same = self._sentences.get(reading.sentence)
        if not unsaid:
            exact = same is not None and not _worded(earlier, reading)
            return same.number if same is not None and exact else None
        others = [same] if same is not None else []
        for other in [*others, *self._written_by(index)]:
            if other.number == earlier.number:
                continue
            held = {_value_key(value) for value in other.identity}
            apart = [value for value in earlier.identity if _value_key(value) not in held]
            if apart and all(value in unsaid for value in apart):
                return other.number
        return None


def written_under_another_number(
    in_force: Sequence[Any],
    blocks: Sequence[tuple[int, Sequence[Any]]],
    withdrawn: Collection[int] = (),
) -> tuple[int, int] | None:
    """The first of ``blocks`` whose number names one claim and whose sentence writes another.

    ``blocks`` are ``(the number it wrote, its claims)``, ``in_force`` the
    claims the numbers name. ``(the number written, the number of the claim the
    block writes)`` (:class:`_Siblings`), or ``None`` when no block does. A
    claim ``withdrawn`` in the same answer is no claim a block writes.
    """
    first = _blocks(in_force)
    by_number = {block.number: block for block in first}
    readings = [_read(_Block(number=number, claims=list(claims))) for number, claims in blocks]
    siblings = _Siblings([b for b in first if b.number not in withdrawn], readings)
    for index, (number, _claims) in enumerate(blocks):
        earlier = by_number.get(number)
        other = None if earlier is None else siblings.another(earlier, index)
        if other is not None:
            return number, other
    return None


def _worded(earlier: _Block, reading: _Reading) -> bool:
    """Whether the block states four fifths of ``earlier``'s content words."""
    words = earlier.words
    return bool(words) and len(words & reading.words) / len(words) >= WORDED_SHARE


def _share_of_words(earlier: _Block, reading: _Reading) -> float:
    """The share of ``earlier``'s content words the block states."""
    words = earlier.words
    return len(words & reading.words) / len(words) if words else 0.0


def _by_id_alone(earlier: _Block, reading: _Reading) -> bool:
    """Whether the block states a technique id of ``earlier``, which counts no other value."""
    values = earlier.counted
    return bool(values) and not _identifies(values) and bool(_stated(values, reading))


def _half_worded(earlier: _Block, reading: _Reading) -> bool:
    """Whether the block states a technique id and half of the content words of ``earlier``.

    Asked only of a claim that states no other value (:func:`_by_id_alone`).
    Under the claim's own number the block is that claim; without one it is
    likely a later wording of it, and is named beside it.
    """
    return _by_id_alone(earlier, reading) and _share_of_words(earlier, reading) >= RESTATED_SHARE


def _same_but_for_values(earlier: _Block, reading: _Reading) -> bool:
    """Whether the two sentences share four fifths of their words, the values they name aside.

    Read either way, so a longer sentence is not the shorter one it holds.
    Two sentences of values alone share no word and are not one.
    """
    was = words_beside_values(earlier.sentence)
    now = words_beside_values(reading.sentence)
    shared = len(was & now)
    return bool(shared) and shared / max(len(was), len(now)) >= WORDED_SHARE


def _restating(
    earlier: _Block, readings: Sequence[_Reading], siblings: _Siblings | None = None
) -> list[int]:
    """The revision blocks that restate ``earlier``, each by itself, in order.

    Never values pooled over blocks, and never a block that writes another
    claim in force (``siblings``).
    """
    return [
        index
        for index, reading in enumerate(readings)
        if _block_restates(earlier, reading)
        and (siblings is None or siblings.another(earlier, index) is None)
    ]


def _share(earlier: _Block, reading: _Reading) -> float:
    """How much of ``earlier`` one block states, the larger of two shares.

    The share of its content words and the share of its values, the two
    measures :func:`_block_restates` reads, values as it counts them.
    """
    words = earlier.words
    worded = len(words & reading.words) / len(words) if words else 0.0
    values = earlier.counted
    valued = len(_stated(values, reading)) / len(values) if values else 0.0
    return max(worded, valued)


def _restated_best(
    earlier: _Block, readings: Sequence[_Reading], siblings: _Siblings | None = None
) -> int | None:
    """The revision block that restates ``earlier`` best (:func:`_share`), or ``None``.

    The first such block on a tie, and never one that writes another claim in
    force (``siblings``).
    """
    best: tuple[float, int] | None = None
    for index, reading in enumerate(readings):
        if not _block_restates(earlier, reading):
            continue
        if siblings is not None and siblings.another(earlier, index) is not None:
            continue
        share = _share(earlier, reading)
        if best is None or share > best[0]:
            best = (share, index)
    return None if best is None else best[1]


_OWN_CLAIM_NUMBERS = re.compile(
    r"\bclaims?\s*+#?\s*+(\d++(?:\s*+(?:/|,|&|and|\+)\s*+#?\d++)*+)", re.IGNORECASE
)


def _numbers_written(item: str) -> set[int]:
    """The claim numbers an item writes, each claim of a bounded range among them."""
    out: set[int] = set()
    for match in _OWN_CLAIM_NUMBERS.finditer(item):
        read = read_claim_numbers(item, match.start(1))
        out.update(
            int(n) for n in (read.numbers if read is not None else ()) if len(n.lstrip("0")) <= 6
        )
    return out


# A range written backwards in a dispute ("my claims 9-2", "claims 6 to 4"):
# it names no claim, but both its ends are referred to.
_REVERSED_RANGE_RE = re.compile(
    r"\bclaims?\s*+#?\s*+(\d{1,6})\s*+(?:-|–|—|\bto\b)\s*+#?(\d{1,6})\b", re.IGNORECASE
)


@dataclass
class _DisputesRead:
    """The revision's dispute items, each read once per merge.

    ``numbers`` are the claims in force they refer to by number: every
    "claim N" an item writes, each claim of a bounded range
    (``debate_facts.read_claim_numbers``), both ends of a range written
    backwards, and every own reference however it reads (``own``);
    ``readings`` each item as a block's statement is read
    (:func:`_block_restates`), read at the first question.
    """

    numbers: frozenset[int]
    items: tuple[str, ...]

    @functools.cached_property
    def readings(self) -> tuple[_Reading, ...]:
        return tuple(_reading(_searched(item), _words(item), frozenset()) for item in self.items)

    def refer_to(self, block: _Block) -> bool:
        """Whether an item writes the claim's number or restates it."""
        return block.number in self.numbers or any(
            _block_restates(block, reading, by_id=True) for reading in self.readings
        )


def _disputes_read(
    disputes: Sequence[str], own: OwnWithdrawals, ordered: Sequence[int]
) -> _DisputesRead:
    """The disputes read once (:class:`_DisputesRead`), each item in one pass of its own.

    The line rule never withdraws a claim they refer to: a misread item can
    keep a claim, never remove one. Only a claim a blocking line names is
    asked, so a merge no line names anything in costs the items' length.
    """
    numbers: set[int] = set()
    for item in disputes:
        numbers |= _numbers_written(item)
        for match in _REVERSED_RANGE_RE.finditer(item):
            start, end = int(match.group(1)), int(match.group(2))
            if end < start:
                numbers.update((start, end))
    for low, high, _item in own.claims:
        numbers.update(_known_in(low, high, ordered))
    for low, high in own.spoken:
        numbers.update(_known_in(low, high, ordered))
    return _DisputesRead(frozenset(numbers), tuple(disputes))


def _answered_by_a_block(
    itself: Mapping[int, Sequence[int]], own: OwnWithdrawals, ordered: Sequence[int]
) -> frozenset[int]:
    """The claims in force a block of the revision may replace without the address test.

    ``itself`` is, per claim in force, the blocking lines that speak to it
    itself (:func:`_speaking_lines`). Such a claim is answered by the block
    that restates it best, unless an own reference of the disputes speaks
    for it (``own.spoken``): then it keeps the address test. This is the
    one use of the own-withdrawal reading
    (``retry_merge.read_own_withdrawals``): an item read as the author's
    withdrawal of its claim only leaves the claim open to that block. It
    never withdraws the claim, which with no block restating it stays in
    force.
    """
    spoken_for: set[int] = set()
    for low, high in own.spoken:
        spoken_for.update(_known_in(low, high, ordered))
    return frozenset(number for number, lines in itself.items() if lines) - spoken_for


def _declares_withdrawal(claim: Any) -> bool:
    """Whether a claim block's heading note or sentence withdraws its own claim."""
    note = str(getattr(claim, "heading_note", "") or "")
    sentence = str(getattr(claim, "claim", "") or "")
    return bool(
        _WITHDRAW_WORD_RE.search(note)
        or _WITHDRAW_OR_RETRACT_RE.search(sentence)
        or _WITHDRAWING_OPENER_RE.match(sentence)
    )


def _written_number(block: _Block) -> int | None:
    written = getattr(block.claims[0], "number", None)
    text = str(written or "").strip()
    return int(text) if text.isdecimal() else None


def _spans(numbers: Sequence[int]) -> str:
    """``1, 3-5, 9`` for ``[1, 3, 4, 5, 9]``."""
    out: list[str] = []
    ordered = sorted(numbers)
    start = previous = None
    for number in [*ordered, None]:
        if previous is not None and number == previous + 1:
            previous = number
            continue
        if start is not None:
            out.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = number
    return ", ".join(out)


def _lines(numbers: Sequence[int]) -> str:
    return ", ".join(f"L{n}" for n in numbers)


@dataclass(frozen=True)
class RevisionMerge:
    """What merging a revision into the answer in force made.

    ``merged`` is the answer that stands, ``None`` when the revision stands as
    written (it wrote again or withdrew every claim in force). ``placed_by``
    is ``"number"`` or ``"statement"``. ``replaced`` are the numbers of the
    claims in force a revision claim wrote again, ``added`` how many revision
    blocks wrote again none, ``withdrawn`` ``(number, sentence, reason)`` per
    claim in force the revision withdrew, ``withdrawn_by_rule`` the same for
    each a blocking line named and the revision left unanswered (with its
    claims, ``ruled_claims``), ``carried`` ``(number, sentence)`` per claim in
    force carried forward, ``unread`` how many withdrawing lines were not read
    exactly (the claims they may name are carried), ``unplaced`` the round's
    claim references that name no claim and may mean this analyst's
    (``debate_facts.UnplacedClaims``): no claim is withdrawn by rule on them;
    ``not_spoken_to`` ``(number, sentence, line, reference)`` per claim
    the merge neither replaced nor withdrew that a blocking line named
    without speaking to it: the line withdraws nothing of it by rule, and
    its mark stays on it; ``owned`` the round's claim
    numbers written for no analyst that are read as this analyst's
    (``debate_facts.OwnedClaim``); ``numbering`` ``(a number the revision's
    text may name a claim by, its number in the merged answer)``
    (:func:`_numbering`, :func:`numbering_key`); ``beside`` ``(number,
    sentence, its number in the merged answer of the block that states it
    again, the values that block leaves out)`` per claim carried only
    because the block that restates it lacks a value of it
    (:func:`_by_statement`); ``corrected`` ``(number, sentence, its number in
    the answer that stands of the block that replaces it, the old values, the
    new ones)`` per claim replaced by a block that names another value of the
    same kind in place of one of its own (:func:`_corrections`);
    ``unnamed`` ``(number, the values)`` per claim replaced by a block that
    leaves out values still stated elsewhere, no correction;
    ``restated_by`` ``(number, its number in the answer that stands of the
    block that replaces it)`` per claim in ``replaced``, also where that
    block stands at another claim's place (:func:`_restated_best`);
    ``held_unread`` ``(number, sentence, blocking lines, why)`` per claim the
    line rule would have withdrawn, carried with its lines because the
    revision began a claim the platform did not read (:func:`claims_left_unread`);
    ``no_claim_read`` whether no claim could be read in the revision, so the
    answer in force stands but for what it withdrew;
    ``set_aside`` ``(number, sentence, reason)`` per claim in force the
    revision both withdrew and wrote again: it stands as written again;
    ``not_in_force`` ``(first, last, reason)`` per number or range a
    ``WITHDRAW`` line names that the answer in force does not hold.
    """

    merged: Any | None = None
    placed_by: str = ""
    replaced: tuple[int, ...] = ()
    added: int = 0
    withdrawn: tuple[tuple[int, str, str], ...] = ()
    withdrawn_by_rule: tuple[tuple[int, str, str], ...] = ()
    ruled_claims: tuple[Any, ...] = ()
    carried: tuple[tuple[int, str], ...] = ()
    unread: int = 0
    before: int = 0
    after: int = 0
    unplaced: tuple[UnplacedClaims, ...] = ()
    not_spoken_to: tuple[tuple[int, str, int, str], ...] = ()
    owned: tuple[OwnedClaim, ...] = ()
    numbering: tuple[tuple[int, int], ...] = ()
    beside: tuple[tuple[int, str, int, tuple[str, ...]], ...] = ()
    restated_by: tuple[tuple[int, int], ...] = ()
    held_unread: tuple[tuple[int, str, tuple[int, ...], str], ...] = ()
    corrected: tuple[tuple[int, str, int, tuple[str, ...], tuple[str, ...]], ...] = ()
    unnamed: tuple[tuple[int, tuple[str, ...]], ...] = ()
    no_claim_read: bool = False
    set_aside: tuple[tuple[int, str, str], ...] = ()
    not_in_force: tuple[tuple[str, str, str], ...] = ()

    def _folded(self) -> list[tuple[int, list[int]]]:
        """``(claim of the answer that stands, the claims in force it alone writes again)``.

        Only where one claim replaces two or more: a claim that replaces one
        is that claim again.
        """
        groups: dict[int, list[int]] = {}
        for number, now in self.restated_by:
            groups.setdefault(now, []).append(number)
        return [(now, numbers) for now, numbers in sorted(groups.items()) if len(numbers) > 1]

    def _merge_sentence(self, whose: str) -> str:
        """The sentence that counts the merge of ``whose`` revision, or ``""`` where none carries.

        A revision no claim could be read in says that, whatever it carries.
        """
        unread = (
            f" {self.unread} line(s) that withdraw were not read exactly." if self.unread else ""
        )
        stand = _spans([n for n, _s in self.carried])
        if self.no_claim_read:
            return (
                f"{whose} holds no claim the platform could read: it withdrew "
                f"{len(self.withdrawn)} of the {self.before} claim(s) in force"
                + (f", and the others stand (claims {stand})." if stand else ".")
                + unread
            )
        if not self.carried:
            return ""
        how = "their numbers" if self.placed_by == "number" else "what they state"
        ruled = (
            f" and {len(self.withdrawn_by_rule)} were withdrawn by rule"
            if self.withdrawn_by_rule
            else ""
        )
        return (
            f"{whose} wrote {self.after - len(self.carried)} "
            f"claim(s) against {self.before} in force: by {how}, they restate "
            f"{len(self.replaced)} of those and add {self.added}; it withdrew "
            f"{len(self.withdrawn)}{ruled}, and the other {len(self.carried)} stand carried "
            f"forward unchanged (claims {stand} of its answer in force).{unread}"
        )

    def sentences(self, name: str, revision_round: int) -> list[str]:
        """The run summary's sentences: the merge, each withdrawal, each unplaced reference."""
        out: list[str] = []
        r = int(revision_round)
        whose = f"The {name} analyst's {revision_name(r)}"
        if counted := self._merge_sentence(whose):
            out.append(counted)
        for now, numbers in self._folded():
            out.append(
                f"{whose} writes claims {_spans(numbers)} of its "
                f"answer in force again in one claim, claim {now} of the answer that stands."
            )
        for number, sentence, now, was, new in self.corrected:
            out.append(corrected_sentence(name, r, number, sentence, now, was, new))
        if self.unnamed:
            out.append(unnamed_sentence(name, r, self.unnamed))
        for number, sentence, reason in self.withdrawn:
            out.append(
                defanged(
                    f"{whose} withdrew claim {number} "
                    f'("{sentence}")'
                    + (f": {reason.rstrip('.')}" if reason else " and gave no reason")
                    + "."
                )
            )
        for number, sentence, reason in self.set_aside:
            out.append(
                defanged(
                    f'{whose} withdrew claim {number} ("{sentence}")'
                    + (f" ({reason.rstrip('.')})" if reason else "")
                    + " and wrote it again: the claim written again stands and the withdrawal "
                    "is set aside."
                )
            )
        for low, high, reason in self.not_in_force:
            which = f"claim {low}" if low == high else f"claims {low}-{high}"
            out.append(
                defanged(
                    f"{whose} withdrew {which}, which its answer in force does not hold"
                    + (f": {reason.rstrip('.')}" if reason else "")
                    + "; nothing is taken out for it."
                )
            )
        for number, sentence, reason in self.withdrawn_by_rule:
            out.append(rule_sentence(name, r, number, sentence, reason))
        for number, sentence, lines, why in self.held_unread:
            out.append(held_unread_sentence(name, r, number, sentence, lines, why))
        for number, sentence, line, reference in self.not_spoken_to:
            out.append(not_spoken_sentence(name, r, number, sentence, line, reference))
        for number, sentence, now, addresses in self.beside:
            out.append(beside_sentence(name, r, number, sentence, now, addresses))
        for owned_claim in self.owned:
            out.append(owned_sentence(name, r, owned_claim))
        for unread_reference in self.unplaced:
            out.append(unplaced_sentence(name, r, unread_reference))
        return out


def held_unread_sentence(
    name: str, revision_round: int, number: int, sentence: str, lines: Sequence[int], why: str
) -> str:
    """The sentence for a claim kept from the line rule by a revision not read whole.

    ``why`` says what the revision's own record holds, in the platform's
    words (:func:`claims_unread_why_of`).
    """
    return defanged(
        f'Claim {int(number)} of the {name} analyst\'s answer in force ("{sentence}") is carried '
        f"with blocking line {_lines(lines)}: the {revision_name(revision_round)} {why}, "
        "so nothing is withdrawn by rule."
    )


def not_spoken_sentence(
    name: str, revision_round: int, number: int, sentence: str, line: int, reference: str
) -> str:
    """The sentence for a claim a blocking line names without speaking to it."""
    return defanged(
        f"Blocking line L{int(line)} of the round-{int(revision_round)} mediation names "
        f"{reference} of the {name} analyst; claim {number} of its answer in force "
        f'("{sentence}") shares no ledger id or address with it, so the line withdraws '
        "nothing of it by rule, and the claim is carried with the line's mark."
    )


def beside_sentence(
    name: str, revision_round: int, number: int, sentence: str, now: int, values: Sequence[str]
) -> str:
    """The sentence for a claim carried beside a block that states it without a value of it."""
    return defanged(
        f'Claim {int(number)} of the {name} analyst\'s answer in force ("{sentence}") is '
        "carried forward: the analyst's later wording is "
        f"{carried_beside_marker(revision_round, now, values)}."
    )


def corrected_sentence(
    name: str,
    revision_round: int,
    number: int,
    sentence: str,
    now: int,
    was: Sequence[str],
    new: Sequence[str],
) -> str:
    """The sentence for a claim replaced by the block that corrects a value of it."""
    return defanged(
        f"The {name} analyst's {revision_name(revision_round)} corrects claim {int(number)} of "
        f'its answer in force ("{sentence}") in claim {int(now)} of the answer that stands: '
        f"{', '.join(was)} -> {', '.join(new)}."
    )


def _tokens_of(block: _Block) -> frozenset[str]:
    """The ledger ids and addresses a claim block writes (``debate_facts.line_tokens``)."""
    return line_tokens(
        "\n".join(
            f"{getattr(c, 'claim', '') or ''}\n{getattr(c, 'evidence_ref', '') or ''}"
            for c in block.claims
        )
    )


def unnamed_sentence(
    name: str, revision_round: int, unnamed: Sequence[tuple[int, Sequence[str]]]
) -> str:
    """One sentence for every claim written again without a value that still stands elsewhere."""
    rows = ", ".join(f"claim {int(number)} ({', '.join(values)})" for number, values in unnamed)
    return defanged(
        f"Claims of the {name} analyst's answer in force, written again by the "
        f"{revision_name(revision_round)}, no longer name: {rows}."
    )


def unplaced_sentence(name: str, revision_round: int, reference: UnplacedClaims) -> str:
    """The sentence for a claim reference that names no claim: never acted on in silence.

    Said in the merge of each analyst it may mean
    (``ClaimReferences.unplaced_for``), in the same words where no analyst is
    read for it, and kept once by the run summary; "Blocking line" only for a
    line whose blocking mark was read.
    """
    head = (
        f"{'Blocking line' if reference.marked else 'Line'} L{int(reference.line)} of the "
        f"round-{int(revision_round)} mediation writes {reference.claims}"
    )
    if reference.why == RANGE_NOT_READ:
        return (
            f"{head} of the {name} analyst, {reference.why}: no claim of it is withdrawn by rule "
            "on that reference."
        )
    return f"{head} and {reference.why}: no claim is withdrawn by rule on that reference."


def _own_numbers(revised: Sequence[_Block]) -> list[int] | None:
    """The numbers the revision's headings gave its claim blocks, or ``None``.

    Read only where every block wrote one: a revision that wrote none, or
    some only, has no numbers read, and no key is written for it. A number
    written on two blocks is read for the first only (:func:`_numbering`).
    """
    written = [_written_number(block) for block in revised]
    if any(n is None for n in written):
        return None
    return [int(n or 0) for n in written]


def _numbering(
    placed_by: str,
    revised: Sequence[_Block],
    kept: Sequence[int],
    merged: Sequence[Any],
    carried_ids: Mapping[int, int],
) -> tuple[tuple[int, int], ...]:
    """``(a number the revision's text may name a claim by, its number in the merged answer)``.

    Placed by number, the revision numbers claims as the answer in force
    does: every claim carried keeps its number there, and every block its
    written one. Placed by statement, only the revision's blocks have
    numbers of the revision's own (:func:`_own_numbers`). One mapping per
    number, either way: a number written on two blocks maps the first, in
    the revision's order, which is the text's own block (a claim kept from a
    first answer is put back after the retry's blocks); the revision's
    blocks come before the claims carried. Sorted.
    """
    at = {id(block.claims[0]): block.number for block in _blocks(merged)}
    if placed_by == "number":
        own: list[int | None] = [_written_number(block) for block in revised]
    else:
        own = list(_own_numbers(revised) or [])
        if not own:
            return ()
    found: list[tuple[int, int]] = [
        (int(own[index] or 0), at[id(revised[index].claims[0])])
        for index in sorted(kept)
        if own[index] is not None and id(revised[index].claims[0]) in at
    ]
    if placed_by == "number":
        found += [(n, at[i]) for n, i in carried_ids.items() if i in at]
    first: dict[int, int] = {}
    for number, now in found:
        first.setdefault(number, now)
    return tuple(sorted(first.items()))


def numbering_key(merge: RevisionMerge) -> str:
    """The sentence that maps the numbers the revision text uses onto the merged ones, or ``""``.

    Said only where some number differs. Placed by number, the revision
    names claims by the numbers of the answer it revised: every one that
    moved is listed, carried claims included, and every claim withdrawn is
    named. Placed by statement, it names them by its own numbers: every
    pair is listed, and a number not listed names no claim the platform
    read from the revision.
    """
    moved = [(own, now) for own, now in merge.numbering if own != now]
    if not moved:
        return ""
    if merge.placed_by == "number":
        pairs = "; ".join(f"its claim {own} is claim {now}" for own, now in moved)
        gone = sorted({n for n, _s, _r in (*merge.withdrawn, *merge.withdrawn_by_rule)})
        withdrawn = (
            f" Claim{'s' if len(gone) != 1 else ''} {_spans(gone)} of that answer "
            f"{'were' if len(gone) != 1 else 'was'} withdrawn."
            if gone
            else ""
        )
        return (
            "(The text below names this analyst's claims by their numbers in the answer it "
            f"revised. In the numbering above, {pairs}; every other number is the same."
            f"{withdrawn})"
        )
    pairs = "; ".join(f"its claim {own} is claim {now}" for own, now in merge.numbering)
    return (
        "(The text below names this analyst's claims by the numbers its revision gave them. "
        f"In the numbering above, {pairs}. A number not listed names no claim the platform read "
        "from the revision.)"
    )


def with_numbering_key(text: str, merge: RevisionMerge) -> str:
    """``text`` with :func:`numbering_key` right after the line that opens what it wrote besides.

    A text without that line, or a merge whose numbers all agree, is
    returned as it is.
    """
    from malspark.agents.base_agent import WRITTEN_BESIDES_CLAIMS

    key = numbering_key(merge)
    head = f"\n{WRITTEN_BESIDES_CLAIMS}\n"
    if not key or head not in text:
        return text
    at = text.index(head) + len(head)
    return f"{text[:at]}{key}\n{text[at:]}"


def owned_sentence(name: str, revision_round: int, owned: OwnedClaim) -> str:
    """The sentence for a claim number written for no analyst and read for its owner."""
    shared = int(owned.shared)
    return (
        f"{'Blocking line' if owned.marked else 'Line'} L{int(owned.line)} of the "
        f"round-{int(revision_round)} mediation writes claim {int(owned.claim)} with no analyst "
        f"named for it; it is read as claim {int(owned.claim)} of the {name} analyst, the one "
        f"analyst the line may mean whose claim {int(owned.claim)} alone shares {shared} ledger "
        f"id{'s' if shared != 1 else ''} or address{'es' if shared != 1 else ''} with the line. "
        "Read so, it is carried with the line and never withdrawn by rule."
    )


def claim_tokens_by_number(isr: Any) -> dict[int, frozenset[str]]:
    """``{claim number: the ledger ids and addresses its block writes}`` of an answer in force.

    Numbered by claim block, as the merge and the mediator number them
    (``validation.claim_block_indexes``); an answer with no claims has none.
    """
    claims = list(getattr(isr, "claims", None) or [])
    return {block.number: _tokens_of(block) for block in _blocks(claims)} if claims else {}


def rule_sentence(name: str, revision_round: int, number: int, sentence: str, reason: str) -> str:
    """The sentence for a claim withdrawn by rule, its network values defanged."""
    return defanged(
        f'Claim {number} of the {name} analyst\'s answer in force ("{sentence}") is withdrawn '
        f"by rule after the round-{int(revision_round)} revision: {reason}."
    )


class _Numbered(NamedTuple):
    """The claims in force a revision's written numbers name (:func:`_by_number`).

    ``placed`` is ``{revision block index: claim in force number}`` of the
    blocks that write their claim again or withdraw it, ``near`` the same of
    those that state no more of it than its technique id: the claim stands
    beside the block.
    """

    placed: dict[int, int]
    near: dict[int, int]


def _by_number(
    first: list[_Block],
    revision: list[_Block],
    readings: list[_Reading],
    withdrawn: Collection[int] = (),
) -> _Numbered | None:
    """The claims the revision's written numbers name (:class:`_Numbered`), or ``None``.

    ``None`` when a block wrote no number or one twice, a number naming a
    claim in force it does not restate, or the number of one claim over what
    another claim in force states (:class:`_Siblings`): then its numbers may
    not name the claims in force. A block under the number of a claim it
    restates writes that claim again, its values or not: the number names it.
    There a block also restates the claim whose sentence it writes but for the
    values (:func:`_same_but_for_values`), and the one whose technique id and
    half of whose words it writes (:func:`_half_worded`). One that writes the id
    and fewer of the words (:func:`_by_id_alone`) may be that claim in new words: it
    is ``near`` it where another block restates the claim its own number names, and
    the numbers name nothing where none does, or where that block writes another
    claim in force whose number the revision leaves out. A claim ``withdrawn``
    in the same answer is no other claim a block may write.
    """
    if not revision:
        return None
    by_number = {block.number: block for block in first}
    standing = [block for block in first if block.number not in withdrawn]
    siblings = _Siblings(standing, readings)
    placed: dict[int, int] = {}
    near: dict[int, int] = {}
    # Whether a block restates the claim its number names.
    confirmed = False
    seen: set[int] = set()
    sentences = {block.sentence: block.number for block in standing}
    for index, block in enumerate(revision):
        number = _written_number(block)
        if number is None or number in seen or number < 1:
            return None
        seen.add(number)
        moved = sentences.get(block.sentence)
        if moved is not None and moved != number:
            return None
        earlier = by_number.get(number)
        if earlier is None:
            continue
        if not _declares_withdrawal(block.claims[0]):
            if earlier.sentence != block.sentence:
                if siblings.another(earlier, index) is not None:
                    return None
                if not (
                    _block_restates(earlier, readings[index])
                    or _same_but_for_values(earlier, readings[index])
                    or _half_worded(earlier, readings[index])
                ):
                    if not _by_id_alone(earlier, readings[index]):
                        return None
                    near[index] = number
                    continue
            confirmed = True
        placed[index] = number
    unwritten = [block for block in standing if block.number not in seen]
    if any(_block_restates(other, readings[index]) for index in near for other in unwritten):
        return None
    return _Numbered(placed, near) if confirmed or not near else None


def _partly_numbered(
    first: list[_Block],
    revision: list[_Block],
    readings: list[_Reading],
    withdrawn: Collection[int] = (),
) -> list[_Reading]:
    """``readings``, each block that names a claim in force, or a new one, by its number told so.

    Read where some blocks wrote a number and others none, and only when the
    numbers written would place their blocks by themselves (:func:`_by_number`):
    a number that names no claim its block restates says the revision numbers
    its own claims, and then none is read.
    """
    written = [i for i, block in enumerate(revision) if _written_number(block) is not None]
    if not written or len(written) == len(revision):
        return readings
    numbered = _by_number(
        first, [revision[i] for i in written], [readings[i] for i in written], withdrawn
    )
    if numbered is None:
        return readings
    past = max((block.number for block in first), default=0)
    adds = {i for i in written if (_written_number(revision[i]) or 0) > past}
    names = {
        written[at]: number
        for at, number in numbered.placed.items()
        if not _declares_withdrawal(revision[written[at]].claims[0])
    }
    near = {written[at]: number for at, number in numbered.near.items()}
    return [
        replace(reading, names=names.get(i), adds=i in adds, near=near.get(i))
        for i, reading in enumerate(readings)
    ]


class StatementPlacement(NamedTuple):
    """What a revision placed by what it states does to the claims in force.

    The four values every statement reader (:func:`_by_statement`, and any
    rule put in its place, such as the earlier rule a stored-run replay
    merges under) gives :func:`merge_revision`: ``restated``, the numbers of
    the claims in force a block restates; ``target``, ``{revision block
    index: the claim in force number it stands at}``; ``beside``, ``{claim
    in force number: (the block that restates it, the values of it that block
    does not state)}``; ``by``, ``{claim in force number restated: the index
    of the block that replaces it}``.
    """

    restated: set[int]
    target: dict[int, int]
    beside: dict[int, tuple[int, tuple[str, ...]]]
    by: dict[int, int]


def _replacing(
    earlier: _Block,
    changes: Mapping[int, _Change],
    stated: frozenset[int],
    readings: Sequence[_Reading],
) -> int | None:
    """The block that replaces ``earlier`` by naming all it is about, or by splitting it.

    ``changes`` are the blocks that restate it, each with what it changes. A
    block that names all the claim is about is taken first, one that states
    the claim's numbers too before one that does not; then one that leaves out
    only values other blocks state and names nothing the claim does not.
    """
    whole = [index for index, change in changes.items() if not change.left]
    if whole:
        numbers = claim_identity(earlier.sentence).numbers
        return next(
            (i for i in whole if all(_says(n, readings[i]) for n in numbers)),
            whole[0],
        )
    for index, change in changes.items():
        if not change.new and _held_elsewhere(change.left, stated, readings):
            return index
    return None


def _by_statement(
    first: list[_Block],
    readings: list[_Reading],
    stated: frozenset[int],
    answered: frozenset[int] = frozenset(),
    withdrawn: Collection[int] = (),
) -> StatementPlacement:
    """The claims in force the revision's blocks restate (:class:`StatementPlacement`).

    A block that restates a claim (:func:`_restating`) and names all it is
    about, or splits it, replaces it (:func:`_replacing`). One that corrects a
    value of it (:attr:`_Change.corrects`) replaces it where the form leaves no
    doubt which claim it corrects: no other block may correct the claim, and
    the block neither writes nor may correct another. Every other claim a block
    restates is in ``beside``, with the values that block leaves out: it is
    carried, beside that block. So is a claim that states a technique id alone
    and half of whose words a block writes with that id (:func:`_half_worded`):
    too few to replace it, and one whose number a block writes in fewer words
    still (``_Reading.near``). A block that names the
    claim by its number replaces it whatever value it changes. A claim of
    ``answered`` (one a blocking line of the round's mediation speaks to
    itself, :func:`_answered_by_a_block`) is asked no value: the block
    that restates it best (:func:`_restated_best`) is the revision's answer
    to the line, and replaces it. A claim ``withdrawn`` in the same answer is
    no other claim a block may write, and no block corrects it: the withdrawal
    stands, and a block that writes it or may correct it corrects no other. A
    block numbered past the last claim adds one (``_Reading.adds``) and
    corrects none, nor does one ``near`` the claim of its number. ``by`` is
    ``{claim in force number restated: the index of the block that replaces
    it}``, also where that block stands at another claim's place.

    Every claim in force is read against every block, so the cost grows with
    the two counts multiplied. What bounds it is what a model writes in one
    answer. Where a retry is read for a claim that holds no value, at most
    :data:`_NEAR_READ` near blocks are read (:class:`Rewritings`); past them
    none is said to write the claim again, and the analyst is asked.
    """
    siblings = _Siblings([b for b in first if b.number not in withdrawn], readings)
    named = {
        reading.names: index for index, reading in enumerate(readings) if reading.names is not None
    }
    near = {
        reading.near: index for index, reading in enumerate(readings) if reading.near is not None
    }
    by: dict[int, int] = {}
    # Per claim no block replaces outright, the blocks that restate it.
    open_to: dict[int, dict[int, _Change]] = {}
    beside: dict[int, tuple[int, tuple[str, ...]]] = {}
    for earlier in first:
        index = named.get(earlier.number)
        if index is None and earlier.number in answered:
            index = _restated_best(earlier, readings, siblings)
        elif index is None:
            whole = _read(earlier)
            changes = {
                i: _change(earlier, whole, readings[i], siblings.name_doubted(earlier, i))
                for i in _restating(earlier, readings, siblings)
            }
            index = _replacing(earlier, changes, stated, readings)
            if index is None and changes:
                open_to[earlier.number] = changes
        if index is not None:
            by[earlier.number] = index
        elif earlier.number not in open_to:
            half = [near[earlier.number]] if earlier.number in near else []
            half = half or [
                i
                for i, reading in enumerate(readings)
                if _half_worded(earlier, reading) and siblings.another(earlier, i) is None
            ]
            if half:
                index = max(half, key=lambda i: _share_of_words(earlier, readings[i]))
                left = _left_out(earlier, readings[index])
                beside[earlier.number] = (index, tuple(left.values()))
    writes = set(by.values())
    correcting = {
        number: [
            i
            for i, change in changes.items()
            if change.corrects and not readings[i].adds and readings[i].near is None
        ]
        for number, changes in open_to.items()
    }
    corrects = Counter(index for indexes in correcting.values() for index in indexes)
    for number, changes in open_to.items():
        indexes = correcting.get(number, [])
        if (
            number not in withdrawn
            and len(indexes) == 1
            and corrects[indexes[0]] == 1
            and indexes[0] not in writes
        ):
            by[number] = indexes[0]
            continue
        index = next(iter(indexes or changes))
        beside[number] = (index, tuple(changes[index].left.values()))
    target: dict[int, int] = {}
    for number in sorted(by):
        target.setdefault(by[number], number)
    return StatementPlacement(set(by), target, beside, by)


def _numbers_changed(earlier: _Block, whole: _Reading, reading: _Reading) -> tuple[str, str] | None:
    """The one number a block changes in ``earlier`` and the one it writes instead, or ``None``.

    Decimals and small hex values: a code address is no number here. Only
    where the two sentences are the same but for the values they name
    (:func:`_same_but_for_values`): a number of another sentence corrects none.
    """

    def numbers(sentence: str) -> list[str]:
        return [
            n
            for n in sorted(claim_identity(sentence).numbers)
            if not n.startswith("0x") or int(n, 16) < LEAST_ADDRESS
        ]

    if not _same_but_for_values(earlier, reading):
        return None
    was = [n for n in numbers(earlier.sentence) if not _says(n, reading)]
    now = [n for n in numbers(reading.sentence) if not _says(n, whole)]
    return (was[0], now[0]) if len(was) == 1 and len(now) == 1 else None


def _still_stands(value: str, elsewhere: Any) -> bool:
    """Whether ``value`` stands in the text ``elsewhere``, a number in groups as one number.

    Its parts apart ("731,552" and "440" for "731,440") are enough not to call it
    gone, and not enough to say that it stands.
    """
    sought = _sought(value)
    if sought.listed:
        return sought.number in elsewhere.numbers
    return _is_stated(value, elsewhere)


def _corrections(
    first: Sequence[_Block],
    readings: Sequence[_Reading],
    by: Mapping[int, int],
    carried: Sequence[_Block],
    answer: str,
    revision_round: int,
) -> tuple[
    list[tuple[int, int, tuple[str, ...], tuple[str, ...]]], list[tuple[int, tuple[str, ...]]]
]:
    """The claims replaced with a value changed, and those with a value left out, in order.

    First ``(claim in force, the block that replaces it, the old values, the
    new ones)``. ``by`` is the block per claim replaced. Every value left out
    for one of the same kind is a row, wherever else the old one still stands.
    A number changed for another (:func:`_numbers_changed`) is one only where the old
    number still stands in the answer or in a claim ``carried``: one that left
    it is recorded with the values the answer no longer states
    (``claim_drops.dropped_values``). Then ``(claim in force, the
    values)`` for every other value the replaced sentence names
    (``claim_drops.values_as_written``, the round's own number aside) that the
    block states in no spelling the reader knows, and that still stands
    elsewhere: of those too, the ones that left the answer are recorded there.
    """
    rows: list[tuple[int, int, tuple[str, ...], tuple[str, ...]]] = []
    unnamed: list[tuple[int, tuple[str, ...]]] = []
    elsewhere: Any = None
    for block in first:
        index = by.get(block.number)
        if index is None or block.sentence == readings[index].sentence:
            continue
        whole = _read(block)
        change = _change(block, whole, readings[index])
        was = [value for old, _new in change.pairs for value in old]
        new = [value for _old, put in change.pairs for value in put]
        gone = {
            value: written
            for value, written in values_as_written(block.sentence).items()
            if written not in was
            and value != str(revision_round)
            and not _says(value, readings[index])
        }
        if gone:
            if elsewhere is None:
                elsewhere = _searched("\n".join([answer, *(_text_of(b) for b in carried)]))
            gone = {v: w for v, w in gone.items() if _still_stands(v, elsewhere)}
        numbers = _numbers_changed(block, whole, readings[index])
        if numbers is not None and gone.pop(numbers[0], None) is not None:
            was.append(numbers[0])
            new.append(numbers[1])
        if was:
            rows.append((block.number, index, tuple(was), tuple(new)))
        if gone:
            unnamed.append((block.number, tuple(gone.values())))
    return rows, unnamed


# Digits past this many name no claim of any answer: the number is read as
# lying past the last claim, never converted.
_CLAIM_NUMBER_DIGITS = 6


def _claim_bound(digits: str) -> int:
    """The claim number ``digits`` write; an end too long to be one lies past every claim."""
    kept = digits.lstrip("0") or "0"
    return int(kept) if len(kept) <= _CLAIM_NUMBER_DIGITS else 10**_CLAIM_NUMBER_DIGITS


def _known_in(low: str, high: str, ordered: Sequence[int]) -> Sequence[int]:
    """The claim numbers of ``ordered`` (sorted) a withdrawn range ``low``-``high`` holds.

    A range is read against the claims there are, so its cost is theirs, never
    its width; a reversed range holds none, and an end too long to be a claim
    number lies past the last claim.
    """
    a, b = _claim_bound(low), _claim_bound(high)
    if a > b:
        return ()
    return ordered[bisect.bisect_left(ordered, a) : bisect.bisect_right(ordered, b)]


@dataclass(frozen=True)
class _Speaking:
    """What the blocking lines of the round's mediation that name one claim say to it.

    ``rows`` are the lines that name the claim, its contest mark,
    ``unspoken`` ``(line, reference)`` per blocking line that names it
    without speaking to it,
    ``ruling`` the blocking lines whose rule reaches it, and ``itself`` those
    of them that speak to the claim itself (:func:`_speaking_lines`).
    """

    rows: list[NamingLine]
    unspoken: list[tuple[int, str]]
    ruling: list[int]
    itself: list[int]


def _speaking_lines(
    block: _Block,
    named: Mapping[int, Sequence[NamingLine]],
    expanded: Mapping[int, Sequence[ExpandedNaming]],
    clauses: Mapping[int, Sequence[NamingClause]],
    anchored: Mapping[int, frozenset[int]],
) -> _Speaking:
    """What each blocking line that names the claim says to it (:class:`_Speaking`).

    A blocking line anchored by a claim it names (``anchored``,
    :func:`anchored_lines`) speaks only to the claims that anchor it, and to
    each of them itself: the claim shares a ledger id or a value with the
    whole line, or the line quotes its sentence. A line no claim anchors
    speaks to no claim itself; its rule reaches every claim it names, except
    one it reaches only through a range or a list (``expanded``) that shares
    no ledger id or address with the reference's clause. A line whose rule
    does not reach the claim never withdraws it by rule and asks no block to
    answer it; the claim keeps the line's mark.
    """
    rows = list(named.get(block.number, ()))
    blocking = sorted({line for line, blocks in rows if blocks})
    references = {c.line: c.reference for c in clauses.get(block.number, ())}
    reaching = {e.line: e for e in expanded.get(block.number, ())}
    unspoken: list[tuple[int, str]] = []
    for n in blocking:
        if n in anchored:
            if block.number not in anchored[n]:
                unspoken.append((n, references.get(n, f"claim {block.number}")))
        elif n in reaching and not reaching[n].tokens & _tokens_of(block):
            unspoken.append((n, reaching[n].reference))
    silent = {n for n, _r in unspoken}
    ruling = [n for n in blocking if n not in silent]
    return _Speaking(
        rows=rows,
        unspoken=unspoken,
        ruling=ruling,
        itself=[n for n in ruling if n in anchored],
    )


# The consecutive words of a claim's sentence a line must write to speak to
# a claim that shares no ledger id or value with it: a quotation of the
# claim, not words any two claims share.
SPEAKING_RUN_WORDS = 4
# A word, for the runs of words a line and a claim's sentence share.
_RUN_WORD_RE = re.compile(r"[\w'’]++")


def _runs(text: str) -> set[tuple[str, ...]]:
    """Every run of :data:`SPEAKING_RUN_WORDS` consecutive words of ``text``, folded."""
    words = [w.lower() for w in _RUN_WORD_RE.findall(text)]
    return {
        tuple(words[i : i + SPEAKING_RUN_WORDS]) for i in range(len(words) - SPEAKING_RUN_WORDS + 1)
    }


# A line's ``[analysts: ...]`` field: names, never what the line says.
_ANALYSTS_FIELD_RE = re.compile(r"\[\s*+analysts?\s*+:[^\[\]]*+\]", re.IGNORECASE)


def anchored_lines(
    lines: Sequence[str],
    named: Mapping[str, Mapping[int, Sequence[NamingLine]]],
    in_force: Mapping[str, Any],
) -> dict[str, dict[int, frozenset[int]]]:
    """Per analyst, per line a claim anchors, the claims of that analyst that anchor it.

    ``named`` is ``{analyst: {claim number: [(line, blocking), ...]}}``
    (``debate_facts.claims_named_by_lines``) and ``in_force`` each analyst's
    answer in force. A claim anchors a line it is named by when it shares
    with the whole line, its field left out, a ledger id or a value
    (:func:`_counted_values`, stated as :func:`_block_restates` reads values: an
    address, a number), or when the line writes a run of
    :data:`SPEAKING_RUN_WORDS` consecutive words of its sentence: the line
    quotes it. Content words take no part otherwise. A line is listed for
    every analyst it names a claim of, as soon as one claim of any analyst
    anchors it; a line no claim anchors is listed for none. Each line is read once and
    each claim's values and runs once, so the cost is the lines' and the
    references' length.
    """
    blocks: dict[str, dict[int, _Block]] = {}
    for name, isr in in_force.items():
        claims = list(getattr(isr, "claims", None) or [])
        if claims:
            blocks[name] = {block.number: block for block in _blocks(claims)}
    by_line: dict[int, list[tuple[str, int]]] = {}
    for name, rows in named.items():
        for number, naming in rows.items():
            for line, _blocks_it in naming:
                by_line.setdefault(int(line), []).append((name, int(number)))
    values: dict[tuple[str, int], tuple[frozenset[str], frozenset[str]]] = {}
    runs: dict[tuple[str, int], set[tuple[str, ...]]] = {}
    out: dict[str, dict[int, frozenset[int]]] = {}
    for line, refs in by_line.items():
        if not 0 < line <= len(lines):
            continue
        text = _ANALYSTS_FIELD_RE.sub(" ", without_line_mark(str(lines[line - 1])))
        reading = _reading(_searched(text), frozenset(), frozenset())
        ids = _entry_ids(text)
        anchors: set[tuple[str, int]] = set()
        for ref in dict.fromkeys(refs):
            block = blocks.get(ref[0], {}).get(ref[1])
            if block is None:
                continue
            if ref not in values:
                values[ref] = (_entry_ids(_text_of(block)), _counted_values(block))
            own_ids, own_values = values[ref]
            if own_ids & ids or _stated(own_values, reading):
                anchors.add(ref)
        written = _runs(text)
        for ref in dict.fromkeys(refs):
            block = blocks.get(ref[0], {}).get(ref[1])
            if block is None or ref in anchors:
                continue
            if ref not in runs:
                runs[ref] = _runs(block.sentence)
            if not written.isdisjoint(runs[ref]):
                anchors.add(ref)
        if not anchors:
            continue
        for name in {name for name, _n in refs}:
            out.setdefault(name, {})[line] = frozenset(n for who, n in anchors if who == name)
    return out


def claims_named_in_force(
    lines: Sequence[str], participants: Sequence[str], in_force: Mapping[str, Any]
) -> Any:
    """``debate_facts.claims_named_by_lines`` read against the answers in force, with its anchors.

    The claim numbers each line names per analyst (the owners read from
    ``in_force``), each analyst's rows carrying the lines its claims anchor
    or leave silent (``NamedClaims.anchored``, :func:`anchored_lines`).
    """
    named = claims_named_by_lines(
        lines,
        participants,
        {name: claim_tokens_by_number(isr) for name, isr in in_force.items()},
    )
    for name, lines_of in anchored_lines(lines, named, in_force).items():
        rows = named.get(name)
        if rows is not None and hasattr(rows, "anchored"):
            rows.anchored = lines_of
    return named


def claims_a_line_rules_on(in_force: Any, named: Any) -> tuple[int, ...]:
    """The claims of ``in_force`` a blocking line withdraws where a revision leaves them unanswered.

    ``named`` is one analyst's rows of :func:`claims_named_in_force`; the
    numbers are those the merge's line rule reaches (:func:`_speaking_lines`).
    """
    if not named:
        return ()
    parts = [dict(getattr(named, part, {}) or {}) for part in ("expanded", "clauses", "anchored")]
    return tuple(
        block.number
        for block in _blocks(list(getattr(in_force, "claims", None) or []))
        if _speaking_lines(block, named, *parts).ruling
    )


def claim_sentences(claims: Sequence[Any]) -> list[str]:
    """The sentence of each claim block of ``claims``, in order, each block once."""
    return [block.sentence for block in _blocks(claims)]


def claims_left_unread(answer: str) -> int:
    """How many claims ``answer`` began that its reading did not read.

    The revision's own reading of its claim blocks
    (``base_agent.read_claim_blocks``): the claims begun and not read
    (``ClaimRead.unread``, a block whose confidence cannot be read among
    them) and the blocks that state no confidence. A note that parts of the
    input were not analysed is no claim begun, and counts nothing.
    """
    from malspark.agents.base_agent import read_claim_blocks

    reading = read_claim_blocks(str(answer or ""))
    return int(reading.unread) + int(reading.without_confidence)


def claims_left_unread_of(isr: Any) -> int:
    """How many claims a revision began that its own reading left unread, as its answer holds it.

    What the answer holds after its validation turn: one where it carries a
    reason that claims it began were not read (``AgentISR.claims_unread_reason``,
    set from the reader's own count, ``ClaimRead.unread``, which counts a claim
    begun under a heading the reader does not read; a note that parts of the
    input were not analysed among them), and each
    block that stated no confidence (``AgentISR.blocks_without_confidence``).
    The text is not read again: this is the count the revision node gives
    :func:`merge_revision`.
    """
    reason = 1 if str(getattr(isr, "claims_unread_reason", "") or "").strip() else 0
    return reason + max(0, int(getattr(isr, "blocks_without_confidence", 0) or 0))


# How the run summary says why a revision's claims were not all read, per
# what its own record holds (:func:`claims_unread_why_of`): its words, never
# the record's, which may quote what the model wrote.
UNREAD_BLOCKS_WHY = "began claim blocks the platform did not read"
PARTS_NOT_ANALYSED_WHY = "states that parts of the input were not analysed"
OTHER_UNREAD_WHY = "records a reason its answer is not read whole"


def claims_unread_why_of(isr: Any) -> str:
    """Why the revision's own record says its claims were not all read, in the platform's words.

    A block that stated no confidence, or the sentence the reader records
    for claim blocks begun and not read (``base_agent.CLAIMS_UNREAD_CLOSING``),
    is :data:`UNREAD_BLOCKS_WHY`; the sentence for parts of the input an
    answer merged from parts does not cover
    (``base_agent.PARTS_NOT_ANALYSED_CLOSING``) is
    :data:`PARTS_NOT_ANALYSED_WHY`; both are joined. Any other reason is
    :data:`OTHER_UNREAD_WHY`, and none is ``""``.
    """
    from malspark.agents.base_agent import CLAIMS_UNREAD_CLOSING, PARTS_NOT_ANALYSED_CLOSING

    reason = str(getattr(isr, "claims_unread_reason", "") or "")
    blocks = int(getattr(isr, "blocks_without_confidence", 0) or 0) > 0
    found: list[str] = []
    if blocks or CLAIMS_UNREAD_CLOSING in reason:
        found.append(UNREAD_BLOCKS_WHY)
    if PARTS_NOT_ANALYSED_CLOSING in reason:
        found.append(PARTS_NOT_ANALYSED_WHY)
    if reason.strip() and not found:
        found.append(OTHER_UNREAD_WHY)
    return " and ".join(found)


def _not_in_force(
    claims: Sequence[tuple[str, str, str]], held: int
) -> tuple[tuple[str, str, str], ...]:
    """The part of each withdrawn number or range that names none of the ``held`` claims in force.

    ``(first, last, reason)`` as the line wrote the digits. Of a range that
    begins inside the answer in force, the part past its last claim; a range
    written backwards holds no claim and is given whole.
    """
    out: list[tuple[str, str, str]] = []
    for low, high, reason in claims:
        first, last = _claim_bound(low), _claim_bound(high)
        if first > last or last < 1:
            out.append((low, high, reason))
        elif last > held:
            out.append((low if first > held else str(held + 1), high, reason))
    return tuple(out)


def _kept_with(in_force: Any, claims: Sequence[Any], revision: Any, revision_round: int) -> Any:
    """The answer in force with ``claims`` left of its own, and what ``revision`` wrote beside.

    Its findings, artifacts, open questions and disputes stand
    (``nodes.answer_with_retry_additions``). The texts recorded on it are of
    the answer before this turn and are left off.
    """
    from malspark.pipeline.nodes import answer_with_retry_additions

    kept = answer_with_retry_additions(
        in_force.model_copy(update={"claims": list(claims)}), revision, revision_round
    )
    kept.note_answer_text("")
    kept.note_report_in_force("")
    return kept


# Why nothing is withdrawn by rule after a revision no claim could be read in.
NO_CLAIM_READ_WHY = "holds no claim the platform could read"


def _later_wording(
    block: _Block,
    first: Sequence[_Block],
    replaced_by: Mapping[int, int],
    revised: Sequence[_Block],
    copies: Mapping[int, Sequence[Any]],
) -> tuple[Any, tuple[str, ...]] | None:
    """The later wording an earlier merge set beside ``block``, as it stands now, or ``None``.

    ``(its first claim in the merged answer, the values of block it does not
    state)``. The mark names it by its number in the answer in force
    (``isr_models.carried_beside_number``); it stands where this merge carried
    it (``copies``) or a block replaced it. ``None`` where there is no mark,
    where it was withdrawn, or where it now states all ``block`` names; a
    claim that names nothing keeps its mark while the two stand.
    """
    named = carried_beside_number(getattr(block.claims[0], "carried_beside", ""))
    if named is None or not 1 <= named <= len(first):
        return None
    if named in replaced_by:
        later = revised[replaced_by[named]]
    elif named in copies:
        later = _Block(number=named, claims=list(copies[named]))
    else:
        return None
    reading = _read(later)
    left = tuple(w for v, w in block.subject.items() if not _says(v, reading))
    return (later.claims[0], left) if left or not block.subject else None


def merge_revision(
    in_force: Any,
    revision: Any,
    answer: str,
    revision_round: int,
    named: Mapping[int, Sequence[NamingLine]] | None = None,
    unplaced: Sequence[UnplacedClaims] | None = None,
    expanded: Mapping[int, Sequence[ExpandedNaming]] | None = None,
    owned: Sequence[OwnedClaim] | None = None,
    claims_unread: int | None = None,
) -> RevisionMerge:
    """``revision`` merged into ``in_force`` by claim (:class:`RevisionMerge`).

    ``answer`` is the revision as written, its ``WITHDRAW`` lines included.
    ``named`` is, per claim number of the answer in force, each line of the
    round's mediation that named it (``debate_facts.claims_named_by_lines``),
    and ``unplaced`` each reference of those lines that names no claim and
    that this merge states (``ClaimReferences.unplaced_for``): it withdraws
    nothing. A blocking line that a claim it names anchors
    (``NamedClaims.anchored``, :func:`claims_named_in_force`) speaks only to
    the claims that anchor it; one no claim anchors speaks to every claim it
    names, except one it reaches only by the newer reading, a range or a
    list going on (``expanded``, ``ClaimReferences.expanded_for``), that
    shares no ledger id or address with the reference's clause. A blocking
    line that does not speak to a claim withdraws nothing of it by rule,
    keeps the line's mark on it, and that is stated. ``owned`` is each claim
    number written for no analyst that the lines' reading read as this
    analyst's: it is stated.
    Where ``unplaced``, ``expanded`` or ``owned`` is not given, it is read
    from ``named`` (``debate_facts.NamedClaims``). ``claims_unread`` is how
    many claims the revision began and its reading did not read, as the
    caller holds it (:func:`claims_left_unread_of`); given, the text is not
    read again. Not given, by a caller that holds no reading of its own, it
    is read once from ``answer`` (:func:`claims_left_unread`). With one or
    more, nothing is withdrawn by rule. ``in_force`` is not changed.

    A revision no claim can be read in, where claims are in force, leaves the
    answer in force standing: the claims its ``WITHDRAW`` lines name go, none
    is withdrawn by rule, and what it wrote beside claims is added
    (``nodes.answer_with_retry_additions``).
    """
    if unplaced is None:
        unplaced = tuple(getattr(named, "unplaced", ()) or ())
    owned = tuple(getattr(named, "owned", ()) or ()) if owned is None else tuple(owned)
    if expanded is None:
        expanded = dict(getattr(named, "expanded", {}) or {})
    clauses = dict(getattr(named, "clauses", {}) or {})
    anchored = dict(getattr(named, "anchored", {}) or {})
    first_claims = list(getattr(in_force, "claims", None) or [])
    revision_claims = list(getattr(revision, "claims", None) or [])
    first = _blocks(first_claims)
    # A range whose every claim lies past the answer in force names none of
    # its claims, and is no question about this merge.
    unplaced = tuple(u for u in unplaced if u.why != RANGE_NOT_READ or int(u.lowest) <= len(first))
    read = read_withdrawals(answer)
    not_in_force = _not_in_force(read.claims, len(first))
    if not first_claims:
        # An answer that only withdraws leaves whatever else is in force.
        only_withdraws = in_force is not None and not revision_claims and bool(read.claims)
        return RevisionMerge(
            merged=_kept_with(in_force, [], revision, revision_round) if only_withdraws else None,
            unplaced=unplaced,
            owned=owned,
            not_in_force=not_in_force,
        )
    no_claim_read = not revision_claims
    named = named or {}
    expanded = expanded or {}
    revised = _blocks(revision_claims)
    known = {block.number for block in first}
    withdrawn: dict[int, str] = {}
    ordered = sorted(known)
    for low, high, reason in read.claims:
        for number in _known_in(low, high, ordered):
            withdrawn.setdefault(number, reason)
    unread = read.unread
    disputes = [str(item) for item in getattr(revision, "dissent_items", None) or [] if item]
    # Per claim in force, the lines of the round's mediation that named it and
    # the blocking ones that speak to it (:func:`_speaking_lines`).
    speaking = {
        block.number: _speaking_lines(block, named, expanded, clauses, anchored) for block in first
    }
    # The analyst's own references in its disputes, read under the numbering
    # of the answer in force (``retry_merge.read_own_withdrawals``). The
    # disputes are read only where a blocking line reaches a claim: no other
    # merge asks what they say.
    asked = any(lines.ruling for lines in speaking.values())
    own = (
        read_own_withdrawals(
            disputes,
            getattr(in_force, "revision_round", None),
            tuple(getattr(named, "participants", ()) or ()),
        )
        if asked
        else OwnWithdrawals()
    )
    # The one place the own-withdrawal reading counts (:func:`_answered_by_a_block`).
    answered = _answered_by_a_block(
        {number: lines.itself for number, lines in speaking.items()}, own, ordered
    )
    # The disputes, read once: the line rule never withdraws a claim they
    # refer to, however the item reads (:func:`_disputes_read`).
    referred = _disputes_read(disputes if asked else [], own, ordered)

    readings = [_read(block) for block in revised]
    # The claims the answer withdraws, in a line or in a block under their own
    # number: none of them is another claim a block may write.
    gone = set(withdrawn)
    for block in revised:
        declared_number = _written_number(block)
        if declared_number in known and _declares_withdrawal(block.claims[0]):
            gone.add(int(declared_number or 0))
    numbered = _by_number(first, revised, readings, gone)
    if numbered is None:
        readings = _partly_numbered(first, revised, readings, gone)
    kept_blocks: list[int] = list(range(len(revised)))
    # Where each revision block stands in the merged answer: the number of
    # the claim in force it writes again; a block with none is added.
    target: dict[int, int] = {}
    written_again: set[int] = set()
    beside: dict[int, tuple[int, tuple[str, ...]]] = {}
    # Per claim in force written again, the index of the block that does.
    replaced_by: dict[int, int] = {}
    if numbered is not None:
        placed_by = "number"
        declared = 0
        for index, block in enumerate(revised):
            written = _written_number(block)
            if written in known and _declares_withdrawal(block.claims[0]):
                # A block under a claim's number that withdraws it: the
                # claim goes, with the block's sentence as the reason. The
                # reader counted its line as a withdrawal not read exactly.
                withdrawn.setdefault(int(written or 0), block.sentence)
                kept_blocks.remove(index)
                declared += 1
            elif index in numbered.placed:
                target[index] = numbered.placed[index]
            elif index in numbered.near:
                earlier = first[numbered.near[index] - 1]
                beside[earlier.number] = (
                    index,
                    tuple(_left_out(earlier, readings[index]).values()),
                )
        unread = max(0, unread - declared)
        written_again = set(target.values())
        replaced_by = {number: index for index, number in target.items()}
    else:
        placed_by = "statement"
        written_again, target, beside, replaced_by = _by_statement(
            first, readings, _stated_addresses(revised), answered, frozenset(withdrawn)
        )
    # A claim written again stands as written, whatever a line withdrew.
    set_aside = tuple(
        (block.number, block.sentence, withdrawn.pop(block.number))
        for block in first
        if block.number in written_again and block.number in withdrawn
    )

    # What the revision left unanswered: withdrawn by rule where a blocking
    # line named it and the revision's disputes do not argue it, carried
    # forward otherwise.
    ruled: dict[int, str] = {}
    contested: dict[int, list[int]] = {}
    not_spoken_to: list[tuple[int, str, int, str]] = []
    # Why the revision's reading left a claim it began unread, or "": then
    # nothing is withdrawn by rule (``held_unread``).
    left = claims_left_unread(answer) if claims_unread is None else int(claims_unread)
    # Given, the count is the revision's own record, and so is why
    # (:func:`claims_unread_why_of`); read from the text, it counts blocks.
    why = claims_unread_why_of(revision) if claims_unread is not None else ""
    begun_unread = (
        (why or f"began {left} claim block(s) the platform did not read") if left > 0 else ""
    )
    if no_claim_read and not begun_unread:
        begun_unread = NO_CLAIM_READ_WHY
    held_unread: list[tuple[int, str, tuple[int, ...], str]] = []
    for block in first:
        if block.number in written_again or block.number in withdrawn:
            continue
        on = speaking[block.number]
        lines, spoken = on.rows, on.ruling
        # A blocking line that does not speak to the claim withdraws nothing
        # of it and keeps its mark on it; the reference is stated.
        not_spoken_to.extend((block.number, block.sentence, n, ref) for n, ref in on.unspoken)
        if spoken and block.number in beside:
            # A block restates it without an address of it: the revision
            # wrote it again, so the line rule withdraws nothing; it is
            # carried beside that block, with the line that contested it.
            contested[block.number] = sorted({line for line, _b in lines})
        elif spoken and referred.refer_to(block):
            # The revision did not restate it but its disputes refer to it:
            # an answer, carried with the line that contested it.
            contested[block.number] = sorted({line for line, _b in lines})
        elif spoken and begun_unread:
            # The revision began a claim the platform did not read: it may be
            # this one restated, so the line rule withdraws nothing.
            contested[block.number] = sorted({line for line, _b in lines})
            held_unread.append((block.number, block.sentence, tuple(spoken), begun_unread))
        elif spoken:
            ruled[block.number] = (
                f"named by blocking line {_lines(spoken)} of the round-{int(revision_round)} "
                "mediation; the revision did not restate it"
            )
        elif lines:
            contested[block.number] = sorted({line for line, _b in lines})
    carried_blocks = [
        block
        for block in first
        if block.number not in written_again
        and block.number not in withdrawn
        and block.number not in ruled
    ]
    replaced = tuple(sorted(written_again))
    added = sum(1 for index in kept_blocks if index not in target)
    withdrawn_rows = tuple(
        (block.number, block.sentence, withdrawn[block.number])
        for block in first
        if block.number in withdrawn
    )
    ruled_blocks = [block for block in first if block.number in ruled]
    ruled_rows = tuple(
        (block.number, block.sentence, ruled[block.number]) for block in ruled_blocks
    )
    ruled_claims = tuple(claim for block in ruled_blocks for claim in block.claims)
    corrections, unnamed = _corrections(
        first, readings, replaced_by, carried_blocks, answer, int(revision_round)
    )
    sentence_of = {block.number: block.sentence for block in first}
    if not carried_blocks:
        return RevisionMerge(
            # Its last claim withdrawn, the answer in force keeps the rest.
            merged=_kept_with(in_force, [], revision, revision_round) if no_claim_read else None,
            set_aside=set_aside,
            not_in_force=not_in_force,
            placed_by=placed_by,
            replaced=replaced,
            added=added,
            withdrawn=withdrawn_rows,
            withdrawn_by_rule=ruled_rows,
            ruled_claims=ruled_claims,
            unread=unread,
            before=len(first),
            after=len(kept_blocks),
            unplaced=unplaced,
            not_spoken_to=tuple(not_spoken_to),
            held_unread=tuple(held_unread),
            owned=owned,
            restated_by=tuple(sorted((n, revised[i].number) for n, i in replaced_by.items())),
            corrected=tuple(
                (n, sentence_of[n], revised[i].number, was, new) for n, i, was, new in corrections
            ),
            unnamed=tuple(unnamed),
            no_claim_read=no_claim_read,
        )

    # In the order of the answer in force: each claim carried where it stood,
    # each revision block at the first claim it writes again, and the blocks
    # that write none again after them, in the revision's order.
    at: dict[int, list[int]] = {}
    for index in kept_blocks:
        if index in target:
            at.setdefault(target[index], []).append(index)
    claims: list[Any] = []
    carried_numbers = {block.number for block in carried_blocks}
    # The first claim each carried block stands with, for the numbering key.
    carried_ids: dict[int, int] = {}
    copies: dict[int, list[Any]] = {}
    for block in first:
        if block.number in carried_numbers:
            for claim in block.claims:
                copy = claim.model_copy()
                # The earliest round that carried it is kept.
                if getattr(copy, "carried_since_round", None) is None:
                    copy.carried_since_round = int(revision_round)
                if block.number in contested:
                    copy.carried_contested_by = [
                        f"L{n} (round {int(revision_round)})" for n in contested[block.number]
                    ]
                # Set below where a later wording of it stands beside it; the
                # mark names that claim by its number in one merged answer.
                copy.carried_beside = ""
                carried_ids.setdefault(block.number, id(copy))
                copies.setdefault(block.number, []).append(copy)
                claims.append(copy)
        for index in at.get(block.number, ()):
            claims.extend(revised[index].claims)
    for index in kept_blocks:
        if index not in target:
            claims.extend(revised[index].claims)
    # Each claim carried beside the block that states it again without a value
    # of it says so, naming that block by its number in this answer.
    # Every claim of a block is indexed: two added blocks that end up neighbours
    # may read as one block, so a block's first claim need not head one here.
    now = {id(claim): block.number for block in _blocks(claims) for claim in block.claims}
    beside_rows: list[tuple[int, str, int, tuple[str, ...]]] = []
    for block in carried_blocks:
        if block.number in beside:
            index, left_out = beside[block.number]
            number = now[id(revised[index].claims[0])]
            beside_rows.append((block.number, block.sentence, number, left_out))
        else:
            # Marked by an earlier merge: the mark stays, under the new
            # number, while the two still stand apart.
            later = _later_wording(block, first, replaced_by, revised, copies)
            if later is None:
                continue
            number, left_out = now[id(later[0])], later[1]
        for copy in copies[block.number]:
            copy.carried_beside = defanged(carried_beside_marker(revision_round, number, left_out))
    merged = (
        _kept_with(in_force, claims, revision, revision_round)
        if no_claim_read
        else revision.model_copy(update={"claims": claims})
    )
    return RevisionMerge(
        set_aside=set_aside,
        not_in_force=not_in_force,
        restated_by=tuple(
            sorted(
                (n, now[id(revised[i].claims[0])])
                for n, i in replaced_by.items()
                if id(revised[i].claims[0]) in now
            )
        ),
        beside=tuple(beside_rows),
        corrected=tuple(
            (n, sentence_of[n], now[id(revised[i].claims[0])], was, new)
            for n, i, was, new in corrections
        ),
        unnamed=tuple(unnamed),
        no_claim_read=no_claim_read,
        numbering=_numbering(placed_by, revised, kept_blocks, claims, carried_ids),
        merged=merged,
        placed_by=placed_by,
        replaced=replaced,
        added=added,
        withdrawn=withdrawn_rows,
        withdrawn_by_rule=ruled_rows,
        ruled_claims=ruled_claims,
        carried=tuple((block.number, block.sentence) for block in carried_blocks),
        unread=unread,
        before=len(first),
        after=len(kept_blocks) + len(carried_blocks),
        unplaced=unplaced,
        not_spoken_to=tuple(not_spoken_to),
        held_unread=tuple(held_unread),
        owned=owned,
    )
