"""What the run's analysts wrote that denies a rule's match, beside the match.

A rule tool's answer names a rule and the places its pattern stands. An analyst
who reads the code there may find something else, and says so in a claim; the
pack's line, which every later model reads, keeps the rule's name alone. This
module sets the two together: a sentence of a claim in force is quoted under
the pack with the analyst's label where the match itself is what it denies.

The reading is narrow, because a quoted sentence reads as the analyst's word on
that match. All of this holds in one clause (:func:`_denied_subject`):

* its subject is the match: a word for one (rule, row, match, hit, label, tag)
  or the rule's name in quotes, with nothing beside it but the rule's own words,
  the engine's name and the places it matched at;
* its verb denies: "is not" or "does not" with what the rule looks for or a word
  of proof after it, "is false" or a word like it, or "is X, not Y" where Y is
  what the rule looks for;
* nothing in the sentence takes the denial back or makes it a condition.

Any other sentence is left out, one that only says the place was not read among
them. Where another claim in force takes the same match as true
(:func:`_taken_as_true`), the line says that it is disputed and quotes that
claim too. Nothing is decided: whether a sentence refutes
the match is the reader's to judge, and the match stays listed.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from malspark.agents.tool_fence import quoted_value
from malspark.analysis.coverage import states_a_negative
from malspark.analysis.technique_ids import (
    ID_BODY,
    TECHNIQUE_ID_EXACT_RE,
    TECHNIQUE_WORD_RE,
)
from malspark.reporting.claim_coverage import addresses_in, claims_in_force
from malspark.reporting.rule_matches_said import names_in, sentences_of

logger = logging.getLogger(__name__)

HEADING = (
    "What analysts of this run wrote against a rule's match, or against what its name or "
    "technique suggests, quoted; weigh it with the match it names:"
)
# How many sentences are shown for one rule, those that name the fewest places
# first: a sentence on one place says more of it than a list of places does.
PER_RULE = 3
# How many places of one claim a rule's row names; the row counts the others.
_ROW_PLACES = 4
# The most characters of one sentence that are quoted.
_SENTENCE_CHARS = 320
# The most characters quoted of a sentence that takes the same match as true.
_DISPUTE_CHARS = 200
# The most the line that counts what is left out takes, with its break.
_COUNT_CHARS = 60
# The place was not looked at: no word on what stands there.
_NOT_LOOKED_AT = re.compile(
    r"\bunread\b|\b(?:not|never|nor)\s+(?:been\s+|yet\s+|be\s+)?"
    r"(?:read|checked|decompiled|disassembled|examined|inspected|traced|covered)\b",
    re.IGNORECASE,
)
# A word for the match itself, whatever the rule is called.
_OF_A_MATCH = re.compile(r"\b(?:rules?|rows?|match(?:es)?|hits?|labels?|tags?)\b", re.IGNORECASE)
# Quoted or bracketed text: part of the phrase it stands in, never its verb.
_ASIDE = re.compile(r'"[^"]*"|“[^“”]*”|`[^`]*`|\([^()]*\)|\[[^\[\]]*\]')
_TOKEN = re.compile(r"~+|[^\s~,/]+")
_WORD = re.compile(r"[a-z0-9]{3,}")
# Words of rule names that say nothing of what the rule looks for.
_COMMON_WORDS = frozenset(
    "and check code contain data file for from function get reference set the using via windows "
    "with".split()
)
# What may stand beside the word for a match in the phrase that is the subject.
_DETERMINERS = frozenset(
    "a an the this these both all two three four five six seven eight nine ten other and or".split()
)
_PLACED_BY = frozenset(
    "at on in of for from by near offset offsets address addresses va rva".split()
)
_STANDS_AT = _PLACED_BY - {"by", "from"}
# What may stand between such a word and the place, and behind a place of a list.
_BESIDE_A_PLACE = frozenset(
    "both all the its function functions routine routines loop loops code".split()
)
_GOES_ON = _PLACED_BY | {"and", "or", "nor"}
_CITED = re.compile(r"\[[^\[\]\s]{1,40}\]")
# Where the clause that denies ends; a comma in a list of places does not end it.
_CLAUSE_ENDS = re.compile(
    r"[;:]|,(?!\s*(?:(?:and|or|nor)\s+)?(?:(?:not\s+)?(?:at|in|on|near)\s+)?\S{0,40}\d)|"
    r"\band\s+(?:is|are|was|were|does|do|did|the|it|this|that)\b|"
    r"\b(?:which|that|where|when|because|since|as|so)\b",
    re.IGNORECASE,
)
_CLAUSE_LEAD = frozenset("and so therefore thus hence also".split())

_ADVERBS = (
    r"(?:[\s,~]|\b(?:also|still|therefore|thus|hence|itself|themselves|probably|likely|clearly|"
    r"here|(?:by|on)\s+(?:itself|themselves|its\s+own))\b)*"
)
_DETERMINER = r"(?:(?:an?|the|any|actual|direct|real|true|genuine)\s+)*"
_PROOF = (
    r"(?:supported|corroborated|confirmed|reproduced|adopted|accepted|established|shown|backed|"
    r"substantiated|proven|proved|demonstrated|evidenced|evidence|proof|valid|correct)\b"
)
_IS = r"(?:is|are|was|were)\b"
_IS_NOT = re.compile(rf"{_IS}{_ADVERBS}\bnot\b{_ADVERBS}", re.IGNORECASE)
_DOES_NOT = re.compile(
    rf"(?:does|do|did)\b{_ADVERBS}\bnot\b{_ADVERBS}"
    r"(?:show|support|prove|demonstrate|establish|indicate|describe|represent|implement|"
    r"perform)\b\s*",
    re.IGNORECASE,
)
_IS_FALSE = re.compile(
    rf"{_IS}{_ADVERBS}(?:(?:false|unsupported|refuted|spurious|wrong|incorrect|disproved|"
    r"disproven|unfounded|mistaken|uncorroborated)\b|"
    r"a\s+(?:false\s+(?:match|positive|hit)|misattribution|coincidence)\b)",
    re.IGNORECASE,
)
# "is X, not Y" and "is X and is not Y": what it is said to be, then the denial.
_IS_ANOTHER = re.compile(
    rf"(?:is|are|was|were|describes?|reflects?)\b([^,:;]+?)"
    rf"(?:,\s*(?:and\s+)?not\b|,?\s+and\s+{_IS}{_ADVERBS}\bnot\b){_ADVERBS}",
    re.IGNORECASE,
)
_PROVES = re.compile(_PROOF, re.IGNORECASE)
# After a word of proof: of being something, which must then be what the rule looks for.
_AS_SOMETHING = re.compile(
    r"[\s~]*(?:as|of|to\s+(?:be|belong|come|stem|match|fit))\b\s*", re.IGNORECASE
)
# What takes a denial back, turns it round or makes it a condition.
_TURNED = re.compile(
    r"\b(?:but|yet|however|though|although|while|whereas|except|unless|until|if|whether|only|"
    r"would|could|earlier|previous(?:ly)?|now|once|no\s+longer|withdrawn?|retract\w*|"
    r"needs?|suspicious|malicious\w*|benign|clean|harmless|legitimate|absen(?:t|ce)|"
    r"against|doubt|partly|alone|disagree\w*|does\s+not\s+hold|"
    r"(?:confirm|support|show)s?\s+(?:it|this|that|them)|"
    r"(?:is|are|was|were)\s+(?:confirmed|supported|shown|established|correct|true|real))\b|\?",
    re.IGNORECASE,
)
# After a denial that is not itself one of these: "not a false match" confirms.
_NO_DENIAL = re.compile(
    r"\b(?:false|wrong|spurious|mistake\w*|errors?|coinciden\w*|refuted|disproved|disputed|"
    r"unsupported|incorrect|accident\w*|chance|free)\b",
    re.IGNORECASE,
)
# A sentence that leaves the match open takes no side.
_LEFT_OPEN = re.compile(
    r"\b(?:un(?:resolved|confirmed|verified|supported|corroborated|proven|identified|known)|"
    r"refuted|false|doubtful|spurious|wrong|incorrect|misattribut\w*|coinciden\w*|retracted|"
    r"whether|if|would|open)\b|\?",
    re.IGNORECASE,
)
# A question put in a list, "(d) what the code at ... runs;", states nothing.
_ASKED = re.compile(r"\W*(?:\w{1,2}\)\s*)?(?:what|which|whose|who|how|why)\b", re.IGNORECASE)
# What a place or a match is said to be or to do, before what the rule looks for.
_IS_OR_DOES = re.compile(
    rf"[\s~*]*(?:{_IS}|(?:implement|perform|run|do|contain|hold|show|carr(?:y|ie))(?:e?s)?\b)"
    rf"{_ADVERBS}",
    re.IGNORECASE,
)
_TRUE = re.compile(
    rf"[\s~*]*(?:{_IS}{_ADVERBS}(?:an?\s+)?(?:{_PROOF}|(?:true|real|genuine|right|accurate)\b)|"
    r"(?:holds?|stands?)\b)",
    re.IGNORECASE,
)
_CONFIRMS = re.compile(
    r"\b(?:confirm|corroborat|verif|substantiat|assert|adopt|accept)\w*", re.IGNORECASE
)
# "not a false match" takes the match as true.
_NOT_FALSE = re.compile(
    rf"\bnot\b{_ADVERBS}(?:an?\s+)?(?:false|wrong|spurious|mistaken|incorrect|refuted|"
    r"coincidence|misattribution)\b",
    re.IGNORECASE,
)
# Where one sentence turns from what it denies to what it states.
_PART = re.compile(
    r"[;:]\s+|,\s+(?=(?:and\s+)?(?:not|no|without|never)\b)|"
    r",?\s+(?:but|however|although|though|while|whereas|yet)\s+|,\s+(?:and|so)\s+",
    re.IGNORECASE,
)
# A tool is said to report the match: no word of the analyst's own on it.
_REPORTS = frozenset(
    "report label list flag tag name match assert map place find found read mark has have give "
    "fire sit".split()
)


@dataclass
class Statement:
    """One sentence of a claim, with the rules it denies a match of and the places it names."""

    label: str
    sentence: str
    places_named: int
    rules: dict[str, list[str]] = field(default_factory=dict)
    # The last word of what it says the match is instead: "parsing" in "is
    # argument parsing, not execution".
    instead: str = ""
    # Whether it denies the rule's technique alone and leaves the match as it is
    # (:func:`_of_the_technique`).
    technique_only: bool = False
    # The label and the sentence of each claim, its own among them, that takes
    # one of these matches as true.
    disputed_by: list[tuple[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class _Matches:
    """The pack's rules, the places each matched at, and what the run calls their engines."""

    names: tuple[str, ...]
    # Each matched offset with its rules, each with the place as the row writes it.
    places: Mapping[int, Mapping[str, str]]
    # What an address may stand above the offset it names: nothing, or an image base.
    bases: tuple[int, ...]
    engines: frozenset[str]
    # The technique ids each rule is tagged with, where its row gives them.
    techniques: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    @classmethod
    def of(
        cls, rules: Iterable[Mapping[str, Any]], bases: Iterable[int], engines: Iterable[str]
    ) -> _Matches:
        places: dict[int, dict[str, str]] = {}
        names: dict[str, None] = {}
        techniques: dict[str, tuple[str, ...]] = {}
        for row in rules:
            name = str(row.get("rule") or "")
            if not name:
                continue
            names[name] = None
            tagged = (*techniques.get(name, ()), *map(str, row.get("techniques") or ()))
            techniques[name] = tuple(dict.fromkeys(tagged))
            for written in row.get("addresses") or []:
                try:
                    places.setdefault(int(str(written), 16), {}).setdefault(name, str(written))
                except ValueError:
                    continue
        said = frozenset(word for engine in engines for word in str(engine).lower().split())
        return cls(tuple(names), places, tuple(dict.fromkeys((0, *bases))), said, techniques)

    def at(self, text: str) -> list[tuple[str, str]]:
        """Each rule that matched at a place ``text`` names, with the place as its row writes it."""
        return [
            (rule, written)
            for value in sorted(addresses_in(text))
            for base in self.bases
            for rule, written in self.places.get(value - base, {}).items()
        ]


def _words(text: str) -> set[str]:
    return set(_WORD.findall(text.lower()))


def _alike(one: str, other: str) -> bool:
    """Whether two words are one in another form: "encode" and "encoder", "parse" and "parsing"."""
    if one == other:
        return True
    short = min(len(one), len(other))
    size = max(4, short - 2)
    return short >= 4 and one[:size] == other[:size]


def _shared(words: Iterable[str], rule: str) -> int:
    """How many of ``words`` are words of ``rule`` that say what it looks for."""
    sought = _words(rule) - _COMMON_WORDS
    return sum(1 for word in set(words) if any(_alike(word, held) for held in sought))


def _masked(sentence: str) -> str:
    """``sentence`` with its quoted and bracketed text blanked, every place kept."""
    return _ASIDE.sub(lambda found: "~" * len(found.group(0)), sentence)


def _subject(
    sentence: str, masked: str, head: re.Match[str], near: Collection[str], matches: _Matches
) -> tuple[int, int] | None:
    """Where the phrase around ``head`` begins and ends, or ``None`` where it opens no clause.

    ``near`` are the rules the sentence names or whose places it names. The
    phrase holds nothing but their words, determiners, the engine's name, asides,
    technique ids and places, and a clause begins with it.
    """
    own = {word for rule in near for word in re.findall(r"[a-z0-9]+", rule.lower())}

    def _of_it(token: str, start: int, placed: bool) -> bool:
        bare = token.lower().strip("'’\"*.")
        for ending in ("'s", "’s"):
            bare = bare.removesuffix(ending)
        if token[0] == "~" or bare in _DETERMINERS or bare in matches.engines:
            return True
        if placed and (bare in _PLACED_BY or addresses_in(sentence[start : start + len(token)])):
            return True
        parts = re.findall(r"[a-z0-9]+", bare)
        return bool(TECHNIQUE_ID_EXACT_RE.match(token)) or (
            bool(parts) and all(any(_alike(part, word) for word in own) for part in parts)
        )

    opened = max(masked.rfind(mark, 0, head.start()) for mark in ",:;") + 1
    begins = head.start()
    for found in reversed(list(_TOKEN.finditer(masked, opened, head.start()))):
        if not _of_it(found.group(0), found.start(), False):
            if found.group(0).lower().strip("*") not in _CLAUSE_LEAD | {""}:
                return None
            continue
        begins = found.start()
    ends = head.end()
    for found in _TOKEN.finditer(masked, head.end()):
        if not _of_it(found.group(0), found.start(), True):
            return begins, found.start()
        ends = found.end()
    return begins, ends


def _sought(said: str, start: int, rules: Collection[str]) -> int:
    """How many words the phrase at ``start`` shares with one of ``rules``; 0 without its first.

    A determiner before the phrase is passed over, and it ends with its clause.
    """
    lead = re.compile(_DETERMINER, re.IGNORECASE).match(said, start)
    clause = re.compile(r"[^,:;.()]*").match(said, lead.end() if lead else start)
    phrase = re.findall(r"[a-z0-9]+", clause.group(0).lower())[:6] if clause else []
    if not phrase or not any(_shared(phrase[:1], rule) for rule in rules):
        return 0
    return max(_shared(phrase, rule) for rule in rules)


def _denies(masked: str, said: str, at: int, rules: Collection[str]) -> str | None:
    """What the match of ``rules`` is said to be instead from ``at`` on, its subject before it.

    The last word of it, ``""`` where a denial names nothing else, and ``None``
    where nothing is denied.
    """

    def _held(start: int) -> bool:
        if _NO_DENIAL.search(masked, start):
            return False
        proof = _PROVES.match(masked, start)
        if proof is None:
            return _sought(said, start, rules) > 0
        being = _AS_SOMETHING.match(masked, proof.end())
        return being is None or _sought(said, being.end(), rules) > 0

    if _IS_FALSE.match(masked, at):
        return ""
    denied = _IS_NOT.match(masked, at)
    if denied:
        return "" if _held(denied.end()) else None
    denied = _DOES_NOT.match(masked, at)
    if denied:
        held = _held(denied.end()) and _sought(said, denied.end(), rules) > 0
        return "" if held else None
    denied = _IS_ANOTHER.match(masked, at)
    if denied is None or states_a_negative(denied.group(1)):
        return None
    sought = _sought(said, denied.end(), rules)
    instead = _WORD.findall(denied.group(1).lower())
    if not _held(denied.end()) or sought and sought < max(_shared(instead, r) for r in rules):
        return None
    return instead[-1] if instead else ""


def _of_the_technique(
    sentence: str, masked: str, span: tuple[int, int], rule: str, matches: _Matches
) -> bool:
    """Whether a denial speaks of the technique ``rule`` is tagged with, not of its match.

    It does in three forms: a technique id is what its subject calls the match ("the
    T1059 row is not supported"); what the match is said to be instead is what the rule
    looks for ("is argument parsing, not command execution", of a rule on arguments); or
    what is denied has more words of the technique's name than of the rule's.
    """
    tagged = matches.techniques.get(rule, ())
    if not tagged:
        return False
    if TECHNIQUE_WORD_RE.search(masked, span[0], span[1]):
        return True
    another = _IS_ANOTHER.match(masked, span[1])
    if another is not None and _shared(_words(another.group(1)), rule):
        return True
    denied = another or _IS_NOT.match(masked, span[1]) or _DOES_NOT.match(masked, span[1])
    if denied is None:
        return False
    proof = _PROVES.match(masked, denied.end())
    clause = re.compile(r"[^,:;.()]*").match(sentence, proof.end() if proof else denied.end())
    phrase = _WORD.findall(clause.group(0).lower())[:8] if clause else []
    # "not supported by the strings" names the reason, not what is denied.
    if re.match(r"\s*(?:by|in|with|from)\b", clause.group(0) if clause else "", re.IGNORECASE):
        return False
    return any(_shared(phrase, _technique_name(tid)) > _shared(phrase, rule) for tid in tagged)


def _technique_name(technique: str) -> str:
    """The catalogue's name for an id, ``""`` where it has none."""
    from malspark.extractors.capability_matrix import _resolve_technique_meta

    (name, _slug), _domain = _resolve_technique_meta(technique)
    return "" if name == technique else str(name or "")


def _denied_subject(sentence: str, matches: _Matches) -> tuple[dict[str, list[str]], str, bool]:
    """The rules whose match ``sentence`` denies, each with the places it names, or none.

    With them, what it says the match is instead (:func:`_denies`), and whether the
    technique alone is denied (:func:`_of_the_technique`).
    """
    if _NOT_LOOKED_AT.search(sentence):
        return {}, "", False
    near = {rule for rule, _ in matches.at(sentence)} | names_in(sentence, matches.names)
    if not near:
        return {}, "", False
    masked = _masked(sentence)
    heads = [
        *_OF_A_MATCH.finditer(masked),
        *(
            aside
            for aside in _ASIDE.finditer(sentence)
            if aside.group(0)[0] not in "([" and names_in(aside.group(0), near)
        ),
    ]
    for head in sorted(heads, key=lambda found: found.start())[:8]:
        span = _subject(sentence, masked, head, near, matches)
        if span is None:
            continue
        phrase = sentence[span[0] : span[1]]
        rules = _spoken_of(phrase, sentence, matches)
        if not rules or (instead := _denies(masked, sentence, span[1], list(rules))) is None:
            continue
        if _TURNED.search(masked[: span[0]]) or _TURNED.search(masked, span[1]):
            continue
        said_of = _places_after(sentence[span[1] :], matches)
        technique = len(rules) == 1 and _of_the_technique(
            sentence, masked, span, next(iter(rules)), matches
        )
        denied = {rule: at or said_of.get(rule, []) for rule, at in rules.items()}
        return denied, instead, technique
    return {}, "", False


def _places_after(said: str, matches: _Matches) -> dict[str, list[str]]:
    """The places each rule matched at that the denying clause names after its verb.

    "is not an encoder at 0x1000 or in the loop at 0x2000" names two; a place no
    word such as "at" stands before, "outside 0x1000", is none, and one the next
    words speak of, "at 0x1000 and 0x2000 is the real encoder", ends the list.
    """
    said = _CITED.sub(" ", said)
    ended = _CLAUSE_ENDS.search(said)
    end = ended.start() if ended else len(said)
    tokens = [found.group(0) for found in _TOKEN.finditer(said, 0, end)]
    words = [token.lower().strip("'’\"*.()[]-–—") for token in tokens]
    placed = False
    named: list[str] = []
    for at, word in enumerate(words):
        if word in _STANDS_AT:
            placed = True
        elif placed and addresses_in(word):
            behind = words[at + 1] if at + 1 < len(words) else ""
            closed = tokens[at].endswith((")", "]", ".")) or not behind
            if named and not (closed or behind in _GOES_ON or addresses_in(behind)):
                break
            named.append(word)
        elif word not in {"and", "or", ""}:
            placed = placed and (word in _PLACED_BY or word in _BESIDE_A_PLACE)
    out: dict[str, list[str]] = {}
    for rule, written in matches.at(" ".join(named)):
        if written not in out.setdefault(rule, []):
            out[rule].append(written)
    return out


def _spoken_of(phrase: str, sentence: str, matches: _Matches) -> dict[str, list[str]]:
    """The rules a phrase for a match speaks of, each with the places of it the phrase names.

    Those it names whole; else, of the rules that matched at each place it
    names, those it shares the most words with, or, sharing none, the one that
    stands there alone or that the rest of ``sentence`` shares the most with.
    """
    out: dict[str, list[str]] = {name: [] for name in sorted(names_in(phrase, matches.names))}
    stood = matches.at(phrase)
    if out:
        for rule, written in stood:
            if rule in out and written not in out[rule]:
                out[rule].append(written)
        return out
    # Each rule once at a place, whatever base the phrase writes it with.
    by_place: dict[str, dict[str, None]] = {}
    for rule, written in stood:
        by_place.setdefault(written, {})[rule] = None
    # Counted once a rule, not once a place: a claim can list hundreds of them.
    named = {rule for rule, _ in stood}
    shares = [
        {rule: _shared(said, rule) for rule in named} for said in (_words(phrase), _words(sentence))
    ]
    for written, held in by_place.items():
        for shared in shares:
            most = max(shared[rule] for rule in held)
            spoken = [rule for rule in held if shared[rule] == most]
            if most or len(held) == 1:
                break
        else:
            continue
        for rule in spoken:
            out.setdefault(rule, []).append(written)
    return out


def _own_words(masked: str, near: Collection[str], matches: _Matches) -> tuple[str, bool]:
    """``masked`` without what it says of the tool's report, and whether it says any.

    A word for a match and the engine's name are blanked with the words of
    ``near`` that stand beside them, and with a verb of reporting after them.
    """
    held = [
        (found.start(), found.end(), found.group(0).lower().strip("'’\"*.").removesuffix("'s"))
        for found in _TOKEN.finditer(masked)
    ]
    own = {word for rule in near for word in re.findall(r"[a-z0-9]+", rule.lower())}

    def _beside(word: str) -> bool:
        parts = re.findall(r"[a-z0-9]+", word)
        return (
            word[:1] == "~"
            or word in _DETERMINERS
            or bool(parts)
            and all(any(_alike(part, other) for other in own) for part in parts)
        )

    def _stands_beside(at: int) -> bool:
        # "KSA/PRGA": the second word names the match with the first.
        joined = at > 0 and masked[held[at - 1][1] : held[at][0]] == "/"
        return _beside(held[at][2]) or (joined and _beside(held[at - 1][2]))

    def _named(at: int) -> bool:
        word = held[at][2]
        return _beside(word) or word in _PLACED_BY or bool(addresses_in(word))

    told: set[int] = set()
    past = -1
    for at, (_, _, word) in enumerate(held):
        if word not in matches.engines and not _OF_A_MATCH.fullmatch(word):
            continue
        before = at
        # Never behind the last word already taken, so each word is read once.
        while before - 1 > past and _stands_beside(before - 1):
            before -= 1
        if before and held[before - 1][2] == "by":
            before = max(0, before - 2)
        after = at + 1
        while after < len(held) and (held[after][2] in {"also", "only"} or _named(after)):
            after += 1
        if after < len(held) and held[after][2].rstrip("s").removesuffix("ed") in _REPORTS:
            after += 1
            while after < len(held) and _named(after):
                after += 1
        told.update(range(before, after))
        past = max(past, after - 1)
    out = list(masked)
    for at in told:
        start, end, _ = held[at]
        out[start:end] = " " * (end - start)
    return "".join(out), bool(told)


def _taken_as_true(sentence: str, matches: _Matches) -> dict[str, set[str]]:
    """The rules whose match ``sentence`` takes as true, each with the places it names.

    Read whole where it denies nothing, else part by part
    (:func:`_stated_as_true`), so "it is RC4, not a table update" states the first.
    """
    if not matches.at(sentence) and not names_in(sentence, matches.names):
        return {}
    if not states_a_negative(sentence) or _NOT_FALSE.search(sentence):
        return _stated_as_true(sentence, matches)
    out: dict[str, set[str]] = {}
    for part in _PART.split(sentence):
        if not states_a_negative(part):
            for rule, places in _stated_as_true(part, matches).items():
                out.setdefault(rule, set()).update(places)
    return out


# A sentence that leaves open whether it is so, or names a thing to say that it is another.
_HEDGED = re.compile(
    r"\b(?:can|could|may|might|should|possibly|perhaps|presumably|probably|likely|potentially|"
    r"apparently|allegedly|supposedly|suspected|appears?|seems?|suggest(?:s|ed)?|resembles?|"
    r"looks?\s+like|reportedly|hypothes\w+|assum\w+|"
    r"rather\s+than|instead\s+of|in\s+place\s+of|as\s+opposed\s+to|unlike|excluded|"
    r"mistaken|misidentified|misread|confused\s+with|rul(?:ed|es|ing)\s+out|"
    r"consistent\s+with|asked\s+to|remains?\s+to|(?:yet|still)\s+to|"
    r"to\s+be\s+(?:confirmed|checked|verified|shown))\b",
    re.IGNORECASE,
)
# One that passes on what somebody else says of it.
_PASSED_ON = re.compile(
    r"\b(?:says?|said|claim(?:s|ed)|alleg(?:es?|ed)|assert(?:s|ed)|argue[sd]?|believe[sd]?|"
    r"according\s+to|(?:report|state|note|conclude|find)s?\s+that|"
    r"(?:reported|stated|noted|concluded|found|confirmed|identified|labell?ed|flagged|tagged)\s+by|"
    r"peer(?:-reported|\s+\w+)|(?:engine|tool|pack|scan|scanner|signature)s?\s+(?:also\s+)?"
    r"(?:reports?|reported|lists?|listed|flags?|flagged)|"
    r"(?:analysts?|agents?|upstream|specialists?|reviewers?|reversers?|claim\s+\d+)\s+(?:also\s+)?"
    r"(?:report|state|note|conclude|find|found|confirm|identif|label|call|read|see|saw)\w*)\b",
    re.IGNORECASE,
)


def supported_by(
    sentence: str, matches: _Matches, within: Mapping[int, Mapping[str, frozenset[str]]]
) -> dict[str, set[str]]:
    """The rules whose match ``sentence`` says is right, each with the places it speaks of.

    Narrower than :func:`_taken_as_true`, whose one shared word is enough to call a
    denial disputed: here the sentence names the rule, a place of it or, by ``within``, the
    function a place lies in; it denies nothing, leaves nothing open and passes on nobody
    else's word; and it confirms the match, says that the match or the place is what the
    rule looks for, or states in words of its own what the rule's name says
    (:meth:`_Said.states_together`).
    """
    stood: dict[str, set[str]] = {}
    for rule, written in matches.at(sentence):
        stood.setdefault(rule, set()).add(written)
    for address in addresses_in(sentence):
        for rule, places in within.get(address, {}).items():
            stood.setdefault(rule, set()).update(places)
    named = names_in(sentence, matches.names)
    if not stood and not named:
        return {}
    sure = bool(_NOT_FALSE.search(sentence))
    if not sure and (
        states_a_negative(sentence) or _LEFT_OPEN.search(sentence) or _ASKED.match(sentence)
    ):
        return {}
    if _HEDGED.search(sentence) or _PASSED_ON.search(sentence):
        return {}
    masked, words = _masked(sentence), _words(sentence)
    heads = list(_OF_A_MATCH.finditer(masked))[:8]
    placed = [f.end() for f in _TOKEN.finditer(masked) if addresses_in(f.group(0))]
    near = named or {rule for rule in stood if _shared(words, rule)}
    own, told = _own_words(masked, near, matches)
    spans = [span for head in heads if (span := _subject(sentence, masked, head, near, matches))]
    right = sure or bool(_CONFIRMED.search(own))
    right = right or any(_TRUE.match(masked, end) for _, end in spans)
    said_to_be = [
        verb.end()
        for end in (*(end for _, end in spans), *(() if told else placed))
        if (verb := _IS_OR_DOES.match(masked, end))
    ]
    said = None if told else _Said.of(sentence)
    return {
        rule: stood.get(rule, set())
        for rule in {**stood, **dict.fromkeys(named)}
        if (right and rule in near)
        or any(_is_what_it_seeks(sentence, at, rule) for at in said_to_be)
        or (said is not None and said.states_together(rule))
    }


# A part of an identifier: "Reg", "Set", "Value", "Ex" and "A" of "RegSetValueExA".
_NAME_PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# A name a rule looks for by itself, such as a cipher's: two capitals, or one and a digit.
_OWN_NAME = re.compile(r"\b(?=\w*[A-Z]\w*[A-Z0-9])[A-Za-z0-9]{3,}\b")
# What stands behind it in a rule's name is the means, not what the rule looks for.
_MEANS = re.compile(r"\bvia\b", re.IGNORECASE)
# The words of a rule's name that name neither an act nor a thing.
_GRAMMAR = frozenset("and for from the using via windows with".split())
_CONFIRMED = re.compile(r"\b(?:confirmed|corroborated|verified|substantiated)\b", re.IGNORECASE)


# How many words of a sentence what a rule's name says may be spread over, and how long a word
# is at least that is read as an identifier made of several.
_TOGETHER = 6
_IDENTIFIER_CHARS = 6


@dataclass(frozen=True)
class _Said:
    """The words of one sentence in their order, each with the words an identifier is made of."""

    text: str
    words: tuple[tuple[str, frozenset[str]], ...]

    @classmethod
    def of(cls, sentence: str) -> _Said:
        found = re.findall(r"[A-Za-z0-9]+", sentence)
        return cls(sentence, tuple((word.lower(), _parts(word)) for word in found))

    def states_together(self, rule: str) -> bool:
        """Whether :data:`_TOGETHER` words in a row have every name the rule looks for, such as
        a cipher's, or state more than half of what the rule's name says.

        The rule's name written out is the rule's word, not the sentence's.
        """
        words = self.words
        if rule.lower() in self.text.lower():
            words = self.of(re.sub(re.escape(rule), " ", self.text, flags=re.IGNORECASE)).words
        # "RC4 KSA" is both names, "Salsa20 or ChaCha" either.
        either = [
            {name.lower() for name in _OWN_NAME.findall(one)}
            for one in re.split(r"\bor\b", _MEANS.split(rule)[0])
        ]
        sought = _words(rule) - _GRAMMAR
        held = [
            {one for one in sought if _alike(word, one)} | (parts & sought) for word, parts in words
        ]
        begins = [
            {name for names in either for name in names if word.startswith(name)}
            for word, _ in words
        ]
        for at in range(len(words)):
            if not (held[at] or begins[at]):
                continue
            named = set().union(*begins[at : at + _TOGETHER])
            if any(names and names <= named for names in either):
                return True
            if 2 * len(set().union(*held[at : at + _TOGETHER])) > len(sought):
                return True
        return False


def _parts(word: str) -> frozenset[str]:
    """The words an identifier is made of, none of a short word."""
    if len(word) < _IDENTIFIER_CHARS:
        return frozenset()
    return frozenset(part.lower() for part in _NAME_PART.findall(word))


def _is_what_it_seeks(sentence: str, at: int, rule: str) -> bool:
    """Whether the phrase at ``at`` states more than half of what ``rule`` looks for, or a
    name with a digit in it that its name has ("is murmur3")."""
    shared, sought = _sought(sentence, at, [rule]), _words(rule) - _GRAMMAR
    if not shared or 2 * shared > len(sought):
        return bool(shared)
    phrase = _words(sentence[at : at + 60])
    return any(word in phrase and not word.isalpha() for word in sought)


def _stated_as_true(sentence: str, matches: _Matches) -> dict[str, set[str]]:
    """The rules whose match a sentence that denies nothing takes as true.

    It names the rule, or a place of it, and leaves nothing open: it confirms
    the match, says that the match or the place is what the rule looks for, or
    states in the analyst's own words what the rule's name does. One that only says
    the tool reported the match takes no side.
    """
    sure = bool(_NOT_FALSE.search(sentence))
    if not sure and (_LEFT_OPEN.search(sentence) or _ASKED.match(sentence)):
        return {}
    stood = matches.at(sentence)
    words = _words(sentence)
    # A place is spoken of for the rules named with it, or for those a word is shared with.
    standing = {rule for rule, _ in stood}
    near = names_in(sentence, matches.names) or {r for r in standing if _shared(words, r)}
    if not near:
        return {}
    masked = _masked(sentence)
    own, told = _own_words(masked, near, matches)
    stated = _words(own)
    spans = [
        span
        for head in list(_OF_A_MATCH.finditer(masked))[:8]
        if (span := _subject(sentence, masked, head, near, matches))
    ]
    placed = [f.end() for f in _TOKEN.finditer(masked) if addresses_in(f.group(0))]
    taken = sure or bool(_CONFIRMS.search(own)) or any(_TRUE.match(masked, end) for _, end in spans)
    said_to_be = [
        verb.end()
        for end in (*(end for _, end in spans), *placed)
        if (verb := _IS_OR_DOES.match(masked, end))
    ]
    out: dict[str, set[str]] = {}
    for rule in near:
        sought = [w for w in _WORD.findall(rule.lower()) if w not in _COMMON_WORDS]
        # What the rule looks for, past the verb its name begins with.
        what = stated & set(sought[1:] or sought)
        if (
            taken
            or any(_sought(sentence, at, [rule]) for at in said_to_be)
            or (what and _shared(stated, rule) > 1)
            or (what and not told and (placed or any(w.upper() in own for w in what)))
        ):
            out[rule] = {written for at, written in stood if at == rule}
    return out


def statements_on(
    rules: Iterable[Mapping[str, Any]],
    isr_reports: Mapping[str, Any] | None,
    *,
    bases: Iterable[int] = (),
    engines: Iterable[str] = (),
) -> list[Statement]:
    """The sentences of the claims in force that deny a match of one of ``rules``.

    ``rules`` are the pack's rule rows: ``rule`` and the ``addresses`` it matched
    at. ``bases`` are the image bases the run knows, which an address may stand
    above, and ``engines`` the names the rules' tools declare. Those that
    :func:`_shown` picks hold the claims that dispute them.
    """
    matches = _Matches.of(rules, bases, engines)
    if not matches.names or not isr_reports:
        return []
    claims = claims_in_force(isr_reports)
    out: list[Statement] = []
    seen: set[str] = set()
    for claim in claims:
        for sentence in sentences_of(claim.claim):
            said = " ".join(sentence.split())
            if said in seen:
                continue
            seen.add(said)
            denied, instead, technique = _denied_subject(said, matches)
            if denied:
                places = len(addresses_in(said))
                out.append(Statement(claim.label, said, places, denied, instead, technique))
    shown = _shown(out)
    if not shown:
        return []
    for claim in claims:
        for sentence in sentences_of(claim.claim):
            said = " ".join(sentence.split())
            for rule, stood in _taken_as_true(said, matches).items():
                for statement in shown:
                    if statement.sentence == said or rule not in statement.rules:
                        continue
                    if statement.instead and statement.instead in _words(said):
                        continue
                    at = set(statement.rules[rule])
                    apart = at and stood and not stood & at
                    if not apart and (claim.label, said) not in statement.disputed_by:
                        statement.disputed_by.append((claim.label, said))
    return out


def denials_by_rule(ledger: Iterable[Any], isr_reports: Mapping[str, Any] | None) -> dict[str, str]:
    """Per matched rule a claim in force doubts or denies, the labels of those claims as a row
    says them (:func:`denial_labels`), over the rule answers of every kind in ``ledger``,
    whichever agent asked for them.
    """
    from malspark.reporting.rule_match_standing import rule_answers

    answers = rule_answers(ledger)
    return denial_labels(answers.rows, answers.statements(isr_reports))


def denial_labels(
    rules: Iterable[Mapping[str, Any]], statements: Iterable[Statement]
) -> dict[str, str]:
    """Per rule ``statements`` deny, the labels of their claims.

    ``static claim 5 (at 0x4010), dynamic claim 6``, with the places a claim
    speaks of where they are not all of the rule's, and ``(disputed)`` after them
    where another claim takes the match as true.
    """
    matched: dict[str, set[str]] = {}
    for row in rules:
        matched.setdefault(row["rule"], set()).update(str(at) for at in row["addresses"])
    # Per rule and claim the places it speaks of; ``None`` where it names none.
    labels: dict[str, dict[str, dict[str, None] | None]] = {}
    disputed: set[str] = set()
    for statement in statements:
        for rule, places in statement.rules.items():
            said = labels.setdefault(rule, {})
            before = said.get(statement.label, {})
            whole = not places or before is None
            said[statement.label] = None if whole else {**(before or {}), **dict.fromkeys(places)}
            if statement.disputed_by:
                disputed.add(rule)
    return {
        rule: ", ".join(f"{label}{_only_at(at, matched[rule])}" for label, at in said.items())
        + (" (disputed)" if rule in disputed else "")
        for rule, said in labels.items()
    }


def _only_at(places: Iterable[str] | None, matched: Collection[str]) -> str:
    """The places a claim speaks of, where the rule matched at others too."""
    named = list(places or ())
    if not named or len(named) >= len(matched):
        return ""
    more = f" and {len(named) - _ROW_PLACES} more" if len(named) > _ROW_PLACES else ""
    return f" (at {', '.join(named[:_ROW_PLACES])}{more})"


def _shown(statements: list[Statement]) -> list[Statement]:
    """At most :data:`PER_RULE` statements a rule, in the order the claims stand."""
    # A sentence that names a place comes before one that names the rule alone.
    ranked = sorted(statements, key=lambda s: (s.places_named == 0, s.places_named))
    held: dict[str, int] = {}
    chosen: set[int] = set()
    for statement in ranked:
        if any(held.get(rule, 0) < PER_RULE for rule in statement.rules):
            chosen.add(id(statement))
            for rule in statement.rules:
                held[rule] = held.get(rule, 0) + 1
    return [statement for statement in statements if id(statement) in chosen]


def _line(statement: Statement) -> str:
    text = " ".join(statement.sentence.split())
    if len(text) > _SENTENCE_CHARS:
        text = f"{text[:_SENTENCE_CHARS].rstrip()} (cut)"
    named = "; ".join(
        quoted_value(rule) + (f" @ {' '.join(at)}" if at else "")
        for rule, at in statement.rules.items()
    )
    line = f"- on {named}: {statement.label} wrote {quoted_value(text)}"
    if not statement.disputed_by:
        return line
    label, said = statement.disputed_by[0]
    if len(said) > _DISPUTE_CHARS:
        said = f"{said[:_DISPUTE_CHARS].rstrip()} (cut)"
    more = len({other for other, _ in statement.disputed_by} - {label})
    others = f", and {more} more claim{'' if more == 1 else 's'}" if more else ""
    return f"{line}; disputed: {label} wrote {quoted_value(said)}{others}"


def statements_block(
    rules: Iterable[Mapping[str, Any]],
    isr_reports: Mapping[str, Any] | None,
    max_chars: int | None = None,
    *,
    bases: Iterable[int] = (),
    engines: Iterable[str] = (),
) -> str:
    """The heading and the shown statements, ``""`` where no claim denies a rule's match.

    ``max_chars`` of ``None`` is no bound. The statements it leaves out are
    counted in the last line, with those past :data:`PER_RULE` for one rule;
    where not even the heading and that line fit, ``""`` is given and logged.
    """
    statements = statements_on(rules, isr_reports, bases=bases, engines=engines)
    if not statements:
        return ""
    # Room for the line that counts those left out.
    room = None if max_chars is None else max_chars - len(HEADING) - _COUNT_CHARS
    if room is not None and room < 0:
        logger.info("No room beside the pack for %d denial(s) of a rule's match.", len(statements))
        return ""
    lines = [HEADING]
    for statement in _shown(statements):
        line = _line(statement)
        if room is not None:
            room -= len(line) + 1
            if room < 0:
                break
        lines.append(line)
    left = len(statements) - (len(lines) - 1)
    if left:
        more = "more " if len(lines) > 1 else ""
        lines.append(f"({left} {more}such sentence{'' if left == 1 else 's'} not shown)")
    return "\n".join(lines)


def standing_chars(facts: str) -> int:
    """How much of ``facts`` stands before the statements block: all of it where there is none.

    The block changes with the claims from round to round; what stands before
    it is the same on every request.
    """
    at = facts.rfind(f"\n{HEADING}\n")
    return at if at >= 0 else len(facts)


# What stands between a technique id, or a word for the tags, and the verb that denies it:
# more ids, or a noun for the match with what places it.
_VERB = (
    r"(?:is|are|was|were|do|does|did|has|have|can|cannot|may|describes?|shows?|but|which|that)\b"
)
_UP_TO_THE_VERB = (
    rf"(?:[\s,)\]\"'`]|\band\b|\bor\b|\b{ID_BODY}\b)*"
    r"(?:(?:items?|rows?|rules?|match(?:es)?|tags?|labels?|mappings?)\b"
    rf"(?:(?!\b{_VERB})[^,:;.!?]){{0,80}})?"
)
# "is not established", "do not show", "describe the code, not its use"; what a sandbox alone
# did not see is no denial.
_NOT_SHOWN = re.compile(
    _UP_TO_THE_VERB + rf"(?:{_IS}{_ADVERBS}(?:\bnot\b{_ADVERBS}(?:{_PROOF}|observed\b)"
    r"(?!\s+(?:in|by|under)\s+(?:the|this|that|either|any|a)\s+(?:sandbox|run|detonation))"
    r"|un(?:verified|supported|confirmed|corroborated|established)\b)"
    rf"|{_DOES_NOT.pattern}|describes?\b[^,:;.!?]{{1,60}},\s*not\b)",
    re.IGNORECASE,
)
_THE_TAGS = re.compile(r"\b(?:the|this|these|those|its)\s+(?:rule\s+)?tags?\b", re.IGNORECASE)
_NO_EVIDENCE = re.compile(
    r"\W*(?:they|this|these|those|(?:the|these|those)\s+"
    r"(?:rows?|rules?|match(?:es)?|hits?|tags?|labels?))\s+"
    rf"{_IS_NOT.pattern}(?:an?\s+)?(?:evidence|proof)\s+(?:that|of|for)\b([^,:;.!?]*)",
    re.IGNORECASE,
)


def says_not_shown(text: str, technique: str) -> bool:
    """Whether a claim that lists ``technique`` says that it is not shown.

    One sentence of it does: its subject is the id or the tags a rule gave ("the T1027 rows
    are not established", "these tags describe code, not its use"), or it calls the matches it
    spoke of no evidence of what the catalogue names so. A sentence that takes that back, and
    one that says what a sandbox did not see, says nothing against the technique.
    """
    technique = technique.strip().upper()
    listed = {technique, technique.partition(".")[0]}
    for sentence in sentences_of(text):
        if _TURNED.search(sentence):
            continue
        subjects = [
            found.end()
            for found in TECHNIQUE_WORD_RE.finditer(sentence)
            if found.group(0).upper() in listed
        ]
        subjects += [found.end() for found in _THE_TAGS.finditer(sentence)]
        if any(_NOT_SHOWN.match(sentence, at) for at in subjects[:16]):
            return True
        denied = _NO_EVIDENCE.match(sentence)
        if denied and _shared(_words(denied.group(1)), _technique_name(technique)):
            return True
    return False
