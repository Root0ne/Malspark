"""A section that says what it did not read and denies what stands there.

A writer shown a run's processes without their command lines may say so, and that limits
what its section covers. It may not deny, in the same text, an act those lines would show:
who did not read a record cannot say what it does not hold. :func:`denials_without_reading`
finds the pair by its parts, each read by shape alone: a sentence saying that something was
not read, opened or shown for the section, and a sentence denying an act that cites no entry
it was read in. Where what was not read are records of a run, any such act is one they could
show; where it is anything else, the denial has to name it. The question asks for the denial
to go, never for the sentence saying what the section covers.

English texts of a model; one pass over the text.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterable, Iterator, Sequence
from functools import cache, lru_cache
from typing import Any

from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import (
    DENIAL_WITHOUT_READING_CODE,
    Violation,
    _sentence_pieces,
)
from malspark.reporting.absence_answers import (
    content_words,
    said_of,
    spellings_held,
)
from malspark.schemas.evidence import entry_ids_in

_READ = (
    r"(?:read|opened|shown|examined|reviewed|inspected|provided|supplied|given|listed|carr(?:y|ied)"
    r"|includ(?:e|ed)|rel(?:y|ied)|visible|available)"
)
# What sets a reading in the section itself: "for this section", "read here".
_HERE = re.compile(
    rf"\b(?:this\s+(?:section|passage|subsection)|{_READ}\s+here|here\s+{_READ})\b", re.IGNORECASE
)
# A denial of the reading itself: "were not read", "no command line was shown", "not one of
# them is listed here". "No write appears in the records read here" denies the write.
_NOT_READ = re.compile(
    rf"(?:\bnot|\bnever|n't)\s+(?:(?!one\b)[\w'-]+\s+){{0,2}}?{_READ}\b"
    r"|\b(?:no|none|neither|not\s+one)\s+"
    r"(?:(?!(?:appears?|stands?|in|that|which|who)\b)[\w'-]+\s+){0,6}?"
    rf"(?:was|were|is|are|has\s+been|have\s+been)\s+{_READ}\b"
    rf"|\bwithout\s+(?:[\w'-]+\s+){{0,4}}?{_READ}\b|\bunread\b",
    re.IGNORECASE,
)
_READ_WORD = re.compile(rf"\b{_READ}\b", re.IGNORECASE)
# The records of a run: what shows an act of the sample.
_RUN_RECORD = re.compile(
    r"\b(?:process(?:es)?|command[\s-]lines?|command\s+text|commands|arguments?|launch(?:es)?|"
    r"sandbox|detonations?|traces?|event\s+logs?|api\s+calls?|signatures?)\b",
    re.IGNORECASE,
)
_ACT_NOUN = (
    r"(?:execution|invocation|launch|creation|deletion|modification|change|attempt|use|call|run|"
    r"start|write|injection)"
)
_ACT_VERB = (
    r"(?:execut(?:e|ed)|invoked?|launch(?:ed)?|run|start(?:ed)?|attributed?|observed?|seen|"
    r"performed|issued|recorded|used|called|written|created|deleted|added|changed|"
    r"carried\s+out)"
)
# A denial of an act: "no execution of", "did not attribute", "was never run". A noun that
# only says which section or row it is ("no launch record") names no act.
_DENIED_ACT = re.compile(
    rf"\bno\s+(?:[\w'-]+\s+){{0,3}}?{_ACT_NOUN}s?(?![\w-])(?!\s+(?:section|record|row|table|entry|entries|"
    rf"list|data|key|value)s?\b)"
    rf"|\b(?:did|does|do|was|were|is|are|has|have|had)\s+(?:not|never)\s+(?:[\w'-]+\s+){{0,2}}?"
    rf"{_ACT_VERB}\b",
    re.IGNORECASE,
)
_ASKS_WHETHER = re.compile(r"\bwhether\b", re.IGNORECASE)
# How much of each sentence the question shows, and the pairs one question names.
_SHOWN = 240


def _unread_here(sentence: str) -> bool:
    return (
        _NOT_READ.search(sentence) is not None
        and _HERE.search(sentence) is not None
        and _DENIED_ACT.search(_HERE.sub(" ", sentence)) is None
    )


def denials_without_reading(text: str) -> tuple[str, tuple[str, ...]] | None:
    """The first sentence of ``text`` saying a record was not read for the section, and the
    sentences denying an act it could show; ``None`` where the text holds no such pair."""
    sentences = [s.strip() for s, _begin, _end in _sentence_pieces(text) if s.strip()]
    denials = [
        s for s in sentences if not entry_ids_in(s) and denied_act(s) and not _unread_here(s)
    ]
    if not denials:
        return None
    for sentence in sentences:
        if not _unread_here(sentence):
            continue
        run = _RUN_RECORD.search(sentence) is not None
        named = content_words(_HERE.sub(" ", _READ_WORD.sub(" ", sentence))) - _GENERIC
        against = tuple(d for d in denials if run or said_of(d).count(named))
        if against:
            return sentence, against
    return None


# Words every section writes, which tie no two sentences.
_GENERIC = frozenset(
    "sample file code section run analysis evidence record records entry entries routine "
    "routines function functions text content contents".split()
)


def leaves_open(sentence: str) -> bool:
    """Whether ``sentence`` asks whether something is so, which denies nothing."""
    return _ASKS_WHETHER.search(sentence) is not None


def denied_act(sentence: str) -> bool:
    """Whether ``sentence`` denies an act: a question it leaves open denies none."""
    return _DENIED_ACT.search(sentence) is not None and not leaves_open(sentence)


def value_words(value: str) -> frozenset[str]:
    """The words a named value is made of, those every section writes left out."""
    return content_words(re.sub(r"(?<=[a-z])(?=[A-Z])|[^\w\s]|_", " ", value)) - _GENERIC


# The fewest characters a sentence denying an act has ("no use"): what one is looked up by.
_LEAST_DENIAL = 6
_PARAGRAPH_END = re.compile(r"\n(?=\n)")


class DeniedActs:
    """The sentences of ``texts`` that deny an act, read once for every place and value asked of
    them: a text of many cited sentences costs its length, not its length for each."""

    def __init__(self, texts: Iterable[str]) -> None:
        # The denials of all the texts in one row, and where each stands in it: by its first
        # characters and its length, and by each word that names it.
        self._denials: list[str] = []
        self._starting: dict[str, dict[int, dict[str, list[int]]]] = {}
        self._naming: dict[str, list[int]] = {}
        # Each text (kept, so that its id stays its own) with the place in the row its denials
        # begin at, where each begins in the text, and where its paragraphs end.
        self._read: dict[int, tuple[str, int, list[int], list[int]]] = {}
        for text in texts:
            if id(text) not in self._read:
                self._read_in(text)
        lowered = [denial.lower() for denial in self._denials]
        self._lowered = "\n".join(lowered)
        self._begins = [0]
        for denial in lowered:
            self._begins.append(self._begins[-1] + len(denial) + 1)

    def _read_in(self, text: str) -> None:
        first, begins = len(self._denials), []
        for piece, begin, _end in _sentence_pieces(text):
            sentence = piece.strip()
            if not denied_act(sentence):
                continue
            at = len(self._denials)
            begins.append(begin + len(piece) - len(piece.lstrip()))
            self._denials.append(sentence)
            alike = self._starting.setdefault(sentence[:_LEAST_DENIAL], {})
            alike.setdefault(len(sentence), {}).setdefault(sentence, []).append(at)
            for spelling in said_of(sentence).spellings:
                self._naming.setdefault(spelling, []).append(at)
        ends = [found.start() for found in _PARAGRAPH_END.finditer(text)]
        self._read[id(text)] = (text, first, begins, ends)

    def beside(self, spans: Sequence[tuple[str, int, int]]) -> Callable[[str], str]:
        """What gives the denial of an act of a value stated at ``spans``, or ``""``.

        A span is a whole sentence of a text read here, which states the value; the spans come
        in the order the texts are read. Its denial is the sentence itself or a later one of
        its paragraph sharing a word with the value; the first span that has one gives it."""
        # The denials each span reaches, and those all of them do as stretches that do not meet.
        reached: list[tuple[int, int]] = []
        lows: list[int] = []
        highs: list[int] = []
        for text, begin, end in spans:
            _text, first, begins, ends = self._read[id(text)]
            paragraph = bisect_left(ends, end)
            low = first + bisect_left(begins, begin)
            high = first + (
                bisect_left(begins, ends[paragraph]) if paragraph < len(ends) else len(begins)
            )
            reached.append((low, high))
            low = max(low, highs[-1]) if highs else low
            if low < high:
                lows.append(low)
                highs.append(high)

        @cache
        def _stated() -> tuple[int, int] | None:
            # The first denial that is, or stands in, what a span states, and how far the
            # spans before that one reach.
            before = 0
            for (text, begin, end), (low, high) in zip(spans, reached, strict=True):
                at = self._within(text[begin:end].strip(), low, high) if low < high else None
                if at is not None:
                    return at, before
                before = max(before, high)
            return None

        @cache
        def _named_by(spelling: str) -> int | None:
            places = self._naming.get(spelling, ())
            return _first_within(
                lambda low: next(iter(places[(at := bisect_left(places, low)) : at + 1]), None),
                lows,
                highs,
            )

        def _denial(value: str) -> str:
            lowered = value.lower()
            found = [_named_by(one) for word in value_words(value) for one in spellings_held(word)]
            found.append(
                _first_within(lambda low: self._holding(lowered, low, highs[-1]), lows, highs)
            )
            named = min((at for at in found if at is not None), default=None)
            stated = _stated()
            if stated is not None and (named is None or named >= max(stated[0], stated[1])):
                return self._denials[stated[0]]
            return "" if named is None else self._denials[named]

        return _denial

    def _within(self, stated: str, low: int, high: int) -> int | None:
        """The first denial from ``low`` to ``high`` that stands in ``stated``."""
        if self._denials[low] in stated:
            return low
        found: list[int] = []
        for at in range(len(stated) - _LEAST_DENIAL + 1):
            alike = self._starting.get(stated[at : at + _LEAST_DENIAL], {})
            for length, denials in alike.items():
                places = denials.get(stated[at : at + length], [])
                found.extend(places[(first := bisect_left(places, low)) : first + 1])
        return min((place for place in found if place < high), default=None)

    def _holding(self, value: str, low: int, high: int) -> int | None:
        """The first denial from ``low`` to ``high`` that writes ``value`` (lower case)."""
        if "\n" in value:
            return None  # A line break ends every sentence: no denial holds one.
        at = self._lowered.find(value, self._begins[low], self._begins[high])
        return bisect_right(self._begins, at) - 1 if at >= 0 else None


def _first_within(
    following: Callable[[int], int | None], lows: Sequence[int], highs: Sequence[int]
) -> int | None:
    """The first place inside one of the stretches ``lows`` to ``highs``, where ``following``
    gives the first place from a point on."""
    stretch = 0
    while stretch < len(lows):
        place = following(lows[stretch])
        if place is None or place < highs[stretch]:
            return place
        stretch = bisect_right(highs, place, stretch + 1)
    return None


# The value a denial is read for, written as one plain word, and any other quoted text.
_NAMED_HERE = "thevaluenamed"
_OTHER_QUOTED = "aquotedtext"
_QUOTED_WORDS = re.compile(
    r"`[^`\n]*`|\"[^\"\n]*\"|“[^“”\n]*”|(?<![\w'])'[^'\n]*'(?![\w'])|‘[^‘’\n]*’(?!\w)"
)


def _any_of(nouns: str, *, singular: bool = True) -> str:
    """A pattern for one of ``nouns``, in the plural and, with ``singular``, as it is."""
    forms = nouns.split() if singular else []
    for noun in nouns.split():
        if re.search(r"[^aeiou]y\Z", noun):
            forms.append(f"{noun[:-1]}ies")
        else:
            forms.append(noun + ("es" if noun.endswith(("s", "x", "ch", "sh")) else "s"))
    return rf"(?:{'|'.join(forms)})(?![\w-])"


def _one_of(words: str) -> str:
    """A pattern for one of ``words`` as it is."""
    return rf"(?:{'|'.join(words.split())})(?![\w-])"


# A denial of a value is read in the few forms a report writes one in, each closed over the whole
# sentence and true of an entry that does not hold the value:
#   "no A entry stands in the table", "the strings hold no B or A", "no query for A was recorded"
#   "no row names A", "neither A nor B appears", "the table has 46 names and none of B and A"
#   "the table does not list A", "A does not appear in the list"
# Any other word makes the sentence state the value, and it is asked about: "no file A drops is
# signed", "at start, no A entry stands in the table", "the dropped file A was not executed", "the
# mutex A was not recorded", "no process holds A", "the sample does not hold A", "no A process was
# recorded", "A was not contacted", "A is not on the host". The lists are kept short: a word that
# is missing costs a question, one too many hides a wrong citation.
_A_VALUE = (
    rf"(?:{_NAMED_HERE}|{_OTHER_QUOTED}|"
    # Written without quotes: a digit, a mark of a name or a capital inside it.
    r"(?!ev_)(?=(?-i:-|[^\s,;]*(?:[\d_\\/$]|\.\w|[a-z][A-Z]|[A-Z]{2})))[^\s,;:()\[\]|]+)"
)
# What stands before a value and says what it is ("no mutex A", "an export named A"), or behind
# another value of its list. The nouns that are verbs too apart.
_NAMES_IT = (
    "entry row item string text literal library dll api function file mutex service key section "
    "domain url exclusion"
)
_NAMES_IT_AND_VERBS = "record line name import label process task command host"
_OF_ITS_OWN = "argument option parameter value path address"
_OF_ITS_OWN_AND_VERBS = "flag export query request flow"
_THINGS = f"{_NAMES_IT} {_NAMES_IT_AND_VERBS} {_OF_ITS_OWN} {_OF_ITS_OWN_AND_VERBS}"
_THING = _any_of(_THINGS)
# Behind a name in the plural, or in the singular where the noun is no verb: "no file A names is
# listed" says what A does.
_THING_AFTER = (
    rf"(?:{_any_of(f'{_NAMES_IT} {_OF_ITS_OWN}')}"
    rf"|{_one_of(f'{_NAMES_IT_AND_VERBS} {_OF_ITS_OWN_AND_VERBS}')})"
)
# Behind the value itself: a place of a record, or its own text or kind in the singular. In the
# plural that is what the value has ("no A strings"), but behind a list ("no B or A strings"). Any
# other thing has the value and tells of it: "no A process", "no A file", "no A section".
_PLACES = "entry row item record line"
_AS_TEXT = "string text literal name label import"
_CALLED = {
    False: rf"(?:{_any_of(_PLACES)}|{_one_of(f'{_AS_TEXT} exclusion mutex')})",
    # A file's name
    True: rf"(?:{_any_of(_PLACES)}|{_one_of('string text literal import')})",
}
_IN_PLURAL = _any_of(f"{_AS_TEXT} exclusion", singular=False)
_A_FILE_S_NAME = re.compile(r".*\.[a-z]\w{1,4}", re.IGNORECASE | re.DOTALL)
# Only a plain name is one a file imports: a key or a path "was not imported" by somebody.
_A_PLAIN_NAME = re.compile(r"[\w.@?$-]+")
_AS_AN_IMPORT = re.compile(r"\b(?:imported|linked)[\s.()]*\Z", re.IGNORECASE)
# "No --quiet option", "no /node argument": what a value written as one is called too.
_OPTION = _any_of("argument option parameter flag switch")
_WRITTEN_AS_AN_OPTION = re.compile(r"-.*|(?:/|\\\\)[^\\/]*", re.DOTALL)

# What a cited entry is, or a part of one. It lists, shows and holds what it holds.
_RECORDS = "table list listing row entry item record line text string block dump capture"
_A_RECORD = rf"(?:{_any_of(_RECORDS)}|(?:imports|exports|names)(?![\w-])|ev_\w+)"
# Text that contains, names or imports; what it has, holds, lists or shows is its own doing.
_WITH_TEXT = "binary sample file code function library dll command"
_A_HOLDER = rf"(?:{_A_RECORD}|{_any_of(_WITH_TEXT)})"

_WRITES = r"(?:(?:contain|import|mention)(?:s|ed)?|(?:include|name)[sd]?)"
# No "reports" there: "no list reports A" calls it new.
_HOLDS = rf"(?:{_WRITES}|(?:list|show)(?:s|ed)?|carr(?:y|ies|ied)|holds?|held|ha(?:ve|s|d))"
_IS = r"(?:is|was|are|were|has been|have been)"
_STANDS = r"(?:appear(?:s|ed)?|occur(?:s|red)?|stands?|stood)(?![\w-])"
# No "never" and no "reported" there: "A has never been seen" tells of a new find.
_IS_NOT = rf"(?:{_IS}(?:n't| not)|(?:has|have)(?:n't| not) been)"

_SOURCE = r"(?:static|network(?:ing)?|sandbox|pcap|dns|https?|tls|sni|tcp|udp)(?![\w-])"
# What says that a thing was there: behind "no" itself, and of a record.
_THERE = (
    rf"(?:{_one_of('imported exported linked recorded listed captured dropped decoded')}"
    r"|(?:dropped|decoded|imported|loaded)-\w+(?![\w-]))"
)
# What a record is like: no word that picks some of its kind ("some", "other", "second") or says
# that it is another one than it was ("patched").
_LIKE = _one_of("full whole complete parsed printed visible own")
# How many there are, said of all of them alone: "the two lists", "its 14 rows", never "two lists".
_COUNT = r"(?:(?:two|three|four|five|six|\d[\d,]*(?:-[\w-]+)?)(?![\w-]))"


def _called(heads: str) -> str:
    """A pattern for a phrase that ends in one of ``heads``: "the d2 process list", "its plain or
    decoded strings", "the sandbox's three hosts"."""
    return (
        rf"(?:(?:the|its|this|that|these|those) (?:{_COUNT} )?)?"
        rf"(?:(?:{_LIKE}|{_SOURCE}|{_THERE}|{_THING_AFTER}|[\w.-]+['’]s(?: {_COUNT})?|[a-z]\d+"
        # "the detonation 2 process list"
        rf"|{_one_of(f'{_RECORDS} detonation header conversation')}(?: \d+(?![\w-]))?) (?:or )?)"
        rf"{{0,5}}{heads}"
    )


# Where a value is not: a record or what one lists. A place on a machine is none ("on the host",
# "in the processes"), and an answer is one only as such, not as a program's ("in its output").
_PLACE = (
    rf"(?:{_called(rf'(?:{_A_HOLDER}|{_any_of("argument header query flow", singular=False)})')}"
    rf"|(?:(?:the|these|those) )?{_any_of('output answer report observation')}"
    rf"|(?:the )?(?:{_COUNT} )?(?:{_SOURCE} hosts|(?:{_SOURCE} )?Host values)(?![\w-]))"
)
# "the rows I read", "the block shown"
_AS_READ = r"(?:(?: that)? I (?:can )?(?:read|hold|have|see)| (?:read|shown|listed|kept|recorded))"
# Where a value is not: in one record or in a list of them.
_WHERE = (
    r"(?: (?:in|among) (?:it|them|either)(?![\w-])|"
    rf" (?:in|among|within|inside) (?:either )?{_PLACE}(?: of {_PLACE})?"
    rf"(?:(?:, {_PLACE}){{0,4}},? (?:or|nor)(?: in)? {_PLACE})?{_AS_READ}?)"
)
# Said of a record. What was not found, or does not exist, may be missing on a machine: only of a
# text, or where the sentence names the record, does that deny it (:data:`_MAYBE_ELSEWHERE`).
_NOTED = _one_of("recorded listed shown named mentioned imported linked found present seen")
_NONE_IS = rf"(?:{_IS} {_NOTED}|{_STANDS}|exist(?:s|ed)?(?![\w-]))"
_MAYBE_ELSEWHERE = re.compile(r"\b(?:found|present|seen|exist(?:s|ed)?)\Z", re.IGNORECASE)
# A denial begins with its sentence or a list's mark. It ends with its sentence too, or with one
# more denial of a thing of a record and nothing after it ("and no B", "and no packer name was
# found"). What goes back to the value states it: "and no second copy was dropped".
_HEAD = r"(?:[-*] )?"
_TAIL = r"[\s.()]*\Z"
_END = (
    rf"(?={_TAIL}|,? and no "
    r"(?:(?!(?:other|another|further|later|earlier|second|additional|extra|more|new|such|same|"
    r"matching|corresponding|remaining|one)\b)[\w-]+ "
    r"(?=(?:name|string|text|import|export|function|library|service|mutex|domain|url|address)"
    r"(?![\w-])))?"
    rf"(?:{_THING}|{_A_VALUE})(?: {_THING_AFTER}){{0,2}}(?: {_IS} {_NOTED}| {_STANDS})?{_TAIL})"
)
# The values before it in its list, joined by commas, "or" or "nor". No word before one says which
# or whose it is ("neither B nor the C2 host A"): that takes it for the sample's own.
_BESIDE = (
    rf"(?:{_A_VALUE}(?: {_THING}){{0,2}}(?:,(?: (?:or|nor))?| (?:or|nor)) "
    r"(?:(?:an?|any) )?){0,16}"
)


def _behind(noun: bool, file: bool, said: str) -> re.Pattern[str]:
    """What follows the value to the end of its denial: what it, or a ``file``'s name, is called
    where no ``noun`` says so before it ("the names A and B import are not listed" says what they
    do), the values after it in its list, what is ``said`` of it and where."""
    joined = r"(?:,(?: (?:and|or|nor))?| (?:and|or|nor))"
    called = "" if noun else rf"(?: {_CALLED[file]}){{0,2}}"
    theirs = "" if noun else rf"(?:(?: {_THING_AFTER}){{0,2}}(?={joined} ))?"
    # "or other files", "or networking library"
    kind = "" if noun else rf"(?:(?:{_SOURCE}|{_THERE}|{_THING_AFTER})(?: |(?!\w))){{1,3}}"
    others = "" if noun else rf"(?:{called},? or (?:(?:an?|any|other) )?{kind}(?<! ))?"
    option = "(?!)" if noun else rf" {_OPTION}"
    plural = "(?!)" if noun or file else rf" {_IN_PLURAL}"
    return re.compile(
        rf"(?P<more>(?:{called}(?={joined} ))?"
        rf"(?:{joined} (?:(?:an?|any|other|the) )?{_A_VALUE}{theirs}){{0,32}}+{others})"
        rf"(?P<called>{called}(?P<plural>{plural})?)(?P<option>{option})?{said}"
        rf"(?P<where>{_WHERE})?{_END}",
        re.IGNORECASE,
    )


# How a sentence may name the value it denies: "a A argument", "the string A", "an export named A".
_NAMED = (
    rf"(?:the (?:string|text|name|literal)s? |(?:(?:an?|any|either) )?(?:{_THING} )?"
    r"(?:(?:named|called) )?)"
)
# What a denial names of a value: never what it did ("no launch from A") or has ("no export of A").
_ABOUT_A = (
    r"(?:(?:query|queries|entry|entries|(?:lookup|request|record|row)s?) for"
    r"|(?:(?:request|connection|flow)s?|traffic) to|imports? from|(?:lookup|mention|record)s? of)"
)
# "text in the list", "d2 row I read", "sandbox or PCAP flow"
_SUBJECT = rf"(?:{_SOURCE}|{_THERE}|{_THING}|{_any_of(_RECORDS)}|[a-z]\d+|ev_\w+)"
_BEFORE_VALUE = re.compile(
    # "neither A nor B", "none of B and A"
    r"(?<![\w'./\\-])(?:(?P<some>neither|none of) "
    # "no A", "no registry key named A", "no B or A"
    rf"|no (?:(?:{_SOURCE} )?(?:{_THING} )?(?:(?:named|called) )?"
    # "no query for A", "no sandbox flow to B or A", "no import from A"
    rf"|(?:{_SOURCE} )?(?:{_THERE} )?{_ABOUT_A} (?:(?:an?|any) )?(?:{_THING} )?"
    # "no export is named A", "no sandbox or PCAP flow goes to A"
    rf"|(?P<goes>(?:{_SUBJECT} ){{1,4}}{_IS} (?:named|called) "
    rf"|(?:{_SUBJECT} (?:or )?){{0,4}}(?:{_any_of('flow connection request query')}|traffic) "
    r"(?:goes?|went) to ))"
    # "no row names A", "none of its items carries a A argument", "neither record shows A"
    rf"|(?:no|neither|none of(?: the| its| these| those)?) (?P<holds>(?:ev_\w+ nor )?"
    rf"(?:{_SUBJECT} ){{0,3}}"
    rf"(?P<holder>them|{_A_HOLDER}) (?:(?:in|of) {_PLACE} )?(?:I (?:read|hold) )?"
    rf"(?P<showing>{_HOLDS})) {_NAMED}"
    # "does not contain A", "do not name the string A"
    rf"|(?:does|do|did)(?:n't| not) (?P<denied>{_HOLDS}) {_NAMED})"
    rf"(?P<list>{_BESIDE})\Z",
    re.IGNORECASE,
)
# A noun before the value or its list ("no file B or A"), and one for a text.
_AFTER_A_NOUN = re.compile(
    rf"\b(?:(?P<text>{_any_of(_AS_TEXT)})|{_THING}) (?:(?:named|called) )?"
    rf"(?:(?:an?|any|the|either) )?"
    rf"(?:{_A_VALUE}(?:,(?: (?:and|or|nor))?| (?:and|or|nor)) (?:(?:an?|any|the) )?){{0,16}}\Z",
    re.IGNORECASE,
)
# What closes such a denial after the value: "B or A entry", "nor B appears in the strings".
_CLOSES = {
    (noun, file): _behind(noun, file, rf"(?P<verb> {_NONE_IS}| {_IS}(?= (?:in|among) ))?")
    for noun in (False, True)
    for file in (False, True)
}
# "A was not recorded", "A and B are not in the table", "the string A does not occur in it". With a
# noun of its own ("the A process", "the mutex A") the value is a thing there is.
_AFTER_VALUE = _behind(
    True,
    False,
    rf"(?P<verb> {_IS_NOT} {_NOTED}| {_IS_NOT}(?= (?:in|among) )"
    rf"| (?:does|do|did)(?:n't| not) {_STANDS})",
)
# All that stands before the value there: the word for a text and the values listed before it.
_ABOUT_IT = re.compile(
    rf"{_HEAD}(?:(?P<text>the (?:string|text|literal)s? )|the names? )?"
    rf"(?:{_A_VALUE}(?:,(?: and)?| and) ){{0,16}}",
    re.IGNORECASE,
)
# Who holds or shows nothing of the value: "the d2 process list (81 rows)", "the rows I read", "it".
# The writer ("I", "we") is no record.
_WHO = (
    rf"(?:it|{_called(rf'(?P<head>{_A_HOLDER})')}"
    # "(81 rows)", "(12 of them)": no free words, which can say when or for whom it holds.
    rf"(?: \((?>(?:\d[\d,]*|of|them|{_THING})(?![\w-])[, ]*)++\))?"
    rf"(?: (?:of|in|across|over|for|from) {_PLACE})?{_AS_READ}?)"
)
# A search of the strings finds nothing; what the sample does not find it looked for, and so may
# "the process scan" and "the search".
_A_SEARCH = (
    rf"(?:the|an?) (?:string|text) (?:search|scan)(?: (?:of|in|across|over) {_PLACE})? "
    r"(?:finds?|found|returns?|returned|shows?|showed)"
)
_NO_OTHER = (
    rf"(?:no (?:{_THING} )?{_BESIDE}(?:{_A_VALUE}|{_THING})(?: {_THING_AFTER}){{0,2}}"
    r"(?:,| and|, and) ){0,4}"
)
# What a sentence opens with before its denial: nothing, "there is", or who shows nothing of the
# value, and other denials of the same kind ("it has no B and").
_OPENS = re.compile(
    rf"{_HEAD}(?P<shows>there {_IS} |{_A_SEARCH} |{_WHO} (?P<verb>{_HOLDS}) )?{_NO_OTHER}",
    re.IGNORECASE,
)
_SAID_OF = re.compile(rf"{_HEAD}{_WHO} ", re.IGNORECASE)
# A denial added to what a record holds, all in closed words: "the import table holds 153 names
# from three libraries, with no A", "the table is complete at 46 functions, and it has no A".
_ADDS = re.compile(
    rf"(?:, with |,? and (?:(?:(?:it|they) )?{_HOLDS} )?){_NO_OTHER}\Z", re.IGNORECASE
)
_HOLDING = re.compile(
    rf"{_HEAD}(?:{_WHO} (?:{_HOLDS}|{_IS})|{_called(_one_of('detonation launch hosts'))} {_IS})"
    rf"(?:[ (]+(?>{_A_VALUE}|{_LIKE}|{_COUNT}|{_SOURCE}|{_THERE}|{_THING}|{_any_of(_RECORDS)}|"
    r"(?:complete|small|empty|launched|drawn|named|only|alone|with|and|or|at|of|from|the|an?|its)"
    r"(?![\w-]))[,:)]*)*+",
    re.IGNORECASE,
)
# A list joined by a comma alone, or going on with "and", before a verb is two clauses: "no B, the
# file A was loaded", "no B, A and C were loaded".
_BARE_COMMA = re.compile(r", \Z")
_LISTED = re.compile(r" (?:or|nor) ")
_A_NOUN_AFTER = re.compile(rf" {_THING}", re.IGNORECASE)
_ENDS_AS_TEXT = re.compile(rf" {_any_of(f'{_PLACES} {_AS_TEXT}')}\Z", re.IGNORECASE)
_LISTS = re.compile(_A_RECORD, re.IGNORECASE)
_WRITTEN = re.compile(_WRITES, re.IGNORECASE)
# The ids of a citation, in square or round brackets: no word of the sentence. A note is one.
_IDS = r"ev_\d+(?:(?:, ?|; ?| and )ev_\d+)*"
_CITED = re.compile(rf" ?(?:\[{_IDS}\]|\({_IDS}\))", re.IGNORECASE)
# How far back from the value a denial is read, and the most places one sentence names it.
_DENIAL_REACH = 240
_NAMED_PLACES = 8


def _lacks(head: str | None, verb: str | None, as_text: bool) -> bool:
    """Whether "``head`` ``verb`` no A" says no more than that a text does not hold the value. Any
    text contains, names and imports; a record lists, shows and holds too. What anything else has,
    or "it" (``None``), is its own ("the sample holds no A"), unless the sentence takes the value
    for a text (``as_text``: "no A string")."""
    if not verb or _WRITTEN.fullmatch(verb):
        return True
    return as_text or bool(head and _LISTS.fullmatch(head))


# Two whole sentences that deny the value with more words than the forms above take: "none of the
# seven rows names A", said of all the rows and of the value itself, and "the import table is
# limited to B, with no networking library and no A runtime import". What the first says of
# anything else of the value takes it for a thing there is: "names a child of A", "a hash for A".
_ROWS_NAME_NONE = re.compile(
    rf"{_HEAD}none of (?:the|its|these|those) "
    r"(?:(?:two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|\d[\d,]*) )?"
    rf"(?:{_SOURCE} )?(?:rows|entries|records|lines) (?:names?|lists?|shows?|mentions?|holds?) "
    rf"(?:(?:an?|any|the) )?(?:{_THING} )?",
    re.IGNORECASE,
)
_CLOSED = re.compile(_TAIL)
# What the table is said to hold, all in closed words: with any other ("not read", "truncated",
# "in the part shown") the sentence may speak of a table that was not read.
_IMPORT_TABLE = re.compile(
    rf"{_HEAD}(?:(?:the|its) (?:[\w'’]+ ){{0,2}})?import table "
    rf"(?:{_IS} (?:limited to|(?:the|a) (?:complete|full|whole) list of)|{_HOLDS})"
    rf"(?:[ (]+(?>{_A_VALUE}|{_COUNT}|{_THING}|[a-z](?![\w-])"
    r"|(?:and|or|from|the|an?|only)(?![\w-]))[,)]*)++"
    rf" with (?:no (?:(?:{_SOURCE}|{_THERE}) )?"
    r"(?:library|libraries|imports?|dll)(?:,| and| or) )?no ",
    re.IGNORECASE,
)
_NO_IMPORT = re.compile(rf"(?: (?:run-?time|delay|dynamic|static))?(?: imports?)?{_TAIL}", re.I)


def _denied_as_a_whole(before: str, after: str) -> bool:
    """Whether the sentence around the value is one of the two written out above."""
    if _CLOSED.match(after) and _ROWS_NAME_NONE.fullmatch(before):
        return True
    return bool(_NO_IMPORT.match(after) and _IMPORT_TABLE.fullmatch(before))


def _denied_at(sentence: str, at: int, option: bool, file: bool) -> bool:
    """Whether ``sentence`` is a closed denial of the value marked at ``at``, from its first
    word to its last (:data:`_OPENS`, :data:`_HOLDING`, :data:`_ABOUT_IT`; :data:`_END`).
    ``option`` says that the value is written as a program's option is, ``file`` as a file's
    name."""
    before, after = sentence[:at], sentence[at + len(_NAMED_HERE) :]
    if _denied_as_a_whole(before, after):
        return True
    begin = max(0, at - _DENIAL_REACH)
    if begin:
        # From the first whole word within reach.
        begin = max(begin, sentence.find(" ", begin, at) + 1)
    if said := _AFTER_VALUE.match(after):
        about = _ABOUT_IT.fullmatch(before)
        elsewhere = _MAYBE_ELSEWHERE.search(said["verb"]) and not said["where"]
        return about is not None and not (elsewhere and not about["text"])
    noun, found = _AFTER_A_NOUN.search(before, begin), _BEFORE_VALUE.search(before, begin)
    closed = _CLOSES[noun is not None, file].match(after)
    if found is None or closed is None or (closed["option"] and not option):
        return False
    if found["some"] and _A_NOUN_AFTER.match(after):
        # "Neither A entry was recorded": there are some.
        return False
    if closed["plural"] and not (closed["more"] or found["list"]):
        return False
    as_text = bool(
        (noun and noun["text"])
        or closed["option"]
        or _ENDS_AS_TEXT.search(closed["more"] + closed["called"])
    )
    head = before[: found.start()]
    opens = _OPENS.fullmatch(head)
    if closed["verb"] or found["holds"]:
        # It is the denial's own only where none stands before the value: "no row shows A was
        # loaded", "it has no B, A was loaded".
        if closed["verb"] and (found["holds"] or found["goes"] or found["denied"]):
            return False
        if _MAYBE_ELSEWHERE.search(closed["verb"] or "") and not (as_text or closed["where"]):
            return False
        if closed["verb"] and _BARE_COMMA.search(before) and not _LISTED.search(closed["more"]):
            return False
        if found["holds"] and not _lacks(found["holder"], found["showing"], as_text):
            return False
        if opens is not None:
            return not opens["shows"]
        if closed["verb"]:
            return False
    elif found["denied"]:
        said_of = _SAID_OF.fullmatch(head)
        return said_of is not None and _lacks(said_of["head"], found["denied"], as_text)
    elif opens is not None:
        return _lacks(opens["head"], opens["verb"], as_text)
    adds = _ADDS.search(head)
    holding = _HOLDING.fullmatch(head, 0, adds.start()) if adds is not None else None
    return holding is not None and bool(found["holds"] or _lacks(holding["head"], "holds", as_text))


# The end of a sentence, with what may close behind it, and the mark an item of a list opens with.
_SENTENCE_ENDS = re.compile(
    rf"[.!?][)\]\"'”’`*_]*(?: ?(?:\[{_IDS}\]|\({_IDS}\)))*\Z", re.IGNORECASE
)
_AN_ITEM = re.compile(r"(?P<depth>[ \t]*)(?:[-*•+]|\d{1,3}[.)])\s")
_AN_ITEM_S_MARK = re.compile(rf"^{_AN_ITEM.pattern}", re.MULTILINE)
# A line of a table, a block quotation or a block of code, and the marks around such a block.
_SET_APART = re.compile(r" {4}|\t|\s*[>|]")
_FENCE = re.compile(r"`{3}|~{3}")
_BLOCK = re.compile(r"(`{3}|~{3}).*?\1", re.DOTALL)
# Words set apart by stars or strokes, and an aside in brackets.
_EMPHASIS = re.compile(r"(?<!\*)(\*+)(?=[^\s*])([^*]*)\1|(?<!\w)_([^_]*)_(?!\w)")
_ASIDE = re.compile(r"\([^()]*\)|\[[^\[\]]*\]")
# What says that somebody else's words follow, or may: a colon that is none of a path's, a time's
# or a port's, an arrow, a question, a tag, a quote mark or bracket that is still open, and a
# paragraph that ends in a mark that ends nothing.
_HANDS_OVER = re.compile(
    r":(?![\d\\/])|[：→⇒➜…?]|\.{3}|<(?=[a-z/!])|~~|[\"`“„«‹「*(\[]|(?<!\w)['‘_](?=\S)"
    r"|[;,=–—-]\s*?\n\s*?\n",
    re.IGNORECASE,
)
# The heading of a section: no "#1", no "#!/bin/sh", no comment in a block set in by four.
_HEADING = re.compile(r" {0,3}#{1,6}[ \t]")
# How far above a sentence its section is read: a longer one may be anybody's words.
_ABOVE_REACH = 4_000


@lru_cache(maxsize=8)
def _fences_end(text: str) -> tuple[int, ...]:
    """Where each mark of a block of code ends, read once for all the sentences of a text."""
    return tuple(found.end() for found in _FENCE.finditer(text))


def _stands_alone(text: str, begin: int, end: int) -> bool:
    """Whether ``text`` from ``begin`` to ``end`` is a whole sentence of the writer's own.

    The checks end a sentence at every line break; it goes on there behind a line that ends none
    ("It is false that") and before one that is no new item. Above it, up to the heading of its
    section, nothing may say that somebody else's words follow (:data:`_HANDS_OVER`). A table, a
    quotation and a block of code are such words themselves. The line above a list says of what
    its items are, so a list is read only where it is a flat one and opens its section."""
    start = text.rfind("\n", max(0, begin - _ABOVE_REACH - 1), begin) + 1
    if not start and begin > _ABOVE_REACH:
        return False
    item = _AN_ITEM.match(text, start, end)
    if item is None and _SET_APART.match(text, start):
        return False
    first = not text[item.end() if item else start : begin].strip()
    listed, same, at = item, True, start
    while at:
        if begin - at > _ABOVE_REACH:
            return False
        top, below = text.rfind("\n", 0, at - 1) + 1, at
        line, at = text[top : at - 1].strip(), top
        if _HEADING.match(text, top, below):
            break
        if not line:
            same = False
            continue
        above = _AN_ITEM.match(text, top, below)
        if listed:
            if above is None or above["depth"] != listed["depth"]:
                return False
        elif same:
            if above is None and _SET_APART.match(text, top):
                return False
            if first and below == start and not _SENTENCE_ENDS.search(line[-_DENIAL_REACH:]):
                return False
            listed = above
    if begin - at > _ABOVE_REACH:
        return False
    # The section above it, without the marks of its items, what is quoted whole and asides.
    before = _BLOCK.sub(" ", _AN_ITEM_S_MARK.sub("", text[at:begin]))
    before = _ASIDE.sub(" ", _QUOTED_WORDS.sub(" ", before))
    if _HANDS_OVER.search(_EMPHASIS.sub(lambda m: m[2] or m[3] or "", before)):
        return False
    below = end
    while below < len(text) and text[below].isspace():
        below += 1
    if text.count("\n", end, below) != 1 or below == len(text):
        return True
    behind = _AN_ITEM.match(text, text.rfind("\n", end, below) + 1)
    return bool(
        _SENTENCE_ENDS.search(text[begin:end].rstrip()[-_DENIAL_REACH:])
        or (item and behind and len(behind["depth"]) <= len(item["depth"]))
    )


def denies_value(text: str, value: str, begin: int = 0, end: int | None = None) -> bool:
    """Whether every sentence of ``text`` from ``begin`` to ``end`` that names ``value`` denies
    it in a closed form, true of an entry that does not hold the value: "no A entry", "no row
    names A", "does not contain A", "A was not recorded" (:data:`_BEFORE_VALUE` with
    :data:`_CLOSES`, :data:`_AFTER_VALUE`), and is one of the writer's own
    (:func:`_stands_alone`).

    Any other sentence with a denying word in it states the value, for all this can tell
    ("does not load A by name"), and so does one naming it once more outside its denial.
    What stands in quotes is what a source says, never the writer's denial; only the value
    itself is read there.
    """
    if not value.strip():
        return False
    written = re.compile(re.escape(value.strip()), re.IGNORECASE)
    option = _WRITTEN_AS_AN_OPTION.fullmatch(value.strip()) is not None
    file = _A_FILE_S_NAME.fullmatch(value.strip()) is not None
    plain = _A_PLAIN_NAME.fullmatch(value.strip()) is not None
    named, read = False, begin
    fences: int | None = None
    for sentence, first, last in _sentence_pieces(text[begin:end]):
        if not written.search(sentence):
            continue
        # Between the marks of a block of code no sentence is the writer's own.
        if fences is None:
            fences = bisect_right(_fences_end(text), begin + first)
        else:
            fences += len(_FENCE.findall(text, read, begin + first))
        read = begin + first
        if fences % 2 or not _stands_alone(text, read, begin + last):
            return False
        marked = _QUOTED_WORDS.sub(
            lambda m: _NAMED_HERE if m[0][1:-1].strip() == _NAMED_HERE else _OTHER_QUOTED,
            written.sub(_NAMED_HERE, sentence),
        )
        marked = _CITED.sub("", " ".join(marked.split()))
        if not plain and _AS_AN_IMPORT.search(marked):
            return False
        places = [found.start() for found in re.finditer(rf"\b{_NAMED_HERE}\b", marked)]
        # A value inside a longer word is another value.
        if len(places) != marked.count(_NAMED_HERE) or not 0 < len(places) <= _NAMED_PLACES:
            return False
        if not all(_denied_at(marked, at, option, file) for at in places):
            return False
        named = True
    return named


def _texts(payload: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(payload, str):
        yield path, payload
    elif isinstance(payload, dict):
        for key, value in payload.items():
            yield from _texts(value, f"{path}.{key}" if path else str(key))


def denial_without_reading_violations(payload: Any) -> list[Violation]:
    """One question per text of a section's answer that denies an act and says the records
    that could show it were not read for the section."""
    out: list[Violation] = []
    for path, text in _texts(payload):
        pair = denials_without_reading(text)
        if pair is None:
            continue
        unread, denials = pair
        more = len(denials) - 1
        out.append(
            Violation(
                code=DENIAL_WITHOUT_READING_CODE,
                message=(
                    "You write what was not read for this section "
                    f"({safe_finding_value(unread[:_SHOWN])!r}) and also deny an act it could "
                    f"show ({safe_finding_value(denials[0][:_SHOWN])!r}"
                    + (f", and {more} more" if more else "")
                    + "). Who did not read a record cannot deny what it holds. Remove the denial, "
                    "or state only what this section covers."
                ),
                path=path,
                quoted=denials,
            )
        )
    return out
