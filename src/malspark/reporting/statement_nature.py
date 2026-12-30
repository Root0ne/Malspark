"""What a statement of a report speaks of: the file, or the report and its analysis.

A statement of fact about the file needs a row of the record. Others have none by their nature,
and the statement check (``reporting.statement_round``) must not take their silence for a fault:

- :func:`stands_by_nature`: it denies something, leaves it open, or says where a finding ends;
- :func:`of_the_report`: it speaks of the report, its decision and how sure it is, or of how far
  its analysis went, in the words of one short closed list with the values of its own verdict. A
  word from outside it, a finding or a number of anything else makes it one about the file;
- :func:`only_names_its_topic`: a few words that open a paragraph, as a heading does.

The words of a denial, a doubt and an unsettled reading are those the agreement question reads
(``section_agreement``, ``entry_denials``); here stand the ones it has no use for. No tool,
format or sample is named. Every reader is one pass over its sentence.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from malspark.reporting.absence_answers import _NUMBERS, carries_negation
from malspark.reporting.entry_denials import checkable_values, new_hedge
from malspark.reporting.section_agreement import (
    _UNSETTLED_ABSENCE,
    _denies_something,
    _unsettled_by_reading,
)

# ---------------------------------------------------------------------------
# Denied, left open, limited
# ---------------------------------------------------------------------------

# What a program opens: said to be open, it is a state of the file's doing, no open question.
_OPENED = (
    r"(?:ports?|sockets?|handles?|files?|connections?|channels?|pipes?|windows?|sessions?|keys?"
    r"|streams?|listeners?|door)"
)
_ASKS = r"(?:whether|how|what|which|why|who|where|when)"
_LEFT_OPEN = re.compile(
    r"\bun(?:clear|certain|settled|decided|proven|verified|explained|traced|tested|examined)\b"
    r"|\binconclusive\b|\babsen(?:t|ce)\b"
    r"|\b(?:is|are|was|were|be|remains?|remained)\s+(?:therefore\s+|thus\s+)?"
    r"(?:limited|confined|restricted|scoped)\s+to\b"
    r"|^[^,.;:]*\b(?:is|are|was|were|remains?)\s+(?:therefore\s+|thus\s+|only\s+)?an\s+inference\b"
    r"|\b(?:is|are|was|were|came|remains?|remained)\s+(?:back\s+)?negative\b"
    # What the analysis did not get.
    r"|\b(?:sections?|lookups?|traces?|captures?|views?|records?|logs?)\s+(?:is|are|was|were)\s+"
    r"(?:unavailable|withheld)\b"
    # "open" only as what is said of a question.
    r"|\bopen\s+(?:questions?|points?|issues?)\b"
    rf"|\b(?:is|are|was|were|remains?|remained|stays?|left|leaves?)\s+(?:still\s+)?open"
    rf"(?:\s*[,:])?\s+{_ASKS}\b"
    rf"|^\W*{_ASKS}\b[^.;]*\b(?:is|are|remains?|stays?|left)\s+(?:still\s+)?open\b",
    re.IGNORECASE,
)
_REMAINS_OPEN = re.compile(
    r"^(?P<subject>[^.;]*?)\b(?:remains?|remained|stays?|(?:is|are|was|were)\s+(?:still|left))\s+"
    r"open\b(?=\s*(?:[.,;:)]|$|for\b|in\s+this\b|here\b))",
    re.IGNORECASE,
)
_NAMES_WHAT_OPENS = re.compile(rf"\b{_OPENED}\b", re.IGNORECASE)


def leaves_open(sentence: str) -> bool:
    """Whether ``sentence`` leaves what it is about open, or says to what it is limited."""
    remains = _REMAINS_OPEN.search(sentence)
    return bool(
        _LEFT_OPEN.search(sentence)
        or (remains and not _NAMES_WHAT_OPENS.search(remains.group("subject")))
    )


def stands_by_nature(sentence: str, judged: Collection[str] = ()) -> bool:
    """Whether ``sentence`` may stand without a row: it denies something, leaves something open
    or doubtful, says to what a finding is limited, or speaks of the report itself, whose decision
    is told by the words ``judged``."""
    return bool(
        _denies_something(sentence)
        or carries_negation(sentence)
        or _UNSETTLED_ABSENCE.search(sentence)
        or _unsettled_by_reading(sentence)
        or new_hedge("", sentence)
        or leaves_open(sentence)
        or of_the_report(sentence, judged)
    )


# ---------------------------------------------------------------------------
# The report, its decision and its analysis
# ---------------------------------------------------------------------------


def _set(words: str) -> frozenset[str]:
    return frozenset(words.split())


# What a part of a sentence may be about: the report and its analysis,
_REPORT = _set(
    "we report verdict severity confidence classification attribution assessment conclusion "
    "conclusions analysis analyses detonation detonations coverage"
)
# the file, of which only the decision itself may be said,
_FILE = _set("file sample binary executable program family category")
# or its code, of which only how much of it was read.
_ROUTINES = _set("code function functions")
_IS = _set("is are was were be been remains remain")
_READ = _set("read examined reviewed analysed analyzed decompiled covered")
_DECIDES = _set("rated assessed judged classified submitted detonated run")
# Who may do what those two say; of anything else it is said to be done.
_WHO = _set("we report analysis analyses")
# What the report does with its decision, and how its analysis ran.
_DOES = _set(
    "assess assesses judge judges classify classifies rate rates conclude concludes rest rests "
    "rely relies depend depends cover covers covered use uses used combine combines combined "
    "consist consists consisted comprise comprises comprised"
)
_ENDS = _set("ended failed stopped")
_VERBS = _IS | _READ | _DECIDES | _DOES | _ENDS
_RATED = _set(
    "high higher low lower medium moderate strong stronger weak weaker limited partial incomplete "
    "complete full certain uncertain sure"
)
# The words that may stand beside those, whatever the part is about.
_BESIDE = _set(
    "a an the this these our its in on at of for to with than rather more less most mostly mainly "
    "only also not no both each all alone some overall therefore however here early part partly "
    "partially as static dynamic sandbox evidence level findings specifically"
)
_WORDS = _REPORT | _FILE | _ROUTINES | _VERBS | _RATED | _BESIDE
_DECIDED = {"malware": ("malware", "malicious")}
_SEVERITIES = _set("critical high medium low informational")
_NAME_WORDS = 3
_NUMBER = rf"(?:\d+(?:,\d{{3}})*|{'|'.join(sorted(_NUMBERS))})"
# The numbers a sentence of the report's own may state: how sure it is, and how much was done.
_SURE = re.compile(
    r"\b(confidence(?:\s+(?:is|of|at))?)\s+(?:[01]?\.\d+|\d{1,3}\s?%)(?![\w%]|\.\d)", re.IGNORECASE
)
_COUNTED = re.compile(
    rf"(?<![\w.,-]){_NUMBER}\s+(?:(?:sandbox\s+)?(?:tasks?|runs?|findings?)\b"
    r"|(?=(?:sandbox\s+)?(?:functions?|detonations?)\b))",
    re.IGNORECASE,
)
# What evidence or an attribution is of, or for, is a statement of the file.
_OF_WHAT = re.compile(r"\b(?:evidence|indications?|attributions?)\s+(?:of|for|to)\b", re.IGNORECASE)
_THE_ONE = re.compile(r"\b(the|this)\s+(?:submitted|analy[sz]ed|examined)\s+", re.IGNORECASE)
_DIGEST = re.compile(r"\b(?:sha-?(?:1|256)|md5)\s+(?=`?[0-9a-f]{32,64}\b)", re.IGNORECASE)
_WORK = re.compile(r"\b(?:static|dynamic|static\s+and\s+dynamic)\s+work\b", re.IGNORECASE)
_PARTS = re.compile(
    r"[,;:()]|\b(?:and|but|or|so|because|since|that|which|while|whereas|although|though)\b",
    re.IGNORECASE,
)


def judged_words(
    verdict: str, severity: str, *names: str | None, digests: Iterable[str | None] = ()
) -> frozenset[str]:
    """The words the judge's decision is told by: its verdict, its severity, the family's and the
    category's name (``names``), and the file's own ``digests``. A name longer than a few words is
    a description, whose words are not the decision's."""
    said = verdict.lower()
    named = [re.findall(r"\w+", str(name or "").lower()) for name in names]
    held = {word for words in named if len(words) <= _NAME_WORDS for word in words}
    held = {word for word in held if len(word) > 3} - {"unknown", "none"}
    told = {str(value).lower() for value in digests if value}
    return frozenset({*_DECIDED.get(said, (said,)), severity.lower(), *held, *told} - {""})


def of_the_report(sentence: str, judged: Collection[str] = ()) -> bool:
    """Whether ``sentence`` speaks of the report's own decision (told by the words ``judged``) or
    of how far its analysis went, and of nothing else: every word of it is from a closed list, and
    each part of it is about the report, about the file only to say what was decided of it, or
    about its code only to say how much was read. In doubt it is not."""
    if _OF_WHAT.search(sentence):
        return False
    plain = _WORK.sub("analysis", _THE_ONE.sub(r"\1 ", _DIGEST.sub("", sentence)))
    counted = _COUNTED.sub("", _SURE.sub(r"\1", plain))
    parts = [
        [
            word
            for one in re.sub(r"(?<=\w)['’]s\b", "", part.lower()).split()
            for word in one.strip(".!?*_`\"'“”‘’").split("-")
            if word and word not in "—–"
        ]
        for part in _PARTS.split(counted)
    ]
    words = {word for part in parts for word in part}
    decided = words & set(judged)
    if not words <= _WORDS | decided or not (words & _REPORT or decided):
        return False
    if decided and (words & (_ROUTINES | {"no", "not"})):
        # The decision is of the file as a whole, and no denial of it.
        return False
    if "severity" in words and (words & _SEVERITIES) - decided:
        return False
    subject: list[str] = []
    for part in parts:
        verb = next((n for n, word in enumerate(part) if word in _VERBS), None)
        if verb is None:
            # "The file, <its digest>, is ...": the verb comes in a later part.
            subject = subject or part
            continue
        # A part that begins with its verb goes on about the one before.
        subject = part[:verb] or subject
        about = next((word for word in subject if word in _REPORT | _FILE | _ROUTINES), "")
        acts, does = part[verb], set(part[verb:])
        if about in _FILE:
            stands = acts in _IS and bool(does & (decided | {"detonated"}))
        elif about in _ROUTINES:
            stands = acts in _IS and bool(does & _READ)
        elif acts in _ENDS:
            stands = about in _REPORT and not does & (_FILE | _ROUTINES)
        else:
            stands = about in (_REPORT if acts in _IS | _DOES else _WHO)
        if not stands:
            return False
    return True


# ---------------------------------------------------------------------------
# A few words that open a paragraph
# ---------------------------------------------------------------------------

_TOPIC_WORDS = 7
_OWN_VERB = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|does|do|did|can|could|may|might|must|should|will"
    r"|it|they|we|this|these|that|there|the|an?)\b",
    re.IGNORECASE,
)


def only_names_its_topic(sentence: str) -> bool:
    """Whether ``sentence`` only names what follows ("Scheduled tasks."): a few plain words with
    no article, pronoun or auxiliary among them, no value, and no word with a verb's ending but
    where a phrase of it ends."""
    said = sentence.strip()
    words = said.rstrip(".:").split()
    if (
        not 0 < len(words) <= _TOPIC_WORDS
        or ": " in said
        or _OWN_VERB.search(said)
        or carries_negation(said)
    ):
        return False
    # The first word is written with a capital as a sentence is.
    if checkable_values(said):
        return False
    return not any(
        re.search(r"[^sui]s$", word.lower()) and word[-1].isalpha() and after not in ("and", "or")
        for word, after in _with_next(words[:-1], words[1:])
    )


def _with_next(words: Iterable[str], after: Iterable[str]) -> Iterable[tuple[str, str]]:
    return zip(words, after, strict=True)
