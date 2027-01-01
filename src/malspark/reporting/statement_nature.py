"""What a statement of a report speaks of: the file, or the report and its analysis.

A statement of fact about the file needs a row of the record. Others have none by their nature,
and the statement check (``reporting.statement_round``) asks their writer about none of them:

- :func:`of_the_report`: it speaks of the report, its decision and how sure it is, or of how far
  its analysis went, in the words of one short closed list with the values of its own verdict. A
  word from outside it, a finding or a number of anything else makes it one about the file;
- :func:`only_hedges`: all it denies is what the analysis did, in the words of that same list;
- :func:`only_names_its_topic`: a few words that open a paragraph, as a heading does;
- :func:`gives_advice`: it says what somebody should do, which no row of a run shows.

Beside them :func:`found_in` says what a sentence finds beside what it denies. No tool, format or
sample is named. Every reader is one pass over its sentence.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from malspark.reporting.absence_answers import (
    _NUMBERS,
    carries_negation,
    content_words,
    rules_out_the_rest,
)
from malspark.reporting.entry_denials import checkable_values, denied_parts

# ---------------------------------------------------------------------------
# What is found beside a denial
# ---------------------------------------------------------------------------

# The rest of a part of a sentence: to the next mark that stands in no name ("gone.exe").
_ITS_REST = r"(?:[^,;:.()]|[,:.](?=\w))*"
# What a finding is told apart from ("by name, not through the table"): no denial of the finding.
_TOLD_APART = re.compile(
    rf"(?<=\w)(?:,(?:\s+and)?|\s+and|\s+but)\s+not\s+(?!only\b){_ITS_REST}", re.IGNORECASE
)
# What a finding was done without ("ran it with no arguments").
_DONE_WITHOUT = re.compile(rf"\s+(?:with\s+no|without)\s+{_ITS_REST}", re.IGNORECASE)
# The denied clauses told in other words than the sentence's own (a bracket's joined to its
# clause) that are looked for.
_MISSED = 8
# An act joined to a denial by a verb of its own: "it calls OpenThing and creates no task".
_JOINED_ACT = re.compile(
    r"\s(?:and|but)\s+(?=\w+(?:s|ed)\s+(?:no|nothing|none|neither)\b)", re.IGNORECASE
)


def _denied(text: str) -> list[str]:
    """What ``text`` denies (:func:`denied_parts`), each from the verb of its denial on."""
    return [_JOINED_ACT.split(part, maxsplit=1)[-1] for part in denied_parts(text)]


def found_in(sentence: str) -> str:
    """What ``sentence`` finds beside what it denies: "the file was run" of "the file was run with
    no arguments", "a text file" of "a text file, not a program"."""
    rest = _DONE_WITHOUT.sub("", _TOLD_APART.sub("", sentence))
    found, at, missed = [], 0, 0
    for part in _denied(rest):
        if (begins := rest.find(part, at)) >= 0:
            found.append(rest[at:begins])
            at = begins + len(part)
        elif (missed := missed + 1) > _MISSED:
            break
    return " ".join([*found, rest[at:]])


def affirms(sentence: str) -> bool:
    """Whether ``sentence`` finds something beside what it denies (:func:`found_in`)."""
    return len(content_words(found_in(sentence))) >= _LEAST_FOUND


# The words a finding is told by, at least.
_LEAST_FOUND = 2


# Those who are told what to do, or what is to be handled, before the first mark of a sentence.
_ADVICE = re.compile(
    r"^[^,;:.()]{0,200}\b(?:(?:hosts?|systems?|machines?|devices?|endpoints?|networks?|accounts?"
    r"|credentials?|passwords?|backups?|defenders?|responders?|analysts?|administrators?"
    r"|operators?|teams?|users?|organi[sz]ations?|(?:mis)?match(?:es)?|cop(?:y|ies)|recovery"
    r"|restoration|containment|response)\b[^,;:.()]{0,200}\bshould\b"
    r"|we\s+(?:recommend|advise)\b)",
    re.IGNORECASE,
)
# What the file does or says: a sentence with it may tell what is demanded or expected, no advice.
_TOLD_OF_THE_FILE = re.compile(
    r"\b(?:it|its|he|she|they|says?|said|saying|states?|stated|tells?|told|claims?|claimed"
    r"|demands?|demanded|instructs?|instructed|asks?|asked|warns?|warned|reads?|writes?|wrote"
    r"|notes?|messages?|texts?|pay|paid|show|shows|see|sees|find|display|displays)\b",
    re.IGNORECASE,
)


def gives_advice(sentence: str) -> bool:
    """Whether ``sentence`` says what is to be done with a host, a copy or an account, or by those
    who look after them: no finding on the file, wherever it stands. One that may tell what the
    file says or shows is none, and is asked about."""
    return _ADVICE.search(sentence) is not None and not _TOLD_OF_THE_FILE.search(sentence)


# ---------------------------------------------------------------------------
# The report, its decision and its analysis
# ---------------------------------------------------------------------------


def _set(words: str) -> frozenset[str]:
    return frozenset(words.split())


# What a part of a sentence may be about: the report and its analysis,
_REPORT = _set(
    "we report verdict severity confidence classification attribution assessment conclusion "
    "conclusions analysis analyses detonation detonations coverage lookup"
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
# What was not done to a finding, or of a step of the analysis: said of it only as a denial.
_UNDONE = _set("confirmed verified checked corroborated emulated consulted made")
_VERBS = _IS | _READ | _DECIDES | _DOES | _ENDS
_RATED = _set(
    "high higher low lower medium moderate strong stronger weak weaker limited partial incomplete "
    "complete full certain uncertain sure"
)
# The words that may stand beside those, whatever the part is about.
_BESIDE = _set(
    "a an the this these our its in on at of for to with than rather more less most mostly mainly "
    "only also not no both each all alone some overall therefore however here early part partly "
    "partially as static dynamic sandbox evidence level findings specifically by emulation "
    "separately it third party exists available"
)
_WORDS = _REPORT | _FILE | _ROUTINES | _VERBS | _RATED | _BESIDE | _UNDONE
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
_LOOKUP = re.compile(
    r"\b(?:(?:external|independent|reputation)\s+)+(?:lookup|check|source|service)s?\b",
    re.IGNORECASE,
)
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
    plain = _LOOKUP.sub("lookup", sentence)
    plain = _WORK.sub("analysis", _THE_ONE.sub(r"\1 ", _DIGEST.sub("", plain)))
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
        elif acts in _UNDONE:
            stands = about in _REPORT
        else:
            stands = about in (_REPORT if acts in _IS | _DOES else _WHO)
        if does & _UNDONE and (about not in _REPORT or not _DENIES & set(part)):
            # That a finding was confirmed is a statement of the file, as is what was not
            # confirmed of it.
            stands = False
        if not stands:
            return False
    return True


# ---------------------------------------------------------------------------
# A finding with a remark on how far it was checked
# ---------------------------------------------------------------------------

_DENIES = frozenset({"no", "not", "never"})
_IDS = re.compile(r"[\[(](?:[\s,;]*\bev_\w+)+[\s,;]*[\])]|\bev_\w+", re.IGNORECASE)
# A denial that names nothing: the finding it stands beside is meant.
_OF_THE_FINDING = re.compile(r"(?:and\s+|but\s+)?(?=(?:not|never)\b)", re.IGNORECASE)
# What was not done to a finding, and what an entry may show was done or shown all the same.
_UNCHECKED = _UNDONE - {"made", "consulted"}
_AN_ENTRY_SHOWS = _ROUTINES | _set("detonation detonations sandbox static dynamic evidence")
# What leaves a thing open, or says it is not there, without a word of negation.
_LEFT_OPEN = re.compile(
    r"\b(?:whether|absent|absence|lack(?:s|ed|ing)?|missing|open|unclear|un\w+ed"
    r"|fail(?:s|ed)?\s+to)\b",
    re.IGNORECASE,
)


def only_hedges(sentence: str, *, looked_up: bool = False) -> bool:
    """Whether ``sentence`` denies something, and all it denies is a check of what it finds:
    "not confirmed by emulation" beside a finding, "no reputation lookup was made". Each denied
    part is one :func:`of_the_report` says so of. What it denies of the file, or leaves open of
    it, is no such denial, nor is what an entry may show all the same: that code was read, or a
    thing seen in a run, or, in a run a lookup answered in (``looked_up``), that none was made.
    In doubt it is none."""
    said = _IDS.sub(" ", _LOOKUP.sub("lookup", sentence))
    parts = denied_parts(said)
    if not parts or rules_out_the_rest(said) or _LEFT_OPEN.search(said):
        return False
    for part in parts:
        words = set(re.findall(r"\w+", part.lower()))
        unchecked = not words.isdisjoint(_UNCHECKED)
        if looked_up and words & {"lookup", "party"}:
            return False
        if words & _AN_ENTRY_SHOWS or not (unchecked or words & {"lookup", "party"}):
            return False
        if beside := _OF_THE_FINDING.match(part):
            # "Not verified." alone has nothing it is said of.
            if not unchecked or not affirms(said):
                return False
            part = f"the assessment is {part[beside.end() :]}"
        if not of_the_report(part):
            return False
    return True


# ---------------------------------------------------------------------------
# A few words that open a paragraph
# ---------------------------------------------------------------------------

_TOPIC_WORDS = 7
_OWN_VERB = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|does|do|did|can|could|may|might|must|should|will"
    r"|exists?|it|they|we|this|these|that|there|the|an?)\b",
    re.IGNORECASE,
)
# Things told by where they are or are not ("Items not in the list."). Nothing but a noun stands
# before a bare "not", or right after an opening word in "ed" and before where it is.
_PLACED_THINGS = re.compile(
    r"(?:\w+s\s+not|\w+ed\s+\w+s)\s+(?:in|of|on|at|from)\s+(?:the\s+|an?\s+)?[\w-]+[.:]?",
    re.IGNORECASE,
)


def only_names_its_topic(sentence: str) -> bool:
    """Whether ``sentence`` only names what follows ("Scheduled tasks."): a few plain words with
    no article, pronoun or auxiliary among them, no value, and no word with a verb's ending but
    where a phrase of it ends; or things and where they are (``_PLACED_THINGS``)."""
    said = sentence.strip()
    if _PLACED_THINGS.fullmatch(said):
        return not checkable_values(said)
    words = said.rstrip(".:").split()
    if (
        not 0 < len(words) <= _TOPIC_WORDS
        or ": " in said
        or _OWN_VERB.search(said)
        or carries_negation(said)
    ):
        return False
    # An abbreviation ("LAN") names a kind of thing, every other value one thing.
    if any(not (value.isalpha() and value.isupper()) for value in checkable_values(said)):
        return False
    return not any(
        re.search(r"[^sui]s$", word.lower()) and word[-1].isalpha() and after not in ("and", "or")
        for word, after in _with_next(words[:-1], words[1:])
    )


def _with_next(words: Iterable[str], after: Iterable[str]) -> Iterable[tuple[str, str]]:
    return zip(words, after, strict=True)
