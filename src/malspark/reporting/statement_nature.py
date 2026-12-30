"""What a statement of a report speaks of: the file, or the report and its analysis.

A statement of fact about the file needs a row of the record. Others have none by their nature,
and the statement check (``reporting.statement_round``) must not take their silence for a fault:

- :func:`stands_by_nature`: it denies something, leaves it open, or says where a finding ends;
- :func:`of_the_report`: it speaks of the report, its decision and how sure it is, or of how far
  its analysis went, in the words of one short closed list with the values of its own verdict. A
  word from outside it, a finding or a number of anything else makes it one about the file;
- :func:`only_names_its_topic`: a few words that open a paragraph, as a heading does;
- :func:`gives_advice`: it says what somebody should do, which no row of a run shows;
- :func:`leads_in`: it counts or points at what is told after it and names none of it.

Beside them :func:`denial_changed` says whether a sentence written anew still denies what the
first one denied, and :func:`found_in` what a sentence finds beside what it denies.

The words of a denial, a doubt and an unsettled reading are those the agreement question reads
(``section_agreement``, ``entry_denials``); here stand the ones it has no use for. No tool,
format or sample is named. Every reader is one pass over its sentence.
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
from malspark.reporting.entry_denials import checkable_values, denied_parts, new_hedge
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
# How sure its writer is: a finding told with it is a finding all the same.
_HOW_SURE = re.compile(
    r"\b(?:low|moderate|medium|high)(?:[- ]to[- ]\w+)?[- ]confidence\b", re.IGNORECASE
)
# What a finding is told apart from ("by name, not through the table"): no denial of the finding.
_TOLD_APART = re.compile(
    r"(?<=\w)(?:,(?:\s+and)?|\s+and|\s+but)\s+not\s+(?!only\b)[^,;:.()]*", re.IGNORECASE
)
# What a finding was done without ("ran it with no arguments").
_DONE_WITHOUT = re.compile(r"\s+(?:with\s+no|without)\s+[^,;:.()]*", re.IGNORECASE)


def stands_by_nature(sentence: str, judged: Collection[str] = ()) -> bool:
    """Whether ``sentence`` may stand without a row: it denies something, leaves something open
    or doubtful, says to what a finding is limited, or speaks of the report itself, whose decision
    is told by the words ``judged``. How sure its writer is of a finding, and what a finding is
    told apart from, free it from no row."""
    said = _TOLD_APART.sub("", sentence)
    return bool(
        _leaves_open(said)
        or new_hedge("", _HOW_SURE.sub(" ", said))
        or of_the_report(sentence, judged)
    )


def _leaves_open(sentence: str) -> bool:
    remains = _REMAINS_OPEN.search(sentence)
    return bool(
        _denies_something(sentence)
        or carries_negation(sentence)
        or _UNSETTLED_ABSENCE.search(sentence)
        or _unsettled_by_reading(sentence)
        or _LEFT_OPEN.search(sentence)
        or (remains and not _NAMES_WHAT_OPENS.search(remains.group("subject")))
    )


# The ways a sentence denies beside a "no": it says how far a thing reaches, that something was
# not done to it, or that a reading does not hold. A finding may be told with each of them, so
# they free no sentence from its row, but a sentence written anew must not lose them.
_LIMITS = re.compile(
    r"\b(?:only|solely|exclusively|merely|nothing\s+but|(?:limited|confined|restricted)\s+to)\b",
    re.IGNORECASE,
)
_NOT_DONE = re.compile(
    r"\bun(?:packed|obfuscated|encrypted|encoded|signed|protected|compressed|modified|altered"
    r"|changed|related|used|reachable|touched)\b",
    re.IGNORECASE,
)
_SPEAKS_AGAINST = re.compile(
    r"\b(?:refut(?:es?|ed)|rul(?:es?|ed)\s+out|disprov(?:es?|ed)|contradict(?:s|ed)?"
    r"|exclud(?:es?|ed)|lack(?:s|ed)?|fail(?:s|ed)?\s+to|free\s+of)\b",
    re.IGNORECASE,
)
_ASSESSES = re.compile(r"\bassess(?:e[sd]|ment)?\b", re.IGNORECASE)
_WAYS = (_leaves_open, _LIMITS.search, _NOT_DONE.search, _SPEAKS_AGAINST.search)
# The share of a denied clause's words a new clause holds that is still about the same thing.
_SAME_DENIAL = 0.3
# The denied clauses of a sentence that are compared, and those told in other words than the
# sentence's own (a bracket's joined to its clause) that are looked for.
_DENIED_PARTS = 40
_MISSED = 8


def denies(sentence: str) -> bool:
    """Whether ``sentence`` denies something in any of the ways it can, "only" among them."""
    return any(way(sentence) for way in _WAYS)


def denial_changed(old: str, new: str) -> bool:
    """Whether ``new`` no longer denies what ``old`` does: a way of denying went, a denied clause
    lost a part of its words, or an assessment the first one gave went. A clause that went whole
    beside another that stays is a part cut out, no denial turned."""
    if any(way(old) and not way(new) for way in (*_WAYS, _ASSESSES.search)):
        return True
    left = {content_words(part) for part in denied_parts(new)[:_DENIED_PARTS]}
    for part in denied_parts(old)[:_DENIED_PARTS]:
        words = content_words(part)
        share = max((len(words & held) / len(words) for held in left if words), default=1.0)
        if _SAME_DENIAL <= share < 1:
            return True
    return False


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


# What joins a finding to a denial: a mark that ends a statement, or a word that adds one.
_JOINED_AFTER = re.compile(r"(?:;|\b(?:and|but|while|whereas|so))\W*$", re.IGNORECASE)
_JOINED_BEFORE = re.compile(r"^\W*(?:;|(?:and|but|while|whereas|so)\b)", re.IGNORECASE)


def finds_beside(sentence: str) -> bool:
    """Whether ``sentence`` finds something joined to what it denies ("it calls OpenThing and has
    no persistence"). A frame ("in the sandbox run, no ...") or a subject is no finding."""
    rest, at, missed = _DONE_WITHOUT.sub("", _TOLD_APART.sub("", sentence)), 0, 0
    for part in _denied(rest):
        if (begins := rest.find(part, at)) < 0:
            if (missed := missed + 1) > _MISSED:
                break
            continue
        before = rest[at:begins]
        if _JOINED_AFTER.search(before[-_JOINT:]) and _is_a_finding(before):
            return True
        at = begins + len(part)
    return at > 0 and _JOINED_BEFORE.match(rest[at:]) is not None and _is_a_finding(rest[at:])


# The characters a joining word is looked for in, before what it joins.
_JOINT = 12


def _is_a_finding(said: str) -> bool:
    return affirms(said) and not _leaves_open(said)


def only_limits(words: str) -> bool:
    """Whether ``words`` deny or limit something and find nothing beside it: "the only one", not
    "wipes only the backups"."""
    rest = found_in(words)
    for limit in (_LIMITS, _NOT_DONE, _SPEAKS_AGAINST):
        rest = limit.sub(" ", rest)
    return denies(words) and not affirms(rest)


def limits(sentence: str) -> bool:
    """Whether ``sentence`` says there is nothing beside what it names, which a row that shows
    what it names does not show."""
    return _LIMITS.search(sentence) is not None or bool(rules_out_the_rest(sentence))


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


# What points at the things told after or before a sentence, and what points ahead alone.
_POINTS = re.compile(r"\b(?:these|those|such|following|below|both|as\s+follows)\b", re.IGNORECASE)
_AHEAD = re.compile(r"\b(?:following|below|as\s+follows)\b|:\s*$", re.IGNORECASE)
# How things are told in groups: the words of a sentence that only opens them.
_ARRANGES = re.compile(
    r"\b(?:falls?|fell|come|comes|split|splits|divided?|grouped|sorted|arranged|described|listed"
    r"|groups?|kinds?|types?|parts?|steps?|stages?|ways?|classes|forms?|sets?|follows?|following"
    r"|below|used)\b",
    re.IGNORECASE,
)
_A_NAME = re.compile(r"[^A-Za-z]|[a-z][A-Z]")
# The words beside those of the arrangement: what is arranged, and before a list one more.
_ARRANGED = 1
_ARRANGED_AHEAD = 2


def leads_in(sentence: str) -> bool:
    """Whether ``sentence`` only opens what stands after it ("The paths fall into three groups."):
    it counts or points at things, names none of them and says how they are arranged. One that
    tells an act beside it ("these routines delete the backups") is a finding."""
    values = checkable_values(sentence)
    counts = [value for value in values if value.lower() in _NUMBERS]
    names = [value for value in values if value not in counts and _A_NAME.search(value)]
    ahead = _AHEAD.search(sentence)
    if names or not (counts or ahead or _POINTS.search(sentence)):
        return False
    if not ahead and not _ARRANGES.search(sentence):
        return False
    told = content_words(_ARRANGES.sub(" ", sentence)) - set(_NUMBERS)
    return len(told) <= (_ARRANGED_AHEAD if ahead else _ARRANGED)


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
