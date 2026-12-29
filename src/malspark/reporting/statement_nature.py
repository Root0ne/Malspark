"""What a statement of a report speaks of: the file, or the report and its analysis.

A statement of fact about the file needs a row of the record. Others have none by their nature,
and the statement check (``reporting.statement_round``) must not take their silence for a fault:

- :func:`stands_by_nature`: it denies something, leaves it open, or says where a finding ends;
- :func:`of_the_report`: every clause of it speaks of the judge's decision and how sure the
  report is, of the report itself, of how the analysis ran and how far it reached, or advises
  the reader. A clause beside those that states an act or a name of the file makes the whole
  sentence one about the file;
- :func:`only_names_its_topic`: a few words that open a paragraph, as a heading does.

The words of a denial, a doubt and an unsettled reading are those the agreement question reads
(``section_agreement``, ``entry_denials``); here stand the ones it has no use for. No tool,
format or sample is named. Every reader is one pass over its sentence.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from malspark.reporting.absence_answers import carries_negation
from malspark.reporting.entry_denials import affirmed_values, checkable_values, new_hedge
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
    r"(?:limited|confined|restricted)\s+to\b"
    r"|\b(?:is|are|was|were|came|remains?|remained)\s+(?:back\s+)?negative\b"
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
# What a conclusion rests on, never what a thing of the file does.
_RESTS_ON = re.compile(
    r"\b(?:verdict|conclusions?|findings?|assessments?|attribution|confidence|classification"
    r"|negatives?|absence|report|judge?ments?)\b[^.;]{0,120}\brests?\s+(?:\w+ly\s+)?on\b",
    re.IGNORECASE,
)


def stands_by_nature(sentence: str) -> bool:
    """Whether ``sentence`` may stand without a row: it denies something, leaves something open
    or doubtful, says to what a finding is limited, or speaks of the report itself."""
    remains = _REMAINS_OPEN.search(sentence)
    return bool(
        _denies_something(sentence)
        or carries_negation(sentence)
        or _UNSETTLED_ABSENCE.search(sentence)
        or _unsettled_by_reading(sentence)
        or new_hedge("", sentence)
        or _LEFT_OPEN.search(sentence)
        or (remains and not _NAMES_WHAT_OPENS.search(remains.group("subject")))
        or _RESTS_ON.search(sentence)
        or of_the_report(sentence)
    )


# ---------------------------------------------------------------------------
# The report, its decision and its analysis
# ---------------------------------------------------------------------------

# What may stand before a clause's subject and says only where or for whom.
_FRAME = re.compile(
    r"\W*(?:(?:and|but|so|because|since|while|whereas|although|though|that|therefore|thus|hence"
    r"|however|overall|here|finally|also)\b[\s,:]*)*"
    r"(?:(?:in|for|on|from|within|across|during|under|by|given)\s[^,.;:]{1,80},\s*)?"
    r"(?:for\s+(?:a|the|any)\s+(?:defender|reader|responder|analyst)\s+)?"
    r"(?:(?:in|during)\s+(?:the\s+)?(?:\w+\s+){0,2}(?:detonation|run|pass)\s*\w{0,3}\s+(?=the\b))?",
    re.IGNORECASE,
)
_SURE = r"(?:\w+(?:[- ]to[- ]\w+)?\s+)?confidence"
# A statement given with how sure the report is of it: the statement is what is judged.
_WITH_CONFIDENCE = re.compile(
    rf"\s*(?:assessment\s*:\s*)?(?:(?:overall,?\s+)?(?:we|the\s+report)\s+(?:therefore\s+)?"
    rf"(?:assess(?:es)?|judges?|concludes?|estimates?)(?:\s+with\s+{_SURE})?(?:\s+that\b)?"
    rf"|(?:the\s+|our\s+)?confidence\s+is\s+(?:\w+\s+|\w+-to-\w+\s+)?that\b"
    rf"|(?:with\s+)?{_SURE}\s+that\b"
    r"|(?:the\s+)?(?:(?:main|residual|key|overall)\s+){0,2}risk\s+is\s+that\b)\s*",
    re.IGNORECASE,
)
# Where one statement of a sentence ends and the next, with a subject of its own, begins.
_NEXT_CLAUSE = re.compile(
    r";\s*|(?:,\s*|\s+)(?=(?:and|but|so|while|whereas|because|since|although|though)\s+"
    r"(?:that\s+)?(?:the|its|it|this|these|those|they|their|a|an|our|we|no)\b)",
    re.IGNORECASE,
)
# A verdict, a severity, a family, a category or a confidence as what a clause is about.
_OF_THE_JUDGE = re.compile(
    r"(?:(?:the|our|its|this|an?|we\s+have)\s+)?"
    r"(?:(?:overall|main|residual|remaining|final|family|malware|judge's|report's|sample's|file's"
    r"|higher|lower|high|low|moderate|medium|critical|dual-use)\s+){0,3}"
    r"(?:verdict|confidence|severity|attribution|classification|category|family|risk|coverage)"
    r"(?=\s*(?:$|[:,.(\d]|(?:in|of|for|on|is|are|was|were|remains?|rests?|applies|stays?|stands?"
    r"|depends?|comes?|limits?|at)\b))",
    re.IGNORECASE,
)
_CLASSIFIES = re.compile(
    r"\b(?:we|judge|analysis|report)\s+(?:\w+ly\s+)?(?:classif(?:y|ies|ied)|rates?|rated"
    r"|attributes?|attributed)\b|\b(?:is|are|was)\s+(?:\w+ly\s+)?(?:classified|rated|attributed"
    r"|judged|assessed)\s+(?:as|to|at)\b",
    re.IGNORECASE,
)
_THE_FILE = (
    r"(?:it|(?:the|this)\s+(?:(?:submitted|analy[sz]ed|examined|same)\s+)?"
    r"(?:file|sample|binary|executable|program))"
)
_THE_FILE_IS = re.compile(rf"{_THE_FILE}\s+is\s+(?:therefore\s+|thus\s+)?", re.IGNORECASE)
_BEHAVES_AS = re.compile(
    r"(?:its|the|this)\s+(?:\w+\s+){0,2}(?:behaviou?r|pattern|profile)\s+(?:matches|fits)\b",
    re.IGNORECASE,
)
_NAME_WORDS = 3
_JUDGED_WORDS = ("malicious", "benign", "suspicious", "malware", "clean", "legitimate")
# What goes on after the decision to state an act of the file.
_AND_ACTS = re.compile(
    r"\b(?:and|that|which|who|by|because|since|as|it|they|then|to)\s+(?:\w+ly\s+)?"
    r"(?!(?:is|has|was|its|this|as|analysis|address|process|access)\b)[a-z]+(?:[^su]s|ed|ing)\b",
    re.IGNORECASE,
)
# A part of the report itself, never of the file: a file has sections and tables, too.
_A_PART = (
    r"(?:next|following|previous|preceding|rest\s+of\s+(?:the|this))\s+"
    r"(?:\w+\s+)?(?:sections?|paragraphs?|parts?|tables?|lists?|sentences?|report)"
    r"|(?:sections?|paragraphs?|parts?|tables?|lists?)\s+(?:above|below)|report|limitations"
    r"|introduction|conclusion|summary|paragraph"
)
_OF_THE_TEXT = re.compile(
    rf"(?:(?:the|this|these|our)\s+)?(?:{_A_PART})\s+(?:\w+ly\s+)?(?:describes?|lists?|gives?"
    r"|covers?|summari[sz]es?|explains?|sets?\s+out|presents?|discuss(?:es)?|names?|turns?\s+to"
    r"|follows?)\b"
    r"|[^.;]*\b(?:is|are)\s+(?:stated|given|listed|described|set\s+out|discussed|explained)\s+"
    rf"(?:in\s+)?(?:the\s+)?(?:{_A_PART}|below|above)\b"
    r"|(?:this|these)\s+sections?\s+(?:describes?|covers?|summari[sz]es?|explains?|discuss(?:es)?)"
    r"\b|(?:this|the|our)\s+(?:report|analysis)\s+(?:is|does|covers?|rests?|relies|describes?)\b",
    re.IGNORECASE,
)
# How the analysis ran: its passes and what they used, how the file was handed to them.
# "Pass" and "run" alone may be the file's own ("each pass used a new key").
_ITS_WORK = (
    r"(?:analysis|review|detonations?|examination|coverage|code\s+read"
    r"|(?:static|dynamic|analysis|reversing|reverse[- ]engineering|triage|network|reading)\s+"
    r"pass(?:es)?|(?:sandbox|platform's)\s+runs?)"
)
_OF_THE_WORK = re.compile(
    rf"(?:(?:parts?|some|most|one|both|each)\s+(?:of\s+)?)?(?:(?:the|this|that|our|its)\s+)?"
    rf"(?:[\w-]+\s+){{0,2}}{_ITS_WORK}(?:\s+\w{{1,3}})?\s+(?:\w+ly\s+)?"
    r"(?:uses?|used|combine[sd]?|covers?|covered|consist(?:s|ed)|comprise[sd]?|relie[sd]"
    r"|(?:was|were|is|are)\s+(?:launched|run|started|limited|incomplete|partial|cut|stopped)"
    r"|launched\s+(?:it|the\s+(?:file|sample))|ran\s+(?:it|the\s+(?:file|sample))"
    r"|returned\s+(?:\w+\s+)?errors?|ended|failed|stopped|timed\s+out|limits?|lasted)\b"
    r"|(?:\w+\s+){0,3}pass(?:es)?\s+returned\s+(?:\w+\s+)?errors?\b"
    r"|(?:the\s+)?platform\s+(?:named|submitted|launched|supplied)\b",
    re.IGNORECASE,
)
_READ_IN_PART = re.compile(
    r"\b(?:code|listings?|functions?|routines?|record|evidence|entr(?:y|ies)|rows?|output|logs?"
    r"|captures?|reports?|analysis|coverage|reading|pass|scan|comparison)\b[^.;]{0,60}?"
    r"\b(?:is|are|was|were|remains?)\s+(?:therefore\s+)?"
    r"(?:(?:only\s+)?(?:read|examined|analy[sz]ed|reviewed|covered|traced|decompiled)\s+"
    r"(?:only\s+)?(?:in\s+part|partly|partially)"
    r"|(?:only\s+)?(?:partly|partially)\s+(?:read|examined|analy[sz]ed|reviewed|covered|traced"
    r"|decompiled)|incomplete|(?:only\s+)?partial)\b",
    re.IGNORECASE,
)
# Advice to the reader, beside the report's own table of it.
_ADVISES = re.compile(
    r"[^,.;]*\bshould\b|[^,.;]*\b(?:is|are)\s+(?:recommended|advised|worth\s+\w+ing)\b"
    r"|[^,.;]*\bthat\s+matters\b",
    re.IGNORECASE,
)
# Advice whose further parts, joined by "and", are advice as well.
_TELLS_TO = re.compile(
    r"(?:we\s+)?(?:recommend|advise)\b|(?:[\w -]{1,40}:\s*)?(?:isolate|block|verify|hunt|quarantine"
    r"|restore|restrict|monitor|check|treat|rotate|reset|preserve|collect|remove|alert|search|disconnect"
    r"|revoke|confirm)\s+(?:any|all|the|every|each|this|these|affected|outbound|inbound|traffic"
    r"|access|it|hosts?|unapproved|only|for|on|or|data)\b",
    re.IGNORECASE,
)


_HOLDS_A_VERB = re.compile(
    r"\b(?:is|are|was|were|has|have|had|does|do|did|can|could|may|might|must|will"
    r"|(?!its\b)[a-z]+(?:[^sui]s|ed))\b",
    re.IGNORECASE,
)


def _clauses(sentence: str) -> list[str]:
    """The statements of ``sentence``; a part with no verb of its own goes with the one before
    ("named the file a.bin and its script b.ps1")."""
    out: list[str] = []
    for clause in _NEXT_CLAUSE.split(sentence):
        if out and _HOLDS_A_VERB.search(clause) is None:
            out[-1] = f"{out[-1]} {clause}"
        else:
            out.append(clause)
    return out


def judged_words(*values: str | None) -> frozenset[str]:
    """The words the judge's decision is told by: its general ones and those of the names in
    ``values``. One longer than a name is a description, whose words are not the decision's."""
    named = [re.findall(r"\w+", str(value or "").lower()) for value in values]
    held = {word for words in named if len(words) <= _NAME_WORDS for word in words}
    return frozenset({*_JUDGED_WORDS, *(word for word in held if len(word) > 3)})


def _bare(clause: str) -> str:
    """``clause`` from its subject on, without what says how sure the report is of it."""
    while True:
        frame = _FRAME.match(clause)
        rest = clause[frame.end() :] if frame else clause
        sure = _WITH_CONFIDENCE.match(rest)
        rest = rest[sure.end() :] if sure else rest
        if len(rest) == len(clause):
            return rest
        clause = rest


def _of_the_decision(clause: str, judged: Collection[str]) -> bool:
    """Whether a clause gives the verdict, the severity, the family, the category or how sure
    the report is, and no act of the file or name beside them."""
    about = _OF_THE_JUDGE.match(clause)
    words = {word for word in re.findall(r"\w+", clause.lower())}
    begins = _THE_FILE_IS.match(clause) or _BEHAVES_AS.match(clause)
    given = _CLASSIFIES.search(clause)
    if not about and not ((begins or given) and words & set(judged)):
        return False
    if about:
        return True
    after = clause[given.end() if given else begins.end() if begins else 0 :]
    names = [
        name
        for name in affirmed_values(after)
        if not set(re.findall(r"\w+", name.lower())) & set(judged)
    ]
    return not names and _AND_ACTS.search(after) is None


def _of_the_analysis(clause: str) -> bool:
    return bool(
        _OF_THE_TEXT.match(clause)
        or _OF_THE_WORK.match(clause)
        or _READ_IN_PART.search(clause)
        or _ADVISES.match(clause)
        or _TELLS_TO.match(clause)
    )


def of_the_report(sentence: str, judged: Collection[str] = _JUDGED_WORDS) -> bool:
    """Whether every clause of ``sentence`` speaks of the judge's decision (told by the words
    ``judged``), of the report, of how the analysis ran and how far it reached, or advises the
    reader; a clause that denies or doubts may stand beside those."""
    own = advised = False
    for clause in _clauses(sentence):
        said = _bare(clause)
        if not said.strip(" .,:") or (advised and re.match(r"\W*and\b", clause, re.IGNORECASE)):
            continue
        advised = _TELLS_TO.match(said) is not None
        if _of_the_decision(said, judged) or _of_the_analysis(said):
            own = True
        elif not (carries_negation(said) or _LEFT_OPEN.search(said)):
            return False
    return own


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
