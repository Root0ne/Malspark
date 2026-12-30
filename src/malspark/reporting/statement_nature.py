"""What a statement of a report speaks of: the file, or the report and its analysis.

A statement of fact about the file needs a row of the record. Others have none by their nature,
and the statement check (``reporting.statement_round``) must not take their silence for a fault:

- :func:`stands_by_nature`: it denies something, leaves it open, or says where a finding ends;
- :func:`of_the_report`: every clause of it speaks of the judge's decision and how sure the
  report is, of the report itself, of how the analysis ran and how far it reached, or advises
  the reader. A clause is that where each of its words of content belongs to a closed
  vocabulary of those (:data:`_ABOUT`, with the values of the report's own verdict), or
  where it has one of a few forms. Any other clause makes the whole sentence one about the file;
- :func:`only_names_its_topic`: a few words that open a paragraph, as a heading does.

The words of a denial, a doubt and an unsettled reading are those the agreement question reads
(``section_agreement``, ``entry_denials``); here stand the ones it has no use for. No tool,
format or sample is named. Every reader is one pass over its sentence.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from malspark.reporting.absence_answers import _NUMBERS, carries_negation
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
    r"(?:(?:in|for|on|from|within|across|during|under|by|given|until)\s[^,.;:]{1,80},\s*)?"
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
    r"(?:that\s+)?(?:the|its|it|this|these|those|they|their|a|an|our|we|no)\b)"
    # What a colon opens is a statement of its own, but for a time and a path.
    r"|:\s+",
    re.IGNORECASE,
)
# What the report says it is sure of, or not: named beside a confidence, stated by neither.
_SURE_OF_WHAT = re.compile(
    r"(?P<sure>\b(?:confidence|confident|attribution|coverage|evidence"
    r"|high(?:er)?|low(?:er)?|moderate|medium|partial|limited|weak(?:er)?|strong(?:er)?|than)"
    r"(?:\s+(?:applies|itself))?)\s+"
    r"(?:in|on|for|of|about|to)\s(?:(?!\b(?:is|are|was|were|remains?|rests?|comes?|stays?|stands?"
    r"|depends?|because|since|so|but|than|(?:and|or)\s+(?:(?:is|are)\s+)?(?:high|low|moderate|medium"
    r"|limited|partial))\b)[^,;:.]|\.(?=\w))+",
    re.IGNORECASE,
)
# What remains uncertain, said as a risk: no act the file was seen to do.
_RESIDUAL = re.compile(
    r"(?:(?:the|our|its|a)\s+)?(?:main\s+|key\s+)?(?:residual|remaining)\s+(?:main\s+)?risk"
    r"\s+(?:is|are|remains?|lies|comes)\b|(?:the\s+)?(?:main\s+|key\s+)?risk\s+is\s+"
    r"(?:dual-use|provenance|misuse)\b|(?:(?:the|our)\s+)?(?:assessment|verdict|confidence)\s+"
    r"would\s+(?:only\s+)?(?:change|rise|fall|drop|differ)\b",
    re.IGNORECASE,
)
_THE_FILE = (
    r"(?:it|(?:the|this)\s+(?:(?:submitted|analy[sz]ed|examined|same)\s+)?"
    r"(?:file|sample|binary|executable|program))"
)
_NAME_WORDS = 3
_JUDGED_WORDS = ("malicious", "benign", "suspicious", "malware", "clean", "legitimate")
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
    r"|[^.;]*\b(?:is|are)\s+(?:stated|given|listed|described|set\s+out|discussed|explained"
    r"|covered|examined)\s+"
    rf"(?:in\s+)?(?:the\s+)?(?:{_A_PART}|(?:[\w-]+\s+){{1,4}}(?:sub)?sections?|below|above)\b"
    r"|(?:this|these)\s+sections?\s+(?:describes?|covers?|summari[sz]es?|explains?|discuss(?:es)?)"
    r"\b|(?:this|the|our)\s+(?:report|analysis)\s+(?:is|does|covers?|rests?|relies|describes?)\b",
    re.IGNORECASE,
)
# How the analysis ran: its passes and what they used, how the file was handed to them.
# "Pass" and "run" alone may be the file's own ("each pass used a new key").
_ITS_WORK = (
    r"(?:analysis|review|detonations?|examination|coverage|code\s+read|reverse[- ]engineering"
    r"|(?:static|dynamic|sandbox)\s+work"
    r"|(?:static|dynamic|analysis|reversing|reverse[- ]engineering|triage|network|reading)\s+"
    r"pass(?:es)?|(?:sandbox|platform's)\s+runs?)"
)
_OF_THE_WORK = re.compile(
    rf"(?:(?:parts?|some|most|one|both|each)\s+(?:of\s+)?)?(?:(?:the|this|that|our|its)\s+)?"
    rf"(?:[\w-]+\s+){{0,2}}{_ITS_WORK}(?:\s+\w{{1,3}})?\s+(?:\w+ly\s+)?"
    r"(?:uses?|used|combine[sd]?|covers?|covered|examined|reviewed|consist(?:s|ed)|comprise[sd]?|relie[sd]"
    r"|(?:was|were|is|are)\s+(?:launched|run|started|limited|incomplete|partial|cut|stopped)"
    r"|launched\s+(?:it|the\s+(?:file|sample))|ran\s+(?:it|the\s+(?:file|sample))"
    r"|returned\s+(?:\w+\s+)?errors?|ended|failed|stopped|timed\s+out|limits?|lasted)\b"
    r"|(?:\w+\s+){0,3}pass(?:es)?\s+returned\s+(?:\w+\s+)?errors?\b"
    r"|(?:the\s+)?platform\s+(?:named|submitted|launched|supplied)\b"
    # How far a negative of the report reaches.
    r"|(?:(?:this|that|these|those|the|both)\s+)?(?:\w+\s+)?negatives?\s+(?:only\s+)?"
    r"(?:covers?|holds?|appl(?:y|ies)|reach(?:es)?)\b",
    re.IGNORECASE,
)
_REACHES = re.compile(
    r"\b(?:covers?|covered|examined|reviewed|consist(?:s|ed)|comprise[sd]?)$", re.IGNORECASE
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
# Parts of a program's code, which only an analysis reads in part.
_CODE_READ = re.compile(
    r"\b(?:code|listings?|functions?|routines?|body|bodies|loops?|schedule|algorithm|stub|handlers?"
    r"|methods?|decompilation|disassembly)\s+(?:was|were)\s+(?:only\s+)?"
    r"(?:read|examined|analy[sz]ed|reviewed|traced|decompiled)\s+(?:only\s+)?"
    r"(?:in\s+part|partly|partially)\b"
    r"|\b(?:string|text|code)\s+recovery\s+(?:is|was)\s+(?:only\s+)?(?:partial|incomplete)\b",
    re.IGNORECASE,
)
# Advice to the reader, beside the report's own table of it: what somebody should do, or what
# should be done with a thing. What a thing of the file should be is no advice.
_TREATED = (
    r"(?:treated|considered|regarded|viewed|handled|isolated|quarantined|contained|blocked"
    r"|restricted|kept|verified|hash-verified|confirmed|compared|checked|scanned|monitored|hunted"
    r"|removed|deleted|restored|rebuilt|reset|rotated|revoked|preserved|collected|trusted"
    r"|allowlisted|reviewed|prioriti[sz]ed|reported|re-?run)"
)
_ADVISES = re.compile(
    rf"[^,.;]*\bshould\s+(?:(?:not|also|only|therefore|always|first|now|then|\w+ly)\s+){{0,2}}be\s+"
    rf"(?:\w+ly\s+)?{_TREATED}\b"
    r"|(?:(?:any|all|the|a|affected|other)\s+)*(?:hosts?|systems?|machines?|cop(?:y|ies))\b[^.;]*"
    rf"\bshould\s+(?:\w+\s+)?be\s+{_TREATED}\b"
    r"|(?:(?:the|a|an|any)\s+)?(?:\w+\s+)?(?:defenders?|responders?|analysts?|readers?|teams?"
    r"|operators?|administrators?|hunting|detections?|containment|recovery|mismatch)\s+should\b"
    r"|[^,.;]*\b(?:is|are)\s+(?:recommended|advised|worth\s+\w+ing)\b"
    r"|(?:the\s+)?(?:\w+\s+)?(?:step|advice|action|(?:containment\s+)?call)\s+is\s+to\b",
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
    r"|(?!its\b)[a-z]+(?:[^sui']s|ed))\b",
    re.IGNORECASE,
)


def _clauses(sentence: str) -> list[str]:
    """The statements of ``sentence``. A part "and" joins with no verb of its own goes with the
    one before ("named the file a.bin and its script b.ps1"), and a label with what it opens
    ("Containment call: isolate the host")."""
    out: list[str] = []
    at = 0
    for join in [*_NEXT_CLAUSE.finditer(sentence), None]:
        clause = sentence[at : join.start() if join else len(sentence)]
        if out and out[-1].endswith(":") and _is_a_label(out[-1]):
            out[-1] = f"{out[-1]} {clause}"
        elif out and _AND.match(clause) and _HOLDS_A_VERB.search(clause) is None:
            out[-1] = f"{out[-1]} {clause}"
        else:
            out.append(clause)
        if join:
            out[-1] += ":" if join.group().startswith(":") else ""
            at = join.end()
    return out


_AND = re.compile(r"\W*and\b", re.IGNORECASE)
_LABEL_WORDS = 4


def _is_a_label(clause: str) -> bool:
    return len(clause.split()) <= _LABEL_WORDS and _HOLDS_A_VERB.search(clause) is None


def judged_words(*values: str | None, itself: Iterable[str | None] = ()) -> frozenset[str]:
    """The words the judge's decision is told by: its general ones and those of the names in
    ``values``. One longer than a name is a description, whose words are not the decision's.
    ``itself`` are what the platform tells the file by: its digests, its type, its system."""
    named = [re.findall(r"\w+", str(value or "").lower()) for value in values]
    held = {word for words in named if len(words) <= _NAME_WORDS for word in words}
    told = {str(value).lower() for value in itself if value} - {"unknown"}
    return frozenset({*_JUDGED_WORDS, *(word for word in held if len(word) > 3), *told})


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


# ---------------------------------------------------------------------------
# The closed vocabulary
# ---------------------------------------------------------------------------

# Words that say what a clause is about: the judge's decision and how sure the report is, the
# analysis and its passes, what was looked at. One of them makes a clause the report's own,
# where every other word of content is one of these or of :data:`_BESIDE`.
_ABOUT = frozenset(
    (
        "verdict verdicts severity confidence confident attribution classification category "
        "assessment assess assesses assessed judge judges judged judgement judgment classify "
        "classifies classified conclusion conclusions conclude concludes concluded finding "
        "findings certainty uncertainty likelihood negative negatives analysis analyses "
        "reversing reverse-engineering triage detonation detonations coverage "
        "decompilation disassembly limitation limitations evidence corroboration report "
        "comparison"
    ).split()
)
# Words that are of the report beside one of those, and may be of the file alone.
_BESIDE = frozenset(
    (
        # The decision.
        "malicious benign suspicious malware clean legitimate harmless critical high higher low "
        "lower medium moderate informational rate rates rated rating attribute attributes "
        "attributed family main class software matches fits overall sure certain uncertain strong "
        "stronger weak weaker decision reason reasons ground grounds basis support supports "
        "supported suggest suggests point points way tempered limit limits limited rest rests "
        "rely relies based depend depends come comes stop stops short stand stands remain remains "
        "change changes stay stays given established claimed observed seen shown confirmed "
        "inferred inference behaviour behavior "
        # The analysis, and what was read and how much.
        "static statically dynamic dynamically emulation work pass passes stage stages step steps "
        "part parts track tracks phase phases round rounds task tasks run runs ran sandbox "
        "platform reputation lookup lookups parsing scan scans scanning check checks examination "
        "review read reading examined reviewed analysed analyzed covered cover covers traced "
        "decompiled disassembled emulated compared checked detonated recorded reported performed "
        "made done used use uses combined combine combines comprised comprises consisted consists "
        "had has included include includes found returned failed error errors selected listed "
        "stated described given gap gaps scope item items question questions open unresolved "
        "unsettled incomplete complete partial partly partially full fully available unavailable "
        "missing absent code function functions routine routines string strings listing listings "
        "entry entries row rows record records output result results note section sections sha "
        "file sample binary executable program copy submitted same own data"
    ).split()
)
_FILLS = frozenset(
    (
        "a an the this that these those it its they their them we our us i each every all any "
        "both some none no not nor and or but if so as than then of in on at to for from by with "
        "within without into over under between beyond among per about against through up out is "
        "are was were be been being do does did have can could may might must will would should "
        "because since while whereas although though however therefore thus hence also only just "
        "still yet even more most less least much many few several little half here there where "
        "when which who what whether how one ones other others another either neither rather "
        "instead such very quite fairly largely mostly mainly solely merely chiefly nearly almost "
        "roughly specifically about again first second third fourth fifth last next below above "
        "alone together already well once twice nothing everything"
    ).split()
) | frozenset(_NUMBERS)
_WORD = re.compile(r"[^\W_](?:[\w.\\/:@$%]*\w)?")
# The file as what a clause is about, with what is said of it.
_FILE_SAID = re.compile(
    rf"(?:{_THE_FILE}|(?:the|its|this)\s+(?:code|strings?|functions?|routines?|sections?|data"
    r"|entry|output|behaviou?r)|[\w-]*(?:strings|functions|routines|sections|entries))\s+"
    r"(?:\w+ly\s+|also\s+|then\s+|therefore\s+|only\s+)*(?P<verb>\w+)(?:\s+(?:\w+ly\s+|also\s+|only"
    r"\s+|not\s+|been\s+|therefore\s+)*(?P<what>\w+))?",
    re.IGNORECASE,
)
# What an analysis does to a file or its code.
_LOOKED_AT = frozenset(
    (
        "read examined reviewed analysed analyzed covered traced decompiled disassembled emulated "
        "compared checked assessed judged classified rated submitted run detonated"
    ).split()
)
_LOOKED_AT_SAID = re.compile(
    rf"\b(?:was|were|been)\s+(?:\w+ly\s+|only\s+|not\s+|also\s+)*(?:{'|'.join(sorted(_LOOKED_AT))})\b",
    re.IGNORECASE,
)


def _in_own_words(clause: str, judged: Collection[str], *, beside: bool = False) -> bool:
    """Whether each word of content of ``clause`` belongs to the report's own vocabulary and one
    of them says so by itself (``beside``: or it goes on from a clause that did)."""
    said = re.sub(r"(?i)\breverse[- ]engineer(?:ing|ed)\b", "reversing", clause)
    said = re.sub(r"(?<=\w)['’]s\b", "", _SURE_OF_WHAT.sub(_without_a_value, said))
    words = [
        word
        for whole in re.findall(r"[^\s,;()\[\]\"“”]+", said)
        for word in _WORD.findall(whole.lower().replace("-", " "))
        if word not in _FILLS and not re.fullmatch(r"[\d.,]*\d%?", word)
    ]
    if not words or any(
        word not in _ABOUT and word not in _BESIDE and word not in judged for word in words
    ):
        return False
    of_file = _FILE_SAID.match(clause)
    if of_file:
        verb, what = of_file.group("verb").lower(), (of_file.group("what") or "").lower()
        rest = set(re.findall(r"\w+", clause[of_file.end("verb") :].lower()))
        if verb in ("matches", "fits"):
            return what in judged
        return verb in ("is", "are", "was", "were", "has", "have", "remains") and (
            beside or what in _LOOKED_AT or bool(rest & set(judged))
        )
    return (
        beside
        or any(word in _ABOUT for word in words)
        or _LOOKED_AT_SAID.search(clause) is not None
        or all(word in judged or word in _GIVEN for word in words)
    )


# What a clause that names a verdict, a severity, a category or a family alone is made of.
_GIVEN = frozenset(
    "critical high low medium moderate informational overall main family class".split()
)


def _without_a_value(match: re.Match[str]) -> str:
    """What a confidence is in goes, but where it names a value, which it would state."""
    what = match.group()[len(match.group("sure")) :]
    return match.group() if checkable_values(what) else f"{match.group('sure')} "


def _names(text: str, judged: Collection[str]) -> list[str]:
    """The values ``text`` names, without the decision's."""
    return [
        name
        for name in affirmed_values(text)
        if not set(re.findall(r"\w+", name.lower())) & set(judged)
    ]


def _of_what_remains(clause: str, judged: Collection[str]) -> bool:
    """Whether a clause says what risk or doubt remains, and names no value beside it."""
    return _RESIDUAL.match(clause) is not None and not _names(clause, judged)


def _of_the_analysis(clause: str) -> bool:
    text = _OF_THE_TEXT.match(clause)
    if text:
        return not affirmed_values(clause) and not re.search(r"\d", clause)
    work = _OF_THE_WORK.match(clause)
    if work:
        # What a pass covered is told by its kinds: a count or a name in it is the file's.
        counted = _REACHES.search(work.group()) and (
            affirmed_values(clause) or re.search(r"\d", clause)
        )
        return not counted and _WHEN_IT_ACTS.search(clause, work.end()) is None
    return bool(
        _READ_IN_PART.search(clause)
        or _CODE_READ.search(clause)
        or _ADVISES.match(clause)
        or _TELLS_TO.match(clause)
    )


# An act of the file told beside how the analysis ran.
_WHEN_IT_ACTS = re.compile(
    rf"\b(?:when|after|before|once|until|as|that|which|and|where)\s+{_THE_FILE}\s+"
    r"(?!(?:is|was|has)\b)\w+",
    re.IGNORECASE,
)
# What says of the clause before it, how the report came to it.
_RESTS_THERE = re.compile(
    r"(?:it|this|that|which|both|these|they)\s+(?:therefore\s+)?rests?\s+(?:\w+ly\s+)?on\b",
    re.IGNORECASE,
)
_REASON = re.compile(r"\W*(?:because|since|although|though|so|while)\b", re.IGNORECASE)
_AND_IT = re.compile(rf"\W*and\s+{_THE_FILE}\b", re.IGNORECASE)


def of_the_report(sentence: str, judged: Collection[str] = _JUDGED_WORDS) -> bool:
    """Whether every clause of ``sentence`` speaks of the judge's decision (told by the words
    ``judged``), of the report, of how the analysis ran and how far it reached, or advises the
    reader; a clause that denies or doubts may stand beside those."""
    own = advised = False
    judged = frozenset(judged)
    for clause in _clauses(sentence):
        said = _bare(clause)
        if not said.strip(" .,:") or (advised and _AND.match(clause) and not _AND_IT.match(clause)):
            continue
        advised = _TELLS_TO.match(said) is not None or _ADVISES.match(said) is not None
        if (
            _in_own_words(said, judged, beside=own and _REASON.match(clause) is not None)
            or _of_what_remains(said, judged)
            or _of_the_analysis(said)
            or (own and _RESTS_THERE.match(said))
        ):
            own = True
        elif affirmed_values(said) or not (carries_negation(said) or _LEFT_OPEN.search(said)):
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
