"""The sentences of a report that say otherwise than what a detonation recorded was counted to be.

Two statements are read, each only in the forms that say them without doubt; any other is left
unread:

* a denial of a whole kind of record: "the sandbox recorded no file writes", "no network
  traffic was recorded in detonation 2", "file telemetry was unavailable". It is held where
  every run the sentence may speak of has rows of the kind: the runs it names, and where it
  names none, or speaks of one in words of its own, all of them;
* a program's number of runs given to one command of it: "288 runs of ``net stop``" where
  ``net`` ran 288 times and ``net stop`` did not. Any other number is left unread: it may be of
  each name, of the code, or of something else.

The fact says what was counted and where, and nothing of the sentence, so it is true behind
a true sentence too. Linear in the sentence for each program it names.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from functools import cached_property

from malspark.analysis.detonation_record import RecordedRun, counted, words_of
from malspark.reporting.sentence_ends import FACT_AFTER

__all__ = ["RecordReader", "Said"]

_MOD = r"(?:file|registry|network|dns|process|api|mutex|service|memory)"
_HEAD = (
    r"(?:telemetry|activity|writes?|changes?|modifications?|operations?|events?|records?|"
    r"traffic|flows?|connections?|quer(?:y|ies)|requests?)"
)
_JOIN = r"(?:,\s+(?:(?:and|or)\s+)?(?:no\s+)?|\s+(?:and|or|nor)\s+(?:no\s+)?)"
_KIND = rf"(?:(?:{_MOD}{_JOIN}){{0,4}}{_MOD}(?:[- ]system)?\s+{_HEAD}|dropped\s+files?)"
_KINDS = rf"(?P<kinds>{_KIND}(?:{_JOIN}{_KIND}){{0,4}})"
_SEEN = r"(?:was|were|is|are)\s+(?:recorded|observed|seen|logged|captured|listed|reported)"
_RUN = (
    r"(?:(?:the|either|both|this)\s+)?(?:(?:sandbox|first|second|third)\s+)?"
    r"(?:sandbox|runs?|reports?|detonations?(?:\s+\d+)?|d\d+)(?![\w-])"
)
# After a denied kind the statement ends, or says only in which run: anything more may narrow it.
_ENDS = (
    r"(?=\s*(?:\[ev_[^\]]*\]\s*)*(?:$|[.;,]|(?:so|because|and|but|while)\b"
    rf"|(?:in|by|from|during)\s+{_RUN}))"
)
_SANDBOX = (
    r"(?:\bsandbox(?:\s+(?:report|run|sections?))?|\bd\d+|\bdetonation\s+\d+"
    r"|\b(?:first|second|third)\s+(?:run|detonation))"
)
_DENIALS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        rf"{_SANDBOX}\s+(?:recorded|shows|showed|logged|captured|lists|listed|reported|carry|"
        rf"carries|holds|held|has|had)\s+no\s+{_KINDS}{_ENDS}",
        rf"{_SANDBOX}\s+(?:did|does)\s+not\s+(?:record|show|log|capture|list|report)\s+(?:any\s+)?"
        rf"{_KINDS}{_ENDS}",
        rf"\bno\s+{_KINDS}\s+{_SEEN}\s+(?:in|by|from|during)\s+{_RUN}{_ENDS}",
        # A word before the kind may make it narrower ("C2 network telemetry").
        rf"(?:^|[.;:,(]\s|\b(?:because|but|and|as|so|the)\s){_KINDS}\s+(?:was|were|is|are)\s+"
        rf"(?:unavailable|not\s+available){_ENDS}",
    )
)
_KIND_WORDS = (
    ("files", re.compile(r"\bfiles?\b", re.IGNORECASE)),
    ("registry", re.compile(r"\bregistry\b", re.IGNORECASE)),
    ("flows", re.compile(r"\bnetwork\b(?!\s+dns)", re.IGNORECASE)),
    ("dns", re.compile(r"\bdns\b", re.IGNORECASE)),
)
# A sentence of the sample's own rows, or of its processes', is not of all that was recorded.
_OF_SOME = re.compile(r"\bsample\b|\btree\b|\battributed\b", re.IGNORECASE)

_RUN_NAMED = re.compile(
    r"\b(?:d|detonation\s+)(?P<number>\d+)\b"
    r"|\b(?P<word>first|second|third)\s+(?:sandbox\s+)?(?:detonation|run)\b",
    re.IGNORECASE,
)
_ORDINALS = {"first": "d1", "second": "d2", "third": "d3"}
_A_RUN = re.compile(r"\b(?:runs?|detonations?)\b", re.IGNORECASE)

# A longer run of digits is no count, and Python reads none of over 4,300 digits as a number.
_NUMBER = re.compile(
    r"(?<![\w.,])\d{1,3}(?:,\d{3}){1,4}(?![\w,]|\.\d)|(?<![\w.,])\d{1,15}(?![\w]|[.,]\d)"
)
_RUNS = r"(?:runs|times|processes|launches|instances|invocations|executions|starts)"
_N = r"(?<![\w.,~\u2248\u2013\u2014-])(?P<n>\d[\d,]{0,15})"
_MARKS = "\"'`\u201c\u201d\u2018\u2019"
_BEFORE = re.compile(rf"{_N}\s+{_RUNS}\s+of\s+(?:the\s+)?[{_MARKS}]?$", re.IGNORECASE)
_AFTER = re.compile(
    rf"[{_MARKS}]?(?:\s+ran)?\s+{_N}\s+times\b|[{_MARKS}]?\s*\((?P<beside>\d[\d,]{{0,15}})\s+{_RUNS}\)",
    re.IGNORECASE,
)
# The number may be of this command and of what follows it, or the end of a span of numbers.
_AND_MORE = re.compile(rf"[{_MARKS}]?\s*(?:[,/+&(]|(?:and|or|plus|with)\b)", re.IGNORECASE)
_SPAN = re.compile(r"\d\s+(?:to|and|or)\s+$", re.IGNORECASE)
_IN_TURN = re.compile(r"\btimes,?\s+respectively\b", re.IGNORECASE)
# How many characters before a command are read for what stands right before it.
_NEAR = 60
_NEXT_WORD = re.compile(rf"(?P<shut>[{_MARKS}]*)[ \t]+[{_MARKS}]?(?P<word>[^\s{_MARKS}]+)")


@dataclass(frozen=True)
class Said:
    """What was counted of the thing one sentence speaks of, and the entries that hold it;
    ``runs`` for a command's number of runs, which no keep makes true."""

    fact: str
    cites: tuple[str, ...]
    runs: bool = False


class RecordReader:
    """The sentences of a report read against the recorded runs."""

    def __init__(self, runs: Sequence[RecordedRun]) -> None:
        self.runs = [run for run in runs if run.kinds]

    def against(self, sentence: str) -> tuple[Said, ...]:
        """What was counted otherwise than ``sentence`` says; none where nothing was."""
        # A sentence the record was set after already says it.
        if not self.runs or FACT_AFTER in sentence:
            return ()
        return (*self._denials(sentence), *self._counts(sentence))

    def _spoken_of(self, sentence: str) -> list[RecordedRun]:
        """The runs ``sentence`` names; every run where it names none or speaks of one more."""
        named = {
            f"d{int(found['number'])}" if found["number"] else _ORDINALS[found["word"].lower()]
            for found in _RUN_NAMED.finditer(sentence)
        }
        if not named or _A_RUN.search(_RUN_NAMED.sub("", sentence)):
            return self.runs
        return [run for run in self.runs if run.name in named]

    def _denials(self, sentence: str) -> Iterator[Said]:
        denied = " ".join(
            found["kinds"] for pattern in _DENIALS for found in pattern.finditer(sentence)
        )
        if not denied or _OF_SOME.search(sentence):
            return
        runs = self._spoken_of(sentence)
        given = _numbers(_RUN_NAMED.sub("", sentence))
        for kind, words in _KIND_WORDS:
            held = [(run, run.kinds[kind]) for run in runs if kind in run.kinds]
            if (
                not words.search(denied)
                or not held
                or len(held) < len(runs)
                or any(not one.count or one.count in given for _run, one in held)
            ):
                continue
            yield Said(
                "the platform counted "
                + " and ".join(
                    f"{counted(kind, one.count)} in detonation {run.number}" for run, one in held
                ),
                tuple(one.entry for _run, one in held),
            )

    # -- how often a command ran ---------------------------------------------

    @cached_property
    def _programs(self) -> re.Pattern[str]:
        names = sorted({name for run in self.runs for name in run.programs}, key=len, reverse=True)
        either = "|".join(map(re.escape, names))
        return re.compile(rf"(?<![\w\\/.-])(?:{either})(?:\.exe)?(?![\w\\/-])", re.IGNORECASE)

    def _mentions(self, sentence: str) -> list[tuple[tuple[str, ...], int, int]]:
        """The commands a sentence names, with their places: a recorded program and the words
        after it for as long as some recorded command line holds them in this order. A
        program's name alone is none."""
        out: list[tuple[tuple[str, ...], int, int]] = []
        end = 0
        for found in self._programs.finditer(sentence):
            if found.start() < end:
                continue
            command, end = words_of(found.group()), found.end()
            while (step := _NEXT_WORD.match(sentence, end)) and not step["shut"]:
                word = step["word"].lower()
                bare = word.rstrip(",.;:)")
                if re.fullmatch(r"<[^<>]*>", bare):
                    end = step.end()
                elif bare and any(run.ran((*command, bare))[0] for run in self.runs):
                    command, end = (*command, bare), step.end() - (len(word) - len(bare))
                else:
                    break
                if bare != word:
                    break
            if len(command) > 1:
                out.append((command, found.start(), end))
        return out

    @staticmethod
    def _given(
        sentence: str, mentions: Sequence[tuple[tuple[str, ...], int, int]]
    ) -> Iterator[tuple[tuple[str, ...], int]]:
        """Each number of runs ``sentence`` gives a command."""
        for command, start, end in mentions:
            before = _BEFORE.search(sentence, max(0, start - _NEAR), start)
            if before is not None:
                near = before.start("n")
                if not _AND_MORE.match(sentence, end) and not _SPAN.search(
                    sentence, max(0, near - _NEAR), near
                ):
                    yield command, _int(before["n"])
            elif (after := _AFTER.match(sentence, end)) is not None:
                yield command, _int(after["n"] or after["beside"])
        if (turn := _IN_TURN.search(sentence)) is None:
            return
        given: list[int] = []
        words = sentence[: turn.start()].split()
        while words and (words[-1] == "and" or _NUMBER.fullmatch(words[-1].rstrip(","))):
            if (word := words.pop()) != "and":
                given.append(_int(word))
        # Each command once, an example of one before it aside.
        named = list(dict.fromkeys(one[0] for one in mentions if one[2] <= turn.start()))
        if len(named) == len(given):
            yield from zip(named, reversed(given), strict=True)

    def _counts(self, sentence: str) -> Iterator[Said]:
        given = _numbers(sentence)
        runs = self._spoken_of(sentence)
        if not any(total in given for run in runs for total in run.programs.values()):
            return
        mentions = self._mentions(sentence)
        named = Counter(command[0] for command in {command for command, _start, _end in mentions})
        for command, number in dict.fromkeys(self._given(sentence, mentions)):
            # With another command of the program beside it, the number may be that of both.
            if named[command[0]] > 1:
                continue
            ran = [run.ran(command)[0] for run in self.runs]
            if number in (*ran, sum(ran)):
                continue
            for run in runs:
                count, lines = run.ran(command)
                if count and run.programs[command[0]] == number:
                    yield Said(
                        f"the platform counted {number:,} runs of {command[0]} in detonation "
                        f"{run.number}, {count:,} of them of `{' '.join(command)}` with "
                        + (
                            "one command line"
                            if lines == 1
                            else f"{lines:,} different command lines"
                        ),
                        (run.kinds["processes"].entry,),
                        runs=True,
                    )


def _int(digits: str) -> int:
    return int(digits.replace(",", ""))


def _numbers(text: str) -> set[int]:
    return {_int(found) for found in _NUMBER.findall(text)}
