"""What a sentence says a detonation recorded, held to what it recorded.

Two statements are read, each only in a form that says them without doubt:

* a denial of a whole kind of record: "recorded no file writes", "no network
  flow was recorded", "file telemetry was unavailable". A denial with anything
  more to it ("no flow to the host", "no registry-write API") is of something
  else and is not read. It is held to the counts of the runs the sentence
  speaks of (:func:`runs_spoken_of`), of the sample's own processes where it
  speaks of those;
* a number of runs of a command: "288 runs of ``net stop``", "``net stop`` ran
  288 times over 72 names", "ran 348, 284 and 288 times respectively". The
  command is read from the recorded command lines, never from a list of
  programs, and a number any count of the record bears out is left alone.

A program's own sum beside one command of it is the one wrong number that can
be set right without a doubt: one run ran the command, and the number is that
of all the program's runs there (:attr:`Said.fixed`). The platform does so
only where no answer changed the sentence. Linear in the sentence for each
program it names.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from malspark.analysis.detonation_record import OWN, RecordedRun, counted, words_of
from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import Violation
from malspark.reporting.sentence_ends import FACT_AFTER

__all__ = ["RECORD_OTHERWISE_CODE", "RecordReader", "Said"]

# A sentence that denies a whole kind of record a detonation holds, or gives a command a number
# of runs its recorded command lines do not have: asked about where an ATT&CK procedure is
# written, and of a kept or rewritten sentence of the agreement question.
RECORD_OTHERWISE_CODE = "report.record_otherwise"

_MOD = r"(?:file|registry|network|dns|process|api[- _]calls?|mutex|service|memory)"
_HEAD = (
    r"(?:telemetry|activity|writes?|changes?|modifications?|operations?|events?|records?|"
    r"traffic|flows?|connections?|quer(?:y|ies)|requests?|creations?)"
)
_JOIN = r"(?:\s*,\s*(?:and\s+|or\s+|no\s+)?|\s+(?:and|or|nor)\s+(?:no\s+)?|\s*/\s*)"
_KIND = (
    rf"(?:{_MOD}{_JOIN}){{0,4}}{_MOD}(?:[- ](?:system|write|set|creation))?[- ]{_HEAD}"
    rf"(?:[- ]{_HEAD})?|dropped\s+files?|signatures?"
)
_KINDS = rf"(?P<kinds>(?:{_KIND})(?:{_JOIN}(?:{_KIND})){{0,4}})"
_SEEN = r"(?:recorded|observed|seen|logged|captured|listed|reported|shown|available|registered)"
_IS = r"(?:was|were|is|are|has\s+been|have\s+been)"
# What may follow a denied kind and leave the denial one of the whole kind: its end, or where
# and when it was recorded.
_RUN = (
    r"(?:the\s+|this\s+|that\s+|its\s+|either\s+|both\s+|any\s+)?(?:[\w'-]+\s+){0,2}"
    r"(?:sandbox(?:es)?|runs?|reports?|detonations?|d\d)\b"
)
_ENDS = (
    rf"(?=\s*(?:\[ev_[^\]]*\]\s*)*(?:$|[.;:,)]|(?:so|because|and|but|while|as|which)\b"
    rf"|(?:in|by|from|during|for)\s+{_RUN}))"
)
_DENIALS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        rf"\b(?:no|without|without\s+any)\s+{_KINDS}(?:\s+{_IS}\s+{_SEEN})?{_ENDS}",
        rf"\b(?:did|does|do)(?:\s+not|n't)\s+(?:record|show|log|capture|list|report|register|hold)"
        rf"\s+(?:any\s+)?{_KINDS}{_ENDS}",
        rf"\b{_KINDS}\s+{_IS}\s+(?:not\s+{_SEEN}|unavailable|absent|missing|not\s+in\s+{_RUN})"
        rf"{_ENDS}",
    )
)
# A denial without a word of its own on recording speaks of the record only where its
# sentence does, or cites an entry of it.
_OF_A_RECORD = re.compile(
    r"\bsandbox|\bdetonation|\btelemetry\b|\brecord(?:ed|s)?\b|\bcaptured\b|\bobserved\b|\bd\d\b",
    re.IGNORECASE,
)
_OF_THE_SAMPLE = re.compile(r"\bsample\b|\bprocess\s+tree\b|\battributed\b|\btree\b", re.IGNORECASE)
_KIND_WORDS = (
    ("files", re.compile(r"\bfile\b|\bdropped\s+files?\b", re.IGNORECASE)),
    ("registry", re.compile(r"\bregistry\b", re.IGNORECASE)),
    ("flows", re.compile(r"\bnetwork\b", re.IGNORECASE)),
    ("dns", re.compile(r"\bdns\b", re.IGNORECASE)),
    ("processes", re.compile(r"\bprocess\b", re.IGNORECASE)),
    ("signatures", re.compile(r"\bsignatures?\b", re.IGNORECASE)),
)
# The list whose absence is no absence of the kind, by kind.
_NO_LIST_OF = {"files": ("files", "file operations"), "registry": ("registry", "registry events")}

_RUN_NAMED = re.compile(
    r"\bd(?P<id>\d{1,2})\b|\bdetonation\s+(?P<number>\d{1,2})\b"
    r"|\b(?P<word>first|second|third|own)\s+(?:sandbox\s+)?(?:detonation|run)\b"
    r"|\b(?P<bare>no[- ]argument|without\s+(?:any\s+)?arguments?|argument-free)\b",
    re.IGNORECASE,
)
_ORDINALS = {"first": "d1", "own": "d1", "second": "d2", "third": "d3"}
_CLAUSE_END = re.compile(r";|,?\s+\b(?:while|whereas|but)\b", re.IGNORECASE)
_CITED = re.compile(r"\bev_\d+\b")

_N = r"(?P<n>\d{1,3}(?:,\d{3})+|\d+)"
_RUNS = (
    r"(?:runs|times|processes|process\s+starts|launches|instances|invocations|executions|starts)"
)
_MARKS = "\"'`\u201c\u201d\u2018\u2019"
_BEFORE = re.compile(rf"(?<![\w.,-]){_N}\s+{_RUNS}\s+of\s+(?:the\s+)?[{_MARKS}]?$", re.IGNORECASE)
_BEFORE_NAME = re.compile(rf"(?<![\w.,-]){_N}\s+[{_MARKS}]?$")
_AFTER_NAME = re.compile(rf"[{_MARKS}]?(?:-form)?\s+{_RUNS}\b", re.IGNORECASE)
_AFTER = re.compile(
    rf"[{_MARKS}]?,?(?:\s+(?!and\b|or\b|plus\b)[A-Za-z]+){{0,5}}\s+{_N}\s+times\b", re.IGNORECASE
)
_BESIDE = re.compile(
    rf"[{_MARKS}]?\s*\((?:{_N}\s+{_RUNS}|(?:x|\u00d7)\s?(?P<times>\d[\d,]*))\)", re.IGNORECASE
)
_IN_TURN = re.compile(
    r"(?P<list>\d[\d,]*(?:\s*,\s*\d[\d,]*)*\s*,?\s+and\s+\d[\d,]*)\s+times\b,?\s*respectively",
    re.IGNORECASE,
)
_OVER = re.compile(
    rf"[{_MARKS}]?(?:\s+(?:runs|times))?\s+(?:over|across|against)\s+(?:the\s+)?"
    r"(?P<m>\d{1,3}(?:,\d{3})+|\d+)\s+"
    r"(?:(?:distinct|different|separate|unique)\s+)?(?:(?:service|process|command)\s+)?"
    r"(?:names|lines|services|processes|targets|values)\b",
    re.IGNORECASE,
)
_ABOUT = re.compile(r"\b(?:least|most|than|about|around|some|nearly|almost|over|up\s+to)\s+$", re.I)
# How many characters before a command or a number are read for what stands right before it.
_NEAR = 60
_LISTED = re.compile(rf"[{_MARKS}\s,]*(?:\b(?:and|or)\b)?[{_MARKS}\s,]*")
_NEXT_WORD = re.compile(
    rf"(?P<shut>[{_MARKS}]*)[ \t]+(?P<open>[{_MARKS}]?)(?P<word>[^\s{_MARKS}]+)"
)


@dataclass(frozen=True)
class Said:
    """What the record says beside one sentence: a fact, its entries, and the sentence with
    its numbers set right where that can be done without doubt."""

    kind: str
    runs: tuple[str, ...]
    fact: str
    cites: tuple[str, ...]
    fixed: str = ""


@dataclass(frozen=True)
class _Mention:
    command: tuple[str, ...]
    start: int
    end: int


@dataclass(frozen=True)
class _Number:
    """A number a sentence gives a command: of its runs, or of its different command lines."""

    command: tuple[str, ...]
    value: int
    start: int
    end: int
    of_lines: bool = False


class RecordReader:
    """The sentences of a report read against the recorded runs."""

    def __init__(self, runs: Sequence[RecordedRun]) -> None:
        self.runs = [run for run in runs if run.kinds]
        self._said: dict[str, tuple[Said, ...]] = {}
        # The clauses of the sentence read last.
        self._clauses: tuple[str, list[int], list[list[RecordedRun]]] = ("", [], [])
        self._entry_of = {
            entry: run.name
            for run in self.runs
            for entry in (run.sections_entry, *(one.entry for one in run.kinds.values()))
            if entry
        }

    def against(self, sentence: str) -> tuple[Said, ...]:
        """What the record says otherwise of ``sentence``; none where nothing does."""
        if sentence not in self._said:
            # A sentence the record was set after already says it.
            self._said[sentence] = (
                (*self._denials(sentence), *self._counts(sentence))
                if self.runs and FACT_AFTER not in sentence
                else ()
            )
        return self._said[sentence]

    def violations(self, text: str, path: str) -> list[Violation]:
        """One question naming what the record says otherwise of ``text``, or none."""
        said = self.against(text)
        if not said:
            return []
        cites = ", ".join(dict.fromkeys(entry for one in said for entry in one.cites))
        return [
            Violation(
                code=RECORD_OTHERWISE_CODE,
                message=(
                    f"{safe_finding_value(text)!r} says otherwise than the record: "
                    f"{safe_finding_value('; '.join(one.fact for one in said), whole=True)} "
                    f"[{safe_finding_value(cites)}]. Rewrite the sentence to that, citing an "
                    "entry it names; a list the sandbox does not give is not known, which is "
                    "not none."
                ),
                path=path,
            )
        ]

    def procedure_violations(self, payload: Any) -> list[Violation]:
        """:meth:`violations` of each ATT&CK procedure of an answer."""
        rows = payload.get("procedures") if isinstance(payload, dict) else None
        return [
            violation
            for index, row in enumerate(rows if isinstance(rows, list) else ())
            if isinstance(row, dict)
            for violation in self.violations(
                str(row.get("procedure") or ""), f"procedures[{index}].procedure"
            )
        ]

    # -- which run ---------------------------------------------------------

    def runs_spoken_of(self, sentence: str, at: int) -> list[RecordedRun]:
        """The runs the statement at ``at`` is of: those its clause names, else the
        sentence, else those whose entries it cites, else all."""
        if self._clauses[0] != sentence:
            self._clauses = (sentence, *self._clauses_of(sentence))
        _sentence, starts, spoken_of = self._clauses
        return spoken_of[bisect_right(starts, at) - 1]

    def _clauses_of(self, sentence: str) -> tuple[list[int], list[list[RecordedRun]]]:
        """Where each clause of ``sentence`` starts and the runs it speaks of."""
        ends = list(_CLAUSE_END.finditer(sentence))
        starts = [0, *(end.end() for end in ends)]
        clauses = zip(starts, [*(end.start() for end in ends), len(sentence)], strict=True)
        cited = {self._entry_of[i] for i in _CITED.findall(sentence) if i in self._entry_of}
        whole = set(self._named(sentence)) or cited or {run.name for run in self.runs}
        return starts, [
            [run for run in self.runs if run.name in (set(self._named(sentence[a:b])) or whole)]
            for a, b in clauses
        ]

    @staticmethod
    def _named(text: str) -> Iterator[str]:
        for found in _RUN_NAMED.finditer(text):
            if found["id"] or found["number"]:
                yield f"d{int(found['id'] or found['number'])}"
            else:
                yield _ORDINALS.get((found["word"] or "").lower(), OWN)

    # -- a whole kind denied -------------------------------------------------

    def _denials(self, sentence: str) -> Iterator[Said]:
        if not (
            _OF_A_RECORD.search(sentence)
            or any(i in self._entry_of for i in _CITED.findall(sentence))
        ):
            return
        told: set[str] = set()
        own = _OF_THE_SAMPLE.search(sentence) is not None
        for pattern in _DENIALS:
            for found in pattern.finditer(sentence):
                runs = self.runs_spoken_of(sentence, found.start())
                for kind, words in _KIND_WORDS:
                    if kind in told or not words.search(found["kinds"]):
                        continue
                    if kind == "flows" and re.search(r"\bdns\b", found["kinds"], re.IGNORECASE):
                        continue
                    if said := self._recorded_all_the_same(kind, runs, own):
                        told.add(kind)
                        yield said

    def _recorded_all_the_same(
        self, kind: str, runs: Sequence[RecordedRun], own: bool
    ) -> Said | None:
        clauses, cites, names = [], [], []
        unlisted: dict[str, None] = {}
        part, what = _NO_LIST_OF.get(kind, ("", ""))
        for run in runs:
            held = run.kinds.get(kind)
            count = (held.of_the_sample if own else held.count) if held else 0
            if held is None or not count:
                continue
            clauses.append(
                f"{counted(kind, count)} in detonation {run.number}"
                + (" of the sample's own processes" if own and count != held.count else "")
            )
            cites.append(held.entry)
            names.append(run.name)
            if part in run.not_listed:
                unlisted[run.sections_entry] = None
        if not clauses:
            return None
        fact = f"the sandbox recorded {' and '.join(clauses)}"
        if unlisted:
            fact += f", though its report has no list of {what}"
        return Said(kind, tuple(names), fact, tuple(dict.fromkeys([*cites, *unlisted])))

    # -- how often a command ran ---------------------------------------------

    @cached_property
    def _programs(self) -> re.Pattern[str] | None:
        names = {name for run in self.runs for name in run.lines if len(name) > 1}
        if not names:
            return None
        either = "|".join(re.escape(name) for name in sorted(names, key=len, reverse=True))
        return re.compile(rf"(?<![\w\\/.-])(?:{either})(?:\.exe)?(?![\w\\/-])", re.IGNORECASE)

    def _mentions(self, sentence: str) -> list[_Mention]:
        """The commands a sentence names: a recorded program and the words after it for as
        long as some recorded command line holds them in this order; a bare word is none."""
        out: list[_Mention] = []
        if self._programs is None:
            return out
        end = 0
        for found in self._programs.finditer(sentence):
            if found.start() < end:
                continue
            command, end = words_of(found.group()), found.end()
            while step := _NEXT_WORD.match(sentence, end):
                if step["shut"]:
                    break
                word = step["word"].lower()
                bare = word.rstrip(",.;:)")
                if re.fullmatch(r"<[^<>]*>", bare):
                    end = step.end()
                elif bare and any(run.ran((*command, bare)) for run in self.runs):
                    command, end = (*command, bare), step.end() - (len(word) - len(bare))
                else:
                    break
                if bare != word:
                    break
            # A program's bare name may be a plain word ("the sample ran", "net effect").
            if len(command) > 1 or found.group().lower().endswith(".exe"):
                out.append(_Mention(command, found.start(), end))
        return out

    def _numbers(self, sentence: str) -> Iterator[_Number]:
        mentions = self._mentions(sentence)
        for at, one in enumerate(mentions):
            number, near = None, max(0, one.start - _NEAR)
            if (found := _BEFORE.search(sentence, near, one.start)) is not None:
                number = found
                over = _OVER.match(sentence, one.end)
            elif (found := _BEFORE_NAME.search(sentence, near, one.start)) is not None and (
                runs := _AFTER_NAME.match(sentence, one.end)
            ):
                number = found
                over = _OVER.match(sentence, runs.end())
            elif (found := _AFTER.match(sentence, one.end)) is not None:
                if at + 1 < len(mentions) and mentions[at + 1].start < found.end():
                    continue
                number = found
                over = _OVER.match(sentence, found.end())
            elif (found := _BESIDE.match(sentence, one.end)) is not None:
                number, over = found, None
            # After a list of one program's commands the number may be that of them together.
            if at and _LISTED.fullmatch(sentence, mentions[at - 1].end, one.start):
                if number is not None and number.start() >= one.end:
                    continue
            if number is None:
                continue
            group = "n" if number["n"] else "times"
            start = number.start(group)
            if _ABOUT.search(sentence, max(0, start - _NEAR), start):
                continue
            yield _number(one.command, number, group)
            if over is not None:
                yield _number(one.command, over, "m", of_lines=True)
        turn = _IN_TURN.search(sentence)
        if turn is None:
            return
        given = list(re.finditer(r"\d[\d,]*\d|\d", turn["list"]))
        # Each command once, an example of one before it aside.
        named: list[tuple[str, ...]] = []
        for one in mentions:
            if one.end <= turn.start() and one.command not in named:
                named.append(one.command)
        if len(named) == len(given):
            for command, digits in zip(named, given, strict=True):
                start = turn.start("list") + digits.start()
                yield _Number(command, _int(digits.group()), start, start + len(digits.group()))

    def _counts(self, sentence: str) -> Iterator[Said]:
        if not any(char.isdigit() for char in sentence):
            return
        wrong: dict[tuple[str, ...], list[tuple[_Number, int | None]]] = {}
        where: dict[tuple[str, ...], list[RecordedRun]] = {}
        for number in self._numbers(sentence):
            runs = self.runs_spoken_of(sentence, number.start)
            ran = [(run, held) for run in runs if (held := run.ran(number.command)) is not None]
            if not ran or len(number.command) < 2 and number.of_lines:
                continue
            bears = {count for _run, held in ran for count in held.counts}
            bears |= {sum(held.runs for _run, held in ran), sum(held.lines for _run, held in ran)}
            if number.value in bears:
                continue
            true: int | None = None
            if len(ran) == 1:
                run, held = ran[0]
                of_all = run.ran(number.command[:1])
                if of_all is not None and len(number.command) > 1:
                    if number.of_lines and number.value == of_all.lines:
                        true = held.lines
                    elif not number.of_lines and number.value == of_all.runs:
                        true = held.runs
            wrong.setdefault(number.command, []).append((number, true))
            where[number.command] = [run for run, _held in ran]
        if not wrong:
            return
        every = [one for found in wrong.values() for one in found]
        fixed = ""
        if all(true is not None for _number, true in every):
            fixed = sentence
            for number, true in sorted(every, key=lambda one: -one[0].start):
                fixed = f"{fixed[: number.start]}{true:,}{fixed[number.end :]}"
        for command in wrong:
            clauses, cites = [], []
            for run in where[command]:
                held = run.ran(command)
                of_all = run.ran(command[:1])
                if held is None or of_all is None:
                    continue
                others = of_all.runs - held.runs
                lines = "line" if held.lines == 1 else "lines"
                clauses.append(
                    f"in detonation {run.number} `{' '.join(command)}` ran {held.runs:,} "
                    f"{'time' if held.runs == 1 else 'times'} with {held.lines:,} different "
                    f"command {lines}"
                    + (
                        f", and the other {others:,} {'run' if others == 1 else 'runs'} of "
                        f"{command[0]} {'was' if others == 1 else 'were'} of other commands"
                        if others
                        else ""
                    )
                )
                cites.append(run.kinds["processes"].entry)
            yield Said(
                " ".join(command),
                tuple(run.name for run in where[command]),
                " and ".join(clauses),
                tuple(dict.fromkeys(cites)),
                fixed,
            )


def _int(digits: str) -> int:
    return int(digits.replace(",", ""))


def _number(
    command: tuple[str, ...], found: re.Match[str], group: str, *, of_lines: bool = False
) -> _Number:
    return _Number(
        command, _int(found[group]), found.start(group), found.end(group), of_lines=of_lines
    )
