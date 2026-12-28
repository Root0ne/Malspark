"""What an entry a sentence cites holds against a rewrite that denies it.

A sentence of the report affirms something of a named value and cites the entry that
holds it; an answer of the agreement round turns it into a denial on another section's
words. The entry decides such a question, not the section. Code answers it only where it
can be certain, in two forms of a denied clause, and leaves every other to the question
that shows the model the rows. These readers serve both (``section_agreement``):

- :func:`affirmed_values` gives the named values the clauses of a sentence that deny
  nothing write: a path or a registry key, a command option, a name written in mixed
  case, a file's name, a hex number, an id of four digits or more;
- :func:`certain_denials` gives the clauses of a text in one of the two forms: a denied
  sighting ("X is not shown in the records read") and a denied run ("no execution of X was
  recorded"), and :func:`rows_against` the rows of an entry that show otherwise;
- :class:`HeldValues` says which entries hold a value, one an entry writes only as bytes
  among them, and which values are too common to decide anything;
- :func:`new_denials` gives what a rewrite denies that its sentence did not;
- :func:`rows_text` writes the rows of an entry that hold a value, each cut round it.

No tool, field or product is named here: a row is any object standing in a list of the
entry's answer, and a line of an answer that is no JSON. Every reader is one pass over
its text.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import _COMMON_EXECUTABLES, decidable
from malspark.reporting.absence_answers import (
    CLAUSE_SPLIT,
    carries_negation,
    content_words,
    said_of,
)
from malspark.reporting.entry_fields import _answer, _rows, plain_numbers
from malspark.schemas.evidence import entry_ids_in
from malspark.schemas.process_identity import GUEST_PID_KEY
from malspark.schemas.sandbox_document import PROCESS_ID_KEYS
from malspark.schemas.sandbox_report import COMMAND_LINE_KEY, SAMPLE_TREE_KEY

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts

# A cited entry's id, with or without its bracket: no value of a sentence.
_CITED = re.compile(r"\[?\bev_\w+\]?,?", re.IGNORECASE)
# Where one statement of a sentence ends and the next, which may deny, begins. A comma or
# a bracket ends none: it stands inside commands and lists of values.
_STATEMENT_END = re.compile(r";|[.!?](?=\s|$)")
# A value a sentence names by its shape. Each branch is bounded, so the reading is linear.
_NAMED = re.compile(
    r"""(?<![\w\\/.%-])(?:
        (?P<path>(?:[A-Za-z]:|%\w{2,40}%|HK[A-Z_]{2,30}|\\\\[\w.-]{1,80})\\[^\s"'`,;<>|()\[\]]{1,260})
      | (?P<hex>0x[0-9a-fA-F]{3,16})(?!\w)
      | (?P<option>-{1,2}[A-Za-z][\w-]{2,60})(?!\w)
      | (?P<file>[\w-]{1,120}\.[A-Za-z][A-Za-z0-9]{1,4})(?![\w.])
      | (?P<name>(?=[\w-]{0,80}?[a-z][A-Z])[A-Za-z_][\w-]{2,120})(?!\w)
    )""",
    re.VERBOSE,
)
# A backslash written twice between two parts of a path, not the two a host's share opens with.
_DOUBLED = re.compile(r"(?<=[\w:.%$)-])\\\\(?=[\w.%$(-])")
# Where a name in mixed case joins two words, and where a hyphen or a dot does.
_JOINED = re.compile(r"(?<=[a-z])(?=[A-Z])|[-_.]")
# The fewest digits of a number that names something (a process id, a port, an offset).
_ID_DIGITS = 4
# A value standing in more than this share of the entries tells none of them apart.
_COMMON_SHARE = 0.5
_COMMON_LEAST = 4
# A value read out of bytes is found inside a longer text from this length on: strings
# stored one after the other have no mark between them.
_IN_BYTES_FLOOR = 6
# The share of a denied clause's words the sentence must already deny for it to be old.
_OLD_SHARE = 0.7


def affirmed_values(sentence: str, *, denied: bool = False) -> dict[str, str]:
    """The named values the statements of ``sentence`` that deny nothing write, each with
    the first statement writing it; with ``denied``, those of every statement."""
    out: dict[str, str] = {}
    for statement in _STATEMENT_END.split(_CITED.sub(" ", _unescaped(sentence))):
        if not statement or (carries_negation(statement) and not denied):
            continue
        for match in _NAMED.finditer(statement):
            value = match.group(0).rstrip(".:-")
            if match.lastgroup == "name" and value[0] == "-":
                continue
            out.setdefault(value, statement)
        for number in plain_numbers(statement):
            if len(number) >= _ID_DIGITS:
                out.setdefault(number, statement)
    return out


def _unescaped(text: str) -> str:
    """``text`` with a doubled backslash inside a path read as the one it writes."""
    return _DOUBLED.sub(r"\\", text)


def _apart(text: str) -> str:
    """``text`` with the words a name in mixed case joins written apart."""
    return _JOINED.sub(" ", text)


def denied_parts(text: str) -> list[str]:
    """The clauses of ``text`` that deny something, each with the bracket opened at its end,
    which says of what ("not A writing into B (12 to 34)")."""
    out: list[str] = []
    begin = 0
    ends = [
        (m.start(), m.end(), m.group(0))
        for m in CLAUSE_SPLIT.finditer(text)
        if not _INSIDE.match(text, max(m.start() - 1, 0))
    ]
    ends.append((len(text), len(text), ""))
    closes = -1
    for start, end, mark in ends:
        if start < closes:
            continue
        clause = text[begin:start]
        begin = end
        if not carries_negation(clause):
            continue
        if mark == "(":
            closes = text.find(")", end)
            clause += " " + text[end : closes if closes >= 0 else len(text)]
            closes = closes if closes >= 0 else len(text)
            begin = min(closes + 1, len(text))
        out.append(_denied_alone(clause).strip())
    return out


# A mark that ends no clause: a drive's colon, and the marks inside a number or a time.
_INSIDE = re.compile(r"[A-Za-z]:[\\/]|\d[,:]\d")
_JOIN = re.compile(r"\s(?:and|or)\s", re.IGNORECASE)
# What a new statement begins with after "and": a subject of its own, or a denial.
_SUBJECT = re.compile(r"(?:the|its|it|this|these|their|a|an)\s", re.IGNORECASE)
_DENYING = re.compile(
    r"(?:no|none|nothing|neither|never|not|did|does|do|was|were|is|are|has|have|cannot|could)\b",
    re.IGNORECASE,
)
_PREDICATE = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|do|does|did|can|could)\b", re.IGNORECASE
)


def _denied_alone(clause: str) -> str:
    """``clause`` without the statements joined to its denial that deny nothing: "no A was
    seen" of "no A was seen and the B reads C", "no A was seen" of "B reads C and no A was
    seen". A value they name is affirmed."""
    begin, end = 0, len(clause)
    for join in _JOIN.finditer(clause):
        before, after = clause[begin : join.start()], clause[join.end() :]
        whole = _PREDICATE.search(before) is not None
        if carries_negation(before):
            if not carries_negation(after) and (whole or _SUBJECT.match(after)):
                end = join.start()
                break
        elif whole or _DENYING.match(after):
            begin = join.end()
    return clause[begin:end]


def new_denials(sentence: str, rewrite: str) -> list[str]:
    """The clauses of ``rewrite`` that deny something ``sentence`` does not deny already."""
    held = [said_of(part) for part in denied_parts(sentence)]
    out = []
    for part in denied_parts(rewrite):
        words = content_words(part)
        if words and not any(said.count(words) >= _OLD_SHARE * len(words) for said in held):
            out.append(part)
    return out


# ---------------------------------------------------------------------------
# The two forms of a denial code can answer
# ---------------------------------------------------------------------------

# Up to six named values as the forms below read them: each its number in the text's list.
_VALUES = r"(?:the\s+(?:names?|texts?)\s+)?<\d+>(?:(?:\s+(?:and|with)|,)?\s+<\d+>){0,5}"
_BE = r"(?:is|are|was|were)"
_READ_PLACE = (
    r"\s+in\s+(?:any\s+of\s+)?(?:the\s+)?(?:records|listings|rows|entries)(?:\s+(?:read|cited))?"
)
# Listings may be of code, which shows no run.
_RUN_RECORDS = _READ_PLACE.replace("|listings", "")
_RUN_PLACE = rf"(?:{_RUN_RECORDS}|\s+in\s+(?:the|any)\s+(?:sandbox\s+)?run)"
_RAN = r"(?:executed|run|started|launched|invoked)"
_WATCHED = r"(?:seen|observed|recorded)"
# The value is not shown in what was read: named itself, or by the noun that stands before it
# in the sentence ("the start value names").
_NOT_SHOWN = (
    rf"(?P<shown>{_VALUES})\s+(?:{_BE}\s+(?:not|never)\s+(?:shown|named|listed|cited|"
    rf"(?P<watched>{_WATCHED}))|(?:does|do|did)\s+not\s+appear){_READ_PLACE}"
    rf"|the\s+(?P<kind>(?:[a-z]+\s+){{1,3}})names?\s+{_BE}\s+(?:not|never)\s+(?:shown|named|listed|"
    rf"cited){_READ_PLACE}"
)
# The value was not run: named itself, or by a word of a changing command ("an exclusion change").
_NOT_RUN = (
    r"no\s+(?:execution|run|start|launch|invocation)\s+of\s+"
    rf"(?:{_VALUES}|(?:an?|any)\s+(?P<change>(?:[a-z]+\s+){{1,3}})change)\s+"
    rf"(?:{_BE}\s+(?:{_WATCHED}|found|shown)(?:{_RUN_PLACE})?|appears?{_RUN_RECORDS})"
    rf"|{_VALUES}\s+(?:was|were)\s+(?:never\s+{_RAN}(?:{_RUN_PLACE})?|not\s+{_RAN}{_RUN_PLACE}"
    rf"|(?:not|never)\s+{_WATCHED}\s+(?:to\s+run|running|executed)(?:{_RUN_PLACE})?)"
)
# The form is the whole clause: a word before or after it that is not one joining two
# statements narrows it, and what is narrowed is not certain.
_CONNECTED = r"(?:and|but|while|whereas|although|though|yet)"
_CERTAIN = re.compile(
    rf"(?<!\S)(?P<clause>{_NOT_SHOWN}|{_NOT_RUN})"
    rf"(?=\s*(?:[.;](?:\s|$)|$|,?\s+{_CONNECTED}\s+(?!(?:not|only|just|then|also|after|before|at|on|"
    r"in|during|until|by|as|with|without|for|from|never)\b)))",
    re.IGNORECASE,
)
_BEFORE = re.compile(rf"(?:^|(?:^|[.;,\s]){_CONNECTED}\s|[.;]\s)$", re.IGNORECASE)
# A text naming one run, time, place or condition: which of them a clause of it is about is
# not certain.
_ONE_OF_SEVERAL = re.compile(
    r"\b(?:first|second|third|last|next|other|another|one|two|both|each|either|neither|same|this|"
    r"that|earlier|later|\d+)\s+(?:\w+\s+)?(?:runs?|detonations?|tasks?|hosts?|machines?|starts?|"
    r"systems?|guests?|stages?|executions?|records?|listings?|rows?|entry|entries|sandbox(?:es)?)\b"
    r"|\b(?:after|before|when|whenever|once|until|unless|if|whether|except|during|restart\w*|"
    r"reboot\w*|log-?on|start-?up|boot|there|then|behavioral\d+|windows\s+\d+)\b"
    r"|(?:^|[.;]\s)(?:on|in|at|under|with|for|by)\b",
    re.IGNORECASE,
)
_VALUE_NUMBER = re.compile(r"<(\d+)>")


@dataclass(frozen=True)
class CertainDenial:
    """One clause denying a run or a sighting alone: its text, the values it names, else the
    words it names them by, whether it denies a run or that the value was watched, and the
    entries its statement cites."""

    text: str
    values: tuple[str, ...]
    words: tuple[str, ...]
    run: bool
    watched: bool
    cites: frozenset[str]


def _numbered(text: str) -> tuple[str, list[str]]:
    """``text`` on one line without its citations and marks of quotation, each named value
    as its number, and the values."""
    values: list[str] = []

    def _number(match: re.Match[str]) -> str:
        value = match.group(0).rstrip(".:-")
        values.append(value)
        return f"<{len(values) - 1}>{match.group(0)[len(value) :]}"

    text = _CITED.sub(" ", _unescaped(text)).replace("]", " ").replace("<", " ")
    return " ".join(re.sub(r"[`'\"]", "", _NAMED.sub(_number, text)).split()), values


def certain_denials(text: str, before: str = "") -> list[CertainDenial]:
    """The clauses of ``text`` in one of the two forms, none where it, or the text ``before``
    it in its paragraph, tells several runs, times or places apart."""
    said, values = _numbered(text)
    if "no" not in said.lower() and "never" not in said.lower():
        return []
    if _ONE_OF_SEVERAL.search(said) or _ONE_OF_SEVERAL.search(before):
        return []
    out: list[CertainDenial] = []
    cites = [frozenset(entry_ids_in(piece)) for piece in _unescaped(text).split(";")]
    at = read = 0
    for match in _CERTAIN.finditer(said):
        if not _BEFORE.search(said[max(0, match.start("clause") - 12) : match.start("clause")]):
            continue
        clause = match["clause"]
        words = (match["kind"] or match["change"] or "").split()
        named = tuple(values[int(n)] for n in _VALUE_NUMBER.findall(clause))
        # The statement's citations: those of the piece of ``text`` standing where it does.
        at += said.count(";", read, match.start("clause"))
        read = match.start("clause")
        out.append(
            CertainDenial(
                text=_VALUE_NUMBER.sub(lambda n: values[int(n[1])], clause),
                values=named,
                words=tuple(word.lower() for word in words),
                run=match["shown"] is None and match["kind"] is None,
                watched=match["watched"] is not None,
                cites=cites[at],
            )
        )
    return out


# The words a row says by that what it records did not succeed, and the keys that state it.
_FAILED = re.compile(
    r"\b(?:fail(?:ed|s|ure)?|errors?|denied|refused|rejected|cannot|unsuccessful\w*|no such|"
    r"timed ?out|time-?out|reset|unreachable|abort(?:ed)?|block(?:ed)?|"
    r"not (?:\w+ ){0,2}?(?:\w+ed|found|run|written)|(?:could|did|was|were|is) not)\b"
)
_ERROR_KEYS = frozenset({"error", "errors", "err", "error_code", "exception", "exit_code"})
_SUCCESS_KEYS = frozenset({"success", "succeeded", "successful", "ok"})
_NOTHING = frozenset({"", "0", "0x0", "false", "none", "null"})
_PROCESS_IDS = frozenset({*PROCESS_ID_KEYS, GUEST_PID_KEY})
# The verbs of a cmdlet that changes something, as the shell writes them.
_CHANGING = frozenset({"add", "set", "new", "remove", "clear", "enable", "disable"})
_PROGRAM = re.compile(r'\s*(?:"([^"]+)"|(\S+))')
# The switch a shell takes the command it runs after, and that command where it is a cmdlet.
_TAKES_COMMAND = re.compile(r"\s[-/]c(?:ommand)?\s", re.IGNORECASE)
_CMDLET = re.compile(r"[\s\"'&]*([A-Za-z]+-[A-Za-z]\w*)(?![\w.\\-])")
_OPTION = re.compile(r"(?<![\w-])-{1,2}[A-Za-z][\w-]*")


def _says_it_failed(fields: Sequence[tuple[str, str]]) -> bool:
    """Whether a row says that what it records did not succeed."""
    for key, text in fields:
        leaf, stated = key.rsplit(".", 1)[-1].lower(), text.strip().lower()
        if (leaf in _ERROR_KEYS and stated not in _NOTHING) or (
            leaf in _SUCCESS_KEYS and stated in _NOTHING
        ):
            return True
    return any(_FAILED.search(_apart(text).lower()) for _key, text in fields)


def _commands(line: str) -> list[tuple[str, frozenset[str]]]:
    """What a command line runs, lowered, each with its options: its program, and the cmdlets
    a shell is given to run. A cmdlet inside a block may not have run and is none."""
    found = _PROGRAM.match(line)
    if found is None:
        return []
    takes = _TAKES_COMMAND.search(line)
    own = line[: takes.end()] if takes else line
    out = [((found[1] or found[2]).lower(), frozenset(o.lower() for o in _OPTION.findall(own)))]
    given = line[takes.end() :] if takes else ""
    for part in given.split(";") if "{" not in given else ():
        part = part.split("|", 1)[0]
        if cmdlet := _CMDLET.match(part):
            options = _OPTION.findall(part[cmdlet.end() :])
            out.append((cmdlet[1].lower(), frozenset(o.lower() for o in options)))
    return out


def _runs(command: tuple[str, frozenset[str]], values: Sequence[str]) -> bool:
    """Whether ``command`` is of one of ``values`` and every other is an option of it."""
    head, options = command
    names = {head, head.replace("/", "\\").rsplit("\\", 1)[-1]}
    rest = [v for v in values if v.lower() not in names]
    return len(rest) < len(values) and all(v.lower() in options for v in rest)


def _changes(
    command: tuple[str, frozenset[str]], words: Sequence[str], statement: str, values: Sequence[str]
) -> tuple[str, ...]:
    """The values of ``statement`` the ``words`` before "change" name in ``command``: the
    statement names a changing cmdlet, and a word one of its values is made of is one of this
    command's; a word of none is no item of a list."""
    head, options = command
    if head.split("-")[0] not in _CHANGING or head not in {v.lower() for v in values}:
        return ()
    named: list[str] = []
    for word in words:
        of = [v for v in values if said_of(_apart(v)).holds(word)]
        here = [v for v in of if v.lower() == head or v.lower() in options]
        listed = re.search(rf"\b(?:and|or)\s+{word}|\b{word}(?:,|\s+(?:and|or))\s", statement, re.I)
        if (of and not here) or (not of and listed):
            return ()
        named.extend(v for v in here if v not in named)
    return tuple(named)


def _of_the_kind(words: Sequence[str], sentence: str) -> tuple[str, ...]:
    """The values the noun ending ``words`` stands before in ``sentence`` ("values A (x) and
    B" for "start value"), where the sentence says every word."""
    said, values = _numbered(sentence)
    listed = re.search(
        rf"\b{re.escape(words[-1])}s?\s+(<\d+>(?:\s*\([^()]*\))?"
        r"(?:(?:,|,?\s+and)\s+<\d+>(?:\s*\([^()]*\))?)*)",
        said,
        re.IGNORECASE,
    )
    if listed is None or not all(re.search(rf"\b{word}", said, re.IGNORECASE) for word in words):
        return ()
    return tuple(
        values[int(n)] for n in _VALUE_NUMBER.findall(re.sub(r"\([^()]*\)", "", listed[1]))
    )


def rows_against(
    denial: CertainDenial, entry_id: str, entry: Any, affirmed: dict[str, str]
) -> tuple[tuple[str, ...], tuple[HeldRow, ...]]:
    """The values of ``denial`` the rows of ``entry`` show otherwise of, and those rows.
    ``affirmed`` are the values the sentence it stands against states (:func:`affirmed_values`).

    A denied run is answered by a process of the sample's tree whose command is of the value,
    a denied sighting by a row holding every value it names, in an entry the denial's own
    statement does not leave out. Never by a row of another process, a list the value merely
    stands in, or a row saying that something failed."""
    if denial.values and not {v.lower() for v in denial.values} & {v.lower() for v in affirmed}:
        return (), ()
    by_statement: dict[str, list[str]] = {}
    for value, statement in affirmed.items() if denial.run and not denial.values else ():
        by_statement.setdefault(statement, []).append(value)
    for statement in list(by_statement):
        # The statement says each word itself, beside the values it names.
        prose = said_of(_numbered(statement)[0])
        if not all(prose.holds(word) for word in denial.words):
            del by_statement[statement]
    asked = denial.values or [v for values in by_statement.values() for v in values]
    rows = [r for r in held_rows(entry, asked) if r.of_the_sample and not _says_it_failed(r.fields)]
    if not denial.run:
        files = denial.watched and any("." in value for value in denial.values)
        if not denial.values or files or (denial.cites and entry_id not in denial.cites):
            return (), ()
        shown = tuple(r for r in rows if not r.listed and r.writes(denial.values))
        return (denial.values, shown) if shown else ((), ())
    named: tuple[str, ...] = ()
    out: list[HeldRow] = []
    for row in rows:
        lines = [text for key, text in row.fields if key.rsplit(".", 1)[-1] == COMMAND_LINE_KEY]
        process = row.in_tree and len(lines) == 1 and row.has_an_id
        for command in _commands(lines[0]) if process else ():
            found = (
                (denial.values if _runs(command, denial.values) else ())
                if denial.values
                else next(
                    (
                        said
                        for statement, values in by_statement.items()
                        if (said := _changes(command, denial.words, statement, values))
                    ),
                    (),
                )
            )
            if found:
                named = named or found
                out.append(row)
                break
    return named, tuple(out)


def _writes(text: str, value: str) -> bool:
    """Whether ``text`` writes ``value`` on its own, letter case aside."""
    return (
        re.search(rf"(?<!\w){re.escape(value.lower())}(?!\w)", text.lower()) is not None
        if value
        else False
    )


def names_no_one(value: str, given: Collection[str] = ()) -> bool:
    """Whether ``value`` is a name the platform gave (``given``) or a bare program every
    Windows host carries: whoever acted, the records hold it."""
    key = value.lower()
    return (
        key in {str(name).lower() for name in given}
        or key in _COMMON_EXECUTABLES
        or f"{key}.exe" in _COMMON_EXECUTABLES
    )


@dataclass
class Denied:
    """What a rewrite denies against an entry: the entry, the values it shows otherwise of,
    and the clauses denying them."""

    entry: str
    values: list[str] = field(default_factory=list)
    clauses: list[CertainDenial] = field(default_factory=list)


@dataclass
class HeldValues:
    """Which entries of the run hold a named value, and which values decide nothing.

    ``given`` are the names the platform gave (the submitted file's name, the members of an
    archive it built): every record of a run holds them, whoever acted.
    """

    entries: EntryTexts
    given: Collection[str] = ()
    _common: dict[str, bool] = field(default_factory=dict, repr=False)

    def common(self, value: str) -> bool:
        """Whether ``value`` is too common to tell: a name the platform gave, a bare program
        every Windows host carries, or a value standing in most of the run's entries."""
        key = value.lower()
        if key not in self._common:
            texts = self.entries.texts
            few = len(texts) < _COMMON_LEAST
            self._common[key] = names_no_one(key, self.given) or (
                not few
                and sum(1 for text in texts.values() if key in text) > _COMMON_SHARE * len(texts)
            )
        return self._common[key]

    def held(self, entry_id: str, value: str) -> bool:
        """Whether the entry holds ``value``: as a value of its own in its text, however
        spelt, or in the text its bytes write."""
        if not decidable(value):
            return _writes(self.entries.text_of(entry_id), value)
        if self.entries.holds(entry_id, value, as_bytes=True):
            return True
        return len(value) >= _IN_BYTES_FLOOR and any(
            value.lower() in text.lower()
            for text, _opens, _closes in self.entries.byte_readings_of(entry_id)
        )

    def _echoed(self, entry_id: str, value: str) -> bool:
        """Whether the entry writes ``value`` in the echo of its own call alone."""
        low = value.lower()
        parts = self.entries.echo_free_parts(entry_id)
        return any(low in whole.lower() for whole, _free in parts) and not any(
            free is not None and low in free.lower() for _whole, free in parts
        )

    def _shown(self, denial: CertainDenial, entry_id: str, affirmed: dict[str, str]) -> list[str]:
        """The values of ``denial`` the entry shows otherwise of: by its rows
        (:func:`rows_against`), or, for a sighting, by the bytes it records."""
        from malspark.reporting import tool_kinds

        entry = self.entries.entries.get(entry_id)
        if denial.run or entry is None:
            return list(rows_against(denial, entry_id, entry, affirmed)[0]) if entry else []
        named = str(getattr(entry, "tool", "") or "")
        if tool_kinds.sweeps_the_strings(entry, named) or (
            denial.watched and tool_kinds.second_source_standing(entry, named) == tool_kinds.REREADS
        ):
            return []
        # Several values named by one noun are none of them shown: one that is says otherwise.
        out: list[str] = []
        for values in [denial.values] if denial.values else [(value,) for value in affirmed]:
            one = replace(denial, values=values)
            if not all(
                self.held(entry_id, v) and not self._echoed(entry_id, v) for v in one.values
            ):
                continue
            if held_rows(entry, one.values):
                out.extend(rows_against(one, entry_id, entry, affirmed)[0])
            elif not one.cites or entry_id in one.cites:
                out.extend(one.values)
        return out

    def denied(self, sentence: str, rewrite: str, cited: Iterable[str]) -> Denied | None:
        """The values ``sentence`` affirms that a clause of ``rewrite`` denies in one of the two
        forms (:func:`certain_denials`), of the first cited entry showing otherwise, with those
        clauses; ``None`` where no entry does or the sentence denies the same already."""
        ids = [i for i in dict.fromkeys(cited) if self.entries.has_text(i)]
        ids = [i for i in ids if i.lower() not in self.entries.failed]
        found: Denied | None = None
        for denial in certain_denials(rewrite) if ids else ():
            affirmed = affirmed_values(sentence)
            if any(self.common(v) for v in denial.values) or not new_denials(sentence, denial.text):
                continue
            if not denial.values and not denial.run:
                # A value the rewrite still names is not among those it calls unnamed.
                of = _of_the_kind(denial.words, sentence)
                affirmed = {v: affirmed[v] for v in of if v in affirmed and not _writes(rewrite, v)}
            for entry in ids:
                values = self._shown(denial, entry, affirmed)
                if values and (found is None or entry == found.entry):
                    found = found or Denied(entry)
                    found.values.extend(v for v in values if v not in found.values)
                    found.clauses.append(denial)
                if values:
                    break
        return found


# ---------------------------------------------------------------------------
# The rows shown
# ---------------------------------------------------------------------------

# The characters of one field's value a row shows, and what a cut leaves in its place.
_FIELD_CHARS = 400
_CUT = "[…]"


def _leaves(node: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str, bool]]:
    """Each scalar of a record with the path of keys to it, a list of scalars as one marked
    so; a list of records inside it is those records' own, not this one's."""
    if depth > 6:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}" if path else str(key), depth + 1)
    elif isinstance(node, list):
        if not any(isinstance(item, dict) for item in node):
            yield path, ", ".join(str(item) for item in node if not isinstance(item, list)), True
    elif node is not None:
        yield path, str(node), False


def _round(text: str, values: Sequence[str], room: int) -> str:
    """``text`` on one line, cut to ``room`` characters round the first value it writes."""
    text = " ".join(text.split())
    if len(text) <= room:
        return text
    low = text.lower()
    at = min((p for v in values if (p := low.find(v.lower())) >= 0), default=0)
    begin = max(0, min(at - room // 3, len(text) - room))
    return (
        (_CUT if begin else "")
        + text[begin : begin + room]
        + (_CUT if begin + room < len(text) else "")
    )


@dataclass(frozen=True)
class HeldRow:
    """One row of an entry: its fields, how many of the values asked it holds, whether the
    platform marked every process it names as of the sample's tree or marked one at all, and
    whether a value stands in it only as one of a list of bare values."""

    fields: tuple[tuple[str, str], ...]
    hits: int
    in_tree: bool = False
    marked: bool = False
    listed: bool = False

    @property
    def of_the_sample(self) -> bool:
        """Whether nothing marks the row as another process's."""
        return self.in_tree or not self.marked

    @property
    def has_an_id(self) -> bool:
        """Whether the row gives a process id: a command stored to run later has none."""
        return any(key.rsplit(".", 1)[-1] in _PROCESS_IDS and text for key, text in self.fields)

    def writes(self, values: Sequence[str]) -> bool:
        """Whether the row writes every one of ``values`` on its own, not inside a longer name."""
        return all(
            any(
                re.search(rf"(?<![\w.-]){re.escape(value)}(?![\w-]|[.\\]\w)", text, re.IGNORECASE)
                for _key, text in self.fields
            )
            for value in values
        )

    def text(self, values: Sequence[str], room: int) -> str:
        """The row on one line in ``room`` characters: the fields holding a value first."""
        low = [value.lower() for value in values]

        def _rank(item: tuple[str, str]) -> int:
            return 0 if any(value in item[1].lower() for value in low) else 1

        said: list[str] = []
        used = 0
        ordered = sorted(self.fields, key=_rank)
        for key, value in ordered:
            shown = _shown(value, values, min(_FIELD_CHARS, room))
            one = f"{_plain(key)} {shown}" if key else shown
            if said and used + len(one) + 2 > room:
                break
            said.append(one)
            used += len(one) + 2
        left = len(ordered) - len(said)
        return "(" + "; ".join(said) + (f"; and {left} more fields" if left else "") + ")"


def _plain(key: str) -> str:
    return safe_finding_value(re.sub(r"[^\w.$ -]", "_", key)[:80])


def _shown(text: str, values: Sequence[str], room: int) -> str:
    return quoted_value(safe_finding_value(_round(text, values, room), whole=True))


def held_rows(entry: Any, values: Sequence[str]) -> list[HeldRow]:
    """The rows of ``entry`` holding one of ``values``, those holding the most first: each
    record standing in a list of its answer, else its answer whole, else the lines of a text."""
    low = [value.lower() for value in values if value]
    if not low:
        return []

    def _hits(text: str) -> int:
        text = text.lower()
        return sum(1 for value in low if value in text)

    def _row(record: Any) -> HeldRow | None:
        read = list(_leaves(record))
        fields = tuple((key, value) for key, value, _listed in read)
        hits = _hits("\n".join(value for _key, value in fields))
        if not hits:
            return None
        marks = [value for key, value in fields if key.rsplit(".", 1)[-1] == SAMPLE_TREE_KEY]
        return HeldRow(
            fields,
            hits,
            in_tree=bool(marks) and all(value == "True" for value in marks),
            marked=bool(marks),
            listed=all(listed for _key, value, listed in read if _hits(value)),
        )

    data = _answer(entry)
    found: list[HeldRow] = []
    if data is not None:
        records, _cut = _rows(data)
        found = [row for record in records or [data] if (row := _row(record)) is not None]
        if not found and records and isinstance(data, dict):
            found = [row] if (row := _row(data)) is not None else []
    else:
        for line in str(getattr(entry, "output", "") or "").splitlines():
            if hits := _hits(line):
                found.append(HeldRow((("", line.strip()),), hits))
    return sorted(found, key=lambda row: -row.hits)


def rows_text(
    entry: Any, values: Sequence[str], *, rows: int = 4, room: int = 600
) -> tuple[str, int]:
    """The rows of ``entry`` holding ``values`` as a question shows them, at most ``rows`` of
    ``room`` characters each, and how many more hold one; ``("", 0)`` where none does."""
    held = held_rows(entry, values)
    return " ".join(row.text(values, room) for row in held[:rows]), max(len(held) - rows, 0)


# An entry this short is shown whole; of a longer one, its rows holding a value.
ENTRY_WHOLE_CHARS = 5_000


def entry_shown(entry_id: str, entry: Any, values: Sequence[str], room: int) -> tuple[str, bool]:
    """What a question shows of ``entry`` in ``room`` characters: its answer whole where it is
    short, else its rows holding ``values``, how many more hold one said; that none does, or
    that the room left was too small, said as well. And whether anything of it is shown."""
    name = safe_finding_value(entry_id)
    output = " ".join(str(getattr(entry, "output", "") or "").split())
    if output and len(output) <= min(ENTRY_WHOLE_CHARS, room):
        return f"{name}, whole: {quoted_value(safe_finding_value(output, whole=True))}", True
    said, more = rows_text(entry, values) if values else ("", 0)
    if not said:
        return f"{name}: no row of it writes a value named here", False
    said = f"{name}: {said}" + (f"; {more} more rows in {name}, not shown" if more else "")
    if len(said) > room:
        return f"{name}: its rows are not shown, for their length", False
    return said, True
