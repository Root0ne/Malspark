"""Where each matched rule stands in the run: where it matched, who looked, what they wrote.

A rule's match is a lead. What the run did with it is read here once, for every
reader that prints or hands on a matched rule: the bundle's rule and technique
rows, the detection section, the pack's lines and the writers' facts. The rules
are the rows of every rule kind (``ledger_report.RULE_TABLES``), whichever tool
gave them, and the rules an undeclared tool's answer names by its shape alone.

* **Where**: the function each place lies in, with the name and the owner the
  run's function index states (``analysis.program_map``). A place is an offset
  or an address in the code: a declared place of the rule's row, or the routine
  a byte match's answer names beside it. A match in data has none. What the
  index does not state is not said.
* **Who looked**: the agents whose code listings hold something of that
  function (``agents.own_code.functions_listed``). Where the file's functions
  are not known, or a listing cannot be placed, a place nothing shows as opened
  is counted as not known, never as unopened.
* **What was written**, by the claims in force: that the match is wrong; that
  the technique does not follow from it, the match left as it is
  (``rule_match_statements``); that the match is right, by a claim that also
  cites an entry holding the code of a place it speaks of; or only the rule's
  name, or a place of it beside a word of that name, which is read as no word for
  or against it.

The words name places and acts. They judge nothing: a match in library code may
be a true one, and a denial is the claim's.
"""

from __future__ import annotations

import logging
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from malspark.reporting.models import RuleStanding

if TYPE_CHECKING:
    from malspark.agents.own_code import OwnCode
    from malspark.analysis.program_map import ProgramMap
    from malspark.pipeline.rule_match_statements import Statement
    from malspark.reporting.models import MalwareReport
    from malspark.schemas.evidence import LedgerEntry

logger = logging.getLogger(__name__)

# The column of a rule table that says where each rule stands.
STATUS_COLUMN = "Status in this run"

# How many functions one row names of each owner, and how many claims it names; the rest
# is counted.
FUNCTIONS_NAMED = 3
CLAIMS_NAMED = 4
# How many rules a section's facts name of one technique.
RULES_NAMED = 3
# The most characters of a function's name that are shown.
NAME_CHARS = 60

# The declared places that are places in the code. A byte rule's ``offset`` is one in the
# file, which no function starts at; of a code rule it is one from the image base.
_CODE_PLACES = ("addresses", "address", "rva")
_CODE_RULE_PLACES = (*_CODE_PLACES, "offset")
_CODE_RULES = "capability_rules"
# Where the answer of a byte rule names the routine a match lies in, or that it lies in none.
_ROUTINES = "/strings/*/routine"
_NO_ROUTINE = "none: "


@dataclass(frozen=True)
class RuleRow:
    """One row of one rule answer: the rule, its technique ids and its places in the code."""

    table: str
    tool: str
    entry: str
    rule: str
    techniques: tuple[str, ...] = ()
    # The places as the row writes them.
    places: tuple[str, ...] = ()
    # Whether its answer says that every match of it lies in a section without code.
    in_data: bool = False
    # Whether the answer is about another file than the sample.
    elsewhere: bool = False


@dataclass(frozen=True)
class RuleAnswers:
    """Every rule row of a run's ledger, with what reads a claim beside it."""

    entries: tuple[LedgerEntry, ...] = ()
    held: tuple[RuleRow, ...] = ()

    @property
    def rows(self) -> list[dict[str, Any]]:
        """The rows as ``rule_match_statements`` reads them."""
        return [
            {"rule": row.rule, "addresses": list(row.places), "techniques": list(row.techniques)}
            for row in self.held
        ]

    @property
    def engines(self) -> set[str]:
        return {row.tool for row in self.held}

    @property
    def bases(self) -> tuple[int, ...]:
        from malspark.pipeline.validation import image_bases_in

        return image_bases_in(self.entries)

    def statements(self, isr_reports: Mapping[str, Any] | None) -> list[Statement]:
        """The sentences of the claims in force that deny a match of one of the rows."""
        from malspark.pipeline.rule_match_statements import statements_on

        return statements_on(self.rows, isr_reports, bases=self.bases, engines=self.engines)


def rule_answers(ledger: Iterable[Any] | None) -> RuleAnswers:
    """The rule rows of every rule answer in ``ledger``, whichever agent asked for it."""
    from malspark.pipeline.triage_pack import PIPELINE
    from malspark.reporting.ledger_entities import about_the_sample
    from malspark.schemas.evidence import LedgerEntry

    entries: list[LedgerEntry] = []
    for row in ledger or ():
        try:
            entries.append(row if isinstance(row, LedgerEntry) else LedgerEntry.model_validate(row))
        except ValueError:
            logger.debug("A ledger row that is no entry holds no rule match.")
    of_the_sample = about_the_sample(lambda: [e for e in entries if e.agent == PIPELINE])
    held = [row for entry in entries for row in _rows_of(entry, of_the_sample)]
    return RuleAnswers(tuple(entries), tuple(held))


def _rows_of(entry: LedgerEntry, of_the_sample: Any) -> Iterator[RuleRow]:
    from malspark.core.rule_matches import rule_matches_of
    from malspark.reporting import tool_kinds
    from malspark.reporting.ledger_report import (
        RULE_TABLES,
        SHAPE_RULE_SECTION,
        _rule_cell,
        _rule_rows,
        _text,
        section_key_of_kind,
    )

    if not entry.ok:
        return
    kind = tool_kinds.kind_of(entry)
    table = RULE_TABLES.get(kind)
    if table is None:
        named = rule_matches_of(entry)
        if named is not None and not named.declared:
            tool = f"{named.tool} ({named.server})" if named.server else named.tool or "?"
            for rule in named.rules:
                yield RuleRow(SHAPE_RULE_SECTION, tool, entry.id, str(rule))
        return
    if not isinstance(entry.structured, dict):
        return
    rows = _rule_rows(entry, entry.structured, table.rows)
    column = next(column for column in table.columns if column.heading == "Rule")
    elsewhere = not of_the_sample(entry)
    facts = tool_kinds.declared_facts(entry)
    for row in rows if isinstance(rows, list) else ():
        rule = _text(_rule_cell(entry, row, column)) if isinstance(row, dict) else ""
        if not rule.strip():
            continue
        tagged = tool_kinds.row_technique_ids(row, facts) if facts is not None else []
        yield RuleRow(
            section_key_of_kind(kind),
            tool_kinds.display_name(entry),
            entry.id,
            rule,
            tuple(dict.fromkeys(tagged)),
            tuple(_code_places(kind, facts, row)),
            _in_data(row),
            elsewhere,
        )


def _code_places(kind: str, facts: Any, row: Mapping[str, Any]) -> list[str]:
    """The places of a row that lie in code, each once, as the row writes them."""
    from malspark.core.tool_declarations import select

    declared = facts.places if facts is not None else {}
    allowed = _CODE_RULE_PLACES if kind == _CODE_RULES else _CODE_PLACES
    name = next((name for name in allowed if name in declared), "")
    found = select(row, declared[name]) if name else []
    if kind != _CODE_RULES and not found:
        found = select(row, _ROUTINES)
    flat = [
        item for value in found for item in (value if isinstance(value, list | tuple) else [value])
    ]
    written = [
        hex(item) if isinstance(item, int) and not isinstance(item, bool) else str(item).strip()
        for item in flat
    ]
    return [at for at in dict.fromkeys(written) if _address(at) is not None]


def _in_data(row: Mapping[str, Any]) -> bool:
    """Whether a row's answer says of every match of it that it lies in no routine."""
    from malspark.core.tool_declarations import select

    matches = select(row, "/strings/*")
    said = [str(match.get("routine") or "") for match in matches if isinstance(match, dict)]
    return bool(said) and all(text.startswith(_NO_ROUTINE) for text in said)


def _address(written: str) -> int | None:
    try:
        value = int(written, 16) if written[:2].lower() == "0x" else None
    except ValueError:
        return None
    return value if value is not None and 0 <= value < 1 << 64 else None


@dataclass
class FunctionsRead:
    """The file's functions, what is stated of them, and what the agents' listings hold."""

    code: OwnCode
    own: frozenset[int] = frozenset()
    library: frozenset[int] = frozenset()
    # The agents' entries that hold something of each function, by its start.
    opened: Mapping[int, tuple[str, ...]] = field(default_factory=dict)
    agents: Mapping[str, str] = field(default_factory=dict)
    # Whether some listing of the agents is of a function nobody can place.
    unplaced: bool = False

    @classmethod
    def of(cls, entries: Sequence[LedgerEntry]) -> FunctionsRead:
        from malspark.agents.own_code import (
            OwnCode,
            _asked_for,
            _listing,
            _read_text,
            functions_listed,
            library_functions,
            of_the_sample,
        )
        from malspark.analysis.program_map import program_map
        from malspark.core.undeclared_tools import entry_code_kind
        from malspark.pipeline.triage_pack import PIPELINE

        pack = [entry for entry in entries if entry.agent == PIPELINE]
        stated = program_map(pack)
        index = _with_stated_starts(stated, pack, entries)
        listings = of_the_sample(
            [entry for entry in entries if entry.agent != PIPELINE and entry_code_kind(entry)],
            pack,
        )
        listed = functions_listed(index, listings)
        opened = {**listed.whole, **listed.in_part}
        placed = {
            entry
            for start, ids in opened.items()
            if start in index.functions or start in index.names
            for entry in ids
        }
        unplaced = any(
            entry.id not in placed
            and _asked_for(entry)
            and not _read_text(_listing(str(entry.output or ""))[0]).nothing
            for entry in listings
        )
        return cls(
            OwnCode(index),
            frozenset(stated.own()),
            library_functions(stated),
            opened,
            {entry.id: entry.agent for entry in listings},
            unplaced,
        )

    def start_of(self, place: int) -> int | None:
        """The function a place lies in, ``None`` where no function is known to hold it."""
        start = self.code.start_of(place)
        index = self.code.index
        return start if start in index.functions or start in index.names else None

    def virtual(self, place: int) -> int:
        base = self.code.index.image_base
        return place + base if place < base else place


def _with_stated_starts(
    index: ProgramMap, pack: Sequence[LedgerEntry], entries: Sequence[LedgerEntry]
) -> ProgramMap:
    """``index`` with the functions other answers of the pack state and it does not hold.

    Each reaches to the next start stated: the file's own ranges kept beside the index
    where there are any, else the starts a rule matcher or a function list gives.
    """
    from malspark.analysis.program_map import ProgramFunction
    from malspark.pipeline.triage_pack import FUNCTION_START_KINDS, _starts_of, facts_of, kind_of
    from malspark.pipeline.validation import image_bases_in

    base = index.image_base or next(iter(image_bases_in(entries)), 0)

    def _virtual(value: Any) -> int | None:
        written = hex(value) if isinstance(value, int) and not isinstance(value, bool) else value
        at = _address(str(written).strip())
        return None if at is None else at + base if at < base else at

    starts: set[int] = set()
    for entry in pack:
        found: list[Any] = list(entry.function_ranges or ())
        facts = facts_of(entry) if entry.ok and kind_of(entry) in FUNCTION_START_KINDS else None
        if facts is not None:
            found += _starts_of(facts, entry.structured)
        starts.update(at for value in found if (at := _virtual(value)) is not None)
    known = sorted(starts | set(index.functions) | set(index.names))
    more = {
        start: ProgramFunction(start, index.names.get(start, ""), size=after - start)
        for start, after in zip(known, [*known[1:], known[-1] + 1] if known else [], strict=True)
        if start in starts and start not in index.functions
    }
    return replace(index, image_base=base, functions={**more, **index.functions}, absent="")


def rule_standings(
    ledger: Iterable[Any] | None, isr_reports: Mapping[str, Any] | None
) -> list[RuleStanding]:
    """Where every matched rule stands, one row a tool and rule, in the order first recorded."""
    from malspark.pipeline.rule_match_statements import _Matches, denial_labels

    answers = rule_answers(ledger)
    if not answers.held:
        return []
    code = FunctionsRead.of(answers.entries)
    matches = _Matches.of(answers.rows, answers.bases, answers.engines)
    statements = answers.statements(isr_reports)
    rows = answers.rows
    denied = denial_labels(rows, (s for s in statements if not s.technique_only))
    technique = denial_labels(rows, (s for s in statements if s.technique_only))
    spoken = _Spoken.of(isr_reports, matches)
    against: dict[str, set[str]] = {}
    for statement in statements:
        for name in statement.rules:
            against.setdefault(name, set()).add(statement.label)
    grouped: dict[tuple[str, str, str], list[RuleRow]] = {}
    for row in answers.held:
        grouped.setdefault((row.table, row.tool, " ".join(row.rule.split())), []).append(row)
    out: list[RuleStanding] = []
    for (table, tool, rule), group in grouped.items():
        name = group[0].rule
        places = list(dict.fromkeys(p for row in group if not row.elsewhere for p in row.places))
        read = _placed(places, code)
        supported = spoken.supporting(name, read.entries_at)
        out.append(
            RuleStanding(
                table=table,
                tool=tool,
                rule=rule,
                entries=list(dict.fromkeys(row.entry for row in group)),
                techniques=list(dict.fromkeys(t for row in group for t in row.techniques)),
                places=len(places),
                opened=read.opened,
                not_known=read.not_known,
                opened_by=sorted({code.agents[i] for i in read.entries if i in code.agents}),
                opened_in=list(read.entries),
                own=read.own,
                outside=read.outside,
                where=read.where,
                in_data=all(row.in_data for row in group),
                elsewhere=list(dict.fromkeys(row.entry for row in group if row.elsewhere)),
                denied_by=denied.get(name, ""),
                technique_denied_by=technique.get(name, ""),
                supported_by=supported,
                named_by=[
                    label
                    for label in spoken.naming.get(name, ())
                    if label not in against.get(name, ()) and label not in supported
                ],
            )
        )
    return out


def record_standings(
    report: MalwareReport, ledger: Iterable[Any] | None, isr_reports: Mapping[str, Any] | None
) -> None:
    """Put the run's rule standings on ``report``, and the claims against a match by rule."""
    from malspark.pipeline.rule_match_statements import denials_by_rule

    ledger = list(ledger or ())
    report.rule_standings = rule_standings(ledger, isr_reports)
    report.denied_rule_matches = denials_by_rule(ledger, isr_reports)


@dataclass(frozen=True)
class _Placed:
    """What is known of a rule's places."""

    opened: int = 0
    not_known: int = 0
    own: int = 0
    outside: int = 0
    where: str = ""
    entries: tuple[str, ...] = ()
    # The listings of the function at each place, by the place as the row writes it.
    entries_at: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


def _placed(places: Sequence[str], code: FunctionsRead) -> _Placed:
    at: dict[str, tuple[str, ...]] = {}
    starts: dict[str, int | None] = {}
    not_known = 0
    for written in places:
        value = _address(written)
        if value is None:
            continue
        start = starts[written] = code.start_of(value)
        held = code.opened.get(code.virtual(value) if start is None else start, ())
        if held:
            at[written] = held
        elif code.agents and (start is None or code.unplaced):
            not_known += 1
    entries = tuple(dict.fromkeys(entry for ids in at.values() for entry in ids))
    held_by = [start for start in starts.values() if start is not None]
    return _Placed(
        len(at),
        not_known,
        sum(1 for start in held_by if start in code.own),
        sum(1 for start in held_by if start in code.library),
        _where(places, starts, code),
        entries,
        at,
    )


def _where(places: Sequence[str], starts: Mapping[str, int | None], code: FunctionsRead) -> str:
    """The functions a rule's places lie in, by whose code they are."""
    names = code.code.index.names
    if not places:
        return ""
    if not names:
        head = ", ".join(places[:FUNCTIONS_NAMED])
        more = len(places) - FUNCTIONS_NAMED
        return f"at {head}" + (f" and {more} more" if more > 0 else "")
    held: dict[str, dict[int, None]] = {"own": {}, "library": {}, "named": {}}
    counts = {"own": 0, "library": 0, "named": 0, "": 0}
    for start in starts.values():
        whose = ""
        if start is not None:
            if start in code.own:
                whose = "own"
            elif start in code.library:
                whose = "library"
            elif start in names:
                whose = "named"
        counts[whose] += 1
        if whose and start is not None:
            held[whose][start] = None
    parts = [
        f"{counts[whose]} in {words}{_functions(list(held[whose]), names)}"
        for whose, words in (
            ("own", "functions of the program's own code: "),
            ("library", "functions outside it by the file's function table: "),
            ("named", ""),
        )
        if counts[whose]
    ]
    if counts[""]:
        parts.append(f"{counts['']} in no function that table names")
    return ", ".join(parts)


def _functions(starts: Sequence[int], names: Mapping[int, str]) -> str:
    said = [shown_name(names[at]) if at in names else hex(at) for at in starts[:FUNCTIONS_NAMED]]
    more = len(starts) - len(said)
    left = [f"and {more} more function{'' if more == 1 else 's'}"] if more else []
    return " ".join([", ".join(said), *left])


# Said once on a pack line whose rules carry :func:`whose_functions`.
WHOSE_FUNCTIONS = (
    "in parentheses the functions a rule's places lie in, own: of the program's own code by "
    "the file's function table, not own: named there and outside it"
)


def whose_functions(places: Sequence[Any], code: FunctionsRead) -> str:
    """The functions all of a rule's places lie in, for the rule's item on the pack's line.

    ``own: "main.run" @ 0x1010; not own: "runtime.step", "runtime.lock2" and 3 more``: of
    each owner :data:`FUNCTIONS_NAMED` at most, the rest counted, an own one with a place of
    it. ``""`` where the index names no function a place lies in.
    """
    names = code.code.index.names
    held: dict[str, dict[int, str]] = {"own: ": {}, "not own: ": {}, "": {}}
    unnamed = 0
    for written in map(str, places):
        value = _address(written)
        start = code.start_of(value) if value is not None else None
        if start is None or start not in names:
            unnamed += 1
            continue
        whose = "own: " if start in code.own else "not own: " if start in code.library else ""
        held[whose].setdefault(start, written)
    parts = []
    for whose, found in held.items():
        said = [
            shown_name(names[start]) + (f" @ {at}" if whose == "own: " else "")
            for start, at in list(found.items())[:FUNCTIONS_NAMED]
        ]
        more = len(found) - len(said)
        if said:
            parts.append(
                f"{whose}{', '.join(said)}"
                + (f" and {more} more function{'' if more == 1 else 's'}" if more else "")
            )
    if parts and unnamed:
        parts.append(f"{unnamed} in none named there")
    return "; ".join(parts)


def shown_name(name: str) -> str:
    """A function's name, the file's own text, quoted with the pack's escaping and bounded."""
    from malspark.tools.artefact_index import sample_text

    if len(name) > NAME_CHARS:
        return f"{sample_text(name[:NAME_CHARS])} (cut)"
    return sample_text(name)


@dataclass(frozen=True)
class _Spoken:
    """What the claims in force say of the matched rules beyond a denial."""

    # Per rule, the claims that say its match is right: their label, the places they name
    # and the entries they cite.
    taken: Mapping[str, Sequence[tuple[str, Collection[str], Collection[str]]]]
    # Per rule, the claims that name it, or a place of it beside a word of its name.
    naming: Mapping[str, Sequence[str]]

    @classmethod
    def of(cls, isr_reports: Mapping[str, Any] | None, matches: Any) -> _Spoken:
        from malspark.pipeline.rule_match_statements import _shared, _words, supported_by
        from malspark.reporting.claim_coverage import claims_in_force
        from malspark.reporting.rule_matches_said import names_in, sentences_of
        from malspark.schemas.evidence import entry_ids_in

        taken: dict[str, list[tuple[str, Collection[str], Collection[str]]]] = {}
        naming: dict[str, dict[str, None]] = {}
        for claim in claims_in_force(isr_reports):
            cited = entry_ids_in(f"{claim.claim}\n{claim.evidence_ref}")
            for rule in names_in(claim.claim, matches.names):
                naming.setdefault(rule, {})[claim.label] = None
            for sentence in sentences_of(claim.claim):
                words = _words(sentence)
                for rule in {rule for rule, _ in matches.at(sentence)}:
                    if _shared(words, rule):
                        naming.setdefault(rule, {})[claim.label] = None
                for rule, places in supported_by(" ".join(sentence.split()), matches).items():
                    taken.setdefault(rule, []).append((claim.label, places, cited))
        return cls(taken, {rule: tuple(labels) for rule, labels in naming.items()})

    def supporting(self, rule: str, listed: Mapping[str, Collection[str]]) -> list[str]:
        """The claims that say ``rule``'s match is right and cite the code of a place of it.

        ``listed`` are the listings of the function at each place. Of a claim that
        names places the code is of one of those.
        """
        found: dict[str, None] = {}
        for label, places, cited in self.taken.get(rule, ()):
            of = places or listed
            if any(entry.lower() in cited for at in of for entry in listed.get(at, ())):
                found[label] = None
        return list(found)


# -- the words ---------------------------------------------------------------


def _claims(labels: Sequence[str]) -> str:
    more = len(labels) - CLAIMS_NAMED
    return ", ".join(labels[:CLAIMS_NAMED]) + (f" and {more} more" if more > 0 else "")


def said_of(row: RuleStanding, *, named: bool = True) -> str:
    """What the claims in force say of a match, ``""`` where none speaks of the rule.

    ``named``: whether the claims that name it and are read as no word for or against it count.
    """
    parts = []
    if row.denied_by:
        parts.append(f"doubted or denied by {row.denied_by}")
    if row.technique_denied_by:
        parts.append(f"its technique, not the match, denied by {row.technique_denied_by}")
    if row.supported_by:
        cite = "cites" if len(row.supported_by) == 1 else "cite"
        by = _claims(row.supported_by)
        parts.append(f"said to be right by {by}, which {cite} the code there")
    if named and row.named_by and not parts:
        parts.append(f"spoken of by {_claims(row.named_by)}")
    return "; ".join(parts)


def looked_at(row: RuleStanding) -> str:
    """Who opened the code at a rule's places, in words."""
    if row.elsewhere and not row.places:
        return "matched in another file than the sample"
    if not row.places:
        return (
            "it matched data, no code" if row.in_data else "its answer gives no place in the code"
        )
    if row.opened:
        whole = row.opened == row.places
        at = "there" if whole else f"at {row.opened} of its {row.places} places"
        silent = "" if said_of(row) else ", and no claim speaks of the rule"
        return f"code {at} opened by {', '.join(row.opened_by)}{silent}"
    if row.not_known:
        return "whether an agent opened the code there is not known"
    return "no agent opened the code there"


def standing_words(row: RuleStanding) -> str:
    """Where one matched rule stands, as its row in the bundle says it."""
    return "; ".join(part for part in (said_of(row), looked_at(row), row.where) if part)


def short_words(row: RuleStanding) -> str:
    """The same without the functions and the claims that only name the rule: for a row on a
    technique, and for a section's facts."""
    whose = ""
    if row.own and row.own == row.places:
        whose = "matched only in the program's own code"
    elif row.own:
        whose = f"{row.own} of its {row.places} places in the program's own code"
    elif row.outside and row.outside == row.places:
        whose = "matched only outside the program's own code"
    said = said_of(row, named=False)
    return "; ".join(part for part in (said, looked_at(row), whose) if part)


def standings_of(report: MalwareReport) -> dict[tuple[str, str], list[RuleStanding]]:
    """The report's standings by table and rule: one row a tool that matched it."""
    out: dict[tuple[str, str], list[RuleStanding]] = {}
    for row in report.rule_standings:
        out.setdefault((row.table, row.rule), []).append(row)
    return out


def standing_of(
    held: Mapping[tuple[str, str], Sequence[RuleStanding]], table: str, rule: Any, tool: str = ""
) -> RuleStanding | None:
    """The standing of ``rule`` in ``table``: of ``tool`` where the table names one, else the
    first."""
    rows = held.get((table, " ".join(str(rule or "").split())), ())
    return next((row for row in rows if row.tool == tool), rows[0] if rows else None)


# The key a rule hit's standing is put under (:func:`with_standing`).
STANDING = "standing"


def _table_of_hit(hit: Mapping[str, Any]) -> str:
    """The rule table whose kind recorded a technique hit, ``""`` for a hit of no rule tool."""
    from malspark.reporting import tool_kinds
    from malspark.reporting.ledger_report import RULE_TABLES, section_key_of_kind

    kind = next((kind for kind in RULE_TABLES if tool_kinds.hit_of_kind(hit, kind)), "")
    return section_key_of_kind(kind) if kind else ""


def with_standing(
    hit: dict[str, Any], held: Mapping[tuple[str, str], Sequence[RuleStanding]]
) -> dict[str, Any]:
    """A technique hit with where its rule stands (:func:`standings_of`), as its row says it."""
    row = (
        standing_of(held, _table_of_hit(hit), hit.get("rule") or hit.get("name")) if held else None
    )
    return hit if row is None else {**hit, STANDING: short_words(row)}


def status_by_rule(report: MalwareReport, table: str) -> dict[str, str]:
    """Per rule of one table, where it stands."""
    held = standings_of(report)
    return {rule: standing_words(rows[0]) for (key, rule), rows in held.items() if key == table}


def with_status(section: Any, report: MalwareReport) -> Any:
    """A rule table with a column that says where each row's rule stands, any other as it is."""
    from malspark.reporting.ledger_report import TOOL_COLUMN

    held = standings_of(report)
    if not any(table == section.key for table, _ in held):
        return section
    columns = list(section.columns or [])
    at = columns.index("Rule") if "Rule" in columns else 0
    tool_at = columns.index(TOOL_COLUMN) if TOOL_COLUMN in columns else None
    rows = []
    for row in section.rows:
        tool = str(row[tool_at]) if tool_at is not None and len(row) > tool_at else ""
        found = standing_of(held, section.key, row[at] if len(row) > at else "", tool)
        said = standing_words(found) if found is not None else "-"
        rows.append([*row, *[""] * (len(columns) - len(row)), said])
    return section.model_copy(update={"columns": [*columns, STATUS_COLUMN], "rows": rows})


def rules_tagged(report: MalwareReport, technique: str) -> str:
    """Where the matched rules tagged with a technique stand, behind what the run decided of
    it; ``""`` where no standing is held. :data:`RULES_NAMED` rules at most, the rest counted."""
    rows = [row for row in report.rule_standings if technique.upper() in row.techniques]
    said = [f'rule "{row.rule}": {short_words(row)}' for row in rows[:RULES_NAMED]]
    more = len(rows) - len(said)
    if more:
        said.append(f"{more} more rule{'' if more == 1 else 's'} tagged with it")
    return "".join(f" | {part}" for part in said)
