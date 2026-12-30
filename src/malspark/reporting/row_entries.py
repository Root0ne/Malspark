"""The ledger entries that hold a row of the IOC table whole, found while the report is built.

A published value names the entries of the run it rests on. A row a call
binding, an analyst's listing or a recovering tool brought carries its entries
already; every other row (a host the network block lists, a value the string
sweep read) is searched for in the run's answers here, once, while the builder
holds the ledger. The record is stored on the report
(``MalwareReport.row_entries``), because the table is rebuilt from the stored
report, which holds no tool output, and :func:`with_their_entries` ties it to
the rows every surface reads.

An entry counts where its answer holds the value whole. What a call was given
is the caller's text and no record of the value: an entry whose call's
arguments hold it, defanged or not, or whose answer holds it only where it
states a detonation's launch text, holds nothing here, and neither does a
failed call or a reference (a knowledge base's answer is not about this
sample).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass
from functools import cache, cached_property, partial
from typing import Any

from malspark.reporting.models import ConsolidatedIOC, RowEntries

# The kinds a later reading of the report can publish (a lookup's answer, the
# export's own decision): their rows are searched for whatever the build answered.
_NETWORK_KINDS = frozenset({"domain", "ip", "url", "email"})
# The rows whose value a record of the sandbox or of the file's structure
# states in parts (a key and a value name), so a text need not hold it whole.
_RECORDED_IN_PARTS = frozenset({"sandbox", "persistence", "static"})
# Why a row whose value the search found in no answer is not published.
HELD_IN_NO_ANSWER = (
    "held whole in no tool answer this run kept, answers to a call that was given it apart"
)
# How many names of one statement are searched for, and how many entries it is given.
_NAMES_SEARCHED = 20
_ENTRIES_NAMED = 3
# How far from its base a code location of an image is looked for.
_IMAGE = 1 << 28
# What goes on with a URL after its last character: a query, a fragment, a
# port, an escape. A path that goes on is asked of the separator.
_URL_GOES_ON = re.compile(r"/?[?#&=%@+~$]|:\d")
# What goes on with a request's path, and what may stand before one.
_PATH_GOES_ON = re.compile(r"[\w%&=+~$@#?/-]|\.\w")
_PATH_BEFORE = frozenset(" \t\r\n\"'`<>()[]{},;|=")
_BRACE = re.compile(r"[{}]")
_EMPTY_LINE = re.compile(r"\r?\n[ \t]*\r?\n")
# A request's first line, by the protocol it names.
_REQUEST_LINE = re.compile(r"\bhttp/\d", re.IGNORECASE)
# How much of the fields around an object of an answer is read with it.
_AROUND = 1024
# What ends a URL in a text, and how far back the start of one that holds
# another is looked for.
_URL_ENDS = re.compile(r"[\s\x00-\x1f\"'<>|`\\]")
_URL_BEFORE = 4096
# What stands between two URLs of a list, or before the second of ``[<URL>](<URL>)``.
_LISTS_THE_NEXT = frozenset(",;([{)]}")
# A program's name and an option of it, as a command line writes them.
_COMMAND = re.compile(
    r"(?<![\w/\\.:%-])[A-Za-z][\w.]{1,40} (?:/[A-Za-z]\w{1,40}|--?[A-Za-z][\w-]{1,40})(?![\w/\\.])"
)
# A word with capitals inside it, and the marks no plain word or file name holds.
_OWN_CAPITALS = re.compile(r"(?=\w*[a-z])\w*[A-Z]\w*[A-Z]\w*")
_MARKS = re.compile(r"[=&\[\]{}<>$|#@]")
_ONE_WORD = re.compile(r"\w+")
# What stands behind a field's name in an answer written as JSON.
_FIELD_NAME_ENDS = re.compile(r'\\?"\s{0,4}:')
# A URL's scheme and host, which are one in any case; its path is not.
_URL_HEAD = re.compile(r"[^:]*:(?:\\?/){2}[^/?#\\]*")


def row_entries(
    report: Any, rows: Iterable[ConsolidatedIOC], ledger: Iterable[Any], corpus: Any = None
) -> list[RowEntries]:
    """Each row's value that names no entry yet, with the entries whose answers hold it whole.

    Read of the published rows and of every network row. A published row nothing
    holds is recorded with no entry: the search ran and found none. The sample's
    own digests are held by the identity tools' answers as well, whose calls
    name the file by one of them (:func:`_identity_holders`); one no answer
    holds is the router's own and is not recorded.
    """
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import publishes

    asked: dict[tuple[str, str], tuple[str, bool]] = {}
    own: set[tuple[str, str]] = set()
    for row in rows:
        kind = str(row.kind or "")
        published = publishes(row.published)
        if row.evidence_ids:
            continue
        if row.source == "identity":
            own.add((kind, value_key(kind, row.value)))
        if published or kind in _NETWORK_KINDS:
            asked.setdefault((kind, value_key(kind, row.value)), (row.value, published))
    if not asked:
        return []
    searched = SearchedAnswers.of(ledger, corpus)
    answered = searched.answered
    out: list[RowEntries] = []
    listed = _cited_by_a_listing(report) if any(kind == "url" for kind, _key in asked) else {}
    for (kind, key), (value, published) in asked.items():
        held = searched.holding(kind, value)
        if kind == "url" and not held:
            held = searched.stating(value, listed.get(key, ()))
        if (kind, key) in own:
            found = {*held, *_identity_holders(answered, value)}
            held = [str(entry.id) for entry in answered if str(entry.id) in found]
        if held or (published and (kind, key) not in own):
            out.append(RowEntries(kind=kind, value=value, held_by=held))
    return out


def _cited_by_a_listing(report: Any) -> dict[str, list[str]]:
    """The entries the analysts' listings of a URL cite, by the URL's key."""
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.ledger_report import artifact_sections, listed_rows
    from malspark.schemas.evidence import ENTRY_ID_RE

    cited: dict[str, list[str]] = {}
    for _kind, section in artifact_sections(getattr(report, "sections", None)):
        for _analyst, ids, cells in listed_rows(section):
            found = [one.lower() for one in ENTRY_ID_RE.findall(ids)]
            for cell in cells if found else ():
                if "://" in cell:
                    cited.setdefault(value_key("url", cell.strip()), []).extend(found)
    return cited


def _answered(ledger: Iterable[Any]) -> list[Any]:
    """The entries whose answers are searched: no failed call, repeat or knowledge base's."""
    from malspark.analysis.evidence_roots import reading_branch

    return [
        _with_its_answer(entry)
        for entry in ledger or ()
        if getattr(entry, "ok", True) is not False
        and not getattr(entry, "repeated_of", None)
        and reading_branch(entry) != "reference"
    ]


def affirmed(text: str) -> str:
    """``text`` without what it denies or leaves open: the clauses that assert something
    (``coverage.asserted_clauses``, ``statement_nature.leaves_open``), each without its
    parts that deny (``absence_answers``)."""
    from malspark.analysis.coverage import asserted_clauses
    from malspark.reporting.absence_answers import negated_clauses
    from malspark.reporting.statement_nature import leaves_open

    kept: list[str] = []
    for clause in asserted_clauses(str(text or "")):
        if leaves_open(clause):
            continue
        at = 0
        for part in negated_clauses(clause):
            start = clause.find(part, at)
            kept.append(clause[at:start])
            at = start + len(part)
        kept.append(clause[at:] + "\n")
    return " ".join(kept)


@dataclass(frozen=True)
class StatedNames:
    """The names one statement writes outside what it denies, as an answer is searched for them.

    ``functions`` are names a program calls a function by (``import_names.is_export_name``),
    ``commands`` a program written with an option of it, which are two names in one,
    ``places`` the code locations by their value, ``others`` the rest: what it quotes, an
    indicator, a file, any other name in a function's shape.
    """

    functions: tuple[str, ...] = ()
    commands: tuple[str, ...] = ()
    places: tuple[tuple[int, str], ...] = ()
    others: tuple[str, ...] = ()

    @property
    def distinctive(self) -> list[str]:
        """Those of ``others`` that are no word, file or path: written with a program's own
        capitals, or with the marks of a field, a format or a pattern."""
        return [
            one
            for one in self.others
            if _OWN_CAPITALS.fullmatch(one) or (_MARKS.search(one) and "\\" not in one)
        ]

    def __bool__(self) -> bool:
        return bool(self.functions or self.commands or self.places or self.others)


def names_stated(text: str) -> StatedNames:
    """The names ``text`` affirms (:func:`affirmed`), once each, at most
    :data:`_NAMES_SEARCHED` of a kind. A number is none: many answers hold it by chance, and
    so is a round one written as an address, a size or a flag."""
    from malspark.agents.import_names import is_export_name
    from malspark.pipeline.validation import decidable, literal_values, quoted_values
    from malspark.reporting.claim_coverage import addresses_named, code_names

    said = affirmed(text)
    named = [word for (kind, _key), word in code_names(said).items() if kind == "name"]
    places = {at: word for at, word in addresses_named(said).items() if _is_a_place(at)}
    quoted = quoted_values(said)
    commands = dict.fromkeys(one for one in quoted if _COMMAND.search(one))
    commands.update(dict.fromkeys(found[0] for found in _COMMAND.finditer(said)))
    found = dict.fromkeys([*named, *quoted, *literal_values(said)])
    words = [one for one in found if decidable(one) and one not in places.values()]
    functions = [one for one in words if is_export_name(one)]
    others = [one for one in words if one not in functions and one not in commands]
    return StatedNames(
        tuple(functions[:_NAMES_SEARCHED]),
        tuple(list(commands)[:_NAMES_SEARCHED]),
        tuple(list(places.items())[:_NAMES_SEARCHED]),
        tuple(others[:_NAMES_SEARCHED]),
    )


def _is_a_place(value: int) -> bool:
    """Whether a number written as an address is one place: no single digit with zeros behind
    it (a size, a flag) and no mask."""
    digits = f"{value:x}"
    return value > 0xFFF and len(digits.rstrip("0")) > 1 and set(digits) != {"f"}


@dataclass(frozen=True)
class SearchedAnswers:
    """The run's answers as a value is searched for in them.

    ``entries`` is their text by entry id: one index, and a further one for each more
    answer an id was given, so none stands in the place of another.
    """

    answered: list[Any]
    entries: list[Any]

    @classmethod
    def of(cls, ledger: Iterable[Any], corpus: Any = None) -> SearchedAnswers:
        from malspark.pipeline.validation import EntryTexts

        answered = _answered(ledger)
        given: Counter[str] = Counter()
        of_an_id: list[list[Any]] = [[]]
        for entry in answered:
            at = given[str(entry.id)]
            given[str(entry.id)] += 1
            if at == len(of_an_id):
                of_an_id.append([])
            of_an_id[at].append(entry)
        return cls(
            answered,
            [EntryTexts.from_ledger(one, corpus).with_launch_echoes() for one in of_an_id],
        )

    def holding(self, kind: str, value: str) -> list[str]:
        """The entries whose answers hold ``value`` whole (:func:`_holding`), each once."""
        found = [one for entries in self.entries for one in _holding(entries, kind, value)]
        if len(self.entries) == 1:
            return found
        return [one for one in dict.fromkeys(str(e.id) for e in self.answered) if one in found]

    def stating(self, url: str, cited: Iterable[str]) -> list[str]:
        """The entries whose answers state ``url`` in parts: its host whole and its path, with
        the query, whole, in one record of the answer (:func:`_records`), as an HTTP tool
        lists a request. Those among ``cited`` are asked first, and the rest where none does.
        """
        parts = _UrlParts.of(url)
        if parts is None:
            return []
        found = [
            str(entry.id)
            for entries in self.entries
            for entry_id, entry in entries.entries.items()
            if entry_id not in entries.failed and parts.stated_in(entries, entry_id, entry)
        ]
        first = {one.lower() for one in cited}
        return list(dict.fromkeys([one for one in found if one.lower() in first] or found))

    def naming(
        self, statements: Iterable[StatedNames], cited: Iterable[str], absent: Collection[str]
    ) -> tuple[list[str], list[str]]:
        """The entries that show what a statement names, and the names they hold.

        An entry shows it where it holds a function's name or a command, or is the read of
        a code location the statement names (:meth:`_read_at`). Any other name, a library, a
        program, a file or a quoted word, shows it beside a second one of the same
        statement, neither a part of the other; the locations an answer only lists count as
        one such name together, since a list of functions holds them all. Of the entries
        that do, the ones that hold the most names, a location's own read before a mention
        of it and an entry among ``cited`` before the rest: at most :data:`_ENTRIES_NAMED`,
        in ledger order. An answer holds a name as it holds a row's value
        (:func:`_holding`). None of ``absent``.
        """
        held: dict[str, dict[str, None]] = {}
        read: dict[str, set[int]] = {}
        listed: dict[str, dict[str, None]] = {}
        shows: set[str] = set()
        holders = cache(lambda kind, name: tuple(self.holding(kind, name)))
        for names in statements:
            of_this: dict[str, dict[str, None]] = {}
            for name in (*names.functions, *names.commands):
                for one in holders("name", name):
                    of_this.setdefault(one, {})[name] = None
                    shows.add(one)
            for name in names.others:
                for one in holders("word", name):
                    of_this.setdefault(one, {})[name] = None
            located: set[str] = set()
            for at, name in names.places:
                at = self._place(at)
                for one in self._places.get(at, ()):
                    listed.setdefault(one, {})[name] = None
                    located.add(one)
                for one in self._read_at.get(at, ()):
                    read.setdefault(one, set()).add(at)
                    shows.add(one)
            for one, found in of_this.items():
                held.setdefault(one, {}).update(found)
                if one not in shows and (one in located or _two_apart(found)):
                    shows.add(one)
        rested_on = {str(one).strip().lower() for one in cited}
        out = {str(one).strip().lower() for one in absent}
        rank = {
            one: (
                len(held.get(one, ())) + 3 * len(read.get(one, ())) + (one in listed),
                one.lower() in rested_on,
            )
            for one in shows
            if one.lower() not in out
        }
        issued = dict.fromkeys(str(entry.id) for entry in self.answered)
        most = max(rank.values(), default=None)
        ids = [one for one in issued if most is not None and rank.get(one) == most]
        ids = ids[:_ENTRIES_NAMED]
        said = [*(held.get(one, {}) for one in ids), *(listed.get(one, {}) for one in ids)]
        return ids, list(dict.fromkeys(name for names_of in said for name in names_of))

    @cached_property
    def _bases(self) -> tuple[int, ...]:
        from malspark.pipeline.validation import image_bases_in

        return tuple(sorted((one for one in image_bases_in(self.answered) if one), reverse=True))

    def _place(self, value: int) -> int:
        """A code location as an offset from the image base an answer of the run states: a
        tool writes one from the base, another from the start of the image."""
        return next((value - one for one in self._bases if one <= value < one + _IMAGE), value)

    @cached_property
    def _places(self) -> dict[int, list[str]]:
        """Each code location an answer names (:meth:`_place`), with the entries that name it."""
        from malspark.reporting.claim_coverage import addresses_in

        found: dict[int, list[str]] = {}
        for entries in self.entries:
            for entry_id, entry in entries.entries.items():
                if entry_id not in entries.failed:
                    for at in {*map(self._place, addresses_in(entries.answer_of(entry_id)))}:
                        found.setdefault(at, []).append(str(entry.id))
        return found

    @cached_property
    def _read_at(self) -> dict[int, list[str]]:
        """Each code location a call asked for, with the entries whose answer is its read.

        An answer that names no more than the location it was asked for may say that
        nothing is there.
        """
        from malspark.pipeline.validation import _string_leaves
        from malspark.reporting.claim_coverage import addresses_in

        named = Counter(one for ids in self._places.values() for one in ids)
        found: dict[int, list[str]] = {}
        for entry in self.answered:
            for at in {*map(self._place, addresses_in("\n".join(_string_leaves(entry.args))))}:
                if named[str(entry.id)] > 1 and str(entry.id) in self._places.get(at, ()):
                    found.setdefault(at, []).append(str(entry.id))
        return found


def _two_apart(names: Iterable[str]) -> bool:
    """Whether two of ``names`` say two things: neither is written inside the other."""
    lowered = sorted({name.lower() for name in names}, key=len)
    return any(one not in other for at, one in enumerate(lowered) for other in lowered[at + 1 :])


def _identity_holders(entries: Iterable[Any], digest: str) -> set[str]:
    """The entries of the identity tools whose answer gives ``digest`` as a field of its own.

    Such a tool computes the digest from the file, so its answer is a record of
    it also where the call's path names the file by it; a call given the digest
    alone as an argument may only repeat it.
    """
    from malspark.pipeline.validation import _string_leaves
    from malspark.reporting.ledger_projection import identity_digests

    asked = digest.strip().lower()
    computed = [
        entry
        for entry in entries
        if asked not in {leaf.strip().lower() for leaf in _string_leaves(entry.args)}
    ]
    return {entry_id for entry_id, held in identity_digests(computed) if asked in held}


def _with_its_answer(entry: Any) -> Any:
    """``entry``, its structured answer as its text where the byte budget left it no text."""
    if getattr(entry, "output", "") or not getattr(entry, "structured", None):
        return entry
    return entry.model_copy(
        update={"output": json.dumps(entry.structured, default=str, ensure_ascii=False)}
    )


def _holding(entries: Any, kind: str, value: str) -> list[str]:
    """The entries whose answer holds ``value`` whole, in ledger order."""
    from malspark.pipeline.validation import ECHO_FREE_HOLDS_IT, held_only_in_its_echo

    spellings = _spellings(kind, value)
    candidates: set[str] = set()
    for spelled in spellings:
        candidates |= set(entries.may_hold(spelled))
    forms = _forms(spellings)
    held = partial(_held_whole, kind, forms)
    out: list[str] = []
    for entry_id, entry in entries.entries.items():
        if entry_id not in candidates or entry_id in entries.failed:
            continue
        # What the platform wrote beside an answer names what the answer does not hold too.
        of_a_name = kind in ("name", "word")
        text = entries.answer_of(entry_id) if of_a_name else entries.text_of(entry_id)
        if not held(text) or _given(entry, held):
            continue
        if kind == "url" and _in_another_case_only(entry, spellings):
            continue
        echo = held_only_in_its_echo(entries, entry_id, held, forms)
        if not echo or echo == ECHO_FREE_HOLDS_IT:
            out.append(str(entry.id))
    return out


@dataclass(frozen=True)
class _UrlParts:
    """A URL as a record of a request states it: its host, with a port it names, and its path
    with the query, in the case it is written in."""

    host: str
    port: str
    path: str

    @classmethod
    def of(cls, url: str) -> _UrlParts | None:
        from urllib.parse import urlsplit

        try:
            read = urlsplit(url.strip())
            host, port = (read.hostname or "").rstrip("."), read.port
        except ValueError:
            return None
        if not host:
            return None
        path = (read.path or "/") + (f"?{read.query}" if read.query else "")
        return cls(host, str(port or ""), path)

    def stated_in(self, entries: Any, entry_id: str, entry: Any) -> bool:
        from malspark.pipeline.validation import _refanged, _string_leaves

        # The lower-cased texts first: they are the run's own copy of the whole answer.
        if not any(
            self._in(record, fold=True)
            for text in entries.answers.get(entry_id) or entries.parts.get(entry_id) or ()
            if self.host in text
            for record in _records(text)
        ):
            return False
        given = "\n".join(_string_leaves(getattr(entry, "args", None)))
        if self._in(given, fold=True) or self._in(_refanged(given), fold=True):
            return False
        kept = str(getattr(entry, "output", "") or "")
        if not kept or getattr(entry, "truncated", False):
            return True
        return any(self._in(record, fold=False) for record in _records(kept))

    def _in(self, record: str, *, fold: bool) -> bool:
        path = self.path.lower() if fold else self.path
        text = record.lower()
        return (
            any(True for _at in _starts("domain", self.host, text))
            and (not self.port or any(True for _at in _starts("port", self.port, text)))
            and _path_stands(path, text if fold else record)
        )


def _path_stands(path: str, text: str) -> bool:
    """Whether ``text`` holds a request's path whole: nothing goes on before or after it, and
    it is no part of a URL, which names a host of its own."""
    at = text.find(path)
    while at != -1:
        end = at + len(path)
        if not _PATH_GOES_ON.match(text, end) and (at == 0 or text[at - 1] in _PATH_BEFORE):
            return True
        at = text.find(path, at + 1)
    return False


def _records(text: str) -> Iterator[str]:
    """What an answer says of one thing at a time, so that the host of one request is not read
    with the path of another: each object of a JSON answer with the plain fields around it;
    each piece between braces of one that was cut; of any other text each line and each
    block between empty lines, where it writes no second request."""
    stripped = text.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            read = json.loads(stripped)
        except (ValueError, RecursionError):
            yield from _BRACE.split(stripped)
        else:
            yield from _objects(read)
        return
    for block in _EMPTY_LINE.split(text):
        lines = block.splitlines()
        yield from (line for line in lines if len(_REQUEST_LINE.findall(line)) < 2)
        if len(lines) > 1 and len(_REQUEST_LINE.findall(block)) == 1:
            yield block


def _objects(read: Any) -> Iterator[str]:
    pending: list[tuple[Any, str]] = [(read, "")]
    while pending:
        node, around = pending.pop()
        if isinstance(node, dict):
            plain = [str(one) for one in node.values() if isinstance(one, str | int | float)]
            texts = [one for one in plain if "\n" in one]
            own = "\n".join(one for one in plain if "\n" not in one)
            # What stands around an object is kept short: a deep answer costs its length.
            around = f"{around[-_AROUND:]}\n{own}" if around else own
            yield around
            pending.extend((one, around) for one in node.values() if isinstance(one, dict | list))
            pending.extend((one, "") for one in texts)
        elif isinstance(node, list):
            pending.extend((one, around) for one in node)
        elif isinstance(node, str):
            yield from _records(node) if "\n" in node else (f"{around[-_AROUND:]}\n{node}",)


def _spellings(kind: str, value: str) -> list[str]:
    """The spellings a value is searched in: a registry path under each name of its hive, a
    URL with and without a closing separator."""
    from malspark.reporting.dedupe import REGISTRY_KINDS, hive_spellings

    text = str(value or "").strip()
    if kind in REGISTRY_KINDS:
        return hive_spellings(text)
    if kind == "url":
        return list(dict.fromkeys([text, text.rstrip("/")]))
    return [text]


def _forms(spellings: Iterable[str]) -> list[str]:
    from malspark.pipeline.validation import library_spellings
    from malspark.utils.written_forms import written_forms

    return list(
        dict.fromkeys(
            form.lower()
            for spelled in spellings
            for spelling in library_spellings(spelled)
            for form in written_forms(spelling)
        )
    )


def _held_whole(kind: str, forms: Iterable[str], text: str) -> bool:
    """Whether ``text`` (lower case) holds one of ``forms`` as a value of its own.

    A path is no holder of its leading directory, nor a URL of a shorter one or
    of one it names.
    """
    return any(True for form in forms for _start in _starts(kind, form, text))


def _starts(kind: str, form: str, text: str) -> Iterator[int]:
    from malspark.agents._indicator_denylists import whole_path_starts, whole_value_starts

    if kind not in ("path", "url"):
        # One word of a program's text is held inside a path or a qualified name too.
        single = kind in ("name", "word") and _ONE_WORD.fullmatch(form)
        for start in _word_starts(form, text) if single else whole_value_starts(form, text):
            # A word in the place of a field's name is the answer's form, not what it says.
            if kind != "word" or not _FIELD_NAME_ENDS.match(text, start + len(form)):
                yield start
        return
    for start in whole_path_starts(form, text):
        if kind == "path" or not (
            _URL_GOES_ON.match(text, start + len(form)) or _inside_a_url(text, start)
        ):
            yield start


def _word_starts(word: str, text: str) -> Iterator[int]:
    """Where ``word`` stands in ``text`` with no letter, digit or underscore beside it."""
    return (found.start() for found in re.finditer(rf"(?<!\w){re.escape(word)}(?!\w)", text))


def _inside_a_url(text: str, start: int) -> bool:
    """Whether the URL at ``start`` is a part of one that began before it (``…/?u=<URL>``)."""
    if text[start - 1 : start] in _LISTS_THE_NEXT:
        return False
    opened = text.rfind("://", max(0, start - _URL_BEFORE), start)
    return opened != -1 and not _URL_ENDS.search(text, opened, start)


def _in_another_case_only(entry: Any, spellings: Iterable[str]) -> bool:
    """Whether the entry's stored answer holds the URL only with its path in another case.

    The run's own copy of an answer is kept in lower case, so the stored one is
    read; one that was shortened, or does not hold the URL, cannot say.
    """
    from malspark.utils.written_forms import written_forms

    text = str(getattr(entry, "output", "") or "")
    lowered = text.lower()
    if getattr(entry, "truncated", False) or len(lowered) != len(text):
        return False
    found = False
    for form in dict.fromkeys(form for one in spellings for form in written_forms(one)):
        head = _URL_HEAD.match(form)
        if head is None:
            continue
        for start in _starts("url", form.lower(), lowered):
            if text[start + head.end() : start + len(form)] == form[head.end() :]:
                return False
            found = True
    return found


def _given(entry: Any, held: Any) -> bool:
    """Whether the call's own arguments give the value, as written or defanged."""
    from malspark.pipeline.validation import _refanged, _string_leaves

    given = "\n".join(_string_leaves(getattr(entry, "args", None))).lower()
    return bool(given) and (held(given) or held(_refanged(given)))


def _asked_in(kind: str, value: str, report: Any) -> list[str]:
    """The captures that hold a value only as what a conversation asked its peer for."""
    from malspark.reporting.ledger_projection import sighting_keys

    keys = sighting_keys(kind, value)
    return [entry for key in keys for entry, _tool in report.peers_asked.get(key) or ()]


def held_in_no_answer(report: Any, kind: str, value: str, source: Any) -> bool:
    """Whether the search read the run's answers and found the value in none of them.

    Never said of the sample's own digests, of a row the sandbox, a persistence record or
    the file's structure states in parts, of a value the sandbox extracted or one a
    capture's conversation asked its peer for, nor on a report without an evidence index or
    stored without the record.
    """
    from malspark.reporting.export_gate import names_nothing
    from malspark.reporting.extracted_record import extracted_addresses
    from malspark.reporting.ledger_projection import value_key

    if source in _RECORDED_IN_PARTS | {"identity"} or not report.evidence_index:
        return False
    key = value_key(kind, value)
    held = next(
        (
            one.held_by
            for one in report.row_entries or ()
            if one.kind == kind and value_key(one.kind, one.value) == key
        ),
        None,
    )
    return (
        names_nothing(held)
        and not _asked_in(kind, value, report)
        and not any(
            one.kind == kind and value_key(one.kind, one.value) == key
            for one in extracted_addresses(report)
        )
    )


def _gated(row: ConsolidatedIOC, report: Any) -> ConsolidatedIOC:
    """``row`` as the gate leaves it (``export_gate``): one held in no answer is not published.

    Where the run kept no text of some answer, that one may hold it: said, and not refused.
    """
    from malspark.reporting.publish_parts import refused
    from malspark.reporting.renderers.stix_renderer import publishes

    kind = str(row.kind or "")
    if row.evidence_ids or not publishes(row.published):
        return row
    if not held_in_no_answer(report, kind, row.value, row.source):
        return row
    if report.answers_not_searched:
        if HELD_IN_NO_ANSWER in row.context:
            return row
        said = "; ".join(part for part in (row.context, HELD_IN_NO_ANSWER) if part)
        return row.model_copy(update={"context": said, "description": said})
    answer = refused(HELD_IN_NO_ANSWER)
    return row.model_copy(update={"published": answer})


def with_their_entries(rows: Iterable[ConsolidatedIOC], report: Any) -> list[ConsolidatedIOC]:
    """``rows`` with each published one that names no entry given those the record holds for it.

    The host of a published URL takes the URL's entries as well: it is
    published on them. A row whose value the search found in no answer is not
    published, and its answer says so (``export_gate``); where the run kept no
    text of some answer, it is published and its context says so. The sample's own
    digests are not asked, nor a row the sandbox, a persistence record or the
    file's structure states in parts. Rows are as they were on a report stored
    without the record.
    """
    from malspark.extractors.network_extractor import url_host
    from malspark.reporting.extracted_record import extracted_addresses
    from malspark.reporting.ledger_projection import value_key
    from malspark.reporting.renderers.stix_renderer import publishes

    rows = list(rows)
    recorded = getattr(report, "row_entries", None)
    if recorded is None:
        return rows
    order = {row.id: at for at, row in enumerate(report.evidence_index)}
    rows = [_gated(row, report) if row.kind == "url" else row for row in rows]
    # The entries of the sandbox's own extraction stand beside those that hold a value too.
    extracted = {
        (one.kind, value_key(one.kind, one.value)): one.entries
        for one in extracted_addresses(report)
    }
    known = {(one.kind, value_key(one.kind, one.value)): one.held_by for one in recorded}

    def _held(row: ConsolidatedIOC) -> list[str] | None:
        return known.get((str(row.kind or ""), value_key(str(row.kind or ""), row.value)))

    of_a_url: dict[str, list[str]] = {}
    for row in rows:
        if row.kind == "url" and publishes(row.published):
            host = url_host(row.value).lower().rstrip(".")
            of_a_url.setdefault(host, []).extend(row.evidence_ids or _held(row) or [])
    out: list[ConsolidatedIOC] = []
    for row in rows:
        read = extracted.get((str(row.kind or ""), value_key(str(row.kind or ""), row.value)), [])
        if read:
            held_by = {*(row.evidence_ids or _held(row) or ()), *read}
            ids = sorted(held_by, key=lambda one: order.get(one, len(order)))
            out.append(row.model_copy(update={"evidence_ids": ids}))
            continue
        if row.evidence_ids or not publishes(row.published):
            out.append(row)
            continue
        held = _held(row)
        found = {*(held or ())}
        if held is not None and not held:
            # Only a conversation's own request holds it: the capture is its entry.
            found.update(_asked_in(str(row.kind or ""), row.value, report))
        if row.kind == "domain":
            found.update(of_a_url.get(row.value.strip().lower().rstrip("."), ()))
        ids = sorted(found & order.keys(), key=lambda one: order[one])
        if ids:
            row = row.model_copy(update={"evidence_ids": ids})
        else:
            row = _gated(row, report)
        out.append(row)
    return out
