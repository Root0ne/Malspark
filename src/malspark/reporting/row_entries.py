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
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import partial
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
# A port written right behind a host.
_PORT_BEHIND = re.compile(r"\]?:(\d{1,5})(?!\w)")
# A field that gives a port or a host by its name, in a record's JSON or in words; and which
# of the ports is the one the request came from.
_PORT_FIELD = re.compile(
    r"(?<![\w.-])((?:source |src |client |local )?[\w.-]{0,40}(?:port|resp_p|orig_p))[\"']?"
    r"\s{0,4}[:=]\s{0,4}[\"']?(\d{1,5})(?!\w)"
)
_HOST_FIELD = re.compile(
    r"(?<![\w.-])(?:[\w.-]{0,40}[_.-])?(?:host|hostname|authority)[\"']?\s{0,4}[:=]\s{0,4}"
    # A number is a port behind a name that ends so, and a URL is no name of a host.
    r"[\"']?(?!\d{1,5}(?![\w.])|[a-z][\w+.-]{0,20}:\\?/)[\w\[]"
)
_PORT_NAME = re.compile(
    r"(?:.*[ _.-])?(?:(?:d|dst|dest|destination|remote|server|target|peer|resp)?port|resp_p)"
)
_SOURCE_PORT_NAME = re.compile(
    r"(?:.*[ _.-])?(?:(?:s|src|source|client|local|orig)[ _.-]?port|orig_p)"
)
_HOST_NAME = re.compile(r"(?:.*[ _.-])?(?:host|hostname|authority)")
# The fields of a request that hold another URL than the one asked.
_ANOTHER_URL = frozenset({"referer", "referrer", "origin", "location"})
_PORT_OF = {"http": "80", "https": "443", "ws": "80", "wss": "443", "ftp": "21"}
# A URL's scheme, its authority without a port, and the port.
_URL_PORT = re.compile(r"([a-z][a-z0-9+.-]*)(://[^/?#]*?)(?::(\d{1,5}))?(?=[/?#]|$)", re.IGNORECASE)
# What closes a URL that is a host alone.
_HOST_ALONE = re.compile(r"/?(?:$|[\s\"'<>|`\\,;)\]}])")
# How much of the fields around an object of an answer is read with it.
_AROUND = 1024
# What ends a URL in a text, and how far back the start of one that holds
# another is looked for.
_URL_ENDS = re.compile(r"[\s\x00-\x1f\"'<>|`\\]")
_URL_BEFORE = 4096
# What stands between two URLs of a list, or before the second of ``[<URL>](<URL>)``.
_LISTS_THE_NEXT = frozenset(",;([{)]}")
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
    held = partial(_held_whole, kind, forms, spellings=[one.lower() for one in spellings])
    out: list[str] = []
    for entry_id, entry in entries.entries.items():
        if entry_id not in candidates or entry_id in entries.failed:
            continue
        # Each text the entry was read in is a document of its own.
        texts = dict.fromkeys((entries.text_of(entry_id), *entries.parts_of(entry_id)))
        if not any(map(held, texts)) or _given(entry, held):
            continue
        if kind == "url" and _in_another_case_only(entry, spellings):
            continue
        echo = held_only_in_its_echo(entries, entry_id, held, forms)
        if not echo or echo == ECHO_FREE_HOLDS_IT:
            out.append(str(entry.id))
    return out


@dataclass(frozen=True)
class _UrlParts:
    """A URL as a record of a request states it: its host, its port, and its path with the
    query, in the case it is written in. ``own_port`` is whether the port is the scheme's
    own, which a record need not write."""

    host: str
    port: str
    own_port: bool
    path: str

    @classmethod
    def of(cls, url: str) -> _UrlParts | None:
        from urllib.parse import urlsplit

        try:
            read = urlsplit(url.strip())
            host, port = (read.hostname or "").rstrip("."), str(read.port or "")
        except ValueError:
            return None
        if not host:
            return None
        usual = _PORT_OF.get(read.scheme.lower(), "")
        path = (read.path or "/") + (f"?{read.query}" if read.query else "")
        return cls(host, port or usual, port in ("", usual), path)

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
        if any(self._named_in(one) for one in (given, _refanged(given))):
            return False
        kept = str(getattr(entry, "output", "") or "")
        if not kept or getattr(entry, "truncated", False):
            return True
        return any(self._in(record, fold=False) for record in _records(kept))

    def _named_in(self, given: str) -> bool:
        """Whether a call's arguments name the host and the path, whatever the port."""
        text = given.lower()
        return any(True for _at in self._places(text)) and _path_stands(self.path.lower(), text)

    def _in(self, record: str, *, fold: bool) -> bool:
        path = self.path.lower() if fold else self.path
        text = record.lower()
        ports = set(self._ports(text))
        behind = ports - {""}
        if not ports or not (self.port in behind if behind else self._port_apart(text)):
            return False
        return _path_stands(path, text if fold else record)

    def _places(self, text: str) -> Iterator[tuple[int, int]]:
        """Where ``text`` names the host whole."""
        address = ":" in self.host
        for start in _starts("domain", self.host, text):
            end = start + len(self.host)
            # Without its brackets an address of colons may be a part of a longer one.
            if not (address and ":" in (text[start - 1 : start], text[end : end + 1])):
                yield start, end

    def _ports(self, text: str) -> Iterator[str]:
        """The port written behind each place ``text`` names the host asked, ``""`` for none.

        The host of a URL in the record is where the request came from or is sent on to. It
        is the host asked only where the URL is that host alone, no field names a host and
        the record writes no request line.
        """
        named_apart: bool | None = None
        for start, end in self._places(text):
            port = _PORT_BEHIND.match(text, end)
            # The brackets of an address are the URL's, not a list's.
            bracketed = text[start - 1 : start] == "[" and text[end : end + 1] == "]"
            if _inside_a_url(text, start - bracketed):
                if named_apart is None:
                    named_apart = any(one.search(text) for one in (_HOST_FIELD, _REQUEST_LINE))
                if named_apart or not _HOST_ALONE.match(
                    text, port.end() if port else end + bracketed
                ):
                    continue
            yield str(int(port[1])) if port else ""

    def _port_apart(self, text: str) -> bool:
        """Whether a record that names the host without a port is one of the URL's port."""
        asked: set[str] = set()
        came_from: set[str] = set()
        for name, port in _PORT_FIELD.findall(text):
            if _SOURCE_PORT_NAME.fullmatch(name):
                came_from.add(str(int(port)))
            elif _PORT_NAME.fullmatch(name):
                asked.add(str(int(port)))
        if asked or self.own_port:
            return not asked or not self.port or self.port in asked
        return self.port not in came_from and any(True for _at in _starts("port", self.port, text))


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
            plain = [
                str(one)
                for name, one in node.items()
                if isinstance(one, str | int | float) and str(name).lower() not in _ANOTHER_URL
            ]
            texts = [one for one in plain if "\n" in one]
            own = "\n".join(one for one in plain if "\n" not in one)
            own += "".join(_named_fields(node))
            # What stands around an object is kept short: a deep answer costs its length.
            around = f"{around[-_AROUND:]}\n{own}" if around else own
            yield around
            pending.extend((one, around) for one in node.values() if isinstance(one, dict | list))
            pending.extend((one, "") for one in texts)
        elif isinstance(node, list):
            pending.extend((one, around) for one in node)
        elif isinstance(node, str):
            yield from _records(node) if "\n" in node else (f"{around[-_AROUND:]}\n{node}",)


def _named_fields(node: dict[Any, Any]) -> Iterator[str]:
    """The fields of an object that give a host or a port, each as a line with its name."""
    for key, value in node.items():
        name = str(key).strip(":").lower()
        if len(name) > 40 or not isinstance(value, str | int) or "\n" in str(value):
            continue
        if any(one.fullmatch(name) for one in (_PORT_NAME, _SOURCE_PORT_NAME, _HOST_NAME)):
            yield f"\n{name}: {value}"


def _spellings(kind: str, value: str) -> list[str]:
    """The spellings a value is searched in: a registry path under each name of its hive, a
    URL with and without a closing separator, and with and without its scheme's own port."""
    from malspark.reporting.dedupe import REGISTRY_KINDS, hive_spellings

    text = str(value or "").strip()
    if kind in REGISTRY_KINDS:
        return hive_spellings(text)
    if kind == "url":
        urls = [text]
        read = _URL_PORT.match(text)
        usual = _PORT_OF.get(read[1].lower(), "") if read else ""
        if read and usual and read[3] in (None, usual):
            bare = f"{read[1]}{read[2]}"
            urls += [f"{bare}{port}{text[read.end() :]}" for port in ("", f":{usual}")]
        return list(dict.fromkeys(form for one in urls for form in (one, one.rstrip("/"))))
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


def _held_whole(
    kind: str, forms: Iterable[str], text: str, *, spellings: Iterable[str] = ()
) -> bool:
    """Whether ``text`` (lower case) holds one of ``forms`` as a value of its own, or, where it
    is a JSON document, one of its decoded strings one of ``spellings``.

    A path is no holder of its leading directory, nor a URL of a shorter one or
    of one it names.
    """
    from malspark.pipeline.validation import strings_writing

    if any(True for form in forms for _start in _starts(kind, form, text)):
        return True
    return any(
        True
        for spelled in spellings
        for string in strings_writing(text, spelled)
        for _start in _starts(kind, spelled, string, plain=True)
    )


def _starts(kind: str, form: str, text: str, *, plain: bool = False) -> Iterator[int]:
    from malspark.agents._indicator_denylists import whole_path_starts, whole_value_starts

    if kind not in ("path", "url"):
        yield from whole_value_starts(form, text, plain=plain)
        return
    for start in whole_path_starts(form, text, plain=plain):
        if kind == "path" or not (
            _URL_GOES_ON.match(text, start + len(form)) or _inside_a_url(text, start)
        ):
            yield start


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
    from malspark.utils.written_forms import json_strings

    leaves = _string_leaves(getattr(entry, "args", None))
    given = "\n".join(one for leaf in leaves for one in (leaf, *json_strings(leaf))).lower()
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
