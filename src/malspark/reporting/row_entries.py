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
from collections.abc import Iterable, Iterator
from functools import partial
from typing import Any

from malspark.reporting.models import ConsolidatedIOC, RowEntries

# The kinds a later reading of the report can publish (a lookup's answer, the
# export's own decision): their rows are searched for whatever the build answered.
_NETWORK_KINDS = frozenset({"domain", "ip", "url", "email"})
# The rows whose value a record of the sandbox or of the file's structure
# states in parts (a key and a value name), so a text need not hold it whole.
_RECORDED_IN_PARTS = frozenset({"sandbox", "persistence", "static"})
# What a row says where the search found its value in no answer.
HELD_IN_NO_ANSWER = (
    "held whole in no tool answer this run kept, answers to a call that was given it apart"
)
# What goes on with a URL after its last character: a query, a fragment, a
# port, an escape. A path that goes on is asked of the separator.
_URL_GOES_ON = re.compile(r"/?[?#&=%@+~$]|:\d")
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
    from malspark.analysis.evidence_roots import reading_branch
    from malspark.pipeline.validation import EntryTexts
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
    answered = [
        _with_its_answer(entry)
        for entry in ledger or ()
        if getattr(entry, "ok", True) is not False
        and not getattr(entry, "repeated_of", None)
        and reading_branch(entry) != "reference"
    ]
    entries = EntryTexts.from_ledger(answered, corpus).with_launch_echoes()
    out: list[RowEntries] = []
    for (kind, key), (value, published) in asked.items():
        held = _holding(entries, kind, value)
        if (kind, key) in own:
            found = {*held, *_identity_holders(answered, value)}
            held = [str(entry.id) for entry in answered if str(entry.id) in found]
        if held or (published and (kind, key) not in own):
            out.append(RowEntries(kind=kind, value=value, held_by=held))
    return out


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
        if not held(entries.text_of(entry_id)) or _given(entry, held):
            continue
        if kind == "url" and _in_another_case_only(entry, spellings):
            continue
        echo = held_only_in_its_echo(entries, entry_id, held, forms)
        if not echo or echo == ECHO_FREE_HOLDS_IT:
            out.append(str(entry.id))
    return out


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
        yield from whole_value_starts(form, text)
        return
    for start in whole_path_starts(form, text):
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

    given = "\n".join(_string_leaves(getattr(entry, "args", None))).lower()
    return bool(given) and (held(given) or held(_refanged(given)))


def with_their_entries(rows: Iterable[ConsolidatedIOC], report: Any) -> list[ConsolidatedIOC]:
    """``rows`` with each published one that names no entry given those the record holds for it.

    The host of a published URL takes the URL's entries as well: it is
    published on them. A row whose value the search found in no answer says
    so. Rows are as they were on a report stored without the record.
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
        if row.kind == "domain":
            found.update(of_a_url.get(row.value.strip().lower().rstrip("."), ()))
        ids = sorted(found & order.keys(), key=lambda one: order[one])
        if ids:
            row = row.model_copy(update={"evidence_ids": ids})
        elif held is not None and row.source not in _RECORDED_IN_PARTS:
            said = "; ".join(part for part in (row.context, HELD_IN_NO_ANSWER) if part)
            row = row.model_copy(update={"context": said, "description": said})
        out.append(row)
    return out
