"""A name the platform gave is not published as the sample's.

To start a sample with launch arguments the platform's launcher writes an
archive (``providers.launcher.build_launcher_archive``): the sample under a
member name the platform chose, whatever the upload was called, and the launch
script under another. The sandbox starts the sample under that name, so a file
the sample writes after its own image, a copy of itself among them, carries a
name the platform gave, not one the sample chose. The run's upload records
hold both names (``launch_launcher``: ``sample_member``, ``launcher_member``),
for a further detonation's upload and for the job's own.

* **The record.** The build reads every upload record that carries a launcher
  record and, for each member name, searches the run for an entry holding the
  name whole outside the reads of the detonations whose archive holds it, what
  an entry's own call asked for and the entries whose call was given their
  launch text: the holder search of ``launch_echo`` (:func:`given_names_record`,
  ``MalwareReport.platform_given_names``). A run that submitted no such
  archive records nothing.
* **The rule.** Where the publish rule's own answer publishes a value that
  names a file (a file's path or name, or a stream written after a file's
  path) whose file name, read without case, is such a name or begins with it
  followed by ``.`` or ``:``, it is refused where the submitted file's own name
  is not that name, a mark of a detonation the archive was submitted for
  stands on the value's row or on a read it cites, no row of another
  detonation holds the value, and the search found the name in no entry
  (:func:`platform_given_refusal`). A report stored before the record existed
  holds none, and the rule says nothing of it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from malspark.reporting.models import PlatformGivenName

# What a refusal says a name the platform gave is.
PLATFORM_GAVE = "a name the platform gave is not published as the sample's"
# The members an upload record names, by the key it names each under, and whom
# the platform gave each name.
_MEMBERS = (("sample_member", "sample"), ("launcher_member", "launch script"))
# Whom each member is, as the refusal says it.
_WHOM = {"sample": "the sample", "launch script": "the sample's launch script"}
# The row kinds whose value names a file, which the rule answers: a file's
# path or own name, and a stream, a file's path followed by ``:`` and the
# stream's name. A folder names no file.
NAMES_A_FILE = frozenset({"path", "ads"})
# What may follow a member name in a file name that begins with it: an
# extension, or a stream.
_AFTER_THE_NAME = ".:"
_SEPARATORS_RE = re.compile(r"[\\/]")


def uploads_of(run_summary: Any) -> list[Mapping[str, Any]]:
    """The upload records a stored run summary's disclosure keeps (``analysis.disclosure``)."""
    disclosure = run_summary.get("disclosure") if isinstance(run_summary, Mapping) else None
    rows = disclosure.get("uploads") if isinstance(disclosure, Mapping) else None
    return [row for row in rows or () if isinstance(row, Mapping)]


def _in_detonation_order(name: str) -> tuple[int, str]:
    """The key detonations are ordered by: ``d2`` before ``d10``."""
    return (len(name), name)


def _record_order(held: tuple[str, str, str, str]) -> tuple[Any, ...]:
    """The key the record's rows are ordered by: the detonation, then whom the name was given
    (the sample before its launch script), then the name and the launch text. Neither the
    order nor the shape of the upload records read (the run's own, or a stored summary's
    rows, one per host) moves it."""
    name, given_to, detonation, launch = held
    whom = [member for _, member in _MEMBERS].index(given_to)
    return (_in_detonation_order(detonation), whom, name, launch)


def _given(uploads: Iterable[Any]) -> list[tuple[str, str, str, str]]:
    """``(name, given to, detonation, launch text)`` for each member an upload record's launcher
    record names, once each, in :func:`_record_order`; an upload naming no detonation is the
    job's own."""
    from malspark.reporting.ledger_projection import FIRST_DETONATION

    out: list[tuple[str, str, str, str]] = []
    for upload in uploads or ():
        launcher = upload.get("launch_launcher") if isinstance(upload, Mapping) else None
        if not isinstance(launcher, Mapping):
            continue
        detonation = str(upload.get("detonation") or "") or FIRST_DETONATION
        launch = str(upload.get("launch_arguments") or "")
        for key, given_to in _MEMBERS:
            name = str(launcher.get(key) or "").strip()
            held = (name, given_to, detonation, launch)
            if name and held not in out:
                out.append(held)
    return sorted(out, key=_record_order)


def given_names_record(
    report: Any,
    ledger: Iterable[Any],
    corpus: Any = None,
    uploads: Iterable[Any] | None = None,
) -> list[PlatformGivenName]:
    """Each name the platform's launcher gave a member of an archive the run submitted, with
    the entries of the run that hold it.

    ``uploads`` are the run's upload records of the sample
    (``container.sample_uploads``); ``None`` reads them from the report's run
    summary (:func:`uploads_of`), as a rebuild from a stored run does. A
    name's holders are the entries that hold it whole (``EntryTexts.holds``,
    in either separator) outside the reads of every detonation whose archive
    holds it (a further detonation's by ``later_detonation_name``, or by its
    call where the ledger holds its answer no more, the job's own by
    ``own_detonation_read``), outside what their own call asked for
    (``validation.held_only_in_its_echo``) and with a call not given one of
    those detonations' launch texts (``launch_echo._holders``). ``[]`` where
    no upload record carries a launcher record.
    """
    from malspark.analysis.detonation_reads import (
        asked_detonation_name,
        later_detonation_name,
        own_detonation_read,
    )
    from malspark.pipeline.validation import EntryTexts
    from malspark.reporting.launch_echo import _holders
    from malspark.reporting.ledger_projection import FIRST_DETONATION

    given = _given(uploads_of(getattr(report, "run_summary", None)) if uploads is None else uploads)
    if not given:
        return []
    entries_in = list(ledger or ())
    reads: dict[str, set[str]] = {}
    for entry in entries_in:
        name = (
            later_detonation_name(entry)
            or asked_detonation_name(entry)
            or (FIRST_DETONATION if own_detonation_read(entry) else "")
        )
        if name:
            reads.setdefault(name, set()).add(str(getattr(entry, "id", "") or "").lower())
    entries = EntryTexts.from_ledger(entries_in, corpus)
    holders: dict[str, list[str]] = {}
    for name, *_rest in given:
        folded = name.casefold()
        if folded in holders:
            continue
        mine = [held for held in given if held[0].casefold() == folded]
        excluded = {read for held in mine for read in reads.get(held[2], ())}
        launched = [held[3].strip().lower() for held in mine if held[3].strip()]
        holders[folded] = _holders(entries, folded, excluded, launched)
    return [
        PlatformGivenName(
            name=name,
            given_to=given_to,
            detonation=detonation,
            launched_with=launch,
            held_by=holders[name.casefold()],
        )
        for name, given_to, detonation, launch in given
    ]


def file_name_of(value: Any) -> str:
    """The last part of a path, as written: what follows its last separator."""
    return _SEPARATORS_RE.split(str(value or "").strip())[-1]


def _relation(file_name: str, name: str) -> str:
    """How ``file_name`` stands to the member ``name``, both folded: ``is``, the mark that
    follows the name where it begins with it, or ``""``."""
    if file_name == name:
        return "is"
    if file_name.startswith(name) and file_name[len(name) : len(name) + 1] in tuple(
        _AFTER_THE_NAME
    ):
        return file_name[len(name)]
    return ""


def platform_given_refusal(
    report: Any, kind: str, value: Any, *, cited: Iterable[str] | None = None
) -> str:
    """Why the rule refuses ``value`` as a name the platform gave, or ``""``.

    Asked of a value the publish rule's own answer publishes, read off the
    build's record (``MalwareReport.platform_given_names``,
    :func:`given_names_record`). A value that names a file (a kind of
    :data:`NAMES_A_FILE`) is refused where its file name, read without case,
    is a name of the record or begins with it followed by ``.`` or ``:``, and
    all of these hold:

    * the last part of the submitted file's own name
      (``identity.file_name``), read without case, is not that name;
    * a mark of a detonation whose archive holds the name stands on the
      value's row (a row of the report's network or dynamic block of its kind
      and value names it, ``detonation_marks``) or on one of ``cited``, the
      entries the row cites where it states them (a read of it; a cited
      repeat read as the entry it repeats);
    * no row of the report that came from another detonation holds the value
      whole (``launch_echo.row_detonations``);
    * the record's search found the name in no entry.

    The words say what the file name is, whom the platform gave the name in
    which archives, and what the search left out.
    """
    record = list(getattr(report, "platform_given_names", None) or ())
    if not record or kind not in NAMES_A_FILE:
        return ""
    file_name = file_name_of(value).casefold()
    identity = getattr(report, "identity", None)
    own = file_name_of(getattr(identity, "file_name", None)).casefold()
    names = list(dict.fromkeys(row.name.casefold() for row in record))
    for name in names:
        relation = _relation(file_name, name)
        if not relation or own == name:
            continue
        rows = [row for row in record if row.name.casefold() == name]
        if any(row.held_by for row in rows):
            continue
        detonations = {row.detonation for row in rows}
        if not detonations & _marks(report, kind, value, cited):
            continue
        from malspark.reporting.launch_echo import launch_form, row_detonations

        if row_detonations(report).get(launch_form(value), frozenset()) - detonations:
            continue
        return _refusal_words(rows, relation)
    return ""


def named_by_the_platform(report: Any, value: Any) -> str:
    """The name the platform gave that a path's last part is, or begins with, or ``""``.

    What a drafted rule asks of a file it would match on: a rule is run on
    other machines, where a name this run's launcher chose is no sign of the
    sample, whatever else of the run holds it (:func:`platform_given_refusal`
    asks more, of the value the report publishes).
    """
    file_name = file_name_of(value).casefold()
    for row in getattr(report, "platform_given_names", None) or ():
        if _relation(file_name, row.name.casefold()):
            return str(row.name)
    return ""


def _marks(report: Any, kind: str, value: Any, cited: Iterable[str] | None) -> set[str]:
    """The detonations a mark names on the value's row or on one of the reads ``cited``: the
    job's own among them."""
    from malspark.analysis.detonation_reads import own_detonation_read
    from malspark.analysis.sandbox_sections import ITEM_ID_RE, split_qualifier
    from malspark.reporting.launch_echo import _answering, _row_marks
    from malspark.reporting.ledger_projection import FIRST_DETONATION, value_key

    named = {mark.detonation for mark in _row_marks(report).get((kind, value_key(kind, value)), [])}
    index = {row.id: row for row in getattr(report, "evidence_index", None) or ()}
    for ref in cited or ():
        held = _answering(ref, index)
        found = index.get(held)
        if found is not None:
            if found.observed_in:
                named |= {mark.detonation for mark in found.observed_in}
            elif own_detonation_read(found):
                named.add(FIRST_DETONATION)
        elif ITEM_ID_RE.fullmatch(held):
            detonation, _ = split_qualifier(held)
            named.add(detonation or FIRST_DETONATION)
    return named


def _listed(names: Iterable[str]) -> tuple[str, int]:
    """``detonation N`` or ``detonations N and M``, in detonation order, and how many."""
    from malspark.reporting.launch_echo import _number

    ordered = sorted(dict.fromkeys(names), key=_in_detonation_order)
    numbers = [_number(name) for name in ordered]
    if not numbers:
        return "", 0
    if len(numbers) == 1:
        return f"detonation {numbers[0]}", 1
    return f"detonations {', '.join(numbers[:-1])} and {numbers[-1]}", len(numbers)


def _refusal_words(rows: list[PlatformGivenName], relation: str) -> str:
    """What the refusal says: the file name, whom the platform gave the name in which archives,
    then what the run's search left out and found."""
    from malspark.reporting.detonation_marks import launch_text

    shown = f"`{launch_text(rows[0].name)}`"
    if relation == "is":
        its = f"its file name, read without case, is {shown}"
    else:
        its = f"its file name, read without case, begins with {shown} followed by `{relation}`"
    given: list[str] = []
    for given_to, whom in _WHOM.items():
        listed, count = _listed(row.detonation for row in rows if row.given_to == given_to)
        if count:
            archive = "the archive" if count == 1 else "the archives"
            given.append(f"{whom} in {archive} it submitted for {listed}")
    every, count = _listed(row.detonation for row in rows)
    launched = any(row.launched_with.strip() for row in rows)
    if not launched:
        call = ""
    elif count == 1:
        call = "entries whose call was given that detonation's launch text and "
    else:
        call = "entries whose call was given one of their launch texts and "
    searched = (
        f"outside the reads of {every}, {call}entries holding that name only where their answer "
        "repeats their own call, the run's search found it whole in no entry"
    )
    return (
        f"{PLATFORM_GAVE}: {its}, the name the platform gave {' and '.join(given)}, and {searched}"
    )
