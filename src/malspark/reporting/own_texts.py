"""The texts of the program's own functions that a drafted file rule may match on.

A published value is often kept encoded, and a rule that holds only such values
finds its sample by the digest alone. The program's own functions refer to
texts nothing else in the file refers to: a file of the same program holds them
whatever its digest is. They are read from the run's function index, where
the file's own function table says which functions are the program's own
(``analysis.program_map``); without that table there are none, since a text
could then as well be a library's.

Two readings, one where the ledger is and one where the draft is made:

* :func:`own_texts` keeps the texts that say something of this program: long
  enough, with letters of their own once format directives are taken out, no
  function name Windows exports, and referred to by no other function the
  index lists, nor part of a text one refers to.
* :func:`usable_texts` leaves out, and counts by why, each text that holds what
  belongs to one run or one victim: an address or a mailbox, a long identifier,
  a credential or a value shaped like one, an argument the run launched the
  sample with, a name the record gives an account, a victim or a signer, and a
  note the sandbox extracted; and a key or a path every Windows host has. The
  reasons name no value.

What this cannot see: a victim's name that no record of the run calls one, a
password written as an ordinary word, and a text the index does not list.
Linear in the index's texts, of which the longest :data:`TEXTS_KEPT` are kept.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

__all__ = ["OwnRows", "OwnText", "OwnTexts", "own_rows", "own_texts", "usable_texts"]

# The fewest characters a text has, and the fewest letters and different
# letters outside its format directives.
LEAST_CHARS = 8
LEAST_LETTERS = 6
LEAST_DIFFERENT = 4
# How many of the longest texts are kept, and how much of one a rule matches on.
TEXTS_KEPT = 200
MATCHED_CHARS = 200

# Why a text is in no rule, as a draft counts it.
HOLDS_AN_ADDRESS = "holding an address, a mailbox or a long identifier"
HOLDS_A_CREDENTIAL = "holding a credential or a value shaped like one"
HOLDS_A_LAUNCH_ARGUMENT = "holding an argument the run launched the sample with"
HOLDS_A_NAME = "holding a name the record gives an account, a victim or a signer"
ON_EVERY_HOST = "naming a key or a path every Windows host has"
OF_A_NOTE = "standing in a note the sandbox extracted"

# A format directive: ``%-08.3lf``, ``%[1]s``, ``{0:x}``, ``{name}``.
_DIRECTIVE_RE = re.compile(
    r"%[-+ #0]{0,5}(?:\[\d{1,3}\])?[\d*]{0,4}(?:\.[\d*]{1,4})?"
    r"(?:hh|h|ll|l|I64|I32|z|j|t|L)?[a-zA-Z]"
    r"|\{[^{}\s]{0,24}\}"
)
_LONG_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}")
_ONION_RE = re.compile(r"[a-z2-7]{16,56}\.onion", re.IGNORECASE)
# A host's name before a share: ``\\host\``.
_SHARE_RE = re.compile(r"\\\\[A-Za-z0-9][A-Za-z0-9._-]*\\")
_TOKEN_RE = re.compile(r"[^\s\"'`,;()<>\[\]{}]+")
_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+")
# The words of a kind or a field that names one person, account, victim or signer.
_NAMES_SOMEBODY = frozenset(
    {
        "victim", "company", "organisation", "organization", "customer", "client", "person",
        "user", "username", "account", "login", "signer", "hostname", "computername", "tenant",
    }
)  # fmt: skip
# The IOC-table kinds the catalogue of every host's places is asked for.
_PLACES = frozenset({"registry", "path", "folder"})
_NOTE_WORDS = frozenset({"note", "notes", "ransomnote"})
# The fewest characters of a recorded value a text is searched for; a shorter
# one stands in ordinary words.
_LEAST_VALUE = 3
_LEAST_INSIDE = 6


@dataclass(frozen=True)
class OwnText:
    """One text of the program's own functions, whole, and the first function that refers to it."""

    text: str
    function: str

    @property
    def matched(self) -> str:
        """What a rule matches: the text, or its first :data:`MATCHED_CHARS` characters."""
        return self.text[:MATCHED_CHARS]


@dataclass(frozen=True)
class OwnTexts:
    """The texts kept of the entry ``entry``, longest first, and what the run was launched with."""

    entry: str
    texts: tuple[OwnText, ...]
    launches: tuple[str, ...] = field(default=(), repr=False)


def _says_something(text: str) -> bool:
    """Whether ``text`` has letters of its own, format directives aside, and is no API's name."""
    from malspark.pipeline.events import is_an_export_name
    from malspark.utils.written_forms import ids_written_out, markers_written_out

    letters = [c for c in _DIRECTIVE_RE.sub(" ", text).lower() if c.isalpha()]
    return (
        len(text) >= LEAST_CHARS
        and len(letters) >= LEAST_LETTERS
        and len(set(letters)) >= LEAST_DIFFERENT
        and "\0" not in text
        # A stored report is read for the ledger ids it cites.
        and markers_written_out(ids_written_out(text)) == text
        and not is_an_export_name(text)
    )


@dataclass(frozen=True)
class OwnRows:
    """The whole texts each of the program's own functions refers to and no other function
    does, by the function's address, with the entry that states them."""

    entry: str = ""
    texts: Mapping[int, frozenset[str]] = field(default_factory=dict)


def own_rows(entries: Iterable[Any]) -> OwnRows:
    """The rows of the program's own functions, a decoded text among a row's; empty where
    nothing says which functions those are."""
    from malspark.analysis.program_map import index_rows, program_map, row_texts

    held = list(entries)
    known = program_map(held)
    own = set(known.own())
    if not own:
        return OwnRows()
    rows: dict[int, set[str]] = {}
    others: set[str] = set()
    for address, row in index_rows(held, known.entry):
        for _key, text, _cell in row_texts(row):
            if address in own:
                rows.setdefault(address, set()).add(text)
            else:
                others.add(text)
    return OwnRows(known.entry, {at: frozenset(texts - others) for at, texts in rows.items()})


def own_texts(entries: Iterable[Any], launches: Iterable[str] = ()) -> OwnTexts | None:
    """The texts only the program's own functions refer to; ``None`` where nothing says which
    functions those are, or none is left.

    ``launches`` are the arguments each detonation of the run was started with.
    """
    from malspark.analysis.program_map import index_rows, program_map, row_texts

    held = list(entries)
    known = program_map(held)
    own = set(known.own())
    if not own:
        return None
    mine: dict[str, str] = {}
    others: dict[str, None] = {}
    for address, row in index_rows(held, known.entry):
        for key, text, _cell in row_texts(row):
            if address not in own:
                others[text] = None
            elif key != "decoded_strings":  # which the file holds encoded
                mine.setdefault(text, hex(address))
    elsewhere = "\0".join(others)
    kept: list[OwnText] = []
    for text in sorted(mine, key=lambda text: (-len(text), text)):
        if len(kept) == TEXTS_KEPT or len(text) < LEAST_CHARS:
            break
        head = text[:MATCHED_CHARS]
        if _says_something(head) and head not in elsewhere:
            kept.append(OwnText(text, mine[text]))
    said = tuple(dict.fromkeys(launch for launch in launches if launch and launch.strip()))
    return OwnTexts(known.entry, tuple(kept), said) if kept else None


def _words(name: Any) -> set[str]:
    return {word.lower() for word in _WORD_RE.findall(str(name or ""))}


def _signer_names(report: Any) -> Iterator[str]:
    """The names the file's certificate states: each part of its subject and issuer."""
    signing = getattr(getattr(report, "identity", None), "signing", None)
    for stated in (
        getattr(signing, "signer_subject", None),
        getattr(signing, "signer_issuer", None),
    ):
        for part in re.split(r"[,;/+\n]", str(stated or "")):
            yield part.rpartition("=")[2].strip().strip("\"'")


def _recorded(report: Any) -> tuple[set[str], set[str], list[str]]:
    """The values the report holds under a name for a credential, those under one for
    somebody, and the notes the sandbox extracted."""
    from malspark.core.settings_catalog import names_a_credential_value

    secrets: set[str] = set()
    names: set[str] = set(_signer_names(report))
    notes: list[str] = []

    def _add(name: Any, value: Any) -> None:
        if names_a_credential_value(str(name or "")):
            secrets.add(str(value or ""))
        if _words(name) & _NAMES_SOMEBODY:
            names.add(str(value or ""))

    for row in getattr(report, "consolidated_iocs", None) or ():
        _add(row.kind, row.value)
        _add(row.type, row.value)
    for item in getattr(report, "extracted", None) or ():
        for held in item.values:
            _add(held.field, held.value)
        for held in item.texts:
            if item.ransom or _words(held.field) & _NOTE_WORDS:
                notes.append(" ".join(held.value.split()))
    return secrets, names, notes


def _launch_words(report: Any, launches: Iterable[str]) -> Iterator[str]:
    """Each value the run started the sample with: an argument, or what a switch writes against
    itself. A switch's own name is the program's. The first process of a detonation's tree
    states the arguments too, after its program."""
    from malspark.reporting.stated_host_values import _arguments

    said = [_arguments(launch) for launch in launches]
    for row in getattr(report, "evidence_index", None) or ():
        for mark in getattr(row, "observed_in", None) or ():
            said.append(_arguments(str(mark.launched_with or "")))
    dynamic = getattr(report, "dynamic", None)
    trees = [getattr(dynamic, "process_tree", None) or []]
    trees.extend((getattr(dynamic, "detonation_trees", None) or {}).values())
    for tree in trees:
        said.extend(_arguments(str(root.command_line or ""))[1:] for root in tree)
    for argument in (argument for arguments in said for argument in arguments):
        if not argument.startswith(("-", "/")):
            yield argument
            continue
        _switch, mark, value = re.split(r"([=:]|$)", argument, maxsplit=1)
        if mark:
            yield value
        elif not argument[2:].isalpha() and not argument.startswith("--"):
            yield argument[2:]


class _Values:
    """Recorded values a text is asked for: a short one as a whole word, a longer one anywhere."""

    def __init__(self, values: Iterable[str]) -> None:
        folded = {_folded(value) for value in values}
        self._inside = sorted(value for value in folded if len(value) >= _LEAST_INSIDE)
        self._whole = {value for value in folded if _LEAST_VALUE <= len(value) < _LEAST_INSIDE}

    def held_by(self, folded: str) -> bool:
        if any(value in folded for value in self._inside):
            return True
        return any(
            re.search(rf"(?<!\w){re.escape(value)}(?!\w)", folded) is not None
            for value in self._whole
            if value in folded
        )


def _folded(text: str) -> str:
    return " ".join(str(text or "").lower().replace("/", "\\").split())


def _holds_an_address(text: str) -> bool:
    from malspark.tools.strings import iocs_from_text

    if "://" in text or _LONG_HEX_RE.search(text) or _ONION_RE.search(text):
        return True
    if _SHARE_RE.search(text):
        return True
    answer = iocs_from_text(text, ["url", "domain", "ip", "email"])
    return bool(answer["iocs"])


def _holds_a_credential(text: str) -> bool:
    """Whether a text holds a credential by its written form, its shape, or as a configured one."""
    from malspark.core.settings_masking import masked_written_credentials
    from malspark.pipeline.events import mask_configured_values, reads_as_a_key

    return (
        masked_written_credentials(text) != text
        or mask_configured_values(text) != text
        or any(
            reads_as_a_key(token) and not _made_of_words(token) for token in _TOKEN_RE.findall(text)
        )
    )


def _made_of_words(token: str) -> bool:
    """Whether a run of letters and hyphens is words written together (``DisableRealtimeScan``):
    four letters to a capital or more, where a random run has a capital at every second."""
    letters = token.replace("-", "")
    return letters.isalpha() and len(letters) >= 4 * len(_WORD_RE.findall(letters))


def _every_host_has(text: str) -> bool:
    """Whether a text is, whole, a key or a path the catalogue calls every Windows host's."""
    from malspark.reporting.stated_host_values import benign_reason, host_kinds

    kinds = host_kinds().values()
    return any(benign_reason(kind, text) for kind in kinds if kind.table_kind in _PLACES)


def usable_texts(report: Any) -> tuple[list[OwnText], Counter[str]]:
    """The kept texts of ``report`` a rule may match on, longest first, and how many were left
    out by why. A text that stands inside a longer one of them is none of its own."""
    held: OwnTexts | None = getattr(report, "own_texts", None)
    if held is None:
        return [], Counter()
    secrets, names, notes = _recorded(report)
    launched = _Values(_launch_words(report, held.launches))
    credentials, somebody = _Values(secrets), _Values(names)
    usable: list[OwnText] = []
    left_out: Counter[str] = Counter()
    inside = ""
    for text in held.texts:
        folded = _folded(text.text)
        if launched.held_by(folded):
            left_out[HOLDS_A_LAUNCH_ARGUMENT] += 1
        elif credentials.held_by(folded) or _holds_a_credential(text.text):
            left_out[HOLDS_A_CREDENTIAL] += 1
        elif somebody.held_by(folded):
            left_out[HOLDS_A_NAME] += 1
        elif _holds_an_address(text.text):
            left_out[HOLDS_AN_ADDRESS] += 1
        elif any(" ".join(text.matched.split()) in note for note in notes):
            left_out[OF_A_NOTE] += 1
        elif _every_host_has(text.text):
            left_out[ON_EVERY_HOST] += 1
        elif text.matched not in inside:
            usable.append(text)
            inside += text.matched + "\0"
    return usable, left_out
