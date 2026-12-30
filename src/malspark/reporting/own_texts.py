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
  index lists, nor part of a text one refers to. An index the evidence budget
  cut lists the program's own functions first, so what else refers to a text is
  then not known, and none is given.
* :func:`usable_texts` leaves out, and counts by why, each text that holds what
  belongs to one run or one victim, by its written form or by the record: an
  address, a host's name under an ending of a private network, a mailbox, a
  handle or a long identifier; a credential, by its form, by the switch or the
  word before it or by its shape; an account's name or a user's folder; an
  argument the run launched the sample with; a name the record gives an account,
  a victim or a signer; and a note the sandbox extracted; and a key or a path
  every Windows host has. The reasons name no value.

What this cannot see: a name no record of the run calls a person's or a
victim's and no form marks as one (a company in a sentence, a host's bare name,
an account behind a domain in small letters, a folder outside the users' own), a
password or an identifier written as an ordinary word or a short number, a
credential behind a word of another language, and a text the index does not list,
among others. Linear in the index's texts, of which the longest
:data:`TEXTS_KEPT` are kept.
"""

from __future__ import annotations

import re
from bisect import bisect_right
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
HOLDS_AN_ADDRESS = "holding an address, a mailbox, a handle or a long identifier"
HOLDS_A_CREDENTIAL = "holding a credential or a value shaped like one"
HOLDS_A_LAUNCH_ARGUMENT = "holding an argument the run launched the sample with"
HOLDS_A_NAME = "holding a name the record gives an account, a victim or a signer"
NAMES_AN_ACCOUNT = "written like an account or a user's folder"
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
# A dotted name, and the endings private networks use beside those no export carries
# (``network_extractor.host_is_private_use``).
_DOTTED_RE = re.compile(r"(?<![\w-])[\w-]+(?:\.[\w-]+)+")
_PRIVATE_ENDINGS = frozenset({"localdomain", "intra", "private"})
# An account written behind its machine's or its domain's name: one separator (doubled where
# the text is itself an escaped one) and no path around it. Such a name is written in
# capitals; in small letters it is one only behind a word that names an account, which is no
# folder's name (``User Data\\Default`` of a path).
_ACCOUNT_RE = re.compile(
    r"(?<![\w\\/.:%$*?-])([A-Z0-9][A-Z0-9_-]{0,14})\\{1,2}([A-Za-z][\w.$-]*)(?![\w\\/%*?])"
)
_NAMED_ACCOUNT_RE = re.compile(
    r"(?:(?<![\w\\-])(?:user|username|account|login|logon)(?:[ \t]*[:=][ \t]*|[ \t]+)"
    r"|(?<!\S)(?:--?|/)[A-Za-z]{1,24}:)[\"']?"
    r"([A-Za-z0-9][\w-]{0,14})\\{1,2}([A-Za-z][\w.$-]*)(?![\w\\/%*?])",
    re.IGNORECASE,
)
# What ends a path written in a text, beside a word in small letters and a switch, each behind
# a space.
_PATH_ENDS_RE = re.compile(r"[\"'<>|*?\n,;()=]|(?<=\s)(?:[a-z]+(?=\s)|--?[A-Za-z]|/[A-Za-z])")
# The folder of one user, by the folder that holds them. Behind a slash it stands at a path's
# start, written as the systems with such paths write it: ``/users/list`` is an address's part.
_USER_FOLDER_RE = re.compile(
    r"(?:(?<![\w.-])(?i:users|documents and settings)\\{1,4}"
    r"|(?<![\w.-])/(?:mnt/[a-z]/)?(?:Users|home)/)"
    r"([^\\/\s\"'<>|:*?]+)"
)
# What holds the place of a value a user gives: a directive, a variable, a bracket, or a
# word a usage text names it by: one of capitals alone (``--password PASS``) or the kind of
# value that goes there (``--password string``).
_PLACE_HELD_RE = re.compile(
    r"[%$<\[{*]|[A-Z][A-Z_-]*(?![\w!@#$^&*?+=~])"
    r"|(?:string|text|value|word|file|path|name|option|switch|required|optional)(?![\w!@#$%^&*?+=~-])"
)
# A mark before a name, ``@name``, and what follows it on its line. At the start of a
# line with more behind it, it is a command's own (``@echo off``).
_HANDLE_RE = re.compile(
    r"(^[ \t]*)?(?<![\w@./\[<])@[A-Za-z]\w{3,31}(?![\w.@(])([ \t]*\S)?", re.MULTILINE
)
# Groups of capitals or of hexadecimal digits joined by hyphens, as one person's number is
# written; in braces it is a class or an interface of the system.
_GROUPS_RE = re.compile(
    r"(?<![\w{-])(?:[0-9A-Z]{4,12}(?:-[0-9A-Z]{4,12}){2,}|[0-9a-f]{4,12}(?:-[0-9a-f]{4,12}){2,})"
    r"(?![\w}-])"
)
# 32 bytes or more in base64, either alphabet.
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{43,}|[A-Za-z0-9_-]{43,}")
# A switch or a word that names a value, and the value: ``--name value``, ``/name:value``,
# ``name: value``, ``name => value``, ``name=value``.
_SWITCH_RE = re.compile(
    r"(?<![^\s\"'`(\[])(?:--?|/)([A-Za-z][\w-]*)(?:[ \t]+|[:=][ \t]*)([^\s\"'`,;()\]]+)"
)
_NAMED_RE = re.compile(
    r"(?<![\w-])([A-Za-z][\w-]*)[\"']?(?:[ \t]*(:=|=>|->|[:=])[ \t]*|[ \t]+is[ \t]+)"
    r"[\"'`]?([^\s\"'`,;()]+)"
)
# The short forms a password's name has beside those a setting is named by
# (``settings_catalog.names_a_credential_value``), and one with its value behind a space.
_SHORT_FORMS = frozenset({"pwd", "pswd", "psw", "pw", "pword", "passcode", "creds", "cred"})
_BEHIND_A_SPACE_RE = re.compile(
    r"(?<![\w-])(?:password|passwd|passphrase|passcode|pass|pword|pswd|psw|pwd|pw)[ \t]+"
    r"[\"'`]?([^\s\"'`,;()]+)",
    re.IGNORECASE,
)
# Tokens of a public shape no rule by length reads: a number, a colon and 35 characters, and
# an identifier of a key in 20 capitals and digits.
_SHAPED_TOKEN_RE = re.compile(
    r"(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![\w-])|(?<!\w)[A-Z]{4}(?=[A-Z]*\d)[A-Z0-9]{16}(?!\w)"
)
# A name and a value written together: ``account:secret``.
_PAIR_RE = re.compile(r"[A-Za-z][\w.@$\\-]*:([^\s:/\\]{6,})")
_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+")
_WORD_PIECE_RE = re.compile(r"(?:[A-Z]{1,15}|[A-Z]?[a-z]{1,15})?\d?")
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
# The first component of a path or a key, and the authorities every Windows host has: what
# follows one is no account of somebody's.
_NO_DOMAIN = frozenset(
    {
        "software", "system", "sam", "security", "hardware", "classes", "microsoft", "windows",
        "system32", "syswow64", "programdata", "appdata", "users", "temp", "tasks", "drivers",
        "currentversion", "currentcontrolset", "services", "policies", "global", "local",
        "session", "pipe", "device", "bin", "authority", "service", "builtin",
        "hklm", "hkcu", "hkcr", "hku", "hkcc", "root", "cimv2",
    }
)  # fmt: skip
# The user folders every Windows host has.
_EVERY_HOST_S_USER = frozenset({"public", "default", "all", "defaultuser0"})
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
    nothing says which functions those are, or the index left rows out: a text of an own
    function may then be another's too."""
    from malspark.analysis.program_map import index_rows, program_map, row_texts

    held = list(entries)
    known = program_map(held)
    own = set(known.own())
    if not own or known.rows_left_out:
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


def _held_in_others(heads: list[str], others: Iterable[str]) -> set[str]:
    """Those of ``heads`` that stand anywhere in one of the texts ``others``.

    The texts are read once. At each place whose first characters open a head, the last
    head not after the text there in the alphabet is the longest that can stand there, or
    is itself opened by the one that does: every head that opens another is listed with
    it, so each place costs a search by halves and no walk over the heads.
    """
    ordered = sorted({head for head in heads if len(head) >= LEAST_CHARS})
    opening = {head[:LEAST_CHARS] for head in ordered}
    if not ordered:
        return set()
    # For each head, the longest other head that opens it.
    within: dict[str, str] = {}
    chains: dict[str, tuple[str, ...]] = {}
    open_now: list[str] = []
    for head in ordered:
        while open_now and not head.startswith(open_now[-1]):
            open_now.pop()
        if open_now:
            within[head] = open_now[-1]
        open_now.append(head)
        chains[head] = tuple(open_now)
    found: set[str] = set()
    for text in others:
        for at in range(len(text) - LEAST_CHARS + 1):
            if text[at : at + LEAST_CHARS] not in opening:
                continue
            here = text[at : at + MATCHED_CHARS]
            place = bisect_right(ordered, here)
            if not place:
                continue
            chain = chains[ordered[place - 1]]
            low, high = 0, len(chain)
            while low < high:  # the heads of a chain open one another, shortest first
                middle = (low + high) // 2
                low, high = (middle + 1, high) if here.startswith(chain[middle]) else (low, middle)
            if low:
                found.add(chain[low - 1])
    for head in list(found):
        while (shorter := within.get(head)) is not None and shorter not in found:
            found.add(shorter)
            head = shorter
    return found


def own_texts(entries: Iterable[Any], launches: Iterable[str] = ()) -> OwnTexts | None:
    """The texts only the program's own functions refer to; ``None`` where nothing says which
    functions those are, where the index left rows out, or where none is left.

    ``launches`` are the arguments each detonation of the run was started with.
    """
    from malspark.analysis.program_map import index_rows, program_map, row_texts

    held = list(entries)
    known = program_map(held)
    own = set(known.own())
    if not own or known.rows_left_out:
        return None
    mine: dict[str, str] = {}
    others: dict[str, None] = {}
    for address, row in index_rows(held, known.entry):
        for key, text, _cell in row_texts(row):
            if address not in own:
                others[text] = None
            elif key != "decoded_strings":  # which the file holds encoded
                mine.setdefault(text, hex(address))
    elsewhere = _held_in_others([text[:MATCHED_CHARS] for text in mine], others)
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
    """Whether a text holds an address, a host's private name, a handle or an identifier."""
    from malspark.tools.strings import iocs_from_text

    if "://" in text or _LONG_HEX_RE.search(text) or _ONION_RE.search(text):
        return True
    if _SHARE_RE.search(text) or _names_a_private_host(text) or _holds_a_handle(text):
        return True
    if any(any(c.isdigit() for c in found.group()) for found in _GROUPS_RE.finditer(text)):
        return True
    answer = iocs_from_text(text, ["url", "domain", "ip", "email"])
    return bool(answer["iocs"])


def _names_a_private_host(text: str) -> bool:
    from malspark.extractors.network_extractor import host_is_private_use

    return any(
        name.rpartition(".")[2].lower() in _PRIVATE_ENDINGS or host_is_private_use(name)
        for name in _DOTTED_RE.findall(text)
    )


def _holds_a_handle(text: str) -> bool:
    return any(
        found.group(1) is None or found.group(2) is None for found in _HANDLE_RE.finditer(text)
    )


def _names_an_account(text: str) -> bool:
    """Whether a text writes an account behind its domain, or the folder of one user."""
    from malspark.agents._indicator_denylists import IOC_FILE_EXTENSIONS

    for found in _USER_FOLDER_RE.finditer(text):
        name = found.group(1).lower()
        if name not in _EVERY_HOST_S_USER and not _PLACE_HELD_RE.match(name):
            return True
    # What ends a path, read once for every account.
    ends = [found.start() for found in _PATH_ENDS_RE.finditer(text)]
    for pattern in (_ACCOUNT_RE, _NAMED_ACCOUNT_RE):
        for found in pattern.finditer(text):
            domain, name = found.groups()
            if (
                domain.lower() not in _NO_DOMAIN
                and any(c.isalpha() for c in domain)
                and "." + name.rpartition(".")[2].lower() not in IOC_FILE_EXTENSIONS
                # One a word names as an account is one wherever it stands.
                and (
                    pattern is _NAMED_ACCOUNT_RE
                    or not _goes_on_with_a_path(text, found.start(1), ends)
                )
            ):
                return True
    return False


def _goes_on_with_a_path(text: str, at: int, ends: list[int]) -> bool:
    """Whether the name at ``at`` is a further part of a path that began before it, as
    ``Example Vendor\\App`` behind ``HKLM\\Software\\``."""
    place = bisect_right(ends, at - 1)
    began = ends[place - 1] if place else 0
    return text.rfind("\\", began, at) >= 0


def _mixed(value: str) -> bool:
    """Whether a value has letters and, among them, a digit or a mark no word has."""
    value = _DIRECTIVE_RE.sub("", value).rstrip(".,!?:")
    return (
        len(value) >= LEAST_LETTERS
        and any(c.isalpha() for c in value)
        and any(c.isdigit() or c in "!@#$%^&*?+=~" for c in value)
    )


def _names_a_credential(name: str) -> bool:
    from malspark.core.settings_catalog import names_a_credential_value

    return names_a_credential_value(name) or re.split(r"[_-]", name.lower())[-1] in _SHORT_FORMS


def _states_a_credential(text: str) -> bool:
    """Whether a text gives the value of a credential behind its name, or behind an account's.

    A switch takes the word after it, whatever it is; a word before a colon may open a
    sentence (``invalid password: too short``), so its value has to look like one.
    """
    for name, value in _SWITCH_RE.findall(text):
        held = not _PLACE_HELD_RE.match(value) and not value.startswith(("-", "/"))
        if held and _names_a_credential(name):
            return True
    for name, mark, value in _NAMED_RE.findall(text):
        if not _names_a_credential(name) or value.startswith("="):
            continue
        assigned = mark == "=" and not _PLACE_HELD_RE.match(value) and value[0] not in "-/\\"
        if _mixed(value) or (assigned and _words(name) & _SHORT_FORMS):
            return True
    if any(_mixed(value) for value in _BEHIND_A_SPACE_RE.findall(text)):
        return True
    return any(
        (found := _PAIR_RE.fullmatch(token)) is not None and _mixed(found.group(1))
        for token in _TOKEN_RE.findall(text)
    )


def _holds_encoded_bytes(text: str) -> bool:
    """Whether a text holds a run of base64 of 32 bytes or more: both cases and a digit, which
    turn too often for words or the parts of a path."""
    for run in _BASE64_RE.findall(text):
        letters = "".join(c for c in run if c.isalpha())
        if (
            any(c.isdigit() for c in run)
            and any(c.islower() for c in letters)
            and any(c.isupper() for c in letters)
            and len(letters) < 3 * len(_WORD_RE.findall(run))
        ):
            return True
    return False


def _holds_a_credential(text: str) -> bool:
    """Whether a text holds a credential by its written form, its shape, or as a configured one."""
    from malspark.core.settings_masking import masked_written_credentials
    from malspark.pipeline.events import mask_configured_values, reads_as_a_key

    return (
        masked_written_credentials(text) != text
        or mask_configured_values(text) != text
        or _states_a_credential(text)
        or _holds_encoded_bytes(text)
        or _SHAPED_TOKEN_RE.search(text) is not None
        or any(
            reads_as_a_key(part) and not _made_of_words(part)
            for token in _TOKEN_RE.findall(text)
            for part in dict.fromkeys((token, *re.split(r"[:=|]", token)))
        )
    )


def _made_of_words(token: str) -> bool:
    """Whether a run of letters and hyphens is words written together (``DisableRealtimeScan``):
    four letters to a capital or more, where a random run has a capital at every second. So
    is a constant's name: three words or more in one case each, a digit behind one at most
    (``KEX2_GROUP_REQUEST``)."""
    pieces = re.split(r"[-_]", token)
    if len(pieces) > 2 and all(_WORD_PIECE_RE.fullmatch(piece) for piece in pieces):
        return True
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
        elif _names_an_account(text.text):
            left_out[NAMES_AN_ACCOUNT] += 1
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
