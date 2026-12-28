"""Values a revision no longer states, and whether a revision is the answer in force again.

A revision replaces the analyst's answer in force, and what it no longer said
was gone without a trace. The platform records, per analyst, round and claim,
the values of the answer in force that appear nowhere in the revision's whole
text: its answer as written, its claims, their evidence and techniques, its
findings and its disputes. Nothing is asked; the model decides what its
answer is, and the record says what left it.

A claim's values, all read by one reader (:func:`claim_identity`):

- a number in hex (``0x…``) or in decimal, compared as one number, so ``0xf``
  and ``15`` are the same value, and so are ``2,504``, ``2504`` and ``2 504``;
- an ATT&CK technique id, in the claim text or on its technique line;
- a quoted value with no space inside (in backticks or double quotes); quoted
  prose is words, not a value;
- a decompiler's own name for a routine or a label (``FUN_…``), which is an
  address;
- a host or an IP address, a URL that names more than its host, and a file or
  registry path, quoted or not;
- a bare file name with an extension the platform knows
  (``IOC_FILE_EXTENSIONS``), and a whole run of hex digits as long as a hash
  (:data:`_HASH`).

Two claims that differ in one of them are two claims, however many words they
share: the merges of a revision and of a retry read a claim's identity here
too (:func:`subject_values`).

The search is generous about spelling, because the record must be right
whenever it says a value is gone: a decompiler's name (``FUN_``, ``sub_``,
``fcn.``, ``LAB_``, ``loc_``) carries its address under any image base aligned
to 64 KiB, a defanged host or URL is the value it defangs, a registry root is
its short name with or without a colon after it, a path on a drive is written
with either slash, a URL is found with or without its scheme, and ``443,445``,
which may be a list written without spaces, is found as ``443 and 445`` too. A
host, an address, a path or a hash is found only as a whole one, and a quoted name only
as a whole word: ``10.0.0.1`` is not stated by ``10.0.0.12``, nor
``b.example.com`` by ``a.b.example.com``, nor "extra" by "extracted".

``answer_unchanged`` is the debate's convergence test, a fact of the same
kind: a revision whose text is the answer in force again after whitespace
changed nothing.
"""

from __future__ import annotations

import functools
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from malspark.analysis.sandbox_sections import item_ids_in
from malspark.analysis.stated_absence import stated_absences
from malspark.analysis.technique_ids import TECHNIQUE_WORD_RE, is_technique_id
from malspark.schemas.isr_models import revision_name

_HEX = re.compile(r"(?<![0-9A-Za-z_])0x([0-9a-fA-F]+)(?![0-9A-Za-z_])")
_DECIMAL = re.compile(r"(?<![\w.%-])(\d+)(?![\w%]|\.\d)")
_QUOTED = re.compile(r"`([^`\s]{2,})`|\"([^\"\s]{2,})\"")
# A decompiler's own name for a function or a label: a fixed prefix and the
# address in hex.
_DECOMPILER_NAME = re.compile(
    r"(?<![0-9A-Za-z_])(?:fun|sub|fcn|lab|loc|func)[_.]([0-9a-fA-F]{1,16})(?![0-9A-Za-z_])",
    re.IGNORECASE,
)
# Where a loaded image's base may sit: a multiple of 64 KiB. A decompiler's
# name and a claim's address are one address when they differ by a positive
# multiple of it.
_IMAGE_BASE_ALIGNMENT = 0x10000
# A hex value this large or larger is an address a claim names, the floor the
# validation reads a routine's address by; below it, a key, a flag or a count.
LEAST_ADDRESS = 0x100

# A URL as written, its scheme aside: up to whitespace, a quote or a bracket
# that cannot stand in one.
_URL = re.compile(r"\b(?P<scheme>https?|ftp|wss?|tcp|udp)://(?P<rest>[^\s\"'`<>|\\^{}]++)", re.I)
# A drive with either slash after it; "E:/F:" names two drives and no path.
_DRIVE = r"[A-Z]:(?:\\|/(?!/|[A-Z](?![\w\\/.$~-])))"
# A path on a Windows system: a drive with either slash, a ``%VARIABLE%``, a share
# or a registry root, with or without the colon a shell writes after it, then
# everything up to whitespace or a mark no unquoted path holds. The one folder
# with a space most paths go through is read whole.
_WINDOWS_PATH = re.compile(
    rf"(?<![\w\\%])(?:{_DRIVE}|%\w++%\\|\\\\[\w.$-]++\\"
    r"|HKEY_\w++:?+\\|HK(?:LM|CU|CR|U|CC):?+\\)"
    r"(?:Program Files(?: \(x86\))?[\\/])?[^\s\"'`<>|,;]++",
    re.IGNORECASE,
)
# The same path in quotes may hold any space.
_QUOTED_PATH = re.compile(
    rf"[`\"]((?:{_DRIVE}|(?:%\w++%|HKEY_\w++:?+|HK(?:LM|CU|CR|U|CC):?+)\\)"
    r"[^`\"\n]++)[`\"]",
    re.IGNORECASE,
)
# A path of two components or more from the root, or one file name under it. A
# slash after a word character, a dot or another slash ("and/or", "TCP/IP", a
# URL) opens none, so each path is read from its first slash only.
_UNIX_PATH = re.compile(
    r"(?<![\w./:\\@%+~-])/(?:(?:[\w.@%+~-]++/)++[\w.@%+~-]*+|[\w@%+~-]++\.[\w.@%+~-]++)"
)
# A word that may be a file name written alone: a run of the marks one is made
# of, after no mark that puts it inside a path, a host or another word.
_FILE_NAME = re.compile(r"(?<![\w.\\/:@%$~+-])[\w$~][\w.$~+-]*+")
# A whole run of hex digits as long as an MD5, SHA-1, SHA-224, SHA-256,
# SHA-384 or SHA-512.
_HASH = re.compile(
    r"(?<![0-9A-Za-z_])(?:[0-9a-f]{128}|[0-9a-f]{96}|[0-9a-f]{64}|[0-9a-f]{56}|[0-9a-f]{40}"
    r"|[0-9a-f]{32})(?![0-9A-Za-z_])",
    re.IGNORECASE,
)
# What ends the sentence round a value rather than the value.
_AFTER_A_VALUE = ".,;:!?)]}*_"
_REGISTRY_ROOTS = {
    "hkey_local_machine": "hklm",
    "hkey_current_user": "hkcu",
    "hkey_classes_root": "hkcr",
    "hkey_users": "hku",
    "hkey_current_config": "hkcc",
}
_REGISTRY_ROOT = re.compile(r"\b(?:" + "|".join(_REGISTRY_ROOTS) + r")\b")
# A short root with the colon a shell writes after it ("hklm:\\software").
_ROOT_WITH_COLON = re.compile(r"\b(" + "|".join(_REGISTRY_ROOTS.values()) + r"):(?=\\)")
# The start of a path on a drive, folded.
_ON_A_DRIVE = re.compile(r"[a-z]:(?:\\|/(?!/))")
# How many claims' identities are kept: a merge asks one claim's several times.
_IDENTITIES_KEPT = 512
# How many values are kept as they are searched for: a merge looks one up in every block.
_SOUGHT_KEPT = 4096


def _refanged(text: str) -> str:
    """``text`` with the usual defanging undone: ``[.]``, ``(.)``, ``[:]``, ``hxxp``."""
    out = re.sub(r"\[(\.|:)\]|\((\.)\)", lambda m: m.group(1) or m.group(2), str(text or ""))
    return re.sub(r"\bhxxp", "http", out, flags=re.IGNORECASE)


# A number that names a place in the debate rather than states a value: a
# claim, round, step, stage or phase reference ("Claim 14/15", "round 2"), a
# cross-reference to an entry of the answer's own numbering ("#3", "item 3",
# "see #2"), all of which a revision renumbers, and the list number a claim
# opens with ("1." or "(1)"). A number after any other word ("line 75",
# "section 4", "no. 5") is compared as a value, because it may be one:
# recorded only when the revision states that number nowhere.
_REFERENCE_NUMBER = re.compile(
    r"(?i)(?:\b(?:claims?|rounds?|steps?|stages?|phases?|items?)\s*#?|#)\d+"
    r"(?:\s*(?:/|,|&|\+|and|to|-|–)\s*#?\d+)*"
)
# The blank run a line opens with is matched whether a list number follows it or
# not, so a run of empty lines is read once and not from each of them.
_LIST_NUMBER = re.compile(r"(?m)^\s*+(?P<number>\(?\d++[.)](?=\s))?+")
# A number written in groups of three digits ("2,504", "1'048'576"), any decimals
# with it. One group more or less than three digits long makes it a list ("80,443,8080"),
# and so do more than six groups.
_GROUPED_NUMBER = re.compile(
    r"(?<!\d)(?<!\d[,'’])[1-9]\d{0,2}(?:[,'’]\d{3}){1,5}+(?![,'’]?\d)(?:\.\d++)?+"
)
# The same with a space between the groups ("1 000 000"), a no-break or a thin one too.
_SPACED_NUMBER = re.compile(
    r"(?<![\w.,'’%-])(?<!\d[ \u00a0\u2009\u202f])[1-9]\d{0,2}"
    r"(?:[ \u00a0\u2009\u202f]\d{3}){1,5}+(?![.,'’ \u00a0\u2009\u202f]?\d)"
)


def _without_hex_and_ids(text: str) -> str:
    text = _HEX.sub(" ", text)
    text = _DECOMPILER_NAME.sub(" ", text)
    text = TECHNIQUE_WORD_RE.sub(" ", text)
    return re.sub(r"\bev_\d+\b", " ", text)


def _without_list_numbers(text: str) -> str:
    """``text`` with the list number each line opens with (``_LIST_NUMBER``) taken out."""
    return _LIST_NUMBER.sub(lambda m: " " if m.group("number") else m.group(0), text)


def _decimals_in(plain: str) -> tuple[set[int], set[str], set[str]]:
    """The decimal numbers ``plain`` writes: in one run, in groups, and in groups that may be more.

    The one reader of all. A number in groups ("757,440", "1 000 000") is one
    number, given as written with commas, and no part of it is a number of its
    own; one with decimals is none, as one in one run is not. The last are no
    value a claim states, and are found where a value is looked for: one with a
    letter, a sign or a percent mark right beside it ("1,234KB", "TCP-443,445"),
    and one written with spaces that may be two numbers ("757 440").
    """
    grouped: set[str] = set()
    unsure: set[str] = set()

    def _spaced(match: re.Match[str]) -> str:
        whole = re.sub(r"\s", ",", match.group(0))
        if ",0" in whole:
            # No number of a list opens with a zero.
            return whole
        unsure.add(whole)
        return match.group(0)

    plain = _SPACED_NUMBER.sub(_spaced, plain)

    def _one(match: re.Match[str]) -> str:
        whole = re.sub(r"['’]", ",", match.group(0))
        before = plain[match.start() - 1] if match.start() else " "
        after = plain[match.end()] if match.end() < len(plain) else " "
        # A mark no number is read in, nor in what stands before it ("0.445,445.5").
        mark = "0_"
        if "." in whole:
            return mark
        if _wordlike(before) or before in ".%-" or _wordlike(after) or after == "%":
            unsure.add(whole)
            return mark
        grouped.add(whole)
        return " "

    rest = _GROUPED_NUMBER.sub(_one, plain)
    return {int(n) for n in _DECIMAL.findall(rest)}, grouped, unsure


def _group_parts(value: str) -> tuple[int, ...]:
    """The numbers of ``value``, written in groups, where it may be a list of them, else none.

    A list writes no number with a leading zero: "8,080" is a number and no list.
    """
    parts = value.split(",")
    return () if any(part[0] == "0" for part in parts) else tuple(int(part) for part in parts)


def _stated_decimals(text: str) -> set[str]:
    """The decimal numbers a claim states as values, references and list numbers aside."""
    plain = _without_list_numbers(_REFERENCE_NUMBER.sub(" ", _without_hex_and_ids(text)))
    single, grouped, _unsure = _decimals_in(plain)
    return {str(n) for n in single} | grouped


@dataclass(frozen=True)
class ClaimIdentity:
    """Every distinguishing value one claim names, as :func:`claim_identity` reads them.

    ``numbers`` hold hex as ``0x…`` and decimals as digits, one written in
    groups of three with its commas ("757,440"), ``techniques`` the
    ids; ``quoted``, ``names`` (a decompiler's), ``network`` (hosts, addresses
    and URLs), ``files`` (paths and file names) and ``hashes`` are ``{the value
    folded: as the claim wrote it}``.
    """

    numbers: frozenset[str]
    techniques: frozenset[str]
    quoted: Mapping[str, str]
    names: Mapping[str, str]
    network: Mapping[str, str]
    files: Mapping[str, str]
    hashes: Mapping[str, str]

    @property
    def places(self) -> dict[str, str]:
        """Every host, address, URL, path, file name and hash."""
        return {**self.files, **self.hashes, **self.network}


def _places_in(plain: str) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """What ``plain`` names on the network, its paths and file names, and its hashes.

    Each folded, with the value as written. A URL that names no more than its
    host is that host, and one written with a closing slash is the one without.
    Any user name and password a URL carries is no part of the value. A URL's
    own host is not a second value, nor is a path's file name or a hash one of
    them holds. Linear in the text.
    """
    from malspark.agents._indicator_denylists import IOC_FILE_EXTENSIONS
    from malspark.pipeline.validation import network_values_in

    network: dict[str, str] = {}
    files: dict[str, str] = {}

    def _url(match: re.Match[str]) -> str:
        host, slash, path = match.group("rest").partition("/")
        host = host.rpartition("@")[2]
        path = path.rstrip(_AFTER_A_VALUE)
        if not slash:
            host = host.rstrip(_AFTER_A_VALUE)
        if not path and "?" not in host:
            return f" {host} "
        written = f"{match.group('scheme')}://{host}{slash}{path}"
        network.setdefault(written.casefold().rstrip("/"), written)
        return " "

    def _file(match: re.Match[str]) -> str:
        written = match.group(0).rstrip(_AFTER_A_VALUE)
        stem, dot, extension = written.casefold().rpartition(".")
        if not stem or f"{dot}{extension}" not in IOC_FILE_EXTENSIONS:
            return match.group(0)
        if written.casefold() not in network:
            files.setdefault(written.casefold(), written)
        return " "

    rest = _URL.sub(_url, plain)
    for match in _QUOTED_PATH.finditer(rest):
        written = match.group(1).strip()
        files.setdefault(written.casefold(), written)
    rest = _QUOTED_PATH.sub(" ", rest)
    for pattern in (_WINDOWS_PATH, _UNIX_PATH):
        for match in pattern.finditer(rest):
            written = match.group(0).rstrip(_AFTER_A_VALUE)
            files.setdefault(written.casefold(), written)
        rest = pattern.sub(" ", rest)
    for _kind, value in network_values_in(rest):
        network.setdefault(value.casefold(), value)
    rest = _FILE_NAME.sub(_file, rest)
    hashes = {m.group(0).casefold(): m.group(0) for m in _HASH.finditer(rest)}
    return network, files, hashes


@functools.lru_cache(maxsize=_IDENTITIES_KEPT)
def claim_identity(text: str, technique_id: str = "") -> ClaimIdentity:
    """The one reading of what identifies a claim (:class:`ClaimIdentity`)."""
    plain = _refanged(text)
    techniques = set(TECHNIQUE_WORD_RE.findall(plain))
    if technique_id and is_technique_id(technique_id.strip()):
        techniques.add(technique_id.strip())
    quoted: dict[str, str] = {}
    for match in _QUOTED.finditer(plain):
        written = (match.group(1) or match.group(2) or "").strip()
        if len(written) >= 2:
            quoted[written.casefold()] = written
    network, files, hashes = _places_in(plain)
    return ClaimIdentity(
        numbers=frozenset(
            {f"0x{int(m.group(1), 16):x}" for m in _HEX.finditer(plain)} | _stated_decimals(plain)
        ),
        techniques=frozenset(techniques),
        quoted=quoted,
        names={m.group(0).casefold(): m.group(0) for m in _DECOMPILER_NAME.finditer(plain)},
        network=network,
        files=files,
        hashes=hashes,
    )


def claim_values(text: str, technique_id: str | None = "") -> frozenset[str]:
    """Every value a claim states (:func:`claim_identity`), as two are compared."""
    read = claim_identity(str(text or ""), str(technique_id or ""))
    return frozenset({*read.numbers, *read.techniques, *read.quoted, *read.names, *read.places})


def measured_values(text: str, technique_id: str | None = "") -> frozenset[str]:
    """The values a restatement is measured by: numbers, technique ids and quoted values.

    A host or a path two claims share says where both look, not that one
    writes the other again: such a value tells claims apart
    (:func:`subject_values`) and never makes two one.
    """
    read = claim_identity(str(text or ""), str(technique_id or ""))
    return frozenset({*read.numbers, *read.techniques, *read.quoted})


def subject_values(text: str) -> dict[str, str]:
    """What a claim is about beside its addresses: ``{value: as written}``, sorted.

    Its hosts, network addresses, URLs, paths, file names, hashes and quoted
    names. A quoted number, address, technique id or ledger id is read as what
    it is, not as a name, and so is a quotation that holds a host, a file name
    or a hash.
    """
    read = claim_identity(str(text or ""), "")
    names = {
        value: written
        for value, written in read.quoted.items()
        if _sought(value).number is None
        and not _HEX.fullmatch(value)
        and not _DECOMPILER_NAME.fullmatch(value)
        and not is_technique_id(written.upper())
        and not _EVIDENCE_ID.fullmatch(value)
        and not claim_identity(written).places
    }
    return dict(sorted({**names, **read.places}.items()))


# The kinds a corrected value and the value it corrects are both of
# (:func:`subject_kinds`).
ON_THE_NETWORK = "network"
ON_THE_HOST = "host"
NAMED = "name"
IN_PARTS = "name in parts"
HASH = "hash"


def subject_kinds(text: str) -> dict[str, str]:
    """The kind of each value :func:`subject_values` reads in ``text``.

    A place on the network (a host, an address, a URL), a place on the host (a
    path, a file name), a quoted name, or a hash. A quoted name written in
    parts, as a path or a file name is, is of a kind of its own: it may be a
    file whose extension the platform does not know.
    """
    read = claim_identity(str(text or ""), "")
    kinds: dict[str, str] = {}
    for value in subject_values(text):
        if value in read.network:
            kinds[value] = ON_THE_NETWORK
        elif value in read.hashes:
            kinds[value] = HASH
        elif value in read.places:
            kinds[value] = ON_THE_HOST
        else:
            kinds[value] = IN_PARTS if _sought(value).whole else NAMED
    return kinds


def _holds_a_second_path(value: str) -> bool:
    """Whether a path starts inside ``value``, past its own start: a command line's argument.

    Two backslashes open one only after whitespace, ``=`` or ``:``: elsewhere they
    are a separator written twice.
    """
    return any(
        match.start() > 0 and (match.group(0)[:2] != "\\\\" or value[match.start() - 1] in " \t=:")
        for pattern in (_WINDOWS_PATH, _UNIX_PATH)
        for match in pattern.finditer(value)
    )


def file_names(text: str) -> dict[str, str]:
    """``{path: its last component}`` of each path ``text`` names that ends in a file's name.

    A registry key ends in the name of a key or a value, no file's, a path
    written with a closing separator in a folder's, and a quoted command line
    that holds a second path in its argument's: none is one of them.
    Values as :func:`subject_values` gives them.
    """
    found: dict[str, str] = {}
    for value in claim_identity(str(text or ""), "").files:
        path = _comparable(value)
        root = path.partition("\\")[0]
        name = re.split(r"[\\/]", path)[-1]
        registry = root in _REGISTRY_ROOTS.values() or root.startswith("hkey_")
        if name and name != path and not registry and not _holds_a_second_path(value):
            found[value] = name
    return found


def words_beside_values(text: str) -> frozenset[str]:
    """The content words of ``text`` that are part of no value it names."""
    read = claim_identity(str(text or ""), "")
    named = [*read.numbers, *read.techniques, *read.quoted.values(), *read.places.values()]
    beside = _DECOMPILER_NAME.sub(" ", _HEX.sub(" ", _refanged(text)))
    return content_words(beside) - content_words(" ".join(named))


@dataclass(frozen=True)
class _Searched:
    numbers: set[int]
    names: set[int]
    techniques: set[str]
    folded: str
    # Each address stated, as its offset in 64 KiB.
    offsets: frozenset[int] = frozenset()
    # Each whole run of hex digits as long as a hash.
    hashes: frozenset[str] = frozenset()
    # Each part of a number written in groups that may be a list.
    parts: frozenset[int] = frozenset()
    # Each number stated in groups and in no other way.
    in_groups: frozenset[int] = frozenset()


def _comparable(text: str) -> str:
    """``text`` as a value is searched for in it: folded, one spelling per registry root."""
    folded = re.sub(r"\\{2,}", lambda _m: "\\", str(text).casefold())
    folded = _REGISTRY_ROOT.sub(lambda m: _REGISTRY_ROOTS[m.group(0)], folded)
    return _ROOT_WITH_COLON.sub(r"\1", folded)


def _searched(text: str) -> _Searched:
    plain = _refanged(text)
    numbers = {int(m.group(1), 16) for m in _HEX.finditer(plain)}
    names = {int(m.group(1), 16) for m in _DECOMPILER_NAME.finditer(plain)}
    offsets = frozenset(n % _IMAGE_BASE_ALIGNMENT for n in numbers | names if n >= LEAST_ADDRESS)
    single, whole, unsure = _decimals_in(_without_hex_and_ids(plain))
    grouped = whole | unsure
    numbers |= single
    in_groups = frozenset(int(value.replace(",", "")) for value in grouped) - numbers
    numbers |= in_groups
    return _Searched(
        numbers=numbers | names,
        names=names,
        techniques=set(TECHNIQUE_WORD_RE.findall(plain)),
        folded=_comparable(plain),
        offsets=offsets,
        hashes=frozenset(m.group(0).casefold() for m in _HASH.finditer(plain)),
        parts=frozenset(part for value in grouped for part in _group_parts(value)),
        in_groups=in_groups,
    )


def _wordlike(char: str) -> bool:
    return char.isalnum() or char == "_"


def _ends_there(value: str, folded: str, at: int) -> bool:
    """Whether the ``value`` found at ``at`` is a whole host, address or path there."""
    before = folded[at - 1] if at else " "
    if _wordlike(value[0]) and (_wordlike(before) or before in ".-"):
        return False
    after = folded[at + len(value) : at + len(value) + 2]
    if not after or not _wordlike(value[-1]):
        return True
    return not (_wordlike(after[0]) or (after[0] in ".-" and _wordlike(after[1:] or " ")))


@functools.lru_cache(maxsize=_SOUGHT_KEPT)
def _whole_word(value: str) -> re.Pattern[str]:
    """``value`` where no letter, digit or underscore stands right beside a letter of it.

    An end of ``value`` that is another character is bounded already.
    """
    before = r"(?<!\w)" if _wordlike(value[0]) else ""
    after = r"(?!\w)" if _wordlike(value[-1]) else ""
    return re.compile(before + re.escape(value) + after)


def _written_in(value: str, folded: str, whole: bool) -> bool:
    """Whether ``folded`` writes ``value``: a name as a whole word, a host or a path as a whole one.

    ``value`` and ``whole`` as :func:`_sought` reads them. One pass over the
    text per value.
    """
    if not whole:
        return value in folded and (not value or _whole_word(value).search(folded) is not None)
    at = folded.find(value)
    while at >= 0:
        if _ends_there(value, folded, at):
            return True
        at = folded.find(value, at + 1)
    return False


@dataclass(frozen=True)
class _Sought:
    """How a text is searched for one value: what it is, and as what it is looked up.

    ``number`` is the value of a hex or decimal number, ``listed`` the numbers
    of one written in groups that may be a list, ``address`` the value of a
    decompiler's name; ``text`` any other value as it is searched for, and
    ``whole`` whether it is one of several parts (a host, a path). A path
    ``on_a_drive`` is looked for with either slash, and held with backslashes.
    """

    technique: bool = False
    hash: str = ""
    hexadecimal: bool = False
    number: int | None = None
    listed: tuple[int, ...] = ()
    address: int | None = None
    text: str = ""
    whole: bool = False
    on_a_drive: bool = False


@functools.lru_cache(maxsize=_SOUGHT_KEPT)
def _sought(value: str) -> _Sought:
    """``value`` read once as :func:`_is_stated` looks for it in every text."""
    if is_technique_id(value):
        return _Sought(technique=True)
    if _HASH.fullmatch(value):
        return _Sought(hash=value.casefold())
    named = _DECOMPILER_NAME.fullmatch(value)
    if named is not None:
        return _Sought(address=int(named.group(1), 16))
    if re.fullmatch(r"0x[0-9a-f]+", value):
        return _Sought(number=int(value, 16), hexadecimal=True)
    if value.isdecimal():
        # A decimal number; a superscript or circled digit is a digit and no number.
        return _Sought(number=int(value))
    if _GROUPED_NUMBER.fullmatch(value) and _decimals_in(value)[1] == {value}:
        return _Sought(number=int(value.replace(",", "")), listed=_group_parts(value))
    text = _comparable(value)
    if _ON_A_DRIVE.match(text):
        return _Sought(text=text.replace("/", "\\"), whole=True, on_a_drive=True)
    if "://" in text:
        text = text.partition("://")[2]
    return _Sought(text=text, whole=bool(text) and any(mark in text for mark in "./\\:"))


def _number_is_in(sought: _Sought, searched: _Searched) -> bool:
    """Whether a text writes the number, by itself or in a list written without spaces.

    One in groups that may be such a list is also written where each of its
    numbers stands, by itself or in such a list, in any order.
    """
    if sought.number in searched.numbers or sought.number in searched.parts:
        return True
    return bool(sought.listed) and all(
        part in searched.numbers or part in searched.parts for part in sought.listed
    )


def _is_stated(value: str, searched: _Searched) -> bool:
    sought = _sought(value)
    if sought.technique:
        return value in searched.techniques
    if sought.hash:
        return sought.hash in searched.hashes
    if (address := sought.address) is not None:
        return address in searched.numbers or (
            address >= LEAST_ADDRESS and address % _IMAGE_BASE_ALIGNMENT in searched.offsets
        )
    if (number := sought.number) is not None:
        if _number_is_in(sought, searched):
            return True
        return any(
            name > number and (name - number) % _IMAGE_BASE_ALIGNMENT == 0
            for name in searched.names
        )
    folded = searched.folded.replace("/", "\\") if sought.on_a_drive else searched.folded
    return _written_in(sought.text, folded, sought.whole)


def _whole_text(revision: Any, answer: str) -> str:
    """Everything a revision states: answer, claims, evidence, techniques, findings, disputes."""
    parts: list[str] = [str(answer or ""), str(getattr(revision, "answer_text", "") or "")]
    for claim in getattr(revision, "claims", None) or []:
        parts.append(str(getattr(claim, "claim", "") or ""))
        parts.append(str(getattr(claim, "evidence_ref", "") or ""))
        parts.append(str(getattr(claim, "technique_id", "") or ""))
    for finding in getattr(revision, "findings", None) or []:
        parts.append(str(getattr(finding, "title", "") or ""))
        parts.append(str(getattr(finding, "detail", "") or ""))
        parts.extend(str(t) for t in getattr(finding, "technique_ids", None) or [])
    parts.extend(str(item) for item in getattr(revision, "dissent_items", None) or [])
    return "\n".join(parts)


@dataclass(frozen=True)
class DroppedValues:
    """The values of one claim of the answer in force a revision states nowhere."""

    claim: str
    missing: tuple[str, ...]


def values_as_written(text: str, technique_id: str | None = "") -> dict[str, str]:
    """``{value: as the claim wrote it}`` for each value :func:`claim_values` reads.

    A quoted value, a host or a path is compared without case, and the record
    writes it as the claim did: a value folded to lower case is a different
    string to every mask that matches a configured value exactly. The values
    come sorted, so the record lists them in the same order in every process.
    """
    read = claim_identity(str(text or ""), str(technique_id or ""))
    written = {value: value for value in (*read.numbers, *read.techniques)}
    written.update({**read.places, **read.names, **read.quoted})
    return dict(sorted(written.items()))


def dropped_claims(
    in_force: Any, revision: Any, answer: str = "", revision_round: int | None = None
) -> list[tuple[Any, tuple[str, ...]]]:
    """Each claim of ``in_force``, by itself, with the values ``revision`` states nowhere.

    The claim object, never its sentence alone: a technique list split on
    commas gives several claims one sentence, and each is its own claim with
    its own id. The values are as the claim wrote them (:func:`values_as_written`).
    """
    if in_force is None or revision is None:
        return []
    searched = _searched(_whole_text(revision, answer))
    out: list[tuple[Any, tuple[str, ...]]] = []
    for claim in getattr(in_force, "claims", None) or []:
        written = values_as_written(
            str(getattr(claim, "claim", "") or ""), getattr(claim, "technique_id", None) or ""
        )
        if revision_round is not None:
            written.pop(str(int(revision_round)), None)
        missing = tuple(written[v] for v in sorted(written) if not _is_stated(v, searched))
        if missing:
            out.append((claim, missing))
    return out


def dropped_values(
    in_force: Any, revision: Any, answer: str = "", revision_round: int | None = None
) -> list[DroppedValues]:
    """Each claim of ``in_force`` with values ``revision`` states nowhere, in order.

    The round's own number is never one of them: a claim that names its round
    states no value by it.
    """
    if in_force is None or revision is None:
        return []
    searched = _searched(_whole_text(revision, answer))
    dropped: list[DroppedValues] = []
    for claim in getattr(in_force, "claims", None) or []:
        values = claim_values(
            str(getattr(claim, "claim", "") or ""), getattr(claim, "technique_id", None) or ""
        )
        if revision_round is not None:
            values = values - {str(int(revision_round))}
        missing = tuple(sorted(v for v in values if not _is_stated(v, searched)))
        if missing:
            dropped.append(
                DroppedValues(claim=str(getattr(claim, "claim", "") or ""), missing=missing)
            )
    return dropped


def defanged(text: str) -> str:
    """``text`` with the network values it names written defanged, for a sentence a reader sees."""
    from malspark.pipeline.validation import network_values_in
    from malspark.reporting.defang import defang_text

    return defang_text(text, [(value, kind) for kind, value in network_values_in(text)])


def dropped_values_sentence(name: str, revision_round: int, dropped: DroppedValues) -> str:
    """The run summary's sentence for one claim's values, its network values defanged."""
    return defanged(
        f"The {name} analyst's {revision_name(revision_round)} states nowhere "
        f"{', '.join(dropped.missing)}, which its answer in force stated in the claim "
        f'"{dropped.claim}".'
    )


_EVIDENCE_ID = re.compile(r"\bev_\d+\b", re.IGNORECASE)
# The words a claim says something is not so with: two claims that differ in
# them differ in what they claim, whatever else they share.
_NEGATORS = frozenset(
    {
        "not",
        "no",
        "never",
        "none",
        "nor",
        "neither",
        "without",
        "absent",
        "unconfirmed",
        "unobserved",
        "cannot",
        "nothing",
        "nowhere",
    }
)
# A word as a claim writes it: letters, digits and the joiners an identifier,
# a file name or a host name holds inside it.
_WORD = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.\-']*[A-Za-z0-9])?")
# Confidence is compared in steps of this size: two values in one step are the
# same confidence, any other two a change.
CONFIDENCE_STEP = 0.05
# The key of one claim: values, entry and sandbox item ids, those of them cited for an absence,
# technique, negators, confidence step, technical terms, and the content words in the order of
# :func:`words_as_said`.
ClaimKey = tuple[
    frozenset[str],
    frozenset[str],
    frozenset[str],
    str,
    tuple[str, ...],
    int | None,
    frozenset[str],
    tuple[str, ...],
]
# Words that carry no fact of a claim: articles, prepositions, conjunctions,
# pronouns and forms of "be", "have" and "do". Anything else a claim writes
# (a noun, a verb, an adjective, a number word, a modal, a polarity word) is
# a content word, and a change of one is a change of the claim. "or", "nor"
# and "but" are content words: "RC4 and XOR" against "RC4 or XOR" is a change.
_STOPWORDS = frozenset(
    {
        "a", "an", "the", "of", "to", "in", "on", "at", "by", "for", "with", "from",
        "into", "onto", "as", "and", "so", "than", "then", "also",
        "is", "are", "was", "were", "be", "been", "being", "am",
        "has", "have", "had", "having", "do", "does", "did",
        "it", "its", "this", "that", "these", "those", "which", "who", "whom", "whose",
        "there", "here", "they", "them", "their", "he", "she", "his", "her", "we", "our",
        "us", "i", "you", "your", "itself", "themselves",
    }
)  # fmt: skip
# The stopwords that say which way a claim's action goes: "created by
# explorer.exe" against "created explorer.exe".
_DIRECTION_WORDS = frozenset({"by", "from", "into"})


def _folded_word(word: str) -> str:
    """A word lower-cased, its plural ending off ("strings" is "string", "entries" "entry")."""
    w = word.lower()
    if len(w) > 3 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 3 and w.endswith(("ches", "shes", "sses", "xes", "zes")):
        return w[:-2]
    if len(w) > 2 and w.endswith("s") and not w.endswith(("ss", "us", "is")):
        return w[:-1]
    return w


def _content_word(word: str) -> str:
    """A word as :func:`content_words` holds it, folded, or ``""`` for a stopword."""
    lower = word.lower()
    # The stopword test reads the word as written first: "was", "has" and
    # "does" are stopwords, and folded they would not be.
    if lower in _STOPWORDS:
        return ""
    folded = _folded_word(lower)
    return "" if folded in _STOPWORDS else folded


def content_words(text: str) -> frozenset[str]:
    """A claim's content words: every word, folded, but the stopwords (:data:`_STOPWORDS`)."""
    return frozenset(w for w in map(_content_word, _WORD.findall(text)) if w)


def words_in_order(text: str) -> tuple[str, ...]:
    """A claim's content words in the order it writes them, its direction words among them.

    What acts on what, and what a "not" denies, is said by the order alone:
    "a.exe injects into b.exe" and "b.exe injects into a.exe" hold the same
    words.
    """
    kept = (
        word.lower() if word.lower() in _DIRECTION_WORDS else _content_word(word)
        for word in _WORD.findall(text)
    )
    return tuple(w for w in kept if w)


# A range of plain numbers between two spaces: "450 to 599", "450-599".
_RANGE = re.compile(r"(?<!\S)[0-9]+(?:\.[0-9]+)?(?: to |-)[0-9]+(?:\.[0-9]+)?(?!\S)", re.IGNORECASE)


def words_as_said(text: str) -> tuple[str, ...]:
    """:func:`words_in_order`, but for two parts at a claim's end that may stand either way round.

    The parts are a preposition with one word ("between requests") and a range of plain
    numbers with one word ("450 to 599 seconds"). The word before them is a content word
    and no preposition, and the claim holds no other range and no negator. The range is
    read first. Every other claim is read in the order it is written.
    """
    from malspark.reporting.absence_answers import PREPOSITIONS

    said = " ".join(_WORD.findall(text))
    ranges = list(_RANGE.finditer(said))
    if len(ranges) == 1 and not _negators(text):
        before, after = said[: ranges[0].start()].split(), said[ranges[0].end() :].split()
        last, opener = before[-3:-1] if len(before) > 2 else ("", "")
        if (
            len(after) == 1
            and opener.lower() in PREPOSITIONS
            and last.lower() not in PREPOSITIONS
            and _content_word(last)
        ):
            said = " ".join([*before[:-2], ranges[0].group(), *after, *before[-2:]])
    return words_in_order(said)


def _technical(word: str) -> bool:
    """Whether a word names a technical thing: an acronym, an identifier, a name with a digit.

    "RC4", "XOR", "CreateMutexW", "FUN_1400", "a.dll" are; "Strings",
    "decodes" are not.
    """
    if any(c.isdigit() for c in word) or any(c in "_." for c in word):
        return True
    letters = [c for c in word if c.isalpha()]
    if len(letters) >= 2 and all(c.isupper() for c in letters):
        return True
    return any(c.isupper() for c in word[1:])


def _negators(text: str) -> tuple[str, ...]:
    words = [w.lower() for w in _WORD.findall(text)]
    found = [w for w in words if w in _NEGATORS or w.endswith("n't")]
    return tuple(sorted(found))


def _confidence_step(claim: Any) -> int | None:
    value = getattr(claim, "confidence", None)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return int(round(float(value) / CONFIDENCE_STEP))


def claim_substance(isr: Any, *, absences: bool = True) -> Counter[ClaimKey]:
    """What an answer's claims state, wording aside, one key per claim.

    A claim's key holds everything that changes what it claims:
    :func:`claim_values` (numbers, hex addresses, technique ids, quoted
    values), the ids of the entries and of the sandbox items its evidence line
    cites, those of them it cites for
    what is not in them (``stated_absence``; left out of every key with
    ``absences`` false), its technique, the
    negators it writes ("not", "no", "never", "without", a word ending
    "n't"), its confidence in steps of :data:`CONFIDENCE_STEP`, and its
    technical terms (acronyms, identifiers, names holding a digit, folded:
    "RC4" against "XOR"), and its content words in their order
    (:func:`words_as_said`: every word but the stopwords, case and plural
    folded, with "by", "from" and "into" kept, so "three" against "four",
    "explorer" against "svchost", "packed" against "unpacked" or "created by"
    against "created" is a change). Two claims are one key only when all of
    these are equal: punctuation or another stopword is wording, and so is
    which comes first of a range of numbers with one word and a preposition
    with one word at the claim's end ("sleeps 450 to 599 seconds between
    requests" against "sleeps between requests 450 to 599 seconds"), in the
    one form :func:`words_as_said` names. Any other word
    order is a change, since order alone can say what acts on what; the order
    of the claims themselves is not compared.
    """
    keys: Counter[ClaimKey] = Counter()
    for claim in getattr(isr, "claims", None) or []:
        text = str(getattr(claim, "claim", "") or "")
        technique = str(getattr(claim, "technique_id", "") or "").strip()
        evidence = str(getattr(claim, "evidence_ref", ""))
        keys[
            (
                claim_values(text, technique),
                frozenset(
                    [*(i.lower() for i in _EVIDENCE_ID.findall(evidence)), *item_ids_in(evidence)]
                ),
                (stated_absences(evidence) if absences else None) or frozenset(),
                technique,
                _negators(text),
                _confidence_step(claim),
                frozenset(w.lower() for w in _WORD.findall(text) if _technical(w)),
                words_as_said(text),
            )
        ] += 1
    return keys


def unchanged_in_substance(in_force: Any, revision: Any) -> bool:
    """Whether a revision states the claims in force again, wording aside (:func:`claim_substance`).

    An answer with no claim is not one: it states nothing to compare. Any
    claim whose key cannot be read makes the round not reworded.
    """
    try:
        before = claim_substance(in_force)
        return bool(before) and before == claim_substance(revision)
    except Exception:  # noqa: BLE001 — unsure is a change
        return False


def changed_anywhere(in_force: Any, revision: Any) -> bool:
    """Whether a revision changed what any of its claims states, anywhere in its answer.

    Read by :func:`claim_substance`, the key the ``reworded`` route reads,
    claim for claim and with counts: a claim added or removed, or one whose
    values, cited entries, technique, negators, confidence step, technical
    terms or content words in their order differ, is a change, whatever
    entries or places it cites ("Emotet" against "Qakbot", one C2 address against another,
    "RC4" against "AES"). A claim that names none of a line's entries may
    still be the analyst's new answer to it. The order of the claims, which
    comes first of a range and a preposition, each with one word, at a claim's
    end (the one form of :func:`words_as_said`), punctuation and stopwords are not a change; any
    other rewording is, which
    keeps the debate going rather than ending it on a move it missed. Unsure is a
    change: an answer whose claims cannot be read states nothing to compare.
    """
    try:
        for answer in (in_force, revision):
            if not isinstance(getattr(answer, "claims", None), list):
                return True
        return claim_substance(in_force) != claim_substance(revision)
    except Exception:  # noqa: BLE001 — unsure is a change
        return True


def answer_unchanged(in_force: str, revision: str) -> bool:
    """Whether a revision's text is the answer in force again, whitespace aside."""
    before = " ".join(str(in_force or "").split())
    after = " ".join(str(revision or "").split())
    return bool(before) and before == after
