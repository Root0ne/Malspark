"""Host values the analysis states, checked value by value before any surface exports one.

The report model lists the identifiers a responder could look a host up by
(``TechnicalAnalysis.host_identifiers``): it types each one with the closed
vocabulary of ``data/host_identifier_kinds_v1.json`` and says what the evidence
shows the sample doing with it (``use``). The model decides what a value is;
this module checks, in code, whether the platform may export it. A row is
exported, as source ``analysis`` ("stated by the analysis"), only when every
one of these holds:

* **A typed kind with an object on some surface.** A mutex, a file path, a
  file name, a folder, a registry key or value, a scheduled task, a service, a
  named pipe or an alternate data stream. ``string`` and ``template`` name no
  host object; a free-text kind (a report stored before the vocabulary) is read
  and printed as written and never exported.
* **Created or written.** The model says the evidence shows the sample creating
  or writing it (``creates/writes``), or says it is not shown and the program's
  own code holds the whole command that creates it (``own_commands``, recorded as
  ``HostIdentifier.created_in``); a value it only reads or checks is every
  host's (a known folder's name, a key Windows keeps).
* **Whole in an entry it cites.** Code found the value whole in at least one of
  the ledger entries the row cites, when the composer applied the section
  (:func:`held_in_cited`, recorded as ``HostIdentifier.held_in``), or, where
  nothing but its ends is missing, inside a longer run of letters or digits
  (strings stored one behind the other without a gap, :func:`place_among_joined_strings`;
  ``HeldScan.inside``, recorded as ``HostIdentifier.held_inside``), which its answer
  says; a value that may be a longer one cut short, or is held only by an entry the
  row does not cite, is not.
  A name, a folder or a file name counts only where both its ends are a value
  delimiter (:func:`delimited_in`): never a word of running text, never a
  URL's path; a path component and a stream after its file's name count.
* **A registry key or value, not a piece of a command.** One written the way
  ``reg`` takes it (``<key> /v <name>``) is brought to the key or the value the
  record of that write names, and one no record settles is not exported
  (:func:`command_piece`), unless a cited entry lists that very text as a key
  or value of its own (:func:`with_held_in`).
* **Not a template.** A value holding a format placeholder (``%x``, ``%s``,
  ``{0}``) is a pattern the code fills in, which no log records whole.
* **Not every host's.** Not a path made only of drives, names Windows gives
  its own folders and a profile name, a file Windows ships, a key or value
  every installation has, a setting of Windows by its key and name,
  a service's settings subkey, Windows' own service,
  pipe or stream, an object namespace or a word of a task definition
  (``data/host_benign_locations_v1.json``, declared data about Windows itself,
  each list with its criterion), and not the sample as the sandbox holds it (a
  file named by its digest or by the name it was submitted under).
* **A verdict that publishes.** Not Benign, and stated with a confidence, as a
  call binding's value is asked.
* **Not a service on the statement alone.** A service row every check above lets
  through is still refused: the statement does not tell a service the sample
  installed from one that already existed. The command that creates it, whole in
  the program's own code, does.

A name ordinary software also gives its own tasks and files (the
catalogue's ``generic_names``) is exported with a note that it may match
ordinary software (:func:`listed_only`): listed, and never a matcher on its
own.

Bounds: at most :data:`MAX_STATED_ROWS` rows of a report are read, at most
:data:`MAX_CITED` cited entries of a row, and a value longer than
:data:`MAX_VALUE_CHARS` is refused unread. The checks are linear in the value;
the whole-value check reads only the cited entries the run's text index says
may hold the value, each once; a URL is looked for at most ``_URL_LOOKBACK``
characters before an occurrence.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property, lru_cache
from typing import Any, NamedTuple

from malspark.agents._indicator_denylists import IOC_FILE_EXTENSIONS
from malspark.core.paths import resolve_data
from malspark.reporting.dedupe import (
    full_hive,
    hive_names,
    indicator_fingerprint,
    registry_command_write,
    registry_operands,
    registry_record,
    selected_control_set,
)
from malspark.reporting.own_command_words import ON_NAMED_HOST
from malspark.reporting.own_commands import OwnCommands, own_commands, task_name
from malspark.reporting.own_texts import OwnRows, own_rows

DEFAULT_KINDS = "data/host_identifier_kinds_v1.json"
DEFAULT_CATALOGUE = "data/host_benign_locations_v1.json"

# The source an IOC row of a value the analysis states is recorded under.
ANALYSIS_SOURCE = "analysis"
# The one use that is exported.
CREATES_OR_WRITES = "creates/writes"
# The use the program's own code may show all the same (``own_commands``).
NOT_SHOWN = "not shown"

# How many rows of a report's identifier table are read, how many cited
# entries of one row, and the longest value checked. A Windows path may be
# longer than this, but no host value a responder searches for is.
MAX_STATED_ROWS = 256
MAX_CITED = 16
MAX_VALUE_CHARS = 1024

# The note an exported generic name carries on every surface: it is listed
# (``/iocs``, MISP with ``to_ids`` off) and never becomes a matcher on its own
# (no YARA string, Sigma selection, Suricata content or STIX indicator).
GENERIC_NOTE = (
    "a name ordinary software also uses, so expect false positives; listed, never matched on alone"
)


def listed_only(answer: Any) -> bool:
    """Whether a published row is listed only: its answer carries :data:`GENERIC_NOTE`.

    Every consumer that turns a published value into a matcher asks this and
    leaves such a row out.
    """
    return GENERIC_NOTE in str(answer or "")


# What an exported value of a kind STIX has no object for says.
NO_STIX_OBJECT = "no STIX object for this kind; carried by /iocs, MISP and Sigma"
# The same of a row no Sigma selection names: one that is listed only, and a service.
NO_STIX_OBJECT_LISTED = "no STIX object for this kind; carried by /iocs and MISP"
# What stands for "this kind" where STIX has an object for the kind and the value lacks a
# part the object is written with.
_NO_STIX_OBJECT_WITHOUT = {
    "registry_value": "a value named without its key",
    "folder": "a folder not written from a drive or a share",
}
# What an answer says of a value the program's own code creates and no run is read as naming.
CREATED_IN_CODE = "the program's own code holds the whole command that creates it"
NO_RUN_SHOWED_IT = "no run showed it"
# The identifier of one machine's or one directory's user account, the guest's in a run.
_ACCOUNT_RE = re.compile(r"S-1-(?:5-21|12-1)-\d", re.IGNORECASE)


@dataclass(frozen=True)
class HostKind:
    """One word of the host-identifier vocabulary and what the IOC table makes of it."""

    word: str
    table_kind: str
    label: str
    shape: str
    words: str
    # The object namespaces a name of this kind is written under
    # (``global\\`` for a mutex, ``\\\\.\\pipe\\`` for a pipe), lower case.
    namespaces: tuple[str, ...] = ()
    # The kinds the sandbox records a value of this kind under (a registry
    # value's path as a ``registry`` key's), each asked by the placement check.
    sandbox_kinds: tuple[str, ...] = ()


@lru_cache(maxsize=4)
def host_kinds(path: str = DEFAULT_KINDS) -> dict[str, HostKind]:
    """``{word: kind}`` from the vocabulary, in its order."""
    document = json.loads(resolve_data(path).read_text(encoding="utf-8"))
    return {
        str(word): HostKind(
            word=str(word),
            table_kind=str(spec.get("table_kind") or ""),
            label=str(spec.get("label") or ""),
            shape=str(spec.get("shape") or ""),
            words=str(spec.get("words") or ""),
            namespaces=tuple(str(ns).lower() for ns in spec.get("namespaces") or () if ns),
            sandbox_kinds=tuple(str(sk) for sk in spec.get("sandbox_kinds") or () if sk),
        )
        for word, spec in (document.get("kinds") or {}).items()
    }


@lru_cache(maxsize=4)
def host_uses(path: str = DEFAULT_KINDS) -> dict[str, str]:
    """``{use: words}`` from the vocabulary, in its order."""
    document = json.loads(resolve_data(path).read_text(encoding="utf-8"))
    return {str(use): str(words) for use, words in (document.get("uses") or {}).items()}


def kind_words() -> tuple[str, ...]:
    """The vocabulary's kind words, in its order: the schema's enum and the instruction's list."""
    return tuple(host_kinds())


def use_words() -> tuple[str, ...]:
    """The vocabulary's use words, in its order."""
    return tuple(host_uses())


def typed_kind(written: Any) -> HostKind | None:
    """The vocabulary kind a row is typed with, or ``None`` for a free-text kind.

    Read case-insensitively with runs of white space as one space, so
    ``Scheduled  Task`` is the word; nothing else is read as one (a
    ``Scheduled task name`` is free text).
    """
    word = " ".join(str(written or "").lower().split())
    return host_kinds().get(word)


def _written_use(written: Any) -> str:
    return " ".join(str(written or "").lower().split())


@dataclass(frozen=True)
class Catalogue:
    """The declared benign-location catalogue, folded to lower case."""

    known_folders: frozenset[str]
    # The known folders written as more than one component (``microsoft\\windows``),
    # each as its components: known only as that sequence.
    known_sequences: tuple[tuple[str, ...], ...]
    # The folders such a sequence must directly follow, each as its components.
    sequence_parents: tuple[tuple[str, ...], ...]
    known_folder_prefixes: tuple[str, ...]
    environment_folders: frozenset[str]
    system_folders: frozenset[str]
    # The forms a path names the system root by (``windows``,
    # ``%systemdrive%\\windows``), each as its components.
    system_roots: tuple[tuple[str, ...], ...]
    system_binaries: frozenset[str]
    object_namespaces: frozenset[str]
    windows_streams: frozenset[str]
    windows_services: frozenset[str]
    windows_pipes: frozenset[str]
    registry_keys: frozenset[str]
    registry_values: frozenset[str]
    # The settings Windows names, each as its key and its name.
    settings_values: frozenset[str]
    # The names Windows gives the subkeys it keeps a service's settings in.
    service_settings_subkeys: frozenset[str]
    submission_roots: frozenset[str]
    task_definition_words: frozenset[str]
    generic_names: frozenset[str]
    # The 8.3 short-name stems of the known folders whose long names do not
    # fit 8.3 (``progra`` of ``Program Files``), derived from the list above.
    short_stems: frozenset[str]


@lru_cache(maxsize=4)
def benign_catalogue(path: str = DEFAULT_CATALOGUE) -> Catalogue:
    """The catalogue of host values every Windows system holds, from its data file."""
    document = json.loads(resolve_data(path).read_text(encoding="utf-8"))

    def _set(key: str) -> frozenset[str]:
        # Each list is ``{"criterion", "source", "entries"}``.
        listed = document.get(key) or {}
        entries = listed.get("entries") if isinstance(listed, dict) else listed
        return frozenset(str(word).lower() for word in entries or () if word)

    listed_known = _set("known_folders")
    known = frozenset(name for name in listed_known if "\\" not in name)
    # The .NET Framework's folders and tools stand in the same chain as
    # Windows' own, each list with its own criterion.
    system = _set("system_folders") | _set("dotnet_framework_folders")
    return Catalogue(
        known_folders=known,
        known_sequences=tuple(
            tuple(part for part in name.split("\\") if part)
            for name in sorted(listed_known - known)
        ),
        sequence_parents=tuple(
            tuple(part for part in name.split("\\") if part)
            for name in sorted(_set("known_sequence_parents"))
        ),
        known_folder_prefixes=tuple(sorted(_set("known_folder_prefixes"))),
        environment_folders=_set("environment_folders"),
        system_folders=system,
        system_roots=tuple(
            tuple(part for part in root.split("\\") if part)
            for root in sorted(_set("system_roots"))
        ),
        system_binaries=_set("system_binaries") | _set("dotnet_framework_tools"),
        object_namespaces=_set("object_namespaces"),
        windows_streams=_set("windows_streams"),
        windows_services=_set("windows_services"),
        windows_pipes=_set("windows_pipes"),
        registry_keys=_set("registry_keys"),
        registry_values=_set("registry_values"),
        settings_values=frozenset(
            f"{key}\\{name}".lower()
            for key, names in document.get("settings_values", {}).get("entries", {}).items()
            for name in names
        ),
        service_settings_subkeys=_set("service_settings_subkeys"),
        submission_roots=_set("submission_roots"),
        task_definition_words=_set("task_definition_words"),
        generic_names=_set("generic_names"),
        short_stems=frozenset(
            squeezed[:6]
            for name in known | system
            if not name.startswith("%")
            for squeezed in [name.replace(" ", "").replace(".", "")]
            if len(squeezed) > 8 or squeezed != name
        ),
    )


# An environment variable a path is written with (``%APPDATA%``): two or more
# characters between the signs, so ``%s%d`` is two placeholders, not a variable.
_ENVIRONMENT_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_()]{1,40}%")
# A printf conversion (a literal ``%%`` is matched so it is skipped), and a
# composite format item (``{0}``, ``{1:x}``). Every quantifier is bounded, so
# a value of any length is read in one linear pass.
_CONVERSION_RE = re.compile(
    r"%(?:%|[-+ #0]{0,5}(?:\d{1,4}|\*)?(?:\.(?:\d{1,4}|\*))?"
    r"(?:hh|h|ll|l|L|I64|I32|I|w|z|j|t)?[diouxXeEfgGaAcCsSpn])"
    r"|\{\d{1,3}(?:[,:][^{}]{0,32})?\}"
)


def is_template(value: Any) -> bool:
    """Whether a value holds a format placeholder: a pattern the code fills in, not a value."""
    text = _ENVIRONMENT_RE.sub(" ", str(value or ""))
    return any(match.group(0) != "%%" for match in _CONVERSION_RE.finditer(text))


_DRIVE_RE = re.compile(r"[a-z]:")
# An 8.3 short name: up to six characters, a tilde and a digit.
_SHORT_NAME_RE = re.compile(r"([^~]{1,6})~[1-9]")


def _components(value: str) -> list[str]:
    """A path's components, lower case, ``/`` read as ``\\``, each trimmed as Windows trims it.

    Windows ignores the dots and spaces a component ends with, so ``Windows. `` is
    ``windows``; an empty component is dropped.
    """
    text = value.strip().strip("\"'").replace("/", "\\")
    if text.startswith("\\\\?\\"):
        text = text[4:]
    return [part for part in (raw.rstrip(". ") for raw in text.lower().split("\\")) if part]


# What may open a path where a log writes its drive or its server: a long path's
# prefix (``\\?\``, and ``\\?\UNC\`` before a share's server) or the object
# manager's (``\??\``, also written ``\DosDevices\`` and ``\GLOBAL??\``), each also
# before a volume's own name; a local device's (``\\.\``) before a drive or a volume; the
# device of a volume, a shadow copy or a disc (a mounted image is one); and the devices a
# share is reached through, with the session a redirector names. What a session's name took is
# never given back: what follows it is a separator or the end, and a long row of them would
# otherwise hold memory for every one.
_VOLUME = r"volume\{[^\\/}]*\}(?=[\\/])"
_PATH_ROOT_RE = re.compile(
    rf"^(?:[\\/](?:[\\/]\?|\?\?|dosdevices|global\?\?)[\\/](?:UNC[\\/]|{_VOLUME})?"
    rf"|[\\/]{{2}}\.[\\/](?:(?=[a-z]:)|{_VOLUME})"
    r"|[\\/]device[\\/](?:harddiskvolume(?:shadowcopy)?\d+|cdrom\d+|(?:mup|lanmanredirector)"
    r"(?:[\\/];[^\\/]*+)*+)(?=[\\/]|$))",
    re.IGNORECASE,
)
# The object manager's root, as a long path names it before a device or a link.
_GLOBAL_ROOT_RE = re.compile(r"^[\\/]{2}[?.][\\/]globalroot(?=[\\/])", re.IGNORECASE)
# The object manager's link to the system root.
_SYSTEM_ROOT_LINK_RE = re.compile(r"^[\\/]systemroot(?=[\\/])", re.IGNORECASE)
# A drive with no separator after it, which names a place under the folder the
# program stands in on that drive.
_DRIVE_ALONE_RE = re.compile(r"^[A-Za-z]:(?=[^\\/])")
# The environment name a path begins with.
_ENVIRONMENT_ROOT_RE = re.compile(r"^%[^%\\/]+%(?=[\\/]|$)")


def without_root(text: str) -> str:
    """``text`` without a prefix or a volume's name before it: a drive's path as written, a
    share's from its server, one under the object manager's ``\\SystemRoot`` from
    ``%SystemRoot%``."""
    text = _GLOBAL_ROOT_RE.sub("", text, count=1)
    if _PATH_ROOT_RE.match(text):
        return _PATH_ROOT_RE.sub("", text, count=1)
    return _SYSTEM_ROOT_LINK_RE.sub("%SystemRoot%", text, count=1)


def _unknown_environment(text: str) -> str:
    """The environment name ``text`` begins with that the catalogue does not know, or ``""``."""
    name = _ENVIRONMENT_ROOT_RE.match(text)
    if name is None or name.group(0).lower() in benign_catalogue().environment_folders:
        return ""
    return name.group(0)


def as_a_log_writes(text: str) -> str:
    """``text`` without what opens it and no log writes: the part every log's path ends with.

    A log writes a path from its drive, or a share's from its server. What
    :func:`without_root` takes off goes, and a drive that names no root, and
    an environment name the catalogue does not know: a log writes the folder
    it stands for. One it knows stays for the catalogue to read. The rule
    drafter and the publish decision both read a path by this.
    """
    text = _DRIVE_ALONE_RE.sub("", without_root(text.strip().strip("\"'")))
    return text[len(_unknown_environment(text)) :]


def _system_chain(parts: Sequence[str], catalogue: Catalogue) -> list[bool]:
    """Which of a path's components stand in the %SystemRoot% chain.

    The chain starts at a declared form of the system root (the catalogue's
    ``system_roots``) written where the path starts or right after a drive,
    and runs on through the system folders that follow it, one under another;
    a root's name anywhere else (``%APPDATA%\\Windows``) starts nothing.
    """
    flags = [False] * len(parts)
    start = 1 if parts and _DRIVE_RE.fullmatch(parts[0]) is not None else 0
    for root in catalogue.system_roots:
        if tuple(parts[start : start + len(root)]) == root:
            at = start + len(root)
            flags[start:at] = [True] * len(root)
            while at < len(parts) and parts[at] in catalogue.system_folders:
                flags[at] = True
                at += 1
            break
    return flags


def _known_sequences(parts: Sequence[str], catalogue: Catalogue) -> list[bool]:
    """Which of a path's components stand in a multi-component known folder, matched whole
    and directly after one of the folders it is declared under (``sequence_parents``)."""
    flags = [False] * len(parts)
    for sequence in catalogue.known_sequences:
        size = len(sequence)
        for at in range(len(parts) - size + 1):
            if tuple(parts[at : at + size]) == sequence and any(
                0 < len(parent) <= at and tuple(parts[at - len(parent) : at]) == parent
                for parent in catalogue.sequence_parents
            ):
                flags[at : at + size] = [True] * size
    return flags


def _known_chain(parts: Sequence[str], catalogue: Catalogue) -> list[bool]:
    """The components the system chain or a multi-component known folder accounts for."""
    return [
        system or listed
        for system, listed in zip(
            _system_chain(parts, catalogue), _known_sequences(parts, catalogue), strict=True
        )
    ]


def _known_component(part: str, previous: str, catalogue: Catalogue, chained: bool) -> bool:
    short = _SHORT_NAME_RE.fullmatch(part)
    return (
        part in catalogue.known_folders
        or part in catalogue.environment_folders
        or chained
        or part.startswith(catalogue.known_folder_prefixes)
        or _DRIVE_RE.fullmatch(part) is not None
        or (short is not None and short.group(1) in catalogue.short_stems)
        # The profile's own name, which every user's folder carries.
        or previous == "users"
    )


def _all_known(parts: Sequence[str], catalogue: Catalogue) -> bool:
    chain = _known_chain(parts, catalogue)
    return bool(parts) and all(
        _known_component(
            part, "users" if _in_the_users_folder(parts, at) else "", catalogue, chain[at]
        )
        for at, part in enumerate(parts)
    )


# The environment names Windows defines for a drive (the catalogue's
# ``environment_folders`` hold them), which stand where a drive letter does.
_DRIVE_NAMES = frozenset({"%systemdrive%", "%homedrive%"})


def _is_a_file(parts: Sequence[str], at: int) -> bool:
    """Whether component ``at`` is a path's last and ends as a program, a script or a library."""
    return at == len(parts) - 1 and parts[at].lower().endswith(tuple(IOC_FILE_EXTENSIONS))


def _in_the_users_folder(parts: Sequence[str], at: int) -> bool:
    """Whether component ``at`` stands where a profile's name does: right after a ``users``
    component that is the users folder, directly under a drive (a letter or an environment
    name for one) or the first component of a path written without one (``Users\\x``, as
    the catalogue read it before). ``C:\\Temp\\Users\\x`` holds no profile's name, and a
    path's last component that ends as a program or a script does is a file in the users
    folder (``C:\\Users\\run.exe``)."""
    if at < 1 or parts[at - 1] != "users":
        return False
    if _is_a_file(parts, at):
        return False
    if at == 1:
        return True
    under = parts[at - 2]
    return at == 2 and (_DRIVE_RE.fullmatch(under) is not None or under in _DRIVE_NAMES)


def past_known_folders(value: str) -> str:
    """The part of a path a log writes the same on every host: past its known folders.

    The leading drive, environment folders, known folders and the profile's
    name in the users folder (:func:`_in_the_users_folder`) are dropped
    (``%APPDATA%\\Vendor\\run.dll`` is ``Vendor\\run.dll``), in the case
    written, joined by ``\\``; ``""`` when nothing is left.
    """
    catalogue = benign_catalogue()
    text = value.strip().strip("\"'").replace("/", "\\")
    parts = [part for part in (raw.rstrip(". ") for raw in text.split("\\")) if part]
    lowered = [part.lower() for part in parts]
    chain = _known_chain(lowered, catalogue)
    at = 0
    while at < len(parts) and _known_component(
        lowered[at],
        "users" if _in_the_users_folder(lowered, at) else "",
        catalogue,
        chain[at],
    ):
        at += 1
    return "\\".join(parts[at:])


def _sample_digests(report: Any) -> frozenset[str]:
    hashes = getattr(getattr(report, "identity", None), "hashes", None)
    return frozenset(
        str(getattr(hashes, name, "") or "").strip().lower()
        for name in ("sha256", "sha1", "md5")
        if str(getattr(hashes, name, "") or "").strip()
    )


def _sample_name(report: Any) -> str:
    """The name the sample was submitted under, its last component, lower case; ``""`` if none."""
    name = str(getattr(getattr(report, "identity", None), "file_name", "") or "")
    parts = _components(name)
    return parts[-1] if parts else ""


def _hiveless(value: str) -> str:
    """A key as the catalogue writes one: no hive, lower case, no 32-bit redirection,
    the selected control set.

    Windows keeps a 32-bit program's ``Software\\X`` in ``Software\\Wow6432Node\\X``,
    so a key below that component is the key without it.
    """
    from malspark.reporting.detection_signatures import hiveless_key

    parts = _components(hiveless_key(value, value_suffix=False))
    if len(parts) > 2 and parts[:2] == ["software", "wow6432node"]:
        del parts[1]
    return "\\".join(parts)


# Why the key of a service in the catalogue's list is every host's: true of
# every entry, which is a service Windows installs (by default or with a
# feature or role), not one every installation has.
SERVICE_KEY_REASON = "the registry key of a service Windows installs"
# Why a rule's selection is left out that the key of such a service matches
# under the selection's operator (:func:`shipped_match`), by the operator.
SHIPPED_SERVICE_KEY_REASON = {
    "endswith": f"{SERVICE_KEY_REASON} ends with it",
    "contains": f"{SERVICE_KEY_REASON} holds it",
    "": f"it is {SERVICE_KEY_REASON}",
}
# Why a key exactly one level below the key of a service Windows installs is
# every host's, where its name is one the catalogue lists for the subkeys a
# service's settings are kept in. True of the key as written: the catalogue
# knows the service and the name, not which service has which subkey.
SERVICE_SUBKEY_REASON = (
    "a key under the registry key of a service Windows installs, named as Windows names "
    "the subkeys it keeps a service's settings in"
)
# Why a rule's selection is left out that a service's settings subkey matches
# under the selection's operator (:func:`shipped_match`), by the operator: the
# reason is the subject, its clause closed by a comma before the verb.
SHIPPED_SUBKEY_REASON = {
    "endswith": f"{SERVICE_SUBKEY_REASON}, ends with it",
    "contains": f"{SERVICE_SUBKEY_REASON}, holds it",
    "": f"it is {SERVICE_SUBKEY_REASON}",
}
# Why a value is refused whose name Windows defines under its key: the catalogue's
# ``settings_values``. Another name under such a key is its writer's.
SETTING_REASON = "a setting of Windows itself, so its name says nothing of the sample"
# Why a path is every host's whose every component the catalogue reads by its
# name (:func:`_all_known`): a drive, a name Windows gives one of its own
# folders (a known folder, a folder of the system chain, its environment form,
# its 8.3 short name, a known-folder constant) or the profile name in the
# users folder (:func:`_in_the_users_folder`). It says what was matched, not
# that the path is a known folder:
# a drive's ``Temp`` is a folder named as one of Windows' own.
KNOWN_NAMES_REASON = (
    "every component is a drive, a name Windows gives one of its own folders, "
    "or a user's profile name"
)
# How the reason of such a path, or of a file Windows ships, begins where the
# path opens with an environment name the catalogue does not know: it is true of
# what follows the name.
PAST_AN_UNKNOWN_NAME = "past an environment name that names no folder the catalogue knows, "


def benign_reason(
    kind: HostKind,
    value: str,
    sample_digests: frozenset[str] = frozenset(),
    sample_name: str = "",
) -> str:
    """Why a value of ``kind`` is every host's, in the rule's words, or ``""``.

    Read against the catalogue (:func:`benign_catalogue`) by the value's shape:
    a key or value every installation has (a key under the Services key named
    after a Windows service among them), and a key exactly one level below
    such a service's key named as the catalogue's ``service_settings_subkeys``
    (:data:`SERVICE_SUBKEY_REASON`; a key or value below it is not one), for a
    registry key or value; for a value alone, one Windows names itself
    (:data:`SETTING_REASON`); an object namespace,
    a word of a task definition, and Windows' own stream, service or pipe for a name; a path every
    component of which is a name the catalogue reads (:data:`KNOWN_NAMES_REASON`),
    or a program Windows ships written bare or in its system folders, for a
    folder, a file path or a file name, each read past what opens it and no log
    writes (:func:`as_a_log_writes`; a program directly under an environment
    name the catalogue does not know is a copy out of place); and
    the sample itself as the sandbox holds it: a file named by the sample's
    digest or by the name it was submitted under.
    """
    catalogue = benign_catalogue()
    if kind.shape == "key":
        key = _hiveless(value)
        parent, _, last = key.rpartition("\\")
        if key in catalogue.registry_keys or key in catalogue.registry_values:
            return "a registry key or value every Windows installation has"
        if parent == _SERVICES_KEY and last in catalogue.windows_services:
            return SERVICE_KEY_REASON
        if _a_service_settings_subkey(key, catalogue):
            return SERVICE_SUBKEY_REASON
        if kind.table_kind == "registry_value" and _a_windows_setting(key, catalogue):
            return SETTING_REASON
        return ""
    unknown = ""
    if kind.shape != "name":
        opened = _DRIVE_ALONE_RE.sub("", without_root(value.strip().strip("\"'")))
        unknown = _unknown_environment(opened)
        if _components(value) and not _components(opened):
            # A volume's name and nothing on it: a drive.
            return KNOWN_NAMES_REASON
        value = opened
    parts = _components(value)
    if not parts:
        return ""
    if kind.shape == "name":
        name = _bare_name(kind, value)
        if not name or name in catalogue.object_namespaces:
            return "a namespace of Windows' object manager, not a name"
        if name in catalogue.task_definition_words:
            return "a word of the Task Scheduler's task definition, which every task carries"
        own = {
            "ads": catalogue.windows_streams,
            "service": catalogue.windows_services,
            "named_pipe": catalogue.windows_pipes,
        }.get(kind.table_kind, frozenset())
        if name in own and kind.table_kind == "service":
            # The list's criterion, true of every entry: not every service
            # it lists is installed on every installation.
            return "a service Microsoft ships as part of Windows"
        if name in own:
            return f"{_article(kind.label.lower())} Windows itself has on every installation"
        return ""
    if len(parts) == 1 and parts[0] in catalogue.task_definition_words:
        return "a word of the Task Scheduler's task definition, which every task carries"
    past = parts[1:] if unknown else parts
    said = PAST_AN_UNKNOWN_NAME if unknown else ""
    if _all_known(past, catalogue):
        return said + KNOWN_NAMES_REASON
    if kind.shape == "folder":
        return ""
    name = parts[-1]
    folders = past[:-1]
    chain = _system_chain(folders, catalogue)
    if (
        name in catalogue.system_binaries
        and (folders or not unknown)
        and all(
            _DRIVE_RE.fullmatch(part) is not None or chain[at] for at, part in enumerate(folders)
        )
    ):
        return said + "a file Windows ships, in the folder Windows keeps it in"
    stem = name.rsplit(".", 1)[0]
    if stem in sample_digests:
        return "the sandbox's copy of the sample itself, named by its digest"
    if sample_name and name == sample_name and _a_submission_place(parts[:-1], catalogue):
        return "the sample's own file name, where a submitted file is placed"
    return ""


# How a selection matches a value, by the operator its field is written with:
# a field with no operator holds the value whole.
ENDSWITH = "endswith"
CONTAINS = "contains"
WHOLE = ""


@dataclass(frozen=True)
class _ShippedPaths:
    """The paths Windows ships, as the catalogue gives them: a program it ships, in the system
    root or in any run of the system folders under it, the root written with a drive or by
    an environment name; and every key and value every installation has, the key of each
    service Windows installs and each subkey named as the catalogue's
    ``service_settings_subkeys`` under it. Lower case.

    The files are a language, not a list (the system folders nest without a bound), held as
    the words each of its four parts is written with, ``\\`` closing each word that names a
    folder: an optional drive, a root, any run of system folders, a program's name.
    """

    drives: tuple[str, ...]
    roots: tuple[str, ...]
    folders: tuple[str, ...]
    names: tuple[str, ...]
    keys: tuple[str, ...]


# The parts of a shipped file's path, in order, and which may follow which.
_DRIVE, _ROOT, _FOLDER, _NAME = range(4)
_FOLLOWING = {_DRIVE: (_ROOT,), _ROOT: (_FOLDER, _NAME), _FOLDER: (_FOLDER, _NAME), _NAME: ()}


def _with_32_bit(names: Iterable[str]) -> list[str]:
    """Each key or value, and the 32-bit copy Windows keeps of one under ``Software``."""
    top = "software\\"
    node = f"{top}wow6432node\\"
    named = set(names)
    copies = {
        node + name[len(top) :]
        for name in named
        if name.startswith(top) and not f"{name}\\".startswith(node)
    }
    return sorted(named | copies)


@lru_cache(maxsize=1)
def _shipped_paths() -> _ShippedPaths:
    """The shipped paths, derived once from the catalogue's names and folders."""
    catalogue = benign_catalogue()
    keys = [f"\\{key}\\" for key in _with_32_bit(catalogue.registry_keys)]
    keys += [f"\\{value}" for value in _with_32_bit(catalogue.registry_values)]
    keys += [f"\\{_SERVICES_KEY}\\{service}\\" for service in sorted(catalogue.windows_services)]
    # A service's settings subkeys are asked after every other key, so a value
    # a key above matches is answered by that key, as before they were listed.
    subkeys = [
        f"\\{_SERVICES_KEY}\\{service}\\{subkey}\\"
        for service in sorted(catalogue.windows_services)
        for subkey in sorted(catalogue.service_settings_subkeys)
    ]
    return _ShippedPaths(
        drives=tuple(f"{letter}:\\" for letter in "abcdefghijklmnopqrstuvwxyz"),
        roots=tuple(
            sorted(
                ("\\".join(root) + "\\" for root in catalogue.system_roots),
                key=lambda root: (root.startswith("%"), root),
            )
        ),
        folders=tuple(sorted(f"{folder}\\" for folder in catalogue.system_folders)),
        names=tuple(sorted(catalogue.system_binaries)),
        keys=(*sorted(keys), *subkeys),
    )


# A place in a shipped path: the part, the word and how much of it is read.
_Place = tuple[int, str, int]


def shipped_match(shape: str, operator: str, value: str) -> str:
    """A path (or key) Windows ships that a selection of ``value`` matches, or ``""``.

    Asked the way the rule matches: under ``endswith`` a shipped path ends
    with the value, under ``contains`` it holds the value anywhere, even
    inside a name (``host.exe`` of ``svchost.exe``), and with no operator it
    is the value. A registry key (``shape`` ``key``) is asked of the keys and
    values every installation has, the key of each service Windows installs
    and each settings subkey named under it, each with the subkeys under it,
    the settings subkeys last; a file
    path or a folder of the files Windows ships (:class:`_ShippedPaths`).
    Case-insensitive, ``/`` read as ``\\``. The answer is one such path,
    written whole, which the reason a value is left out names.
    """
    text = value.strip().lower().replace("/", "\\")
    if not text or shape not in ("key", "path", "folder"):
        return ""
    shipped = _shipped_paths()
    if shape == "key":
        text = selected_control_set(text).lower()
        for key in shipped.keys:
            if (
                (operator == CONTAINS and text in key)
                or (operator == ENDSWITH and key.rstrip("\\").endswith(text))
                or (operator == WHOLE and key.rstrip("\\") == text)
            ):
                return key.rstrip("\\")
        return ""
    return _shipped_file(shipped, operator, text)


def _shipped_file(shipped: _ShippedPaths, operator: str, text: str) -> str:
    """A shipped file's path a selection of ``text`` matches under ``operator``, or ``""``.

    The value is read along the paths' language one character at a time,
    from every place in it (``contains``, ``endswith``) or from a path's
    start (no operator); each place read keeps the place it started at, so
    the path the answer names is built around the value.
    """
    words = (shipped.drives, shipped.roots, shipped.folders, shipped.names)
    if operator == WHOLE:
        starts = [(part, word, 0) for part in (_DRIVE, _ROOT) for word in words[part]]
    else:
        starts = [
            (part, word, at)
            for part, listed in enumerate(words)
            for word in listed
            for at in range(len(word))
        ]
    places: dict[_Place, _Place] = {place: place for place in starts}
    for char in text:
        read: dict[_Place, _Place] = {}
        for (part, word, at), start in places.items():
            if at < len(word):
                if word[at] == char:
                    read.setdefault((part, word, at + 1), start)
                continue
            for following in _FOLLOWING[part]:
                for other in words[following]:
                    if other[0] == char:
                        read.setdefault((following, other, 1), start)
        places = read
        if not places:
            return ""
    for (part, word, at), start in sorted(places.items()):
        whole = part == _NAME and at == len(word)
        if operator == CONTAINS or whole:
            return _written_around(shipped, start, text, (part, word, at))
    return ""


def _written_around(shipped: _ShippedPaths, start: _Place, text: str, end: _Place) -> str:
    """A shipped path holding ``text`` read from ``start`` to ``end``: the drive and the root
    before it, and a system folder and a program's name after it, where it needs them."""
    part, word, at = start
    before = {
        _DRIVE: "",
        _ROOT: "" if word.startswith("%") else "c:\\",
        _FOLDER: "c:\\windows\\",
        _NAME: "c:\\windows\\system32\\",
    }[part]
    last, ended, read = end
    after = ended[read:]
    if last == _DRIVE:
        after += "windows\\"
    if last != _NAME:
        after += shipped.names[0]
    return before + word[:at] + text + after


def _a_submission_place(folders: Sequence[str], catalogue: Catalogue) -> bool:
    """Whether a file's folders are where a submitted file is placed: none, a drive's root,
    a declared submission root (the temporary folder, the desktop, the downloads folder, the
    profile, by name or environment form) or the profile folder itself (``Users\\<name>``)."""
    if not folders:
        return True
    last = folders[-1]
    return (
        (len(folders) == 1 and _DRIVE_RE.fullmatch(last) is not None)
        or last in catalogue.submission_roots
        or (len(folders) >= 2 and folders[-2] == "users")
    )


# The Services key, under which each service has a key of its own name.
_SERVICES_KEY = "system\\currentcontrolset\\services"


def _a_windows_setting(path: str, catalogue: Catalogue) -> bool:
    """Whether a value, by its key and name as the catalogue writes them, is one Windows
    names: under that key, or under the settings subkey of each of its services."""
    if path in catalogue.settings_values:
        return True
    parent, _, name = path.rpartition("\\")
    subkey = parent.rpartition("\\")[2]
    return (
        f"{_SERVICES_KEY}\\*\\{subkey}\\{name}" in catalogue.settings_values
        and _a_service_settings_subkey(parent, catalogue)
    )


def _a_service_settings_subkey(key: str, catalogue: Catalogue) -> bool:
    """Whether a hiveless key, folded, is exactly one level below the key of a service
    Windows installs and is named as the catalogue's ``service_settings_subkeys``."""
    parent, _, last = key.rpartition("\\")
    services, _, service = parent.rpartition("\\")
    return (
        services == _SERVICES_KEY
        and service in catalogue.windows_services
        and last in catalogue.service_settings_subkeys
    )


def _article(noun: str) -> str:
    """``noun`` with the indefinite article its first sound takes (by its first letter)."""
    return f"{'an' if noun[:1] in 'aeiou' else 'a'} {noun}"


def _bare_name(kind: HostKind, value: str) -> str:
    """A name without the object namespace or pipe root it is written under, lower case.

    ``Global\\x`` is ``x``, ``\\\\.\\pipe\\x`` is ``x``, a stream ``:x`` (or
    ``:x:$DATA``) is ``x``; a name of a namespace alone is the namespace.
    """
    catalogue = benign_catalogue()
    parts = _components(value)
    while len(parts) > 1 and (parts[0] in catalogue.object_namespaces or parts[0] == "."):
        parts = parts[1:]
    name = "\\".join(parts)
    if kind.table_kind == "ads":
        name = name.lstrip(":").split(":", 1)[0]
    return name


def is_generic(kind: HostKind, value: str) -> bool:
    """Whether a value is a name ordinary software also uses (the catalogue's ``generic_names``).

    A name is read past its object namespace; a file's name with and without
    its extension; a path or a folder with a folder of its own past the known
    folders is not generic, whatever its last name, read past what opens it and
    no log writes (:func:`as_a_log_writes`); a registry key or value is
    generic only when its last name is and it stands right under a key every
    installation has (a Run key's ``Updater``), not under a vendor's own key.
    """
    catalogue = benign_catalogue()
    generic = catalogue.generic_names
    if kind.shape == "key":
        parent, _, last = _hiveless(value).rpartition("\\")
        return last in generic and parent in catalogue.registry_keys
    if kind.shape in ("path", "folder"):
        value = as_a_log_writes(value)
        if "\\" in past_known_folders(value).strip("\\"):
            return False
    if kind.shape == "name":
        return _bare_name(kind, value) in generic
    parts = _components(value)
    name = parts[-1] if parts else ""
    return name in generic or (
        kind.shape in ("path", "file_name") and name.rsplit(".", 1)[0] in generic
    )


@dataclass(frozen=True)
class StatedHostValue:
    """One identifier row as the rule reads it: the model's typing and code's findings."""

    kind: HostKind | None
    use: str
    # The value as the row writes it, and the value the export carries: the
    # same, except a file name, which is carried without the separators
    # written before it.
    stated: str
    value: str
    held_in: tuple[str, ...] | None
    # The cited entries that hold the value inside a longer run, where none holds
    # it whole (``HostIdentifier.held_inside``).
    held_inside: tuple[str, ...] = ()
    beyond_rows: bool = False
    # The sample's own digests and the name it was submitted under, which the
    # sandbox's copy of it carries.
    sample_digests: frozenset[str] = frozenset()
    sample_name: str = ""
    # The kind as the row writes it, which types a row of no vocabulary kind.
    written_kind: str = ""
    # What the cited entries hold of a value none holds whole
    # (``HostIdentifier.unheld_as``: :data:`NOWHERE` or one of :data:`UNHELD_WORDS`'
    # keys), or ``""`` where the record holds no such word.
    unheld_as: str = ""
    # How many distinct entries the row cites, of which the check reads the
    # first :data:`MAX_CITED`.
    cited: int = 0
    # Each further detonation the report's index marks a read of, with its
    # launch text: what a refusal names where a cited read holds the value
    # only in that text (:data:`ONLY_IN_ITS_LAUNCH`).
    launches: tuple[tuple[str, str], ...] = ()
    # Whether a registry key or value is written as a piece of a command
    # (:func:`command_piece`), and the value the record settles it is, or ``""``.
    piece: bool = False
    recorded_as: str = ""
    # Why the value the record writes under this name, or at this path, is every
    # host's (:func:`_recorded_reason`), where the row does not write it whole.
    recorded_reason: str = ""
    # Whether an indicator no answer lists names a process of the sample's tree
    # with it, and how many indicators no answer lists of a detonation whose
    # whole report was not read (``DynamicBehavior.indicators_unread``), or was
    # read for a part of them.
    unlisted: bool = False
    unread: int = 0
    read_in_part: bool = False
    # The entry of the program's own code that holds the whole command creating it, and
    # whether no record of a run names it.
    created_in: tuple[str, ...] = ()
    in_no_run: bool = False
    created_on_named_host: bool = False

    @property
    def holders(self) -> tuple[str, ...]:
        """The cited entries the value stands on: those holding it whole, else inside a run."""
        return self.held_in or self.held_inside

    @property
    def table_kind(self) -> str:
        return self.kind.table_kind if self.kind is not None else ""

    @property
    def label(self) -> str:
        return self.kind.label if self.kind is not None else ""


def exported_value(kind: HostKind | None, stated: str) -> str:
    """The value the export carries for a stated one: a file name without leading separators."""
    text = str(stated or "").strip()
    if kind is not None and kind.shape == "file_name":
        return text.lstrip("\\/")
    return _without_account(kind, text)


def _without_account(kind: HostKind | None, text: str) -> str:
    """A registry key or value of a signed-in user of the guest under ``HKEY_CURRENT_USER``,
    as every export writes it: the account's number is one machine's."""
    registry = kind is not None and kind.table_kind in ("registry", "registry_value")
    return full_hive(text) if registry and _ACCOUNT_RE.search(text) else text


def read_stated(item: Any, report: Any = None, *, beyond_rows: bool = False) -> StatedHostValue:
    """One ``HostIdentifier`` row of ``report`` as the rule reads it."""
    from malspark.reporting.renderers.stix_renderer import (
        indicators_read_in_part,
        unlisted_of_the_tree,
    )

    kind = typed_kind(getattr(item, "kind", ""))
    stated = str(getattr(item, "value", "") or "").strip()
    held = getattr(item, "held_in", None)
    piece = _piece_of(item, report)
    recorded = _without_account(kind, piece.recorded_as) if piece else ""
    value = recorded or exported_value(kind, stated)
    unread = int(getattr(getattr(report, "dynamic", None), "indicators_unread", 0) or 0)
    return StatedHostValue(
        kind=kind,
        use=_written_use(getattr(item, "use", "")),
        stated=stated,
        value=value,
        piece=piece is not None,
        recorded_as=recorded,
        recorded_reason=_recorded_reason(kind, value, report),
        held_in=tuple(str(ref) for ref in held) if held is not None else None,
        held_inside=tuple(str(ref) for ref in getattr(item, "held_inside", None) or ()),
        beyond_rows=beyond_rows,
        sample_digests=_sample_digests(report),
        sample_name=_sample_name(report),
        written_kind=" ".join(str(getattr(item, "kind", "") or "").split()),
        unheld_as=str(getattr(item, "unheld_as", None) or ""),
        cited=len(_cited(getattr(item, "evidence_refs", None) or [], bound=None)),
        launches=_launches(report),
        unlisted=kind is not None and unlisted_of_the_tree(report, kind.sandbox_kinds, value),
        unread=unread,
        read_in_part=bool(unread) and indicators_read_in_part(report),
        created_in=tuple(str(ref) for ref in getattr(item, "created_in", None) or ()),
        in_no_run=bool(getattr(item, "in_no_run", None)),
        created_on_named_host=bool(getattr(item, "created_on_named_host", None)),
    )


def _piece_of(item: Any, report: Any) -> CommandPiece | None:
    """The piece of a registry command a row's value is, as the row records it settled, else
    as ``report`` tells (:func:`command_piece`). A row whose own text a cited entry lists as
    a key or value records that text (:func:`with_held_in`)."""
    settled = str(getattr(item, "recorded_as", None) or "")
    if settled:
        return CommandPiece(settled)
    stated = str(getattr(item, "value", "") or "").strip()
    return command_piece(typed_kind(getattr(item, "kind", "")), stated, report)


def identifier_value(item: Any, report: Any) -> str:
    """A row's value as every table prints it: as written, or, for a piece of a registry
    command, the key or value the record settles it is; never by an account's number."""
    piece = _piece_of(item, report)
    value = (piece.recorded_as if piece else "") or str(item.value)
    return _without_account(typed_kind(getattr(item, "kind", "")), value)


def identifier_values(items: Iterable[Any], report: Any) -> list[str]:
    """:func:`identifier_value` of each row, what ``report`` records read once for them all."""
    from malspark.reporting.renderers.stix_renderer import one_reading

    with one_reading(report):
        return [identifier_value(item, report) for item in items]


def _launches(report: Any) -> tuple[tuple[str, str], ...]:
    """Each further detonation the report's evidence index marks a read of, with its launch text."""
    held: dict[str, str] = {}
    for row in getattr(report, "evidence_index", None) or ():
        for mark in getattr(row, "observed_in", None) or ():
            held.setdefault(str(mark.detonation), str(mark.launched_with or ""))
    return tuple(held.items())


def _unheld_refusal(stated: StatedHostValue) -> str:
    """Why a row no cited entry holds whole is refused: what the scan that wrote ``held_in``
    found, in its words (:data:`UNHELD_WORDS`, :data:`NOT_IN_THE_CITED`), the count it read
    of the entries cited where it read fewer than all; and, where the record holds no word
    of what the scan found (a report stored before it recorded one), what the record holds
    (:data:`NOT_RECORDED_AS_HELD`)."""
    read = min(stated.cited, MAX_CITED)
    fewer = stated.cited > read
    if stated.unheld_as == NOWHERE:
        if fewer:
            return NOT_IN_THE_READ.format(read=read, cited=stated.cited)
        return NOT_IN_THE_CITED
    key, _, detonation = stated.unheld_as.partition(":")
    words = UNHELD_WORDS.get(key, "")
    if key in _LAUNCH_KEYS:
        words = _launch_words(words, detonation, dict(stated.launches)) if detonation else ""
    if not words:
        return NOT_RECORDED_AS_HELD
    if fewer:
        return f"{words} ({READ_OF_THE_CITED.format(read=read, cited=stated.cited)})"
    return words


def _what_was_read(stated: StatedHostValue) -> str:
    """What a sentence about a value adds of the signatures' indicators no answer lists: that
    one names a process of the sample's tree with it, else how many were not read; ``""`` for
    neither."""
    if stated.kind is None or not stated.kind.sandbox_kinds:
        return ""
    if stated.unlisted:
        return f"; {UNLISTED_HOLDS_IT}"
    if stated.unread:
        if stated.read_in_part:
            were = "was" if stated.unread == 1 else "were"
            return f"; {INDICATORS_READ_IN_PART.format(count=stated.unread, were=were)}"
        return f"; {INDICATORS_UNREAD.format(count=stated.unread)}"
    return ""


def _launch_words(words: str, detonation: str, launches: Mapping[str, str]) -> str:
    """:data:`ONLY_IN_ITS_LAUNCH_WORDS` for ``detonation``, with its launch text as every surface
    writes one (``detonation_marks.launch_text``) where the report holds it."""
    from malspark.reporting.detonation_marks import launch_text

    launch = launches.get(detonation, "")
    return words.format(
        number=detonation[1:] if detonation.startswith("d") else detonation,
        shown=f" (`{launch_text(launch)}`)" if launch.strip() else "",
    )


def stated_refusal(stated: StatedHostValue, verdict: Any) -> str:
    """Why the rule refuses a value the analysis states, or ``""`` when it exports it.

    The checks in the order the module states them; the first that fails is
    the reason.
    """
    from malspark.reporting.renderers.stix_renderer import UNSTATED_VERDICT, path_names_a_file

    kind = stated.kind
    if kind is None:
        return (
            "the analysis wrote it under a free-text kind, not one of the typed host kinds, "
            "so it is not exported"
        )
    if not stated.use:
        return (
            "the row states no use, as a report stored before the typed kinds writes it, "
            "so it is not exported"
        )
    if not kind.table_kind:
        if kind.word == "template":
            return "the analysis typed it a template, which no log records whole"
        return "the analysis typed it a string, which names no host object"
    if stated.use != CREATES_OR_WRITES and not (stated.use == NOT_SHOWN and stated.created_in):
        if stated.use == "reads/checks":
            return "the analysis says the sample only reads or checks it, which every host may do"
        return "the analysis does not show the sample creating or writing it"
    if stated.beyond_rows:
        return f"beyond the first {MAX_STATED_ROWS} identifier rows, which are the rows checked"
    if len(stated.stated) > MAX_VALUE_CHARS:
        return f"longer than {MAX_VALUE_CHARS} characters, longer than any host value checked"
    if str(verdict or "").strip().lower() == "benign":
        return "the verdict is Benign, which publishes no malicious indicator"
    if verdict == UNSTATED_VERDICT:
        return "the judge stated no verdict with a confidence"
    if stated.held_in is None:
        return "no whole-value check against its cited entries is recorded for this row"
    if not stated.holders:
        return _unheld_refusal(stated) + _what_was_read(stated)
    if stated.piece and not stated.recorded_as:
        return UNHELD_WORDS[NOT_WHOLE]
    if is_template(stated.stated):
        return "it holds a format placeholder, so it is a template no log records whole"
    if kind.shape == "path" and not path_names_a_file(stated.value):
        return "names a directory or a root, not a file"
    if kind.shape == "file_name" and (
        not stated.value or "\\" in stated.value or "/" in stated.value
    ):
        return "written with a folder, it is not a file name"
    benign = (
        benign_reason(kind, stated.value, stated.sample_digests, stated.sample_name)
        or stated.recorded_reason
    )
    if benign:
        return benign
    if kind.table_kind == "service" and not stated.created_in:
        # True of every such row, whatever its entries hold: the words speak
        # of the rule and the statement, never of the record.
        return (
            "a service is not published on the analysis's statement alone, since the statement "
            "does not tell a service the sample installed from one that already existed"
        )
    return ""


def stated_reason(stated: StatedHostValue) -> str:
    """Why an exported value stands: the analysis's statement and the entries holding it.

    A value STIX has no object for (a bare folder name, a task, a stream, a
    pipe) says so, and so does one that lacks a part its object is written with;
    a mutex, a file, a rooted folder and a registry key or value under its key are
    STIX indicators. One the program's own code creates, which no run showed or the
    statement does not say, names the code.
    """
    from malspark.reporting.renderers.stix_renderer import indicator_pattern

    kind = stated.kind
    word = kind.word if kind is not None else ""
    generic = kind is not None and is_generic(kind, stated.value)
    entries = ", ".join(stated.holders)
    found = f"found whole in {entries}" if stated.held_in else FOUND_INSIDE.format(entries=entries)
    shown = stated.use == CREATES_OR_WRITES
    said = f"stated by the analysis ({word}{f', {stated.use}' if shown else ''}), {found}"
    if stated.created_in and (stated.in_no_run or not shown):
        said += f"; {CREATED_IN_CODE}{f' {ON_NAMED_HOST}' if stated.created_on_named_host else ''}"
        said += f" ({', '.join(stated.created_in)})"
        said += f", and {NO_RUN_SHOWED_IT}" if stated.in_no_run else ""
    if kind is not None and indicator_pattern(kind.table_kind, stated.value) is None:
        listed = generic or kind.table_kind == "service"
        words = NO_STIX_OBJECT_LISTED if listed else NO_STIX_OBJECT
        without = _NO_STIX_OBJECT_WITHOUT.get(kind.table_kind, "")
        said += f"; {words.replace('this kind', without) if without else words}"
    if generic:
        said += f"; {GENERIC_NOTE}"
    if stated.unread:
        said += _what_was_read(stated)
    return said


def analysis_kwargs(report: Any, item: Any, *, beyond_rows: bool = False) -> dict[str, Any]:
    """The rule's arguments for one identifier row: what it states and the verdict asked."""
    from malspark.reporting.renderers.stix_renderer import UNSTATED_VERDICT

    confident = getattr(report, "overall_confidence", None) is not None
    return {
        "stated": read_stated(item, report, beyond_rows=beyond_rows),
        "verdict": getattr(report, "verdict", None) if confident else UNSTATED_VERDICT,
    }


def ends_not_marked(answer: Any) -> str:
    """What a published answer says of a value it stands on only inside a longer run
    (:data:`FOUND_INSIDE`), without the entries; ``""`` for any other answer."""
    from malspark.reporting.renderers.stix_renderer import publishes

    said = str(answer or "")
    return f"found {ENDS_NOT_MARKED}" if publishes(said) and ENDS_NOT_MARKED in said else ""


def created_in_code_alone(answer: Any) -> str:
    """What a published answer says of a value only the program's own code creates, without the
    entry; ``""`` for any other answer."""
    from malspark.reporting.renderers.stix_renderer import publishes

    said = str(answer or "")
    alone = CREATED_IN_CODE in said and NO_RUN_SHOWED_IT in said
    code = f"{CREATED_IN_CODE} {ON_NAMED_HOST}"
    code = code if code in said else CREATED_IN_CODE
    return f"{code}, and {NO_RUN_SHOWED_IT}" if publishes(said) and alone else ""


def identifier_answers(report: Any) -> list[tuple[StatedHostValue, str]]:
    """``(stated value, the rule's answer)`` for each identifier row, in the table's order.

    The answer is :func:`~malspark.reporting.renderers.stix_renderer.publish_answer`'s,
    asked under source ``analysis``: the IOC table adds a row for each one it
    publishes, and the identifier table prints every one beside its row.

    A statement adds a source where the value's other records are only weak
    (the file's strings, an analyst's listing, a sandbox row of the sample's
    tree the judge did not name), never where a record places the value
    elsewhere: a value the sandbox recorded from a process it does not
    attribute to the sample's tree, and the judge did not keep, is answered
    with that refusal, here, so every surface reads the one answer. The
    sandbox is asked under each kind the vocabulary declares a value of the
    row's kind recorded under (``HostKind.sandbox_kinds``): a registry value
    the sandbox holds as a key is the same value. Only where the answer still
    publishes is a file or stream value named by a name the platform gave refused
    (``platform_names.platform_given_refusal``, the row's cited holders its
    citations), so a row the placement refuses keeps its words.
    """
    from malspark.reporting.platform_names import platform_given_refusal
    from malspark.reporting.publish_parts import refused as refused_because
    from malspark.reporting.renderers.stix_renderer import (
        one_reading,
        publish_answer,
        publishes,
        sandbox_host_kwargs,
    )

    ta = getattr(report, "technical_analysis", None)
    rows = list(getattr(ta, "host_identifiers", None) or []) if ta is not None else []
    out: list[tuple[StatedHostValue, str]] = []
    with one_reading(report):
        for index, item in enumerate(rows):
            kwargs = analysis_kwargs(report, item, beyond_rows=index >= MAX_STATED_ROWS)
            stated = kwargs["stated"]
            answer = publish_answer(
                stated.table_kind, stated.value, ANALYSIS_SOURCE, report=report, **kwargs
            )
            for sandbox_kind in stated.kind.sandbox_kinds if stated.kind is not None else ():
                if not publishes(answer):
                    break
                placed: dict[str, Any] = dict(
                    sandbox_host_kwargs(report, sandbox_kind, stated.value)
                )
                if placed.get("unattributed"):
                    refused = publish_answer(
                        sandbox_kind, stated.value, "sandbox", report=report, **placed
                    )
                    if not publishes(refused):
                        answer = refused
            if publishes(answer):
                given = platform_given_refusal(
                    report, stated.table_kind, stated.value, cited=stated.holders
                )
                if given:
                    answer = refused_because(given)
            out.append((stated, answer))
    return out


# What a delimited value may stand between. A strong delimiter at either end:
# the text's start or end, a quote (one that a ``:`` follows closes a key, not
# a value), a line break as written or as its escape, and for a folder's or a
# file's name a path separator. A structural one: an opening ``(`` or ``[``
# written right after a name (a call, ``CreateMutexW(``), a ``=`` or ``:``
# written right before the value, and a closing ``)``, ``]``, ``,`` or ``;``;
# those count only where the other end is a quote, such a bracket or such a
# ``=`` / ``:``, and after a quote only where a quote, a closing bracket, a
# line break or the text's end follows the mark (a space allowed). Never a
# space or a full stop: those are running text, and a word of a tool's prose
# is no value; nor a bracket of prose, "the loader (explorer) then".
_QUOTES = "\"'"
_LINE_BREAKS = "\n\r\t"
_ESCAPED_BREAKS = ("\\n", "\\r", "\\t")
_SEPARATORS = "\\/"
_PAIR_MARKS = "=:"
_OPEN_BRACKETS = "(["
_LIST_CLOSERS = ")],;"
# What ends the token a URL is written in, and how far back a token is read:
# a URL is read only within this many characters before an occurrence, so a
# text of many occurrences costs its length times a constant; an occurrence
# whose token began further back is refused, since it may be a URL's.
_TOKEN_ENDS = " \t\n\r\"'<>()[]{},"
_URL_LOOKBACK = 2048

# The ends a value may stand between, by strength (see above).
_STRONG = "strong"
_QUOTE = "quote"
_BRACKET = "bracket"
_PAIR = "pair"
_LIST = "list"
_BREAK = "break"


def _in_a_url(text: str, start: int) -> bool:
    """Whether the occurrence at ``start`` stands, or may stand, inside a URL token.

    The token is read back to its start, at most :data:`_URL_LOOKBACK`
    characters; a token that began further back is not read and is taken as
    a URL's, so nothing past the window is accepted unread.
    """
    low = max(0, start - _URL_LOOKBACK)
    cut = max(text.rfind(end, low, start) for end in _TOKEN_ENDS)
    if cut < 0 and low > 0:
        return True
    return "://" in text[cut + 1 : start]


def _opening(
    text: str, start: int, separators: bool, prefixes: Sequence[str], plain: bool = False
) -> str:
    """What stands before an occurrence, as a delimiter class, or ``""``; in a ``plain`` text
    (its escapes read already) a backslash with a letter is no line break."""
    if start == 0:
        return _STRONG
    before = text[start - 1]
    if before in _QUOTES:
        return _QUOTE
    if before in _LINE_BREAKS:
        return _BREAK
    if not plain and text[max(0, start - 2) : start] in _ESCAPED_BREAKS:
        return _BREAK
    if separators and before in _SEPARATORS:
        return _STRONG
    if any(text.endswith(prefix, 0, start) for prefix in prefixes):
        return _STRONG
    if before in _OPEN_BRACKETS:
        # Only a call's bracket: a name character right before it.
        return _BRACKET if start >= 2 and _is_name_char(text[start - 2]) else ""
    if before in _PAIR_MARKS:
        return _PAIR
    return ""


def _is_name_char(char: str) -> bool:
    return char.isalnum() or char == "_"


def _a_list_ends(text: str, end: int, plain: bool = False) -> bool:
    """Whether the list mark at ``end`` closes a quoted value: what follows it, past one
    space, is a quote (as written or escaped), a closing bracket, a line break (as
    written or escaped) or the text's end."""
    rest = text[end + 1 : end + 4]
    if rest.startswith(" "):
        rest = rest[1:]
    return (
        not rest
        or rest[0] in _QUOTES
        or rest[0] in ")]"
        or rest[0] in _LINE_BREAKS
        or (not plain and rest[:2] in ('\\"', *_ESCAPED_BREAKS))
    )


def _closing(text: str, end: int, separators: bool, plain: bool = False) -> str:
    """What stands after an occurrence, as a delimiter class, or ``""``; ``plain`` as before."""
    if end >= len(text):
        return _STRONG
    after = text[end]
    if after in _QUOTES:
        # A quote a ``:`` follows closes a key: ``{"explorer": 1}``.
        rest = text[end + 1 : end + 8].lstrip(" ")
        return "" if rest.startswith(":") else _QUOTE
    if after in _LINE_BREAKS:
        return _BREAK
    if separators and after in _SEPARATORS:
        return _STRONG
    if after == "\\" and not plain and text[end + 1 : end + 2] in ('"', "n", "r", "t"):
        # An escaped quote or line break after it ends a JSON string; the
        # same key test holds for an escaped quote.
        if text[end + 1 : end + 2] == '"' and text[end + 2 : end + 9].lstrip(" ").startswith(":"):
            return ""
        return _QUOTE if text[end + 1 : end + 2] == '"' else _BREAK
    if after in _LIST_CLOSERS:
        return _LIST
    return ""


# Which closing class each opening class admits: a strong or a quoted end
# takes any end but a bare list mark after a strong one; a bracket or a
# ``=`` / ``:`` needs a structural end, never the text's end or running text.
_ADMITS = {
    _STRONG: frozenset({_STRONG, _QUOTE, _BREAK}),
    _BREAK: frozenset({_STRONG, _QUOTE, _BREAK}),
    _QUOTE: frozenset({_STRONG, _QUOTE, _BREAK, _LIST}),
    _BRACKET: frozenset({_QUOTE, _LIST}),
    _PAIR: frozenset({_QUOTE, _BREAK, _LIST}),
}


def delimited_in(
    name: str,
    text: str,
    *,
    after_colon: bool = False,
    separators: bool = True,
    prefixes: Sequence[str] = (),
    plain: bool = False,
) -> bool:
    """Whether ``name`` stands in ``text`` as a value of its own, delimited at both ends.

    Both ends must be delimiters that pair (:data:`_ADMITS`): a quote, the
    text's start or end, a line break or its escape and, with ``separators``,
    a path separator take each other; an opening bracket written right after
    a name, or a ``=`` / ``:`` right before the value, takes only a quote or a
    closing ``)``, ``]``, ``,`` or ``;``, and a quote takes such a mark only
    where a quote, a closing bracket, a line break or the end follows it
    (:func:`_a_list_ends`). Never a space or a full stop of running text, and never a
    quote a ``:`` follows (a key): ``{"text": "updater"}``,
    ``CreateMutexW(abc123)`` and ``name=abc123,`` hold their value, and
    "installs an updater, which runs", ``{"updater": 1}``, ``updater: a task``
    and ``target=explorer`` do not. A path separator delimits only with
    ``separators`` (a folder's or a file's name is a path component; a
    mutex's, a task's or a service's name inside a path is that path's).
    ``prefixes`` are the kind's own namespaces (``global\\``), which open a
    name written under them. An occurrence inside a URL is never a host value.
    ``after_colon`` asks for a stream name, which follows the ``:`` that ends
    its file's name (``a.exe:x``). ``plain`` is for a text whose escapes are read
    already. One pass over the occurrences.
    """
    if not name or not text:
        return False
    start = text.find(name)
    while start != -1:
        end = start + len(name)
        if after_colon:
            opened = _STRONG if start > 0 and text[start - 1] == ":" else ""
        else:
            opened = _opening(text, start, separators, prefixes, plain)
        closed = _closing(text, end, separators, plain) if opened else ""
        if (
            opened
            and closed in _ADMITS[opened]
            and (opened != _QUOTE or closed != _LIST or _a_list_ends(text, end, plain))
            and not _in_a_url(text, start)
        ):
            return True
        start = text.find(name, start + 1)
    return False


def component_in(name: str, text: str) -> bool:
    """Whether ``name`` is a whole component of a path ``text`` writes (:func:`delimited_in`)."""
    return delimited_in(name, text)


def _delimited_shape(kind: HostKind | None) -> bool:
    """Whether a value of ``kind`` is held only where delimited: a name, a folder, a file name."""
    return kind is not None and kind.shape in ("name", "folder", "file_name")


# What the answer of a published value says where the cited entries hold it only
# inside a longer run (``StatedHostValue.held_inside``): what is not certain is its ends.
ENDS_NOT_MARKED = "only inside a longer run of text, which does not mark where it ends"
FOUND_INSIDE = f"found in {{entries}} {ENDS_NOT_MARKED}"
# What a refusal says of a value no cited entry holds whole, by what the one scan
# that wrote ``held_in`` found (:class:`HeldScan`): the value whole only where a
# cited entry's answer repeats its own call, or only where a cited read of a
# further detonation states that detonation's launch text (and, where that
# answer shows it, elsewhere only inside a longer run of text), the text only inside a longer run
# of letters or digits, only in the answer of a call that failed, only between spaces, or
# somewhere this check does not count as the value's whole. A value whose text no cited
# entry holds in any spelling (:data:`NOWHERE`) keeps :data:`NOT_IN_THE_CITED`; a row whose
# record holds no word of what the scan found (a report stored before the scan recorded
# it) says only what its record holds (:data:`NOT_RECORDED_AS_HELD`).
ONLY_IN_ITS_CALL = "only_in_its_call"
ONLY_IN_ITS_CALL_ELSEWHERE_INSIDE = "only_in_its_call_elsewhere_inside"
# A cited read of a further detonation holding it whole only where it states that
# detonation's launch text, recorded with the detonation after a ``:``
# (``only_in_its_launch:d2``), and with what its echo-free text holds inside a run.
ONLY_IN_ITS_LAUNCH = "only_in_its_launch"
ONLY_IN_ITS_LAUNCH_ELSEWHERE_INSIDE = "only_in_its_launch_elsewhere_inside"
AS_BYTES = "as_bytes"
INSIDE_A_LONGER_RUN = "inside_a_longer_run"
IN_A_FAILED_CALL = "in_a_failed_call"
BETWEEN_SPACES = "between_spaces"
NOT_WHOLE = "not_whole"
NOWHERE = "nowhere"
NOT_IN_THE_CITED = "its whole value is in none of the entries it cites"
NOT_RECORDED_AS_HELD = "no cited entry is recorded as holding its whole value"
# A row citing more entries than the check reads (:data:`MAX_CITED`) says so: in
# place of :data:`NOT_IN_THE_CITED`, and after any other finding's words.
NOT_IN_THE_READ = (
    "its whole value is in none of the first {read} of the {cited} entries it cites, "
    "which are the entries this check reads"
)
# What the sandbox's report holds of the value past what the run's answers list, and
# what was read of it where the whole report was not.
UNLISTED_HOLDS_IT = (
    "the sandbox's report holds it in an indicator of a signature that names a process of the "
    "sample's process tree, which no signatures answer of this run lists"
)
INDICATORS_UNREAD = (
    "who touched it was read only from the indicators the signatures answers list; the sandbox's "
    "report counts {count} more that no signatures answer lists"
)
INDICATORS_READ_IN_PART = (
    "who touched it was read from the indicators the signatures answers list and a part of the "
    "others; {count} more that no signatures answer lists {were} not read"
)
READ_OF_THE_CITED = "this check reads the first {read} of the {cited} entries it cites"
# What a cited entry holds whole only where its answer names what its call asked for, in a field
# that repeats the call or on a line not told apart: no more than was read is said of it.
ONLY_IN_ITS_CALL_WORDS = (
    "a cited entry names it only in its answer to a call that asked for it, in a place this check "
    "does not read as a record"
)
# What a cited read of a further detonation holds whole only where it states that
# detonation's launch text, with the launch text where the report holds it.
ONLY_IN_ITS_LAUNCH_WORDS = (
    "a cited entry holds it whole only where it states the launch text of detonation "
    "{number}{shown}, which the request for that detonation supplied"
)
UNHELD_WORDS = {
    ONLY_IN_ITS_CALL: ONLY_IN_ITS_CALL_WORDS,
    ONLY_IN_ITS_LAUNCH: ONLY_IN_ITS_LAUNCH_WORDS,
    ONLY_IN_ITS_LAUNCH_ELSEWHERE_INSIDE: (
        f"{ONLY_IN_ITS_LAUNCH_WORDS}; elsewhere only inside a longer run of text"
    ),
    ONLY_IN_ITS_CALL_ELSEWHERE_INSIDE: (
        f"{ONLY_IN_ITS_CALL_WORDS}; elsewhere only inside a longer run of text"
    ),
    AS_BYTES: (
        "a cited entry writes its whole value only as bytes, which the export does not read as "
        "a host value"
    ),
    INSIDE_A_LONGER_RUN: (
        "a cited entry holds its text only inside a longer run of letters or digits"
    ),
    IN_A_FAILED_CALL: (
        "a cited entry holds its text only in the answer of a call that failed, which is no "
        "record of it"
    ),
    BETWEEN_SPACES: (
        "the cited entries hold it only between spaces, which this check does not count as "
        "a value's ends"
    ),
    NOT_WHOLE: "a cited entry holds its text, but nowhere this check counts as the whole value",
}


@dataclass(frozen=True)
class HeldScan:
    """What one scan of a row's cited entries found: the entries holding its value whole, and,
    where none does, what they hold of it instead (a key of :data:`UNHELD_WORDS`, or
    :data:`NOWHERE` where no cited entry it read holds its text in any spelling; ``""`` where
    the value was not read). ``inside``: where the last is :data:`INSIDE_A_LONGER_RUN`, the
    entries whose text the value can be read out of (:func:`_stands_inside`)."""

    held: tuple[str, ...] = ()
    unheld_as: str = ""
    inside: tuple[str, ...] = ()


def held_in_cited(entries: Any, item: Any) -> list[str]:
    """The entries a row cites that hold its value whole, as the row cites them.

    :func:`scan_cited`'s entries.
    """
    return list(scan_cited(entries, item).held)


def scan_cited(entries: Any, item: Any) -> HeldScan:
    """One scan of the entries a row cites: which hold its value whole, and what the others hold.

    The value is read in every spelling a run's texts write it in
    (:func:`encodings`). A name, a folder or a file name counts only where it
    is delimited at both ends (:func:`delimited_in`): a quote, a line break, a
    key-value mark or, for a folder or a file name, a path separator; never
    running text and never a URL; a
    file name or folder written with leading separators is also read bare, as
    a path component; a stream is read as the name after its file's colon. Such
    a value is also held where it is one whole argument of a process's command
    line the entry records in the platform's sandbox document
    (:func:`command_line_arguments`: a process row stating its id, its parent's
    and its command line): a field of the platform's own document, whose
    arguments white space separates. A
    file path and a registry key or value are found whole as any value is
    (``whole_value_in``). Only the cited entries the text index says may hold
    the value are read for a delimited value (``EntryTexts.may_hold``), at most
    :data:`MAX_CITED`.
    A cited entry the index reads as a code listing stored as JSON
    (``EntryTexts.code_listings``) is also read in the spellings a C string
    literal inside it writes (``written_forms.code_literal_forms``), under the
    same delimiting. A text that is a JSON document is also read by its strings
    decoded (``validation.strings_writing``), the value there as itself.

    A cited entry whose call failed (``EntryTexts.failed``) holds nothing here:
    its text is the failure's. A cited entry this reading finds the value whole in only in the
    echo of its own call (``validation.held_only_in_its_echo``: whole in a text with
    nothing taken out, in none once what repeats the call's arguments is out, in a
    plain text by the form of its lines: ``pipeline.asked_values``)
    holds nothing here — a model's own question echoed back is no record of
    the value — unless its echo-free text holds a spelling of the value at a
    place no letter, digit or ``_`` of the run around it touches, read decoded,
    where the entry holds it as this reading found.

    Where no cited entry holds it whole, the same reading says what they hold
    (:func:`_held_as`): an entry holding it whole only in its call's echo says
    so, with, where its echo-free text holds the value's text only inside a
    longer run, that too; an entry whose text holds the value's text nowhere,
    or only inside a longer run, and whose bytes hold it
    (``EntryTexts.holds_as_bytes``, read for these words alone: the export
    reads no bytes) writes it whole only as bytes; an entry whose every place
    of the text has a letter or a digit running on at an end holds it only
    inside a longer run; one whose call failed says that; where every
    place in every entry has a space at both ends, outside any recorded command
    line that holds the text, they hold it only between spaces; any other place
    is somewhere this check does not count as the whole value; and where no entry
    read holds its text in any spelling, :data:`NOWHERE`. Where a run is all that is
    said, the entries it stands in that way outside the echo of their own calls are
    named (:func:`_stands_inside`): the value is published on them, whatever another
    cited entry only repeats of its call.
    """
    from malspark.agents._indicator_denylists import whole_value_in
    from malspark.pipeline.validation import (
        ECHO_FREE_HOLDS_IT,
        ECHO_FREE_HOLDS_IT_INSIDE,
        strings_writing,
    )

    value = str(getattr(item, "value", "") or "").strip()
    if not value or len(value) > MAX_VALUE_CHARS or entries is None:
        return HeldScan()
    kind = typed_kind(getattr(item, "kind", ""))
    lowered = value.lower()
    bare, stream = _named_parts(kind, lowered)
    # Each text read in the spellings of :func:`encodings`, a code listing
    # stored as JSON in its literal's too.
    spelt = {listing: _Spellings(lowered, bare, stream, kind, listing) for listing in (False, True)}
    # What a string of a JSON text says, read decoded, is the value as itself.
    decoded = _Spellings(lowered, bare, stream, kind, listing=False, plain=True)
    listings: frozenset[str] = getattr(entries, "code_listings", frozenset())
    failed = _failed_in(entries)
    cited = _cited(getattr(item, "evidence_refs", None) or [])
    candidates: set[str] = set()
    plain = spelt[False]
    for form in [*plain.forms, *plain.names, *([stream] if stream else [])]:
        candidates |= set(entries.may_hold(form))
    # A command line's argument is compared with the value as itself, not as a
    # text spells it: the document's field is read back into its own string.
    arguments = {lowered, *([bare] if bare else [])}
    out: list[str] = []
    found: list[str] = []
    inside: list[str] = []
    for ref in cited:
        text = entries.text_of(ref)
        if not text:
            continue
        read = spelt[ref.lower() in listings]
        paths = kind is not None and kind.shape in ("folder", "file_name")
        forms = [*read.forms, *read.names, *read.stream]
        if ref.lower() in failed:
            # What it writes is the failure's: no record of the value, whole or not.
            found.append(IN_A_FAILED_CALL if _held_as(text, forms, False) else "")
            continue

        def _whole_in(text: str, read: _Spellings = read, paths: bool = paths) -> bool:
            # The value whole in one text, delimited where its kind is.
            if stream or _delimited_shape(kind):
                return _delimited_value_in(text, read, separators=paths)
            return any(whole_value_in(form, text) for form in read.forms)

        def _whole_in_a_string(text: str, paths: bool = paths) -> bool:
            # The same in a string of a JSON text, read decoded: the value as itself.
            if stream or _delimited_shape(kind):
                return any(
                    _delimited_value_in(string, decoded, separators=paths, plain=True)
                    for form in (*decoded.forms, *decoded.names, *decoded.stream)
                    for string in strings_writing(text, form)
                )
            return any(
                whole_value_in(lowered, string, plain=True)
                for string in strings_writing(text, lowered)
            )

        def _held_in_one(text: str, forms: list[str] = forms) -> bool:
            # This scan's whole test of one text: the value whole, or one whole
            # argument of a command line the text records.
            if _whole_in(text) or _whole_in_a_string(text):
                return True
            return (
                _delimited_shape(kind)
                and any(form in text for form in forms)
                and any(
                    argument in arguments
                    for line in command_line_arguments(text)
                    for argument in line
                )
            )

        held = False
        if ref.lower() in candidates or _is_item(entries, ref):
            held = _whole_in(text) or any(map(_whole_in_a_string, _parts_of(entries, ref)))
        lines: list[tuple[str, ...]] = []
        if not held and _delimited_shape(kind) and any(form in text for form in forms):
            lines = _command_lines_of(entries, ref)
            held = any(argument in arguments for line in lines for argument in line)
        echo = _echo_holding(entries, ref, _held_in_one, forms) if held else ""
        if echo and echo != ECHO_FREE_HOLDS_IT:
            # Held only in the echo of the entry's own call, or of its
            # detonation's launch text: no holder.
            held = False
        if held:
            out.append(ref)
        elif not out:
            # What this entry holds of the text, read only while no entry holds it.
            launched = _launch_echo_of(entries, ref, _held_in_one, forms) if echo else ""
            if launched:
                elsewhere = echo == ECHO_FREE_HOLDS_IT_INSIDE
                key = ONLY_IN_ITS_LAUNCH_ELSEWHERE_INSIDE if elsewhere else ONLY_IN_ITS_LAUNCH
                found.append(f"{key}:{launched}")
                continue
            if echo == ECHO_FREE_HOLDS_IT_INSIDE:
                found.append(ONLY_IN_ITS_CALL_ELSEWHERE_INSIDE)
                continue
            if echo:
                found.append(ONLY_IN_ITS_CALL)
                continue
            in_a_line = any(
                any(value_text in argument for argument in line)
                for line in lines
                for value_text in arguments
            )
            what = _held_as(text, forms, in_a_line)
            if what in ("", INSIDE_A_LONGER_RUN) and _writes_as_bytes(entries, ref, value):
                # Its text holds no whole value, its bytes do: said, never exported.
                what = AS_BYTES
            if what == INSIDE_A_LONGER_RUN and _stands_inside(entries, ref, value, forms):
                inside.append(ref)
            found.append(what)
    if out:
        return HeldScan(held=tuple(out))
    unheld_as = _unheld_as(found) or NOWHERE
    if inside and unheld_as in (ONLY_IN_ITS_CALL, ONLY_IN_ITS_CALL_ELSEWHERE_INSIDE):
        # An entry that only repeats its question takes nothing from one that shows the value.
        unheld_as = INSIDE_A_LONGER_RUN
    return HeldScan(
        unheld_as=unheld_as,
        inside=tuple(inside) if unheld_as == INSIDE_A_LONGER_RUN else (),
    )


def _stands_inside(entries: Any, ref: str, value: str, forms: Sequence[str]) -> bool:
    """Whether a cited entry holds ``value`` inside a longer run as the stated-value check
    reads one (``validation.stated_value_violations``): at least
    ``absence_answers.QUOTE_FLOOR`` characters, outside the echo of the entry's own call, and
    certainly one of several strings stored one behind the other
    (:func:`place_among_joined_strings`)."""
    from malspark.reporting.absence_answers import QUOTE_FLOOR

    if len(value) < QUOTE_FLOOR:
        return False
    parts = _echo_free_parts_of(entries, ref, forms)
    return place_among_joined_strings(entries, ref, parts, forms, certain=True) is not None


# Text of another string before a value: three letters in a row in the letters and digits that run
# on into it. Fewer are the end of a mark, an escape's, a colour's or a length's ("\n", "[32m",
# "#012"), behind which the value begins.
_TEXT_BEFORE_RE = re.compile(r"[^\W\d_]{3}[^\W_]*\Z")
# A character written by its number, whose digits can be letters too: "\xfd", "%u00ad", "=AD".
_BY_NUMBER_RE = re.compile(r"(?:\\[xu]|%u?|=)[0-9a-f]{2,8}\Z", re.IGNORECASE)
_BEFORE_ROOM = 40
# The length a listing writes beside a literal it points at: 'n = 0x10; p = "..."', 'f("...", 16)'.
_LENGTH_BESIDE_RE = re.compile(
    r"[=,(;]\s{0,8}(?:0x(?P<hex>[0-9a-f]{1,4})|(?P<whole>[1-9]\d{0,4}))(?=\s{0,8}[;,)])",
    re.IGNORECASE,
)
_LENGTH_ROOM = 80
# The longest name Windows takes for a file, a mutex or a service: a longer literal is no name.
_LONGEST_NAME = 260
# White space, as itself or as code and a document write it.
_ESCAPED_SPACE_RE = re.compile(r"\\+([nrt])")
_A_GAP_RE = re.compile(rf"\s|{_ESCAPED_SPACE_RE.pattern}")


def place_among_joined_strings(
    entries: Any, ref: str, parts: Iterable[str], forms: Sequence[str], *, certain: bool = False
) -> tuple[str, int, int] | None:
    """Where one of ``forms`` stands in ``parts``, the texts of a cited entry, as one of several
    strings stored one behind the other without a gap can: the text, its begin and its end.

    Nothing marks the ends of such a string, so text of its neighbours runs on at both. At
    one end alone it is the first or the last of its run, or a longer value cut short,
    and the text cannot tell which; a space at the other end says the second, as in a
    command line, and so does a mark that is no text of a string
    (:func:`_text_stands_before`). ``certain`` takes both ends, or the first string of a long
    literal of code that writes that string's length beside it
    (:func:`_opens_a_literal_by_its_length`).
    """
    from malspark.agents._indicator_denylists import longer_token_places
    from malspark.reporting import tool_kinds

    entry = _entry_read(entries, ref) if certain else None
    code = entry is not None and bool(tool_kinds.code_family_kind(entry))
    for part in _texts_of_joined_strings(entries, ref, parts):
        for form in forms:
            for start, before, after in longer_token_places(form, part):
                end = start + len(form)
                if before and not _text_stands_before(part, start):
                    counts = False
                elif before and after:
                    counts = True
                elif certain:
                    counts = code and after and _opens_a_literal_by_its_length(part, start, end)
                else:
                    beside = part[max(start - 1, 0) : start] if after else part[end : end + 1]
                    # A letter that does not run on is an escape's: "\n".
                    counts = not (beside.isspace() or beside.isalnum())
                if counts:
                    return part, start, end
    return None


def _text_stands_before(text: str, at: int) -> bool:
    """Whether text of another string stands directly before ``at``, and no mark alone."""
    room = max(at - _BEFORE_ROOM, 0)
    return (
        _TEXT_BEFORE_RE.search(text, room, at) is not None
        and _BY_NUMBER_RE.search(text, room, at) is None
    )


def _opens_a_literal_by_its_length(text: str, start: int, end: int) -> bool:
    """Whether the value from ``start`` to ``end`` is the first of the strings a program stores one
    behind the other, as its code points at it. It opens a literal longer than any name
    (:data:`_LONGEST_NAME`), which goes on behind it for as many characters again without white
    space, and the code beside that literal writes the value's own length, in the same statement or
    the one next to it. A shorter literal may be one name, a part of which any number fits."""
    if not text.endswith('"', 0, start):
        return False
    closing = text.find('"', end)
    literal = text[start : closing if closing >= 0 else len(text)].rstrip("\\")
    if len(literal) <= _LONGEST_NAME or _A_GAP_RE.search(text, end, 2 * end - start):
        return False
    before = text[max(start - 1 - _LENGTH_ROOM, 0) : start - 1].rpartition('"')[2]
    behind = (
        text[closing + 1 : closing + 1 + _LENGTH_ROOM].partition('"')[0] if closing >= 0 else ""
    )
    before, behind = (
        _ESCAPED_SPACE_RE.sub(lambda space: "\n" if space[1] == "n" else " ", code)
        for code in (before, behind)
    )
    if ";" not in before + behind:
        # A notation without semicolons ends a statement with its line.
        before, behind = before.replace("\n", ";"), behind.replace("\n", ";")
    # The code between a number and the literal: at most one statement ends in it.
    beside = [(found, before[found.end() :]) for found in _LENGTH_BESIDE_RE.finditer(before)]
    beside += [(found, behind[: found.start() + 1]) for found in _LENGTH_BESIDE_RE.finditer(behind)]
    length = len(text[start:end].replace("\\\\", "\\"))
    return any(
        (int(found["hex"], 16) if found["hex"] else int(found["whole"])) == length
        for found, between in beside
        if between.count(";") <= 1
    )


def _entry_read(entries: Any, ref: str) -> Any:
    """The entry whose answer a cited one is read in: a repeat's, the one that holds it."""
    key = str(ref).strip().lower()
    return getattr(entries, "entries", {}).get(getattr(entries, "holder_of", {}).get(key) or key)


def _texts_of_joined_strings(entries: Any, ref: str, parts: Iterable[str]) -> Iterator[str]:
    """``parts``, the texts of a cited entry, as far as strings can stand in them one behind
    the other without a gap.

    A recorded field marks where its value ends, so a text cut out of one is no
    such string: none of the texts of an entry of a sandbox kind
    (``tool_kinds``; a repeat's, the entry that holds its answer) or of a cited
    sandbox item, and every other text without its command lines
    (:func:`_without_command_lines`), whatever tool answered it.
    """
    from malspark.reporting import tool_kinds

    entry = _entry_read(entries, ref)
    if _is_item(entries, ref) or (
        entry is not None and tool_kinds.is_of(entry, "evidence_bundles.SANDBOX_TOOL_PREFIXES")
    ):
        return
    for part in parts:
        yield _without_command_lines(part)


@lru_cache(maxsize=64)
def _without_command_lines(text: str) -> str:
    """``text`` without the command lines its process rows record (:func:`recorded_command_lines`)
    and its list of the commands run; the text itself where it holds neither."""
    from malspark.schemas.sandbox_document import PROCESS_COMMAND_LINE_PATHS

    if "executed_commands" not in text and not recorded_command_lines(text):
        return text
    try:
        document = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        return text
    paths = [tuple(step.lower() for step in path) for path in PROCESS_COMMAND_LINE_PATHS]
    stack: list[Any] = [document]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, dict):
            continue
        for key in [key for key in node if key.lower() == "executed_commands"]:
            del node[key]
        if _is_process_row({key.lower(): None for key in node}):
            for *above, field in paths:
                rows = [node]
                for step in above:
                    rows = [
                        held
                        for row in rows
                        for key, held in row.items()
                        if key.lower() == step and isinstance(held, dict)
                    ]
                for row in rows:
                    for key in [key for key in row if key.lower() == field]:
                        del row[key]
        stack.extend(node.values())
    return json.dumps(document, ensure_ascii=False, indent=1)


def _named_parts(kind: HostKind | None, lowered: str) -> tuple[str, str]:
    """A folder's or a file's name without the separators written around it, and a stream's
    name without its colon: each ``""`` where the value is no such name or is written so."""
    if kind is not None and kind.table_kind == "ads":
        return "", lowered.lstrip(":")
    if kind is not None and kind.shape in ("folder", "file_name"):
        bare = lowered.strip("\\/")
        return (bare if bare != lowered else ""), ""
    return "", ""


def _delimited_value_in(
    text: str, read: _Spellings, *, separators: bool, plain: bool = False
) -> bool:
    """Whether ``text`` holds the value whole and delimited at both ends (:func:`delimited_in`),
    in a spelling of ``read``; a stream also as the name after its file's colon."""
    if read.stream:
        return any(
            delimited_in(form, text, separators=False, plain=plain) for form in read.forms
        ) or any(
            delimited_in(form, text, after_colon=True, separators=False, plain=plain)
            for form in read.stream
        )
    return any(
        delimited_in(form, text, separators=separators, prefixes=read.prefixes, plain=plain)
        for form in [*read.forms, *read.names]
    )


# The escapes a text writes a line break with, which open a value as the break does.
_ESCAPED_ENDS = ("\\n", "\\r", "\\t")


def _held_as(text: str, forms: Sequence[str], in_a_line: bool) -> str:
    """What one entry holds of a value it does not hold whole: ``""`` for nothing, else
    :data:`INSIDE_A_LONGER_RUN` where a letter or a digit runs on at an end of every place
    of its text, :data:`BETWEEN_SPACES` where a space stands at both ends of every place
    (and no recorded command line of the entry holds the text), else :data:`NOT_WHOLE`."""
    seen: set[str] = set()
    for form in dict.fromkeys(form for form in forms if form):
        start = text.find(form)
        while start != -1:
            end = start + len(form)
            before = text[start - 1] if start else ""
            if text[max(0, start - 2) : start] in _ESCAPED_ENDS:
                before = "\n"
            after = text[end] if end < len(text) else ""
            if before.isalnum() or after.isalnum():
                seen.add(INSIDE_A_LONGER_RUN)
            elif before == " " and after == " " and not in_a_line:
                seen.add(BETWEEN_SPACES)
            else:
                seen.add(NOT_WHOLE)
            if NOT_WHOLE in seen:
                return NOT_WHOLE
            start = text.find(form, start + 1)
    if len(seen) == 1:
        return seen.pop()
    return NOT_WHOLE if seen else ""


def _failed_in(entries: Any) -> frozenset[str]:
    """The entries whose call failed (``EntryTexts.failed``): they record nothing."""
    return getattr(entries, "failed", None) or frozenset()


def _writes_as_bytes(entries: Any, ref: str, value: str) -> bool:
    """Whether a cited entry's text writes ``value`` as bytes chance does not explain
    (``EntryTexts.holds_as_bytes``, the citation check's one byte reading): read only to say
    so in a refusal, never to export the value."""
    holds = getattr(entries, "holds_as_bytes", None)
    return callable(holds) and bool(holds(ref, value))


def _echo_holding(entries: Any, ref: str, held: Any, forms: Sequence[str]) -> str:
    """What a cited entry holds of a value this scan's own test (``held``) finds whole only
    in the echo of the entry's call, or, on the publish route's index, of the launch text of
    the further detonation it reads (``validation.held_only_in_its_echo``); ``""`` where it
    is held elsewhere too, or the entries tell no echo apart."""
    if not callable(getattr(entries, "echo_free_parts", None)):
        return ""
    from malspark.pipeline.validation import held_only_in_its_echo

    return held_only_in_its_echo(entries, ref, held, forms)


def _launch_echo_of(entries: Any, ref: str, held: Any, forms: Sequence[str]) -> str:
    """The further detonation whose launch text is why a cited read holds a value only in an
    echo, or ``""``: a read the index holds a launch for (``EntryTexts.launch_of``) whose
    call's echo alone does not take the value out."""
    launch_of = getattr(entries, "launch_of", None)
    detonation = launch_of(ref)[0] if callable(launch_of) else ""
    if not detonation:
        return ""
    from malspark.pipeline.validation import ECHO_FREE_HOLDS_IT, held_only_in_its_echo

    alone = held_only_in_its_echo(entries, ref, held, forms, launch=False)
    return detonation if not alone or alone == ECHO_FREE_HOLDS_IT else ""


# What one entry's reading says of a value no cited entry holds whole, in the fixed
# order :func:`_unheld_as` picks among them: each says what one cited entry holds, so
# the first found is true of the row whatever the others hold.
_UNHELD_ORDER = (
    ONLY_IN_ITS_CALL_ELSEWHERE_INSIDE,
    ONLY_IN_ITS_CALL,
    ONLY_IN_ITS_LAUNCH_ELSEWHERE_INSIDE,
    ONLY_IN_ITS_LAUNCH,
    AS_BYTES,
    INSIDE_A_LONGER_RUN,
    IN_A_FAILED_CALL,
)
# The readings recorded with the detonation whose launch text holds the value.
_LAUNCH_KEYS = frozenset({ONLY_IN_ITS_LAUNCH, ONLY_IN_ITS_LAUNCH_ELSEWHERE_INSIDE})


def _unheld_as(found: Sequence[str]) -> str:
    """What the cited entries hold of a value none holds whole, from each entry's reading:
    the first reading of :data:`_UNHELD_ORDER` an entry gives (an entry holding it whole
    only in the echo of its own call, then a read holding it whole only where it states its
    detonation's launch text, with that detonation, then one writing it whole only as bytes,
    then one holding it only inside a longer run, then one whose call failed); every
    entry that holds it holding it only between spaces says that; nothing held says
    ``""``."""
    held = [what for what in found if what]
    if not held:
        return ""
    for what in _UNHELD_ORDER:
        for reading in held:
            if reading.partition(":")[0] == what:
                return reading
    if all(what == BETWEEN_SPACES for what in held):
        return BETWEEN_SPACES
    return NOT_WHOLE


def _command_lines_of(entries: Any, ref: str) -> list[tuple[str, ...]]:
    """The arguments of every process command line a cited entry's texts record, each text
    read on its own (``EntryTexts.parts_of``, else its whole text)."""
    return [_arguments(row.line) for row in _command_lines_in(entries, ref)]


def _command_lines_in(entries: Any, ref: str) -> list[RecordedLine]:
    """:func:`recorded_command_lines` of a cited entry's texts, each text read on its own."""
    return [line for part in _parts_of(entries, ref) for line in recorded_command_lines(part)]


def _parts_of(entries: Any, ref: str) -> tuple[str, ...]:
    """The texts an entry was read in (``EntryTexts.parts_of``), else its whole text as one."""
    parts_of = getattr(entries, "parts_of", None)
    return parts_of(ref) if parts_of is not None else (entries.text_of(ref),)


def _echo_free_parts_of(entries: Any, ref: str, forms: Sequence[str] = ()) -> list[str]:
    """:func:`_parts_of` without the echo of the entry's own call and its launch text
    (``EntryTexts.echo_free_parts``), and without the lines that only repeat the question for a
    value spelt ``forms`` (``EntryTexts.question_apart``); a text no echo is told apart in is
    left out."""
    if not callable(getattr(entries, "echo_free_parts", None)):
        return list(_parts_of(entries, ref))
    parts = entries.echo_free_parts(ref)
    if forms:
        parts = entries.question_apart(ref, parts, forms)
    return [rest for _whole, rest in parts if rest is not None]


def command_line_arguments(text: str) -> tuple[tuple[str, ...], ...]:
    """The arguments of each process command line ``text`` records (:func:`recorded_command_lines`),
    in order, split as Windows splits a command line (:func:`_arguments`)."""
    return tuple(_arguments(row.line) for row in recorded_command_lines(text))


class RecordedLine(NamedTuple):
    """A process's recorded command line, with what its row states of the sample's process tree
    (``sandbox_report.SAMPLE_TREE_KEY``), ``None`` where nothing."""

    line: str
    in_tree: bool | None = None


@lru_cache(maxsize=64)
def recorded_command_lines(text: str) -> tuple[RecordedLine, ...]:
    """Each process command line ``text`` records as the platform's sandbox document writes a
    process row, lower case (:class:`RecordedLine`); ``()`` for a text that records none.

    A text is read only as a JSON document. A process row is one object stating
    its own process id under one of the document's id fields
    (``sandbox_document.PROCESS_ID_KEYS``), its parent's id under one of its
    parent fields (``PROCESS_PARENT_KEYS``) and its command line under one of
    its command-line fields (``PROCESS_COMMAND_LINE_PATHS``), the field names
    compared case-insensitively, at any depth: where a tool's answer holds such
    rows the field is the document's, whatever the tool, declared or not. An
    object with an id and a command line and no parent is no process row (a
    configuration's entry, a tool's echo of its own arguments). Nothing else is
    a command line: a launch argument the document records beside the rows, a
    signature's text, a strings entry.
    """
    from malspark.reporting.ledger_projection import _stated_in_tree
    from malspark.schemas.sandbox_document import PROCESS_COMMAND_LINE_PATHS

    try:
        document = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        return ()
    paths = [tuple(step.lower() for step in path) for path in PROCESS_COMMAND_LINE_PATHS]
    out: list[RecordedLine] = []
    stack: list[Any] = [document]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(reversed(node))
            continue
        if not isinstance(node, dict):
            continue
        folded = {str(key).lower(): held for key, held in node.items()}
        if _is_process_row(folded):
            in_tree = _stated_in_tree(folded)
            for path in paths:
                held: Any = folded
                for step in path:
                    held = (
                        {str(k).lower(): v for k, v in held.items()}.get(step)
                        if isinstance(held, dict)
                        else None
                    )
                if isinstance(held, str) and held.strip():
                    out.append(RecordedLine(held.lower(), in_tree))
        stack.extend(reversed(list(node.values())))
    return tuple(out)


def _is_process_row(folded: Mapping[str, Any]) -> bool:
    """Whether an object, its field names in lower case, states a process's id and its parent's."""
    from malspark.schemas.sandbox_document import PROCESS_ID_KEYS, PROCESS_PARENT_KEYS

    return any(key.lower() in folded for key in PROCESS_ID_KEYS) and any(
        key.lower() in folded for key in PROCESS_PARENT_KEYS
    )


def _strings_beside_commands(text: str) -> Iterator[str]:
    """Each string and field name of a JSON document, lower case, but those of its process rows
    (:func:`recorded_command_lines`) and of its list of the commands run; none for a text that
    is no JSON document."""
    try:
        stack: list[Any] = [json.loads(text)]
    except (TypeError, ValueError, RecursionError):
        return
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node.strip().lower()
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            fields = [(str(key).strip().lower(), held) for key, held in node.items()]
            if not _is_process_row(dict(fields)):
                yield from (key for key, _held in fields)
                stack.extend(held for key, held in fields if key != "executed_commands")


def _arguments(line: str) -> tuple[str, ...]:
    """A command line's arguments, as Windows splits one (``CommandLineToArgvW``).

    White space outside quotes separates arguments; a double quote opens or
    closes a quoted part, which is one argument with its spaces; ``2n``
    backslashes before a quote are ``n`` and the quote is a mark, ``2n + 1``
    are ``n`` and a quote of the text; ``""`` inside a quoted part is a quote.
    One pass over the line.
    """
    if '"' not in line:
        return tuple(line.split())
    out: list[str] = []
    word: list[str] = []
    started = quoted = False
    slashes = 0
    at = 0
    while at < len(line):
        char = line[at]
        if char == "\\":
            slashes += 1
            started = True
        elif char == '"':
            word.append("\\" * (slashes // 2))
            if slashes % 2:
                word.append('"')
            elif quoted and line[at + 1 : at + 2] == '"':
                word.append('"')
                at += 1
            else:
                quoted = not quoted
            slashes = 0
            started = True
        else:
            word.append("\\" * slashes)
            slashes = 0
            if char.isspace() and not quoted:
                if started:
                    out.append("".join(word))
                word, started = [], False
            else:
                word.append(char)
                started = True
        at += 1
    word.append("\\" * slashes)
    if started:
        out.append("".join(word))
    return tuple(out)


# The longest command line Windows starts a process with: a longer text is none.
MAX_COMMAND_LINE = 32767
# How many shells inside one another a command line is read through.
_MAX_SHELLS = 4
# A line's program; an option may stand right behind an unquoted shell's name (``cmd/c``).
_SHELL_RE = re.compile(
    r"""\s*@?(?:"([^"]*)"|([^\s"]+?)(?=[\s"]|\Z|(?<=cmd|exe|ec%)/[a-z](?:[\s"/]|\Z)))""",
    re.IGNORECASE,
)


def _shell_text(line: str) -> str:
    """What a line's ``cmd /c`` (or ``/k``) is given to run, or ``""`` for a line that starts
    no shell.

    The text's outer quotes are the shell's own and are taken off, the first
    and the last, as the shell takes them.
    """
    found = _SHELL_RE.match(line)
    if found is None:
        return ""
    program = re.split(r"[\\/]", found.group(1) or found.group(2) or "")[-1].lower()
    if program not in ("cmd", "cmd.exe", "%comspec%"):
        return ""
    at = found.end()
    while at < len(line):
        if line[at].isspace():
            at += 1
        elif line[at] != "/":
            return ""
        elif line[at + 1 : at + 2].lower() in ("c", "k"):
            text = line[at + 2 :].strip()
            last = text.rfind('"')
            if text[:1] == '"' and last > 0:
                text = text[1:last] + text[last + 1 :]
            return text
        else:
            at += 1
            while at < len(line) and not line[at].isspace() and line[at] != "/":
                at += 1
    return ""


def _shell_commands(text: str) -> list[str]:
    """The commands of a shell's text, each without its redirections and the shell's escapes.

    ``&``, ``|`` and a line break outside quotes end a command, a ``(`` before a
    command opens a group its ``)`` ends (either is text elsewhere), ``^`` makes
    the next character plain, and ``<`` or ``>`` takes the word after it as the
    file it reads or writes. One pass over the text.
    """
    out: list[str] = []
    word: list[str] = []
    quoted = started = False
    groups = at = 0
    while at < len(text):
        char = text[at]
        at += 1
        opens = char == "(" and not started
        closes = char == ")" and groups > 0
        started = started or not (char.isspace() or char in "(@")
        if char == '"':
            quoted = not quoted
        elif quoted:
            pass
        elif char == "^":
            word.append(text[at : at + 1])
            at += 1
            continue
        elif char in "&|\r\n" or opens or closes:
            groups += opens - closes
            out.append("".join(word))
            word = []
            started = False
            continue
        elif char in "<>":
            if word and word[-1].isdigit() and (len(word) == 1 or word[-2].isspace()):
                word.pop()
            while at < len(text) and (text[at] in "<>&" or text[at].isspace()):
                at += 1
            inside = False
            while at < len(text) and (inside or not (text[at].isspace() or text[at] in "&|()<>")):
                inside ^= text[at] == '"'
                at += 1
            word.append(" ")
            continue
        word.append(char)
    out.append("".join(word))
    return [command for command in (part.strip().lstrip("@") for part in out) if command]


def recorded_writes(line: str) -> tuple[tuple[str, str, str], ...]:
    """The registry writes a process's command line records (``dedupe.registry_command_write``),
    read through the shells it starts.

    A write inside a shell whose key or name holds a ``%name%`` is not read: the
    shell writes another text in its place. The process the shell starts has a
    command line of its own, which holds that text.

    Nothing of a line is kept here: a reader of many lines reads each once and
    keeps what it asked of it.
    """
    if "add" not in line.lower().replace("^", "").replace('"', ""):
        return ()
    writes: list[tuple[str, str, str]] = []
    for depth, command in _commands_of(line):
        if "add" in command.lower().replace('"', ""):
            writes.extend(_write_of(_arguments(command), depth))
    return tuple(dict.fromkeys(writes))


def _commands_of(line: str) -> Iterator[tuple[int, str]]:
    """Each command of a line but the shells it starts, which are read through: how many shells
    it is in, and its text."""
    texts = [line] if len(line) <= MAX_COMMAND_LINE else []
    for depth in range(_MAX_SHELLS + 1):
        inside: list[str] = []
        for command in texts:
            text = _shell_text(command)
            if text:
                inside.extend(_shell_commands(text))
            else:
                yield depth, command
        texts = inside


def _write_of(words: Sequence[str], depth: int) -> list[tuple[str, str, str]]:
    """The registry write a command inside ``depth`` shells records, where it records one."""
    write = registry_command_write(words)
    return [] if write is None or (depth and is_expanded(write[2])) else [write]


def is_expanded(text: str) -> bool:
    """Whether a shell writes another text in place of a part of ``text`` (``%name%``)."""
    return text.count("%") > 1


@dataclass(frozen=True)
class CommandPiece:
    """A registry key or value stated as a piece of a command, and the value the record
    settles it is, or ``""``."""

    recorded_as: str = ""


class _Write(NamedTuple):
    """A registry write on record: its key, its value's name and the value's whole path, with
    the keys the two paths are compared by (``dedupe.indicator_fingerprint``)."""

    key: str
    name: str
    path: str
    of_key: tuple[str, str]
    of_path: tuple[str, str]


def _write(key: str, name: str, path: str) -> _Write:
    of_key = indicator_fingerprint("registry", key)
    return _Write(
        key, name, path, of_key, indicator_fingerprint("registry", path) if name else of_key
    )


@dataclass(frozen=True)
class _ReportWrites:
    """What a report records of registry writes, read once for all its rows."""

    # The sandbox's registry channel's, then the recorded command lines' but
    # those of processes outside the sample's tree alone.
    settling: tuple[_Write, ...]
    # The same writes by the name of the value, lower case, ``""`` for a key's own.
    by_name: Mapping[str, Sequence[_Write]]
    # The key and the value path of each record of the registry channel.
    recorded: frozenset[tuple[str, str]]
    # The name of each value a recorded command writes, by its path.
    names: Mapping[tuple[str, str], str]
    # The key or value of each write only processes outside the tree made
    # (:func:`_outside_alone`).
    outside: frozenset[tuple[str, str]]
    # The key or value of each write a process marked as the sample's made.
    inside: frozenset[tuple[str, str]]


def _report_writes(report: Any) -> _ReportWrites:
    """:class:`_ReportWrites` of a report, built once per reading of it."""
    from malspark.reporting.renderers.stix_renderer import _memo

    def _build() -> _ReportWrites:
        channel = [_write(*record) for record in _channel_records(report)]
        lines = _report_lines(report)
        written = [
            (row.in_tree, _write(*held)) for row in lines for held in recorded_writes(row.line)
        ]
        outside = _outside_alone(written)
        settling = dict.fromkeys(channel)
        names: dict[tuple[str, str], str] = {}
        for _in_tree, write in written:
            if write.name:
                names.setdefault(write.of_path, write.name)
            if write.of_path not in outside:
                settling[write] = None
        by_name: dict[str, list[_Write]] = {}
        for write in settling:
            by_name.setdefault(write.name.lower(), []).append(write)
        return _ReportWrites(
            settling=tuple(settling),
            by_name=by_name,
            recorded=frozenset(at for write in channel for at in (write.of_key, write.of_path)),
            names=names,
            outside=outside,
            inside=frozenset(write.of_path for in_tree, write in written if in_tree),
        )

    return _memo(report, "registry_writes", _build)  # type: ignore[no-any-return]


def _recorded_reason(kind: HostKind | None, value: str, report: Any) -> str:
    """Why the catalogue refuses the registry values ``report`` records for a row, or ``""``.

    Asked of a row that does not write a value whole: a value's name with no
    key, read under every key a recorded write gives it, and a path typed a key
    that a recorded write names as a value. One such value the catalogue does
    not refuse keeps the row.
    """
    of_a_value = typed_kind("registry value")
    if kind is None or of_a_value is None or kind.shape != "key" or not value:
        return ""
    bare = "\\" not in value and "/" not in value
    if kind.table_kind == "registry_value" and not bare:
        return ""
    held = _report_writes(report)
    if kind.table_kind == "registry_value":
        found = held.by_name.get(value.lower(), ())
    else:
        at = indicator_fingerprint("registry", value)
        found = [write for write in held.settling if write.name and write.of_path == at]
    reasons = [benign_reason(of_a_value, write.path) for write in found]
    return reasons[0] if reasons and all(reasons) else ""


def _outside_alone(written: Iterable[tuple[bool | None, _Write]]) -> frozenset[tuple[str, str]]:
    """The key or value of each write a process outside the sample's tree made and none in it.

    One write is one whatever command line carries it: a shell given a ``reg add`` and the
    ``reg`` it starts record the same, so a line without a mark is read as the marked one is.
    """
    marks: dict[bool | None, set[tuple[str, str]]] = {True: set(), False: set(), None: set()}
    for in_tree, write in written:
        marks[in_tree].add(write.of_path)
    return frozenset(marks[False] - marks[True])


def command_piece(
    kind: HostKind | None,
    stated: str,
    report: Any = None,
    writes: Iterable[_Write] = (),
) -> CommandPiece | None:
    """The piece of a registry command a stated key or value is, or ``None`` for any other text.

    A registry key or value written the way ``reg`` takes one (``<key> /v
    <name>``) is a piece whatever holds it, unless the sandbox recorded that
    very path. It is settled where the record holds the write it names: a write
    of the sandbox's registry channel, or of a recorded ``reg add``
    (``dedupe.registry_command_write``) of a process not marked as outside the
    sample's tree. A piece without a key, or whose key names no hive, is settled
    where the recorded writes of its name are one value. The value is the
    piece's own key and name, spelled as stated, or the record's where the piece
    does not state them whole. ``writes`` are those the cited entries record,
    read beside those ``report`` holds.
    """
    if kind is None or kind.shape != "key" or len(stated) > MAX_VALUE_CHARS:
        return None
    operands = _stated_operands(stated)
    if operands is None:
        return None
    held = _report_writes(report)
    if indicator_fingerprint("registry", stated) in held.recorded:
        return None
    name = operands[1]
    known = held.by_name.get(name.lower(), ()) if name else held.settling
    return CommandPiece(_settled(kind, operands, [*known, *writes]))


def _stated_operands(stated: str) -> tuple[str, str | None] | None:
    """The key and the name a text states the way ``reg`` takes them, or ``None``.

    The whole of a ``reg add``, a shell around it or not, or a piece of one: a
    key and an option after it, or ``/v`` and a name.
    """
    for key, name, _path in recorded_writes(stated):
        return key, name
    words = _arguments(stated)
    if len(words) < 2:
        return None
    lowered = [word.lower() for word in words]
    if "/v" not in lowered and "/ve" not in lowered:
        named = bool(hive_names(words[0])[0]) and len(words) > 1 and words[1].startswith("/")
        return registry_operands(words, whole=False) if named else None
    if "add" in lowered[:-1]:
        words = words[lowered.index("add") + 1 :]
    return registry_operands(words, whole=False) or ("", None)


def _channel_records(report: Any) -> list[tuple[str, str, str]]:
    """Each key or value the sandbox recorded being created or changed, as one record, its
    key under the hive the record states."""
    mods = getattr(getattr(report, "dynamic", None), "registry_mods", None) or ()
    return [_channel_record(mod) for mod in mods if mod.operation in ("create", "modify")]


def _channel_record(mod: Any) -> tuple[str, str, str]:
    """One record of the registry channel, its key under the hive the record states."""
    stated = mod.hive == "UNKNOWN" or hive_names(mod.key)[0]
    return registry_record(mod.key if stated else f"{mod.hive}\\{mod.key}", mod.value_name)


def _report_lines(report: Any) -> list[RecordedLine]:
    """Every command line of the report's process trees, a further detonation's too."""
    dynamic = getattr(report, "dynamic", None)
    trees = getattr(dynamic, "detonation_trees", None) or {}
    stack = [*(getattr(dynamic, "process_tree", None) or ())]
    stack.extend(node for tree in trees.values() for node in tree)
    out: dict[RecordedLine, None] = {}
    while stack:
        node = stack.pop()
        if node.command_line.strip():
            out[RecordedLine(node.command_line, node.sample_process_tree)] = None
        stack.extend(node.children)
    return list(out)


def written_name(report: Any, path: str) -> str:
    """The name of the registry value at ``path`` as a recorded command that wrote it states it,
    or ``""``: a name may hold separators of its own."""
    return _report_writes(report).names.get(indicator_fingerprint("registry", path), "")


def _settled(kind: HostKind, operands: tuple[str, str | None], writes: Iterable[_Write]) -> str:
    """The one key or value of ``kind`` the recorded ``writes`` say the operands name, or ``""``.

    A key's default value has no name to write it by, so none is settled.
    """
    stated, name = operands[0].strip().rstrip("\\"), operands[1]
    of_a_value = kind.table_kind == "registry_value"
    if (of_a_value and not name) or (not of_a_value and not stated):
        return ""
    rooted = bool(hive_names(stated)[0])
    said = indicator_fingerprint("registry", stated)
    called = (name or "").lower()
    found: dict[Any, str] = {}
    for write in writes:
        if called and write.name.lower() != called:
            continue
        same = (
            write.of_key == said
            if rooted
            else not stated or write.key.lower().endswith("\\" + stated.lower().lstrip("\\"))
        )
        if same:
            found.setdefault(
                write.of_path if of_a_value else write.of_key,
                write.path if of_a_value else write.key,
            )
    if len(found) != 1:
        return ""
    if not rooted:
        return next(iter(found.values()))
    return f"{stated}\\{name}" if of_a_value else stated


class _Spellings:
    """The spellings :func:`held_in_cited` reads one row in, for one kind of text.

    The value, its bare name, its stream and its kind's namespaces, each in
    every spelling of :func:`encodings`; with ``listing``, each also as a C
    string literal inside a JSON code listing writes it
    (``written_forms.code_literal_forms``). ``plain``: each as itself alone, for
    a text whose escapes are read already.
    """

    def __init__(
        self, value: str, bare: str, stream: str, kind: Any, listing: bool, plain: bool = False
    ) -> None:
        def _spelt(one: str) -> list[str]:
            return [one] if plain else _as_texts_write(one, listing)

        self.forms = _spelt(value)
        self.names = _spelt(bare) if bare else []
        self.stream = _spelt(stream) if stream else []
        # The kind's own namespaces, in every spelling a text writes them in.
        self.prefixes = [
            form
            for prefix in (kind.namespaces if kind is not None else ())
            for form in _spelt(prefix)
        ]


def _as_texts_write(value: str, listing: bool) -> list[str]:
    """:func:`encodings` of ``value``, and with ``listing`` its code literal's spellings."""
    from malspark.utils.written_forms import code_literal_forms

    forms = encodings(value)
    if listing:
        forms.extend(form for form in code_literal_forms(value) if form not in forms)
    return forms


def encodings(value: str) -> list[str]:
    """How a run's texts write ``value`` itself: as written, as JSON, as the pack quotes it.

    Never what the value's own escapes would spell: a value written
    ``\\Machine\\x5c`` is not held by a text that writes ``\\Machine\\``.
    """
    from malspark.utils.written_forms import pack_escaped

    forms: list[str] = []
    for form in (
        value,
        json.dumps(value, ensure_ascii=False)[1:-1],
        json.dumps(value)[1:-1],
        pack_escaped(value),
        pack_escaped(value, delimiters=True),
        pack_escaped(value, ids=True),
        pack_escaped(value, delimiters=True, ids=True),
    ):
        if form and form not in forms:
            forms.append(form)
    return forms


def _cited(refs: Iterable[Any], bound: int | None = MAX_CITED) -> list[str]:
    """The distinct entries a row cites, in its order, the first ``bound`` (all for ``None``)."""
    seen: set[str] = set()
    out: list[str] = []
    for ref in refs:
        text = str(ref or "").strip()
        if text and text.lower() not in seen:
            seen.add(text.lower())
            out.append(text)
        if bound is not None and len(out) >= bound:
            break
    return out


def _is_item(entries: Any, ref: str) -> bool:
    """Whether a citation names a sandbox item, which no text index of entries offers."""
    return ref.lower() not in getattr(entries, "texts", {}) and bool(entries.text_of(ref))


def with_held_in(rows: list[Any], entries: Any, report: Any = None) -> list[Any]:
    """The rows with ``held_in`` written by code: the cited entries holding each value whole.

    And ``unheld_as``, from the same scan (:func:`scan_cited`): what the cited
    entries hold of a value none holds whole. ``None`` on every row when the
    run holds no entry text to check against, and on each row past
    :data:`MAX_STATED_ROWS`; whatever a model wrote there is replaced. And
    ``held_inside``, where nothing else is said of the value: the cited entries it
    stands in inside a longer run (``HeldScan.inside``), but for a registry key or
    value stated as a piece of a command, which is no value of its kind. The entries
    are read as the publish route reads them (``EntryTexts.with_launch_echoes``):
    a read of a further detonation also echoes that detonation's launch text.
    And ``recorded_as``, for a registry key or value stated as a piece of a command
    (:func:`command_piece`): the value the command lines its holders record, or
    ``report`` does, settle it is; else the row's own text, where one of its holders
    lists it whole beside its commands (:func:`_strings_beside_commands`): a name may
    look like an option. Any other piece is held nowhere. A registry value held by its
    name alone is brought to its key the same way, where the entries the
    row cites show one key for that name (:class:`_Creations`).

    A registry value stated as its key and name that no cited entry writes whole
    is held by the cited entries that record the write of it as a command. A value
    of any other kind is held as the scan says, whatever a command does with it.
    Then a value a cited function of the program's own refers to as one whole text
    is held by the function index that lists it (:class:`_OwnFunctionRows`).

    And ``created_in``, for a value held: the entry of the program's own code that holds
    the whole command creating it, with ``created_on_named_host`` where every such command names
    the host it is for and ``in_no_run`` where no record of a run names it.
    """
    from malspark.reporting.renderers.stix_renderer import one_reading

    with_launches = getattr(entries, "with_launch_echoes", None)
    if callable(with_launches):
        entries = with_launches()
    with one_reading(report):
        _write_held_in(rows, entries, report)
    return rows


def _write_held_in(rows: list[Any], entries: Any, report: Any) -> None:
    """:func:`with_held_in` on the index the publish route reads; each entry's command lines
    and its strings beside them are read once for all the rows."""
    writes: dict[tuple[str, bool], list[_Write]] = {}

    # The strings of each entry a piece may be one of: no longer than a value, with an option.
    listed: dict[str, frozenset[str]] = {}

    def _listed_in(ref: str) -> frozenset[str]:
        if ref not in listed:
            listed[ref] = frozenset(
                text
                for part in _echo_free_parts_of(entries, ref)
                for text in _strings_beside_commands(part)
                if "/" in text and len(text) <= MAX_VALUE_CHARS
            )
        return listed[ref]

    def _writes_in(ref: str, *, echo_free: bool = False) -> list[_Write]:
        if (ref, echo_free) not in writes:
            writes[ref, echo_free] = _writes_recorded_in(
                [
                    row
                    for part in _echo_free_parts_of(entries, ref)
                    for row in recorded_command_lines(part)
                ]
                if echo_free
                else _command_lines_in(entries, ref),
                report,
            )
        return writes[ref, echo_free]

    failed = _failed_in(entries)
    own = _OwnFunctionRows(entries)
    creations = _Creations(entries, report)
    for index, item in enumerate(rows):
        scan = (
            scan_cited(entries, item) if entries is not None and index < MAX_STATED_ROWS else None
        )
        item.held_in = list(scan.held) if scan is not None else None
        # What the same scan found where nothing holds it whole: the refusal's words.
        item.unheld_as = (scan.unheld_as or None) if scan is not None else None
        item.recorded_as = None
        item.held_inside = item.created_in = item.in_no_run = item.created_on_named_host = None
        if scan is None:
            continue
        kind = typed_kind(getattr(item, "kind", ""))
        stated = str(getattr(item, "value", "") or "").strip()
        if not scan.held:
            if scan.inside and command_piece(kind, stated, report) is None:
                item.held_inside = list(scan.inside)
            if kind is not None and kind.table_kind == "registry_value" and hive_names(stated)[0]:
                said = indicator_fingerprint("registry", stated)
                item.held_in = [
                    ref
                    for ref in _cited(getattr(item, "evidence_refs", None) or [])
                    if ref.lower() not in failed
                    and any(
                        write.name and write.of_path == said
                        for write in _writes_in(ref, echo_free=True)
                    )
                ]
                if item.held_in:
                    item.unheld_as = item.held_inside = None
            if not item.held_in and command_piece(kind, stated, report) is None:
                item.held_in = own.holding(item, kind, stated)
                if item.held_in:
                    item.unheld_as = item.held_inside = None
            creations.write(item, kind, ())
            continue
        piece = command_piece(
            kind, stated, report, (write for ref in scan.held for write in _writes_in(ref))
        )
        if piece is not None and piece.recorded_as:
            item.recorded_as = piece.recorded_as
        elif piece is not None and any(stated.lower() in _listed_in(ref) for ref in scan.held):
            item.recorded_as = stated
        elif piece is not None:
            item.held_in, item.unheld_as = [], NOT_WHOLE
        creations.write(item, kind, (write for ref in scan.held for write in _writes_in(ref)))


class _Creations:
    """What the program's own code creates by a whole command (``own_commands``), and the key
    the entries a row cites give a registry value's name. Read once for all the rows."""

    def __init__(self, entries: Any, report: Any) -> None:
        self._entries: Mapping[str, Any] = getattr(entries, "entries", None) or {}
        self._report = report

    @cached_property
    def _own(self) -> OwnCommands:
        return own_commands(self._entries.values())

    @cached_property
    def _written(self) -> list[_Write]:
        """The registry writes the own code's commands state."""
        return [_write(*held) for held in self._own.writes]

    @cached_property
    def _events(self) -> Any:
        from malspark.reporting.recorded_events import RunEvents

        return RunEvents(self._report)

    def write(self, item: Any, kind: HostKind | None, cited: Iterable[_Write]) -> None:
        """Record on a row what this knows of its value; ``cited`` are the writes its holders
        record."""
        from malspark.reporting.detection_signatures import hiveless_key

        if kind is None or not (item.held_in or item.held_inside):
            return
        stated = str(item.value or "").strip()
        if item.recorded_as is None and kind.table_kind == "registry_value":
            if "\\" not in stated and "/" not in stated:
                item.recorded_as = self._under_its_key(item, kind, stated, list(cited))
        value = item.recorded_as or stated
        if not self._creates(kind, value):
            return
        item.created_in = [self._own.entry]
        named = {"scheduled_task": "task"}.get(kind.table_kind, kind.table_kind)
        if (named, task_name(value)) in self._own.on_named_host:
            item.created_on_named_host = True
        # A run may write a key's hive in another spelling than the code does.
        looked_for = hiveless_key(value, value_suffix=False) if kind.shape == "key" else value
        if self._report is not None and not self._events.names(kind.table_kind, looked_for):
            item.in_no_run = True

    def _under_its_key(
        self, item: Any, kind: HostKind, stated: str, cited: list[_Write]
    ) -> str | None:
        """The registry value called ``stated`` under the one key the entries a row cites show
        it written to, ``None`` where they show none or several, or one of no known hive.

        A write the report records counts where a cited entry records it as a command, or holds
        its key and its name in one record: the name alone may be another key's value.
        """
        from malspark.reporting.detection_signatures import hiveless_key
        from malspark.reporting.recorded_events import RunRecords

        refs = [ref.lower() for ref in _cited(getattr(item, "evidence_refs", None) or [])]
        records = RunRecords(self._entries[ref] for ref in refs if ref in self._entries)
        commanded = {write.of_path for write in cited}

        def _shown(write: _Write) -> bool:
            at = hiveless_key(write.path, value_suffix=False)
            return write.of_path in commanded or records.states(at)

        # The report's first: an entry's text is read in one case. One that names no account
        # before one that does.
        known = [write for write in _writes_of_the_name(self._report, stated) if _shown(write)]
        known += [*(self._written if self._own.entry.lower() in refs else ()), *cited]
        known.sort(key=lambda write: _ACCOUNT_RE.search(write.path) is not None)
        found = _settled(kind, ("", stated), known)
        if _ACCOUNT_RE.search(found):
            found = full_hive(found)
        if not hive_names(found)[0] or _ACCOUNT_RE.search(found):
            return None
        key, name = found[: -len(stated)], found[-len(stated) :]
        return key + (stated if name == name.lower() else name)

    def _creates(self, kind: HostKind, value: str) -> bool:
        if kind.table_kind == "scheduled_task":
            return task_name(value) in self._own.tasks
        if kind.table_kind == "service":
            return task_name(value) in self._own.services
        if kind.shape != "key":
            return False
        at = indicator_fingerprint("registry", value)
        named = kind.table_kind == "registry_value"
        return any(write.of_path == at and bool(write.name) is named for write in self._written)


def _writes_of_the_name(report: Any, name: str) -> list[_Write]:
    """The writes ``report`` records of registry values called ``name``, by a process no record
    places outside the sample's tree: its commands', its registry channel's, and those a
    signature's indicator states."""
    from malspark.reporting.renderers.stix_renderer import is_another_process_s

    called = name.lower()
    dynamic = getattr(report, "dynamic", None)
    own = [
        _write(*_channel_record(mod))
        for mod in getattr(dynamic, "registry_mods", None) or ()
        if mod.operation in ("create", "modify")
        and str(mod.value_name or "").lower() == called
        and not is_another_process_s(report, mod)
    ]
    for record in getattr(dynamic, "indicator_records", None) or ():
        key, _, last = record.value.rpartition("\\")
        if (
            last.lower() == called
            # What the sandbox's words say was done tells a write; the form does where they say
            # nothing.
            and (
                {"set", "created"} & set(record.registry_acts)
                if record.registry_acts
                else record.kind == "registry_value"
            )
            and not is_another_process_s(report, record)
        ):
            own.append(_write(key, last, record.value))
    held = _report_writes(report)
    commands = [
        write
        for write in held.by_name.get(called, ())
        if write.of_path in held.names and write.of_path not in held.outside
    ]
    return [*commands, *own]


class _OwnFunctionRows:
    """What the function index lists of the program's own functions a row's citations show.

    Code writes the texts it stores one behind the other as one long run; the index
    lists each as one text of the function that refers to it. Read once for all the
    rows, and only where a cited entry holds a value nowhere whole.
    """

    def __init__(self, entries: Any) -> None:
        self._entries: Mapping[str, Any] = getattr(entries, "entries", None) or {}
        self._failed = _failed_in(entries)
        self._read: tuple[Any, OwnRows] | None = None
        self._cited: dict[str, frozenset[int]] = {}

    def holding(self, item: Any, kind: HostKind | None, stated: str) -> list[str]:
        """The index entry, where a cited function of the program's own has ``stated`` as one
        whole text no other function's row holds; else nothing. A piece of a longer text is none."""
        if not self._entries or not stated:
            return []
        if self._read is None:
            from malspark.analysis.program_map import program_map

            held = list(self._entries.values())
            rows = own_rows(held)
            self._read = (program_map(held) if rows.texts else None, rows)
        index, rows = self._read
        if not rows.texts:
            return []
        lowered = stated.lower()
        names = {lowered, *(name for name in _named_parts(kind, lowered) if name)}
        for ref in _cited(getattr(item, "evidence_refs", None) or []):
            for address in self._functions_of(index, ref.lower()):
                for text in rows.texts.get(address, ()):
                    written = text.strip().lower()
                    if names & {written, *_named_parts(kind, written)}:
                        return [rows.entry]
        return []

    def _functions_of(self, index: Any, ref: str) -> frozenset[int]:
        """The functions whose code the cited entry ``ref`` shows."""
        if ref not in self._cited:
            from malspark.agents.own_code import functions_listed

            entry = self._entries.get(ref) if ref not in self._failed else None
            listed = functions_listed(index, [entry]) if entry is not None else None
            self._cited[ref] = (
                frozenset({*listed.whole, *listed.in_part}) if listed is not None else frozenset()
            )
        return self._cited[ref]


def _writes_recorded_in(lines: Iterable[RecordedLine], report: Any) -> list[_Write]:
    """The registry writes an entry's command lines record, but those of a process its row or
    ``report`` marks as outside the sample's tree. A write ``report`` marks as the sample's is
    no other's, whatever the entry marks beside it."""
    written = [(row.in_tree, _write(*held)) for row in lines for held in recorded_writes(row.line)]
    marked = _report_writes(report)
    outside = marked.outside | (_outside_alone(written) - marked.inside)
    return [
        write
        for in_tree, write in written
        if in_tree is True or (in_tree is None and write.of_path not in outside)
    ]
