"""The same indicator or finding said twice, written once.

Two analysts that both read the same C2 endpoint out of the same sample give
the report two rows that mean one thing, and a reader counting rows counts it
twice. The same happens to a finding a static analyst and a reverser both
reach. What is wanted is one row, and what must not happen is a merge that
invents anything: severity, confidence, a verdict, a category, a family, a
technique id and every sentence a model wrote belong to the model that wrote
them, and a merge that raised a confidence because two agents agreed would be
this codebase inventing agreement.

So a merge here only ever grows a set. The first occurrence's text is what the
row keeps — its notes, its title, its confidence — and what the second
occurrence contributes is the ids, the sources, the agents and the stages it
brings with it. A merge that had nothing set-shaped to contribute leaves the
row exactly as it was and is still counted, because the count is what tells a
reader the two rows were the same thing rather than two.

Fingerprinting is deliberately shy. An indicator is ``(kind, canonical
value)`` where canonicalising is lower-casing, trimming and undoing the two
ways an analyst writes an address it does not want a reader to click; a
finding is ``(first technique id, normalised title)``. Anything cleverer —
substring matching, edit distance, a URL parser's idea of equivalence — can
merge two indicators that are not the same one, and a wrongly merged indicator
is a fact removed from a report with nothing saying it happened.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any

from malspark.core.text_case import case_key
from malspark.schemas.stix_pattern import Comparison, canonical_pattern, read_comparisons

# The two ways an analyst writes an address it does not want a reader to open,
# undone so the defanged spelling and the plain one fingerprint alike. Only
# these: a substitution table that guessed would merge indicators that differ.
_DEFANGED = {
    "[.]": ".",
    "(.)": ".",
    "[:]": ":",
    "[://]": "://",
    "[at]": "@",
    "(at)": "@",
    "hxxps": "https",
    "hxxp": "http",
}
# Matched whatever case it was written in, longest spelling first so ``hxxps``
# is not read as ``hxxp`` with a stray ``s``.
_DEFANGED_RE = re.compile(
    "|".join(re.escape(spelling) for spelling in sorted(_DEFANGED, key=len, reverse=True)),
    re.IGNORECASE,
)

_WHITESPACE = re.compile(r"\s+")
# Trailing punctuation a title picks up from the sentence it was written in.
_TITLE_TAIL = ".,;:!-–— "


def canonical_value(value: Any, *, fold_case: bool = True, strip: bool = True) -> str:
    """One indicator value in the spelling two copies of it share.

    ``fold_case`` is false where the case is part of the value. A URL path is
    case-sensitive on most of the servers that serve it, so ``/Gate.php`` and
    ``/gate.php`` are two paths, and folding them would remove one of them
    from the report with nothing saying it happened — the thing this module
    exists to prevent.

    Defanging is undone whatever case it was written in, even where the value
    keeps its own: ``hXXp://a[.]com/Gate.php`` and ``http://a.com/Gate.php``
    are one endpoint, and the only thing the writer changed is the part that
    was never meant to be read literally.

    ``strip`` is false where a space at the edge is part of the value: a mutex
    named `` x`` is not the mutex named ``x``.
    """
    raw = str(value or "")
    text = _DEFANGED_RE.sub(
        lambda hit: _DEFANGED[case_key(hit.group(0))], raw.strip() if strip else raw
    )
    return text.lower() if fold_case else text


# The indicator kinds whose value means the same thing however it is typed: a
# digest, a host name, an address, a mailbox. Listed rather than inferred, and
# everything not on it keeps its case — the shy direction, which leaves two
# rows where there might be one rather than one where there are two.
_CASE_BLIND = frozenset(
    {
        "md5",
        "sha1",
        "sha256",
        "sha512",
        "hash",
        "imphash",
        "domain",
        "domain-name",
        "hostname",
        "fqdn",
        "ip",
        "ipv4",
        "ipv6",
        "ipv4-addr",
        "ipv6-addr",
        "ip_address",
        "email",
        "email-addr",
    }
)


# The kinds whose value is a place on a filesystem. A path is written several
# ways that mean one place — with and without a trailing separator, with the
# separators doubled, and on Windows in any case at all — and comparing the
# literals kept one live bundle carrying the same Pylance directory twice, once
# with the slash and once without.
_PATH_LIKE = frozenset(
    {
        "path",
        "file",
        "file-name",
        "file_name",
        "filename",
        "directory",
        "registry",
        "registry_key",
        "windows-registry-key",
    }
)

# The kinds whose value opens with a registry hive.
REGISTRY_KINDS = frozenset({"registry", "registry_key", "registry_value", "windows-registry-key"})
# A hive's full name, which STIX 2.1 asks for, by each way a tool or a writer
# spells it: the short name, the full name, and the kernel's object path.
_FULL_HIVES = {
    "hklm": "HKEY_LOCAL_MACHINE",
    "hkey_local_machine": "HKEY_LOCAL_MACHINE",
    "registry\\machine": "HKEY_LOCAL_MACHINE",
    "hkcu": "HKEY_CURRENT_USER",
    "hkey_current_user": "HKEY_CURRENT_USER",
    "hkcr": "HKEY_CLASSES_ROOT",
    "hkey_classes_root": "HKEY_CLASSES_ROOT",
    "hku": "HKEY_USERS",
    "hkey_users": "HKEY_USERS",
    "registry\\user": "HKEY_USERS",
    "hkcc": "HKEY_CURRENT_CONFIG",
    "hkey_current_config": "HKEY_CURRENT_CONFIG",
}
_HIVE_RE = re.compile(
    r"\\*(?P<hive>" + "|".join(re.escape(name) for name in _FULL_HIVES) + r")(?=[\\/]|$)",
    re.IGNORECASE,
)

# A path whose separators and case are Windows': a drive letter, or a UNC root.
_WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:[\\/]|\\\\[^\\/]")
_RUNS_OF_SEPARATOR_RE = re.compile(r"/{2,}")


def folds_case(kind: Any) -> bool:
    """Whether two spellings of this kind that differ only in case are one thing."""
    return str(kind or "").strip().lower() in _CASE_BLIND


def is_windows_path(text: str) -> bool:
    """Whether a path is written the Windows way: a drive, a UNC root, or backslashes alone."""
    unc = text.startswith("\\\\") or text.startswith("//")
    return unc or bool(_WINDOWS_PATH_RE.search(text)) or ("\\" in text and "/" not in text)


def canonical_path(value: Any, *, strip: bool = True) -> str:
    """One path in the spelling two writers of it share.

    Separators written one way, runs of them collapsed, no trailing separator,
    and a Windows path folded to one case — Windows filesystems are
    case-insensitive, so ``c:\\users\\x`` and ``C:\\Users\\X`` are one file. A
    POSIX path keeps its case, because two POSIX paths differing in case are
    two files and folding them would remove one from the report with nothing
    saying it happened.

    A UNC path keeps the two separators it opens with. Collapsing them and
    folding the case rewrote ``\\\\SRV\\Share\\F`` into ``/srv/share/f``, which is
    also what the POSIX path ``/srv/share/f`` canonicalises to — two locations
    that cannot be the same file merging into one indicator row.
    """
    text = canonical_value(value, fold_case=False, strip=strip)
    unc = text.startswith("\\\\") or text.startswith("//")
    windows = is_windows_path(text)
    text = text.replace("\\", "/")
    if windows:
        text = text.lower()
    text = _RUNS_OF_SEPARATOR_RE.sub("/", text)
    text = text.rstrip("/") if len(text) > 1 else text
    return f"/{text}" if unc else text


# The key a signed-in user's own hive has under ``HKEY_USERS``: the account's
# identifier (``S-1-5-21-...``, or ``S-1-12-1-...`` of a cloud account), and
# beside it the same with ``_Classes``, which is that user's ``Software\Classes``.
# The system's own accounts (``S-1-5-18``) and ``.DEFAULT`` are nobody's
# ``HKEY_CURRENT_USER`` and stay as written.
_USER_HIVE_RE = re.compile(
    r"[\\/]+S-1-(?:5-21|12-1)(?:-\d+)+(?P<classes>_Classes)?(?=[\\/]|$)", re.I
)


def _hive_and_rest(text: str) -> tuple[str, str] | None:
    """The full name of the hive a registry path opens with and what follows, or None."""
    found = _HIVE_RE.match(text)
    if found is None:
        return None
    hive, rest = _FULL_HIVES[case_key(found.group("hive"))], text[found.end() :]
    user = _USER_HIVE_RE.match(rest) if hive == "HKEY_USERS" else None
    if user is None:
        return hive, rest
    classes = "\\Software\\Classes" if user.group("classes") else ""
    return "HKEY_CURRENT_USER", classes + rest[user.end() :]


def full_hive(key: Any) -> str:
    """A registry path with the hive it opens with written in full, the rest as written.

    ``HKCU\\...``, ``HKEY_CURRENT_USER\\...`` and the kernel's ``\\REGISTRY\\USER\\...``
    are spellings of a hive's name, and the hive of a signed-in user
    (``HKEY_USERS\\S-1-5-21-...``, ``S-1-12-1-...``) is that user's ``HKEY_CURRENT_USER``; a key
    that opens with none passes through.
    """
    text = str(key or "")
    read = _hive_and_rest(text)
    return text if read is None else "".join(read)


def hive_spellings(key: Any) -> list[str]:
    """A registry path under each name its hive has, the path as written first."""
    text = str(key or "")
    read = _hive_and_rest(text)
    if read is None:
        return [text]
    full, rest = read
    return list(
        dict.fromkeys([text, *(name + rest for name, hive in _FULL_HIVES.items() if hive == full)])
    )


def hive_names(key: Any) -> tuple[list[str], str]:
    """Each name of the hive a registry path opens with, the full one first, and what follows it.

    In capitals, as a file writes them; no name for a path that opens with no hive.
    """
    text = str(key or "")
    read = _hive_and_rest(text)
    if read is None:
        return [], text
    full, rest = read
    named = [name.upper() for name, hive in _FULL_HIVES.items() if hive == full]
    return list(dict.fromkeys([full, *named])), rest


# A control set, a copy of the machine's settings, by its number or as the selected one:
# directly under ``SYSTEM``, in the machine's hive or with none written.
_CONTROL_SET_RE = re.compile(
    r"([\\/]*(?:(?:hkey_local_machine|hklm|registry[\\/]+machine|unknown)[\\/]+)*system[\\/]+)"
    r"(controlset[0-9]+|currentcontrolset)(?=[\\/]|$)",
    re.IGNORECASE,
)
# The selected set's name, which programs and event logs write.
CURRENT_CONTROL_SET = "CurrentControlSet"


def split_at_control_set(key: Any) -> tuple[str, str, str] | None:
    """A registry path as what stands before its control set, the set and what follows it.

    ``None`` for a path under no control set.
    """
    text = str(key or "")
    found = _CONTROL_SET_RE.match(text)
    return None if found is None else (found.group(1), found.group(2), text[found.end() :])


def selected_control_set(key: Any) -> str:
    """A registry path with a numbered control set written as ``CurrentControlSet``.

    ``SYSTEM\\CurrentControlSet`` is a link to the numbered set the machine started
    from, so one key has both spellings: a sandbox that reads the kernel's path
    writes the number, a program and an event log the link. This is the one
    place that says so. Any other path passes through as written.
    """
    text = str(key or "")
    parts = split_at_control_set(text)
    if parts is None or parts[1].lower() == CURRENT_CONTROL_SET.lower():
        return text
    return f"{parts[0]}{CURRENT_CONTROL_SET}{parts[2]}"


def registry_record(key: Any, name: Any) -> tuple[str, str, str]:
    """A recorded registry write as its key, its value's name and the whole path of the value.

    One recorder writes the key and the name apart, another writes the whole
    path of the value where the key belongs and the name beside it. Where the
    recorded key already ends in the name, compared without case, that key is
    the whole path and what stands before the name is the key; the whole name
    is compared, since a value's name may hold separators of its own. A record
    without a name is its key alone.

    A value named like the last part of its own key, recorded with the key
    alone, reads one level too high: nothing in such a record tells the two
    apart.
    """
    at, called = str(key or "").strip(), str(name or "").strip()
    if not called:
        return at, "", at
    ending = "\\" + called
    if len(at) > len(ending) and at[-len(ending) :].lower() == ending.lower():
        return at[: -len(ending)].rstrip("\\"), called, at
    under = at.rstrip("\\")
    return under, called, f"{under}\\{called}" if under else called


# What Windows' ``reg add`` takes after its key: the options that take the word
# after them, beside ``/v`` with the value's name, and those that stand alone,
# beside ``/ve``, the key's default value.
_REG_WITH_A_WORD = frozenset({"/t", "/s", "/d"})
_REG_ALONE = frozenset({"/f", "/reg:32", "/reg:64"})


def registry_operands(words: Sequence[str], *, whole: bool = True) -> tuple[str, str | None] | None:
    """The key and the value's name the words after ``reg add`` state, or ``None``.

    The name is ``""`` for the key's default value (``/ve``) and ``None`` where
    the words name no value. Words ``reg`` itself would refuse (an option it
    does not have, one without its word, two values) state no write. With
    ``whole`` false the words may be a piece of a command: they may open with
    an option, the key then ``""``, and end before an option's word.
    """
    key, at = "", 0
    if words and not words[0].startswith("/"):
        key, at = words[0], 1
    elif whole:
        return None
    name: str | None = None
    while at < len(words):
        option = words[at].lower()
        at += 1
        if option in _REG_ALONE:
            continue
        if option == "/ve" and name is None:
            name = ""
        elif option in _REG_WITH_A_WORD or (option == "/v" and name is None):
            if at == len(words):
                return None if whole else (key, name)
            if option == "/v":
                name = words[at]
            at += 1
        else:
            return None
    return key, name


def registry_command_write(words: Sequence[str]) -> tuple[str, str, str] | None:
    """The write a command's words record, read as :func:`registry_record` reads one, or ``None``.

    The command is ``reg add <key>`` with ``/v <name>``, ``reg`` written with or
    without its folder and its extension. It states the key and the name apart,
    so a value named like the last part of its key is under that key. A key's
    default value has no name of its own: such a write, as one naming no
    value, is its key alone. A key that opens with no hive (another machine's)
    is none, and what the command names is what it wrote: ``/reg:32`` leaves the
    key as it is spelled.
    """
    if len(words) < 3 or words[1].lower() != "add":
        return None
    program = re.split(r"[\\/]", words[0])[-1].lower()
    read = registry_operands(words[2:]) if program in ("reg", "reg.exe") else None
    if read is None or _hive_and_rest(read[0]) is None:
        return None
    key, name = read[0].strip().rstrip("\\"), read[1] or ""
    return key, name, f"{key}\\{name}" if name else key


# The kinds whose whole value is one host, and those of them that are an address.
_ADDRESS_KINDS = frozenset({"ip", "ipv4", "ipv6"})
_HOST_NAMED = frozenset({"domain"}) | _ADDRESS_KINDS
# A URL's scheme, where it is written, and its authority; of the two only the
# scheme and the host mean the same in any case, a user name and a password do
# not. Read at the start of the value only (``match``).
_URL_ORIGIN_RE = re.compile(r"([a-z][a-z0-9+.\-]*://)?([^/?#]*)", re.IGNORECASE)
_PORT_RE = re.compile(r":\d*\Z")


def _one_host(host: str) -> str:
    """A host as every writer of it means it: lower case, no trailing dot, IPv6 compressed."""
    text = host.lower()
    inner = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        address = str(ipaddress.ip_address(inner))
    except ValueError:
        return text.rstrip(".")
    return f"[{address}]" if inner != text else address


def _one_origin(url: str) -> str:
    """A URL with its scheme and host in one form, its user part and its path as written."""
    origin = _URL_ORIGIN_RE.match(url)
    if origin is None:
        return url
    scheme, authority = origin.group(1) or "", origin.group(2)
    user, at, place = authority.rpartition("@")
    port = _PORT_RE.search(place)
    host = place[: port.start()] if port else place
    said = f"{scheme.lower()}{user}{at}{_one_host(host)}{place[len(host) :]}"
    return said + url[origin.end() :]


def indicator_fingerprint(kind: Any, value: Any) -> tuple[str, str]:
    """What makes two indicator rows the same indicator.

    A URL's scheme and host are read without case, its user part and its path
    as written; a host without its trailing dot, a name without the port its
    writer gave it, and an address in one form, its brackets off; a registry
    key by its hive's full name (:func:`full_hive`), whichever name its writer
    gave it, under the selected control set (:func:`selected_control_set`), and in
    one case whatever its value's name holds. A registry value
    is read so where it names its key; a value's name alone only loses its case.
    """
    name = str(kind or "").strip().lower()
    if name in REGISTRY_KINDS:
        key = selected_control_set(full_hive(str(value or "").strip()))
        if name != "registry_value" or key.upper().startswith("HKEY_"):
            return (name, canonical_path(key).lower())
        return (name, canonical_value(value))
    if name in _PATH_LIKE:
        return (name, canonical_path(value))
    text = canonical_value(value, fold_case=folds_case(name))
    if name == "url":
        text = _one_origin(text)
    elif name in _HOST_NAMED:
        # One colon opens a port; an IPv6 address has more.
        text = _one_host(_PORT_RE.sub("", text) if text.count(":") == 1 else text)
        text = text.strip("[]") if name in _ADDRESS_KINDS else text
    return (name, text)


# The object path a STIX comparison is made against, mapped to the kind
# ``indicator_fingerprint`` knows. Every other path keeps its value's case. A
# ``hashes`` property of any object is a digest (``_comparison_kind``).
_STIX_PATH_KINDS = {
    "url:value": "url",
    "file:name": "path",
    "directory:path": "path",
    "file:parent_directory_ref.path": "path",
    "windows-registry-key:key": "registry",
    "domain-name:value": "domain",
    "ipv4-addr:value": "ipv4",
    "ipv6-addr:value": "ipv6",
    "email-addr:value": "email",
}
# The kinds whose value means nothing by a space at its edge: a digest, an
# address, a host, a mailbox, a URL. Any other value (a mutex, a file name, a
# command line, a registry value) keeps its spaces, as the pattern wrote them.
_EDGE_SPACE_BLIND = frozenset({"hash", "domain", "ipv4", "ipv6", "email", "url"})


def _comparison_kind(comparison: Comparison) -> str:
    if comparison.prop.startswith("hashes"):
        return "hash"
    return _STIX_PATH_KINDS.get(comparison.path, "")


def _comparison_value(comparison: Comparison) -> str:
    r"""One comparison's value in the spelling two copies of it share, by the kind of its path.

    A ``MATCHES`` value is a regular expression and is kept exactly as written
    (``\D`` is not ``\d``). A ``LIKE`` value has two wildcards, ``%`` and ``_``,
    and nothing in it is defanging: its case is folded where the kind's is (a
    host, a digest, a Windows path) and nothing else is touched.
    """
    literal = comparison.literal
    kind = _comparison_kind(comparison)
    if "matches" in comparison.operator:
        return literal
    if "like" in comparison.operator:
        windows = kind in _PATH_LIKE and is_windows_path(literal)
        return literal.lower() if folds_case(kind) or windows else literal
    if kind in _EDGE_SPACE_BLIND:
        return indicator_fingerprint(kind, literal)[1]
    if kind in REGISTRY_KINDS:
        return canonical_path(selected_control_set(full_hive(literal)), strip=False).lower()
    if kind in _PATH_LIKE:
        return canonical_path(literal, strip=False)
    return canonical_value(literal, fold_case=False, strip=False)


def pattern_fingerprint(pattern_type: Any, pattern: Any) -> tuple[str, str]:
    """What makes two STIX indicators the same indicator.

    The same rule the report's table uses, applied to each comparison the
    pattern makes (``schemas.stix_pattern``): a value compared with a digest
    or a host name folds its case, a value compared with a path is normalised
    the way a path is, and a value compared with a URL or any other property
    keeps the case it was written in. Defanging is undone, because ``[.]``
    never meant anything but ``.``. The syntax around the values is folded
    and its whitespace closed up, so ``[URL:value = …]`` and
    ``[url:value=…]`` are one pattern.

    Each value by the kind of its own path, not by the first path found
    anywhere in the text: a URL quoting ``file:name`` or ``C:/`` is a URL, and
    two URLs that differ in case stay two indicators. A value the reader
    cannot read keeps its written text, and a pattern in any language other
    than STIX is compared as written: two rows where there might be one,
    never one where there are two.
    """
    family = str(pattern_type or "stix").strip().lower()
    text = str(pattern or "").strip()
    if family != "stix":
        return (family, text)
    # A file named in a Windows directory is a Windows file: its name folds its
    # case as the directory does, so ``C:\\Windows`` + ``Evil.exe`` and
    # ``c:\\windows`` + ``evil.exe`` are one indicator, as the whole path was.
    # The directory folds with it (``%TEMP%`` is ``%temp%``). Per observation
    # expression: a name folds only beside its own directory.
    windows = {
        comparison.observation
        for comparison in read_comparisons(text)
        if comparison.path == _PARENT_DIRECTORY_PATH and is_windows_directory(comparison.literal)
    }
    if windows:

        def _value(comparison: Comparison) -> str:
            value = _comparison_value(comparison)
            if (
                comparison.path in ("file:name", _PARENT_DIRECTORY_PATH)
                and comparison.observation in windows
                and "matches" not in comparison.operator
            ):
                return value.lower()
            return value

        return (family, canonical_pattern(text, _value))
    return (family, canonical_pattern(text, _comparison_value))


_PARENT_DIRECTORY_PATH = "file:parent_directory_ref.path"
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def is_windows_directory(directory: str) -> bool:
    """Whether a directory is written the Windows way: a backslash, a drive or a ``%VARIABLE%``."""
    return "\\" in directory or "%" in directory or bool(_DRIVE_RE.match(directory))


def normalised_title(title: Any) -> str:
    """A finding's title with the spelling two writers of it would share."""
    text = _WHITESPACE.sub(" ", str(title or "")).strip().lower()
    return text.strip(_TITLE_TAIL)


def finding_fingerprint(technique_ids: Any, title: Any) -> tuple[str, str]:
    """What makes two findings the same finding: its techniques and what it says.

    Every technique id, not the first. Two findings under one title where one
    claims ``T1055`` and the other ``T1055`` and ``T1027`` are not the same
    finding: folding them would drop the second id, and merging the column
    instead would put a technique against an analyst that never claimed it.
    The ids are sorted so the order two analysts wrote them in does not make
    one finding two. A finding with none is fingerprinted on its title alone,
    which is why the title is normalised rather than compared as written.
    """
    ids = sorted({str(tid).strip().upper() for tid in (technique_ids or []) if str(tid).strip()})
    return (",".join(ids), normalised_title(title))


def merge_cell(kept: str, arriving: str, *, separator: str = ", ") -> str:
    """Two set-shaped cells as one, in the order they were first seen.

    A cell that holds a list of ledger ids or agent names is a set written
    down; merging it is a union. Nothing else in a row is merged this way,
    because nothing else in a row is a set.
    """
    seen: list[str] = []
    for part in (*kept.split(separator.strip()), *arriving.split(separator.strip())):
        item = part.strip()
        if item and item not in seen:
            seen.append(item)
    return separator.join(seen)


class MergeTally:
    """How many rows were merged away, for the run summary to state.

    A number, not a list: the report shows the merged rows themselves, and
    what a reader needs from the summary is whether merging happened at all
    and how much of the run's output it accounts for.
    """

    def __init__(self) -> None:
        self.indicators_merged = 0
        self.findings_merged = 0

    def indicator(self) -> None:
        self.indicators_merged += 1

    def finding(self) -> None:
        self.findings_merged += 1

    def as_dict(self, *, extra_indicators: int = 0) -> dict[str, int]:
        """``run_summary.dedupe``, with merges counted elsewhere added in.

        ``extra_indicators`` is the STIX bundle's own indicator merge, counted
        by the integrity pass in the judge long before a report is assembled.
        Both are the same act on the same run, so the summary states one
        number for it.
        """
        return {
            "indicators_merged": self.indicators_merged + max(0, int(extra_indicators)),
            "findings_merged": self.findings_merged,
        }


def process_identity(node: Any) -> tuple[int, int, str, str]:
    """One sandbox process: its pid, parent pid, image and command line.

    A run reads one sandbox task, so two rows that agree on all four are the
    same process read twice (the pack's call and an analyst's), and two rows
    that differ in any of them are two processes.
    """
    return (
        int(getattr(node, "pid", 0) or 0),
        int(getattr(node, "ppid", 0) or 0),
        str(getattr(node, "name", "") or ""),
        str(getattr(node, "command_line", "") or ""),
    )


def distinct_processes(nodes: list[Any]) -> list[Any]:
    """A process tree with each process once, at its first place.

    A repeated process keeps the first row's place; what the repeat adds is a
    set (its children, the pids it injected into), and that is unioned, so no
    child and no injection one reading recorded is lost. A root that is also a
    child in another root's tree (a reading that lacked its parent) is that
    child, and joins it there. The rows are copies: the report's own tree is
    left as it was stored.

    Linear in the number of processes: one identity map of every process below
    a root, read once per root, and each merge visits a process once.
    """
    roots = _distinct_level(nodes)
    below: dict[tuple[int, int, str, str], tuple[Any, int]] = {}
    for index, root in enumerate(roots):
        for node in _descendants(root):
            below.setdefault(process_identity(node), (node, index))
    # Which root's tree each folded root went into, and which node stands for
    # a node a merge folded into another.
    home = list(range(len(roots)))
    merged_into: dict[int, Any] = {}
    folded: set[int] = set()
    for index, root in enumerate(roots):
        hit = below.get(process_identity(root))
        if hit is None:
            continue
        node, owner = hit
        if _home(home, owner) == index:
            continue
        while id(node) in merged_into:
            node = merged_into[id(node)]
        _merge(node, root, merged_into)
        home[index] = _home(home, owner)
        folded.add(index)
    return [root for index, root in enumerate(roots) if index not in folded]


def _home(home: list[int], index: int) -> int:
    """The root whose tree ``index``'s tree now stands in."""
    while home[index] != index:
        home[index] = home[home[index]]
        index = home[index]
    return index


def _merge(target: Any, source: Any, merged_into: dict[int, Any]) -> None:
    """``source``'s children and injections joined into ``target``, level by level."""
    pending = [(target, source)]
    while pending:
        kept, arriving = pending.pop()
        injected = set(kept.injected_into)
        for pid in arriving.injected_into:
            if pid not in injected:
                injected.add(pid)
                kept.injected_into.append(pid)
        children = {process_identity(child): child for child in reversed(kept.children)}
        for child in arriving.children:
            same = children.get(process_identity(child))
            if same is None:
                kept.children.append(child)
                children[process_identity(child)] = child
                continue
            merged_into[id(child)] = same
            pending.append((same, child))


def _descendants(node: Any) -> list[Any]:
    """Every process below ``node``, depth first."""
    out: list[Any] = []
    pending = list(reversed(node.children))
    while pending:
        child = pending.pop()
        out.append(child)
        pending.extend(reversed(child.children))
    return out


def _distinct_level(nodes: list[Any]) -> list[Any]:
    """``nodes`` with each identity once at this level, every level below likewise."""
    kept: dict[tuple[int, int, str, str], Any] = {}
    children: dict[tuple[int, int, str, str], list[Any]] = {}
    injected: dict[tuple[int, int, str, str], set[int]] = {}
    for node in nodes:
        key = process_identity(node)
        first = kept.get(key)
        if first is None:
            kept[key] = node.model_copy(
                update={"children": [], "injected_into": list(node.injected_into)}
            )
            children[key] = list(node.children)
            injected[key] = set(node.injected_into)
            continue
        children[key].extend(node.children)
        for pid in node.injected_into:
            if pid not in injected[key]:
                injected[key].add(pid)
                first.injected_into.append(pid)
    for key, node in kept.items():
        node.children = _distinct_level(children[key])
    return list(kept.values())


def signature_identity(signature: Any) -> tuple[Any, ...]:
    """A sandbox signature row by everything it states; the same row read twice is one."""
    return (
        *signature_identity_without_processes(signature),
        tuple(getattr(signature, "pids", None) or ()),
        getattr(signature, "pids_total", 0) or 0,
        getattr(signature, "sample_process_tree", None),
    )


def side_of_hits(signatures: Iterable[Any]) -> bool | None:
    """The side of the sample's process tree several hits told as one state together.

    ``True`` where any states it is in the tree, ``False`` only where every one
    states it is outside, ``None`` where neither holds.
    """
    sides = [getattr(signature, "sample_process_tree", None) for signature in signatures]
    if any(side is True for side in sides):
        return True
    return False if sides and all(side is False for side in sides) else None


def signature_identity_without_processes(signature: Any) -> tuple[Any, ...]:
    """A sandbox signature row by what it states but the processes it was seen in and their side.

    What a surface that does not print the processes tells two rows apart by:
    two rows that differ only in their pids or their side read there as one
    (:func:`side_of_hits` says what they state together).
    """
    return (
        str(getattr(signature, "name", "") or ""),
        str(getattr(signature, "description", "") or ""),
        getattr(signature, "severity", None),
        tuple(getattr(signature, "technique_ids", None) or ()),
        tuple(getattr(signature, "marks", None) or ()),
    )


def distinct_signatures(
    signatures: list[Any], identity: Callable[[Any], tuple[Any, ...]] = signature_identity
) -> list[Any]:
    """``signatures`` with each row once by ``identity``, at its first place."""
    seen: set[tuple[Any, ...]] = set()
    out: list[Any] = []
    for signature in signatures:
        key = identity(signature)
        if key not in seen:
            seen.add(key)
            out.append(signature)
    return out


def printed_signatures(signatures: list[Any]) -> list[Any]:
    """The sandbox signature rows the report's signature table prints, once each, in order.

    Told apart by what the table prints (:func:`signature_identity_without_processes`).
    Every count of the sandbox's signatures a report prints is the length of this list,
    so a sentence never counts the rows otherwise than the table shows them.
    """
    return distinct_signatures(signatures, signature_identity_without_processes)
