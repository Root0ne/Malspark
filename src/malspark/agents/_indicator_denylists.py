"""Curated denylists / allowlists for indicator filtering.

A 2026-05-28 noise audit surfaced ~50 hallucinated indicator SDOs whose
pattern values were toolchain/build paths, bundled bytecode class refs,
or random extracted short strings (``/I FyD``, ``/urLU4b``, etc.) — all
substrings of the analyst report so the corpus-presence check passed
them through.

The constants here drive the acceptance-based tightening implemented in
:mod:`malspark.agents.judge_postprocess`. Kept in a separate module so
the audit surface (what's deny / what's allow) is easy to read.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Sequence
from urllib.parse import urlsplit

# Real, persisted file extensions worth treating as IOCs. Driven by what
# malware analysts actually care about — dropper / payload / staged
# artefact / persistence file extensions across all platforms. Anything
# not in this set must hit one of the OS-resource prefixes below or be
# corroborated by sandbox file_operations to survive.
IOC_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".scr",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".msi",
        ".msp",
        ".reg",
        ".lnk",
        ".inf",
        ".cpl",
        ".so",
        ".dylib",
        ".elf",
        ".o",
        ".apk",
        ".dex",
        ".aab",
        ".ipa",
        ".jar",
        ".war",
        ".py",
        ".pyc",
        ".pl",
        ".rb",
        ".php",
        ".sh",
        ".bin",
        ".dat",
        ".enc",
        ".locked",
        ".crypt",
        ".crypto",
        ".vault",
    }
)

# OS-resource prefixes. A path starting with any of these is anchored
# into a real filesystem location (Windows registry hive / Unix mount).
# Random extracted strings rarely look like this.
IOC_OS_RESOURCE_PREFIXES: tuple[str, ...] = (
    "/data/",
    "/sdcard/",
    "/system/",
    "/etc/",
    "/var/",
    "/usr/",
    "/tmp/",
    "/dev/",
    "/proc/",
    "/Users/",
    "/Library/",
    "/Applications/",
    "C:\\",
    "D:\\",
    "%appdata%",
    "%programdata%",
    "%temp%",
    "%localappdata%",
    "%systemroot%",
    "%windir%",
    "HKLM\\",
    "HKCU\\",
    "HKEY_LOCAL_MACHINE\\",
    "HKEY_CURRENT_USER\\",
)


# Compile-artefact regex — matches NDK / LLVM / toolchain paths embedded
# in shipped binaries. These leak into the static extractor's
# interesting_strings list when scanning bundled native libraries and
# would otherwise pass the corpus check (they ARE in the corpus, but
# they aren't IOCs).
COMPILE_ARTIFACT_RE: re.Pattern[str] = re.compile(
    r"(?:"
    r"/buildbot/"
    r"|/ndk-?r?\d+"
    r"|/toolchain/"
    r"|/llvm-project"
    r"|/libcxx/include/"
    r"|/aarch64-(?:linux|unknown)"
    r"|/x86_64-(?:linux|unknown)"
    r"|/armv7-?[ahw]"
    r"|/clang/"
    r"|/gcc/"
    r"|/include/c\+\+/"
    r")",
    re.IGNORECASE,
)


# JVM/bytecode class-namespace refs (e.g. ``/lang/ClassCastException``,
# ``/io/IOException``, ``/util/HashMap``). These class-namespace paths are
# surfaced by string extraction over bundled bytecode — not malicious file
# paths.
FOREIGN_CLASS_REF_RE: re.Pattern[str] = re.compile(
    r"^/(?:lang|util|io|net|awt|nio|sql|text|reflect|math|security)"
    r"/[A-Z][A-Za-z]+(?:Exception|Error)?$"
)


# URL denylist — developer / build / SDK hosts. Indicators pointing at
# these are almost certainly extracted from compile artefacts (e.g. a
# ``toolchain/llvm-project`` NDK header URL baked into a shipped binary).
URL_DENY_HOSTS: tuple[str, ...] = (
    "android.googlesource.com",
    "developer.android.com",
    "schemas.android.com",
    "kotlinlang.org",
    "golang.org",
    "go.dev",
    "crates.io",
    "pypi.org",
    "rubygems.org",
    "nuget.org",
    "github.com/golang/",
    "github.com/rust-lang/",
    "raw.githubusercontent.com/golang/",
    "raw.githubusercontent.com/rust-lang/",
)


# The full stops IDNA reads as ``.`` in a host name (UTS #46): ideographic,
# fullwidth and halfwidth ideographic.
_IDNA_FULL_STOPS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def _without_dot_segments(path: str) -> str:
    """``path`` with its ``.`` and ``..`` segments resolved (RFC 3986, 5.2.4)."""
    out: list[str] = []
    for segment in path.split("/"):
        if segment == "..":
            if len(out) > 1:
                out.pop()
        elif segment != ".":
            out.append(segment)
    resolved = "/".join(out)
    if path.endswith(("/.", "/..")):
        resolved += "/"
    return resolved if resolved.startswith("/") else "/" + resolved


def on_a_denied_url_host(url: str) -> bool:
    """Whether ``url`` is on a :data:`URL_DENY_HOSTS` host, read at label boundaries.

    A host entry names that host and its subdomains, never a longer label that
    ends with it (``ergo.dev`` is not ``go.dev``, nor is
    ``mango.devices-update.com``). An entry with a path names the host and the
    URL paths under that prefix (``github.com/golang/``), read with its
    unreserved percent-escapes decoded and its ``.`` and ``..`` segments
    resolved; a backslash in an http, https, ftp or ws(s) URL is a ``/``, as a
    browser reads it. A schemeless ``//host`` is a host, and the full stops
    IDNA reads as ``.`` are read as one. A URL with no host is on none.

    Denying hides an indicator, so a URL two parsers could read differently is
    never denied: an authority holding ``@``, ``\\``, ``%``, a space or a
    control character, or a host this reading and the extractor's
    (``url_host``) disagree on.
    """
    from malspark.extractors.network_extractor import url_host

    text = str(url or "").strip().lower().translate(_IDNA_FULL_STOPS)
    literal = text if "://" in text or text.startswith("//") else "//" + text
    scheme, _, rest = literal.partition("//")
    authority = _AUTHORITY_END_RE.split(rest, maxsplit=1)[0]
    if any(c in _AMBIGUOUS_IN_AN_AUTHORITY or ord(c) <= 0x20 or ord(c) == 0x7F for c in authority):
        return False
    if scheme in _SPECIAL_SCHEMES:
        literal = literal.replace("\\", "/")
    try:
        parts = urlsplit(literal)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    if not host or host != url_host(literal):
        return False
    path = _without_dot_segments(_UNRESERVED_ESCAPE_RE.sub(_unescaped, parts.path or "/"))
    for entry in URL_DENY_HOSTS:
        name, slash, prefix = entry.partition("/")
        if host != name and not host.endswith("." + name):
            continue
        if not slash or path.startswith("/" + prefix):
            return True
    return False


# The schemes a browser reads a backslash in as a ``/`` (WHATWG "special").
_SPECIAL_SCHEMES = frozenset({"http:", "https:", "ftp:", "ws:", "wss:"})
# Where an authority ends for every reader: a backslash before one of these is
# the authority's to one reader and the path's to another, so it is held.
_AUTHORITY_END_RE = re.compile(r"[/?#]")
# What one parser reads as part of the host and another as something else.
_AMBIGUOUS_IN_AN_AUTHORITY = frozenset("@\\%")
# A percent-escape of an unreserved character (RFC 3986, 2.3), ``%2e`` included.
_UNRESERVED_ESCAPE_RE = re.compile(r"%(2[dDeE]|3[0-9]|[46][1-9a-fA-F]|[57][0-9aA]|5[fF]|7[eE])")


def _unescaped(match: re.Match[str]) -> str:
    return chr(int(match.group(1), 16))


# The counts above which the report's linter says how many file:name
# indicators, and how many indicators in all, a bundle carries. Counts to
# state, never limits: the export carries every value the one publish rule
# publishes, and a cap here used to drop values the IOC table and /iocs said
# were published.
MAX_FILE_NAME_INDICATORS: int = 10
MAX_TOTAL_INDICATORS: int = 15


# How many hexadecimal characters a digest of each algorithm STIX names has.
# A literal of any other length is not that digest: a consumer matching on MD5
# will never match sixteen of the thirty-two characters of one, and the run
# that exported ``32066ff6369a7bd7`` offered a value nothing can act on. Here
# rather than beside either of its two callers — the grounding check and the
# export's own decline — so the two cannot come to disagree about what a hash
# is.
HASH_HEX_LENGTHS: dict[str, int] = {
    "MD5": 32,
    "SHA-1": 40,
    "SHA1": 40,
    "SHA-224": 56,
    "SHA-256": 64,
    "SHA256": 64,
    "SHA-384": 96,
    "SHA-512": 128,
    "SHA512": 128,
    "SHA3-256": 64,
    "SHA3-512": 128,
}

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

# The algorithm a ``file:hashes`` comparison names, read off the object path the
# one reader gives back: ``hashes.'md5'`` quotes it as a key and ``hashes.md5``
# writes it plainly.
_HASH_ALGORITHM_RE = re.compile(r"^hashes\.(?:'(?P<quoted>.*)'|(?P<bare>[a-z0-9_-]+))$")

# The operators that assert a literal *is* a digest of the algorithm it is
# written under. ``IN`` is one of them: a judge with two candidate digests
# writes them as a list, and every member of that list is a value a consumer
# will try to match. The length question was asked of the ``=`` form alone, so
# the same truncated digest that is refused written one way was carried
# written the other.
_ASSERTING_OPERATORS = ("=", "in")


def hash_literal_is_wellformed(algorithm: object, value: object) -> bool:
    """Whether ``value`` is a digest of ``algorithm``, by length and alphabet.

    An algorithm this does not know is left alone: STIX allows a bundle to name
    a digest this table has never heard of, and refusing one would be code
    deciding a question it cannot answer.
    """
    expected = HASH_HEX_LENGTHS.get(str(algorithm or "").strip().upper())
    if expected is None:
        return True
    literal = str(value or "").strip()
    return len(literal) == expected and HEX_RE.match(literal) is not None


def _asserts_a_value(operator: str) -> bool:
    """Whether this comparison says a literal is the thing the path names.

    ``=`` and ``IN (…)``. A regular expression or a subset test says something
    about a shape rather than about a digest, and a digest question asked of
    one would refuse a pattern for a reason that is not true of it.
    """
    return operator.split("(")[0].strip() in _ASSERTING_OPERATORS


def malformed_hash_in(pattern: str) -> tuple[str, str] | None:
    """The first ``(algorithm, literal)`` in ``pattern`` that is not that digest.

    Read through :func:`~malspark.schemas.stix_pattern.read_comparisons`, which is
    the one reader of a pattern this repository has. A second regex over the
    same syntax is how two readers come to disagree about what a pattern says,
    and this one did not undo an escape either.
    """
    from malspark.schemas.stix_pattern import read_comparisons

    for comparison in read_comparisons(pattern or ""):
        if comparison.object_type != "file" or not _asserts_a_value(comparison.operator):
            continue
        named = _HASH_ALGORITHM_RE.match(comparison.prop)
        if named is None:
            continue
        algorithm = named.group("quoted") or named.group("bare") or ""
        if not hash_literal_is_wellformed(algorithm, comparison.literal):
            return (str(algorithm).strip().upper(), comparison.literal)
    return None


# What continues one label of a value: the characters a host name, a path
# segment, a mailbox, a digest or a registry key is written with.
_CONTINUES_A_LABEL_RE = re.compile(r"[A-Za-z0-9._\-@+%~]")

# The three characters that join the parts of a compound value rather than
# extend a part. They bound a part — but only for a value that has parts of its
# own; see the docstring below.
_JOINS_A_VALUE = "/\\:"
_CONTINUES_A_COMPONENT_RE = re.compile(r"[A-Za-z0-9._\-@+%~/\\:]")

# The one character that is a value's and a sentence's both. Which it is shows
# in what follows it: ``a@b.com.`` ends a sentence, ``a@b.com.tr`` is a longer
# name.
_TERMINAL_DOT = "."

# The letters a two-character escape is written with. Text a tool returned as
# JSON reaches the corpus with its escapes intact, so a value written straight
# after a newline is written straight after a backslash and an ``n``.
_ESCAPE_LETTERS = frozenset('nrt"\\/bf')

# What a path component is written with, for telling an escape from a
# separator below.
_ENDS_A_PATH_COMPONENT = "\\/ \t\"'"


def whole_value_in(literal: str, haystack: str, *, plain: bool = False) -> bool:
    """Whether ``literal`` appears in ``haystack`` as a value of its own.

    Containment by substring says a truncated MD5 is present whenever the whole
    digest is, and says a short mutex name is present whenever some longer
    token happens to spell it. Both are the same mistake: the run recorded
    something else that this value is a slice of. Both arguments are compared
    lowercased, because the corpus is.

    The boundary rule, once, because both ends read it. A value runs from one
    boundary to the next, and a boundary is anything that does not continue a
    label: a space, a bracket, a quote, and the newline a tool's JSON output
    writes as two characters.

    ``/``, ``\\`` and ``:`` join the parts of a compound value rather than
    extend a part, so they bound a part too — **but only for a value that has
    parts of its own.** A value that carries one of those three characters or a
    dot is a compound or distinctive thing — a path, a host, an address, a
    mailbox, a file name with an extension — and finding it between two of them
    is finding that thing: ``evil.exe`` is corroborated by
    ``c:\\tmp\\evil.exe`` and the host of ``http://evil.example/x`` is
    corroborated by the URL. A bare single component is not: ``system32``,
    ``8080``, ``temp`` and a one-word mutex name appear inside half the paths a
    sandbox writes down, and this function decides the second-source bar for
    the mutex, registry, path, e-mail and address kinds. One of those is found
    only as a free-standing token, which is the rule that held before the
    joining characters became boundaries.

    A ``.`` continues a label either way, so ``168.1.1`` is not found inside
    ``192.168.1.1`` and ``evil.com`` is not found inside ``notevil.com``,
    ``sub.evil.com`` or ``evil.com.br`` — except at the end of a value, where a
    ``.`` that nothing continues is the sentence's full stop.

    ``plain`` is for a text whose escapes are read already
    (``written_forms.json_strings``): a backslash in it is a backslash and
    bounds nothing as an escape, and a letter of any alphabet goes on through a
    value. In a text read as stored a letter of an alphabet with capital and small letters
    goes on through a value too (:func:`_a_letter_before`).
    """
    return next(whole_value_starts(literal, haystack, plain=plain), None) is not None


def whole_path_in(literal: str, haystack: str) -> bool:
    """Whether ``haystack`` holds the path ``literal`` as a whole value.

    :func:`whole_value_in`'s places, each but those where a path separator
    joins a further component to the value: a path found only as the leading
    directory of a longer path (``c:\\temp`` in ``c:\\temp\\x.exe``) names
    that directory, not a path the text holds. The last component of a longer
    path stays a place of its own (``x.exe`` in ``c:\\temp\\x.exe``), as the
    boundary rule finds it.
    """
    return any(True for _start in whole_path_starts(literal, haystack))


def whole_path_starts(literal: str, haystack: str, *, plain: bool = False) -> Iterator[int]:
    """Where :func:`whole_path_in` finds ``literal`` in ``haystack``, left to right."""
    lowered = str(literal or "").lower()
    for start in whole_value_starts(lowered, haystack, plain=plain):
        if not _leads_a_longer_path(haystack, start + len(lowered), plain):
            yield start


# The characters that close or join a quoted, listed or bracketed path rather
# than open a component of it: after a separator they join nothing to the value
# before it. A closing bracket is one; an opening one opens a component.
_OPENS_NO_COMPONENT = frozenset("\"'<>|*?;,)]}")


def _leads_a_longer_path(haystack: str, end: int, plain: bool = False) -> bool:
    """Whether a path separator at ``end`` joins a further component to the value before it.

    A backslash that opens an escape (``\\n`` after a value in JSON text) ends
    the value; one written as an escape of a separator (``\\\\``, ``\\/``) is
    a separator. A further component is whatever follows the separators,
    unless it is nothing (a trailing ``\\``), white space, or a character no
    component starts with in a quoted or listed path
    (:data:`_OPENS_NO_COMPONENT`, a closing bracket among them): a component
    opening with a brace, a dollar sign, an opening bracket or a letter outside
    ASCII is a component like any other.
    """
    after = haystack[end : end + 1]
    if after not in ("\\", "/"):
        return False
    if (
        after == "\\"
        and not plain
        and haystack[end + 1 : end + 2] not in ("\\", "/")
        and _is_an_escape(haystack, end)
    ):
        return False
    at = end
    while haystack[at : at + 1] in ("\\", "/"):
        at += 1
    following = haystack[at : at + 1]
    return bool(following) and not following.isspace() and following not in _OPENS_NO_COMPONENT


_HOST_NAME_RE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def evidence_holds_value(literal: str, haystack: str) -> bool:
    """Whether the evidence holds ``literal`` as a value of its own, for grounding.

    :func:`whole_value_in`, and two places a whole value begins that it does
    not read as one, because there a value of its own begins after a
    character that continues a label elsewhere:

    - a host name after ``@``: the host of ``bot@evil.com`` and of
      ``http://user:pw@evil.com/x`` is ``evil.com``, whole;
    - any value after a lone backslash in text that is not JSON: the name in
      ``Global\\abcmutex123`` is ``abcmutex123``, whole. JSON writes a
      backslash as two, which :func:`whole_value_in` already reads, and a
      backslash before an escape letter is an escape unless it separates the
      parts of a path.

    The end of the value is asked exactly as :func:`whole_value_in` asks it,
    so neither reading grounds a slice (``evil.com_x``, ``cmutex1``), and a
    ``.`` before a value still continues it: a parent domain seen only inside
    a subdomain is not held.
    """
    lowered = str(literal or "").lower()
    if not lowered:
        return False
    if whole_value_in(lowered, haystack):
        return True
    continues = _continuation_for(lowered)
    host = _HOST_NAME_RE.fullmatch(lowered) is not None
    start = haystack.find(lowered, 1)
    while start != -1:
        before = haystack[start - 1]
        if (
            (host and before == "@")
            or (before == "\\" and _a_lone_separator(haystack, start - 1, lowered))
        ) and _closes_a_value(haystack, start + len(lowered), continues):
            return True
        start = haystack.find(lowered, start + 1)
    return False


def _a_lone_separator(haystack: str, index: int, value: str) -> bool:
    """Whether the backslash at ``index``, before ``value``, separates rather than escapes."""
    if index and haystack[index - 1] == "\\":
        return False
    return value[:1] not in _ESCAPE_LETTERS or _separates_a_path(haystack, index)


def whole_value_starts(literal: str, haystack: str, *, plain: bool = False) -> Iterator[int]:
    """Where ``literal`` starts in ``haystack`` as a value of its own, left to right.

    :func:`whole_value_in`'s boundary rule, asked of every occurrence rather
    than until the first: a reader that weighs what is written after each
    place a value is named needs every such place, and a parent domain inside
    a subdomain is no such place.
    """
    lowered = str(literal or "").lower()
    if not lowered:
        return
    continues = _continuation_for(lowered)
    start = haystack.find(lowered)
    while start != -1:
        if _opens_a_value(haystack, start, continues, plain) and _closes_a_value(
            haystack, start + len(lowered), continues, plain
        ):
            yield start
        start = haystack.find(lowered, start + 1)


def runs_read_alike(text: str) -> str:
    """A decoded text (``written_forms.json_strings``) for a search that is not told so (``plain``).

    Left out is each run between white space that such a search would read otherwise: one where a
    backslash with a letter passes for an escape, and one where a letter beyond ASCII, which goes
    on through a value, stands beside a letter, a digit or ``_`` and would bound it. White space
    bounds a value for both, so what stands beside a run left out is read as it was.
    """
    if "\\" not in text and text.isascii():
        return text
    return _RUN_RE.sub(lambda run: "" if _is_read_otherwise(run[0].lower()) else run[0], text)


def _is_read_otherwise(run: str) -> bool:
    return any(
        _is_an_escape(run, found.start()) for found in _BACKSLASH_AND_LETTER_RE.finditer(run)
    ) or any(
        _a_letter_beyond_ascii(found[0]) and _touches_a_name(run, found.start())
        for found in _BEYOND_ASCII_RE.finditer(run)
    )


def _touches_a_name(run: str, at: int) -> bool:
    return any(
        _NAME_CHARACTER_RE.match(beside)
        for beside in (run[max(0, at - 1) : at], run[at + 1 : at + 2])
    )


_RUN_RE = re.compile(r"\S+")
_BACKSLASH_AND_LETTER_RE = re.compile(r"\\[a-z]")
_BEYOND_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_NAME_CHARACTER_RE = re.compile(r"[a-z0-9_]")


# What runs on into a value inside a longer run of text: a letter or a digit.
_RUNS_ON_RE = re.compile(r"[a-z0-9]")
# A value made of hexadecimal digits alone: a number in that base, which a
# hexadecimal digit beside it continues.
_HEX_DIGITS_RE = re.compile(r"[0-9a-f]+")
_HEX_DIGITS = frozenset("0123456789abcdef")


def inside_a_longer_token(literal: str, haystack: str) -> bool:
    """Whether ``haystack`` holds ``literal``'s exact text with letters or digits running on.

    :func:`inside_a_longer_token_at`'s answer, as a yes or no.
    """
    return inside_a_longer_token_at(literal, haystack) is not None


def inside_a_longer_token_at(literal: str, haystack: str) -> int | None:
    """Where ``haystack`` first holds ``literal``'s text inside a longer run; ``None`` for nowhere.

    The other answer to :func:`whole_value_in`'s question: the text is there,
    but at one end or both a letter or a digit of a longer run goes on, as in a
    string pool written with no separator, or in a longer value the literal is
    the start or the end of. Text alone cannot tell the two apart, so the place
    is what a question shows. Each end of the place either bounds a value
    (:func:`whole_value_in`'s rule) or runs on by a letter or a digit, and at
    least one runs on. A digit of the value against a digit of the text is a
    cut number, not a run, and so is a value of hexadecimal digits alone
    against a hexadecimal digit, and any other character that continues a
    label (``evil.com`` in ``evil.com.br``). Lower-cased, as
    :func:`whole_value_in` compares.
    """
    return next((start for start, _before, _after in longer_token_places(literal, haystack)), None)


def longer_token_places(literal: str, haystack: str) -> Iterator[tuple[int, bool, bool]]:
    """Each place :func:`inside_a_longer_token_at` reads, in order, with whether the run goes on
    before it and whether it goes on after it."""
    lowered = str(literal or "").lower()
    if not lowered:
        return
    continues = _continuation_for(lowered)
    hexadecimal = _HEX_DIGITS_RE.fullmatch(lowered) is not None

    def _runs_on(neighbour: str, edge: str) -> bool:
        if not _RUNS_ON_RE.match(neighbour):
            return False
        if neighbour.isdigit() and edge.isdigit():
            return False
        return not (hexadecimal and neighbour in _HEX_DIGITS)

    start = haystack.find(lowered)
    while start != -1:
        end = start + len(lowered)
        before, after = haystack[start - 1 : start] if start else "", haystack[end : end + 1]
        opens = _opens_a_value(haystack, start, continues)
        closes = _closes_a_value(haystack, end, continues)
        runs_before = not opens and _runs_on(before, lowered[0])
        runs_after = not closes and _runs_on(after, lowered[-1])
        if (opens or runs_before) and (closes or runs_after) and (runs_before or runs_after):
            yield start, runs_before, runs_after
        start = haystack.find(lowered, start + 1)


def run_around(
    haystack: str, start: int, end: int, *, json_notation: bool = False
) -> tuple[int, int]:
    """The run of text ``haystack[start:end]`` stands in: up to a space or a quote, and in
    a JSON text (``json_notation``) up to an escape its notation writes, a newline, a tab
    or a quote, never a backslash or a slash a path's own components are joined with."""

    def _ends(at: int) -> bool:
        return (
            json_notation
            and escape_starts_at(haystack, at)
            and haystack[at + 1 : at + 2] not in ("\\", "/")
        )

    begin = start
    while begin > 0 and haystack[begin - 1] not in _ENDS_A_RUN and not _ends(begin - 2):
        begin -= 1
    finish = end
    while finish < len(haystack) and haystack[finish] not in _ENDS_A_RUN and not _ends(finish):
        finish += 1
    return begin, finish


def escape_starts_at(haystack: str, at: int) -> bool:
    """Whether a JSON text's escape opens at ``at``: a backslash after an even run of them."""
    if at < 0 or haystack[at : at + 1] != "\\":
        return False
    before = at
    while before > 0 and haystack[before - 1] == "\\":
        before -= 1
    return (at - before) % 2 == 0


# The marks a notation writes its strings between: double, single and back quotes.
_STRING_QUOTES = ('"', "'", "`")


def string_opens_before(haystack: str, at: int) -> int:
    """Where the string ``at`` stands in opens: after the last quote mark of any notation
    (:data:`_STRING_QUOTES`) no escape writes. An apostrophe of running text counts too:
    it only moves the start later, never past the text it bounds."""
    opened = -1
    for mark in _STRING_QUOTES:
        quote = haystack.rfind(mark, 0, at)
        while quote != -1 and escape_starts_at(haystack, quote - 1):
            quote = haystack.rfind(mark, 0, quote)
        opened = max(opened, quote)
    return opened + 1


# What ends a run of text a value stands in: a space and a quote.
_ENDS_A_RUN = frozenset(" \t\r\n\"'`")


class _Automaton:
    """Every occurrence of a set of literals in a text, in one left-to-right reading.

    An Aho-Corasick automaton: a trie of the literals with a failure link per
    node (the longest proper suffix that is also a trie path) and an output
    link (the nearest terminal along the failure links). Reading a text costs
    its length plus the occurrences found; ``steps`` counts that work.
    """

    def __init__(self, literals: Iterable[str]) -> None:
        self.goto: list[dict[str, int]] = [{}]
        self.word: list[str] = [""]
        for literal in literals:
            node = 0
            for character in literal:
                following = self.goto[node].get(character)
                if following is None:
                    following = len(self.goto)
                    self.goto[node][character] = following
                    self.goto.append({})
                    self.word.append("")
                node = following
            self.word[node] = literal
        self.fail = [0] * len(self.goto)
        self.output = [0] * len(self.goto)
        queue = list(self.goto[0].values())
        for node in queue:
            for character, following in self.goto[node].items():
                queue.append(following)
                back = self.fail[node]
                while back and character not in self.goto[back]:
                    back = self.fail[back]
                link = self.goto[back].get(character, 0)
                self.fail[following] = link if link != following else 0
                self.output[following] = link if self.word[link] else self.output[link]
        self.steps = 0

    def occurrences(self, text: str) -> Iterator[tuple[int, str]]:
        """``(start, literal)`` for every occurrence of every literal in ``text``."""
        node = 0
        for at, character in enumerate(text):
            self.steps += 1
            while node and character not in self.goto[node]:
                node = self.fail[node]
                self.steps += 1
            node = self.goto[node].get(character, 0)
            hit = node if self.word[node] else self.output[node]
            while hit:
                self.steps += 1
                literal = self.word[hit]
                yield at + 1 - len(literal), literal
                hit = self.output[hit]


def first_holders(literals: Iterable[str], haystacks: Sequence[str]) -> dict[str, int]:
    """``{literal: index}`` of the first haystack :func:`whole_value_in` finds each literal in.

    The same answer as asking :func:`whole_value_in` of every literal against
    every haystack in order, without that product: one automaton over the
    literals (lowered, as :func:`whole_value_in` lowers its literal) reads each
    haystack once, and each occurrence it finds is asked the same boundary
    questions :func:`whole_value_in` asks of it. The cost is the haystacks'
    length plus the occurrences. A literal no haystack holds is left out.
    """
    wanted = {str(literal or "").lower() for literal in literals} - {""}
    if not wanted:
        return {}
    automaton = _Automaton(sorted(wanted))
    continuation = {literal: _continuation_for(literal) for literal in wanted}
    found: dict[str, int] = {}
    for index, haystack in enumerate(haystacks):
        # Whether an escape stands at a place, asked once per place however
        # many literals open or close there (``_opens_a_value``,
        # ``_closes_a_value`` read the same two answers).
        escapes: dict[int, bool] = {}

        def escape_at(at: int, text: str = haystack, held: dict[int, bool] = escapes) -> bool:
            if at not in held:
                held[at] = at >= 0 and _is_an_escape(text, at)
            return held[at]

        for start, literal in automaton.occurrences(haystack):
            if literal in found:
                continue
            continues = continuation[literal]
            if _opens_at(haystack, start, continues, escape_at) and _closes_at(
                haystack, start + len(literal), continues, escape_at
            ):
                found[literal] = index
        if len(found) == len(wanted):
            break
    return found


def _opens_at(
    haystack: str, start: int, continues: re.Pattern[str], escape_at: Callable[[int], bool]
) -> bool:
    """:func:`_opens_a_value`, its escape question answered by ``escape_at``."""
    if start == 0 or not continues.match(haystack[start - 1]):
        return not (start and _a_letter_before(haystack, start))
    return start >= 2 and escape_at(start - 2)


def _closes_at(
    haystack: str, end: int, continues: re.Pattern[str], escape_at: Callable[[int], bool]
) -> bool:
    """:func:`_closes_a_value`, its escape question answered by ``escape_at``."""
    after = haystack[end : end + 1]
    if not after or not continues.match(after):
        return not (after and _a_letter_after(haystack, end))
    if escape_at(end):
        return not _a_letter_after(haystack, end)
    if after != _TERMINAL_DOT:
        return False
    following = haystack[end + 1 : end + 2]
    return not following or not continues.match(following)


def _continuation_for(value: str) -> re.Pattern[str]:
    """Which characters continue the thing ``value`` is, rather than bound it."""
    if any(character in value for character in _JOINS_A_VALUE) or _TERMINAL_DOT in value:
        return _CONTINUES_A_LABEL_RE
    return _CONTINUES_A_COMPONENT_RE


def _a_letter_beyond_ascii(character: str) -> bool:
    """Whether a character outside ASCII goes on through a value: any but a mark, a sign or a
    space (a format character that shows nothing too, which hides that the value goes on)."""
    return character > "\x7f" and unicodedata.category(character)[0] not in "PSZ"


# An alphabet with capital and small letters: the categories of its letters.
_OF_A_CASED_ALPHABET = frozenset({"Lu", "Ll", "Lt"})
_A_MARK_ON_A_LETTER = "Mn"


def _a_letter_before(haystack: str, start: int, plain: bool = False) -> bool:
    """Whether a letter outside ASCII in front of ``start`` goes on into the value there.

    In a text read as itself (``plain``) every letter does. In a stored one a letter that has a
    capital and a small form does, with the marks written on it ("é" as one character or two):
    the alphabets a name is lengthened or imitated in. A script without the two forms is often
    written with no space beside a foreign word, so a letter of one says nothing of where the
    value ends and bounds it, as a space does.
    """
    if plain or haystack[start - 1] <= "\x7f":
        return _a_letter_beyond_ascii(haystack[start - 1])
    at = start - 1
    while at and unicodedata.category(haystack[at]) == _A_MARK_ON_A_LETTER:
        at -= 1
    return unicodedata.category(haystack[at]) in _OF_A_CASED_ALPHABET


def _a_letter_after(haystack: str, end: int, plain: bool = False) -> bool:
    """:func:`_a_letter_before` of what stands at ``end``: a letter, or a mark on the value's own
    last one, written as itself or, in a stored text, by its number (``\\u00e9``)."""
    if plain:
        return _a_letter_beyond_ascii(haystack[end])
    escape = _FOUR_DIGIT_ESCAPE_RE.match(haystack, end)
    after = chr(int(escape[0][2:], 16)) if escape else haystack[end]
    return after > "\x7f" and (
        unicodedata.category(after) in {*_OF_A_CASED_ALPHABET, _A_MARK_ON_A_LETTER}
    )


def _opens_a_value(
    haystack: str, start: int, continues: re.Pattern[str], plain: bool = False
) -> bool:
    """Whether a value may begin at ``start`` rather than continue a longer one."""
    if start == 0 or not continues.match(haystack[start - 1]):
        return not (start and _a_letter_before(haystack, start, plain))
    return not plain and _after_an_escape(haystack, start)


def _closes_a_value(
    haystack: str, end: int, continues: re.Pattern[str], plain: bool = False
) -> bool:
    """Whether a value may end at ``end`` rather than run on into a longer one."""
    after = haystack[end : end + 1]
    if not after or not continues.match(after):
        return not (after and _a_letter_after(haystack, end, plain))
    if not plain and _before_an_escape(haystack, end):
        return not _a_letter_after(haystack, end)
    if after != _TERMINAL_DOT:
        return False
    following = haystack[end + 1 : end + 2]
    return not following or not continues.match(following)


def _after_an_escape(haystack: str, start: int) -> bool:
    """Whether the two characters before ``start`` are an escape, not a value's."""
    return start >= 2 and _is_an_escape(haystack, start - 2)


def _before_an_escape(haystack: str, end: int) -> bool:
    """Whether the two characters at ``end`` are an escape, not a value's."""
    return _is_an_escape(haystack, end)


def _is_an_escape(haystack: str, index: int) -> bool:
    """Whether a backslash at ``index`` opens a two-character escape.

    JSON writes a newline as ``\\`` and ``n``, and a path's own backslash as two
    backslashes, so inside JSON the two readings never collide. In text that is
    not JSON they can: ``c:\\new\\evil.com`` carries the same two characters and
    the backslash is a separator. What tells them apart is the component in
    front of it — a drive root, or another separator — so a backslash that
    separates two parts of a path is never read as an escape. A path whose
    separators are written doubled is in an escaped notation, where a single
    backslash separates nothing: what follows it is an escape, a four-digit
    one (``\\u0000``) as well.
    """
    if haystack[index : index + 1] != "\\":
        return False
    if _FOUR_DIGIT_ESCAPE_RE.match(haystack, index):
        return _writes_its_separators_doubled(haystack, index)
    if haystack[index + 1 : index + 2] not in _ESCAPE_LETTERS:
        return False
    return not _separates_a_path(haystack, index)


# An escape written with the number of its character.
_FOUR_DIGIT_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
# What may stand before the two backslashes a share's name opens with, in a
# text that escapes nothing (``\\host\new``).
_OPENS_A_SHARE = frozenset(" \t\r\n\"'`=([{<>|,;")


def _writes_its_separators_doubled(haystack: str, index: int) -> bool:
    """Whether the component before the backslash at ``index`` follows a doubled separator,
    the backslash itself being single."""
    if haystack[index + 1 : index + 2] == "\\":
        return False
    cut = _component_start(haystack, index)
    return cut > 2 and haystack[cut - 2 : cut] == "\\\\" and haystack[cut - 3] not in _OPENS_A_SHARE


def _component_start(haystack: str, index: int) -> int:
    """Where the path component that ends at ``index`` starts."""
    cut = index
    while cut > 0 and haystack[cut - 1] not in _ENDS_A_PATH_COMPONENT:
        cut -= 1
    return cut


def _separates_a_path(haystack: str, index: int) -> bool:
    """Whether the backslash at ``index`` stands between two parts of a path."""
    if _writes_its_separators_doubled(haystack, index):
        return False
    cut = _component_start(haystack, index)
    component = haystack[cut:index]
    return component.endswith(":") or (cut > 0 and haystack[cut - 1] in "\\/")
