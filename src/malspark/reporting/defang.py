"""Write a live indicator so that nobody can click it, keyed on what it is.

The human-readable renderings — the Markdown, and the HTML and PDF made from
it — print network indicators the way analysts exchange them: ``hxxps://``,
``[.]``, ``[:]`` and ``[@]``, so a value pasted into a chat or a ticket does not
become a live link. The machine surfaces (the STIX bundle, MISP, the JSON report
and ``/reports/{id}/iocs``) carry the value live, because a consumer matching on
it needs the real one.

The rule is decided by the indicator's **kind**, never by the shape of the
string. The earlier rule defanged anything with a dot and no backslash, which
turned the file name ``state_cache.dat`` into ``state_cache[.]dat`` and wrote
URLs as ``hxxp[://]``, a form nobody else uses. A hash, a path, a registry key,
a mutex, a pipe, a user agent or a command is returned exactly as given.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from malspark.core.text_case import case_key

# The kinds that are written defanged, by the name each producer uses for them.
# ``ip`` is the string sweep's word for an address of either family.
_URL_KINDS = frozenset({"url", "c2 url"})
_DOMAIN_KINDS = frozenset({"domain", "fqdn", "tls sni", "sni"})
_IPV4_KINDS = frozenset({"ipv4", "ipv4-addr"})
_IPV6_KINDS = frozenset({"ipv6", "ipv6-addr"})
_IP_KINDS = frozenset({"ip", "address"})
_EMAIL_KINDS = frozenset({"email", "email-addr"})

# The schemes and the spellings they take once defanged.
_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
# Letters of any alphabet: a look-alike letter in a scheme leaves the host after it a host.
_SCHEME_RE = re.compile(r"^(?P<scheme>[^\W\d_](?:[^\W_]|[+.-])*)://")
# A live scheme in prose whose host has just been defanged: the URL around an
# indexed host that is not itself in the index.
_LIVE_SCHEME_BEFORE_DEFANGED_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?P<scheme>https?|ftp)://(?=[^\s/?#]*\[[.:]\])", re.IGNORECASE
)


def _dots(value: str) -> str:
    """Every ``.`` bracketed, and never twice."""
    return value.replace("[.]", ".").replace(".", "[.]")


def _url(value: str) -> str:
    """Scheme renamed, the host's dots bracketed, path and query left alone."""
    match = _SCHEME_RE.match(value)
    if match is None:
        # A URL written without its scheme: the host runs to the first slash.
        host, slash, rest = value.partition("/")
        return _dots(host) + slash + rest
    scheme = match.group("scheme")
    written = _SCHEMES.get(case_key(scheme), scheme)
    if written != scheme and scheme.isupper():
        written = written.upper()
    remainder = value[match.end() :]
    cut = len(remainder)
    for separator in ("/", "?", "#"):
        index = remainder.find(separator)
        if index != -1:
            cut = min(cut, index)
    authority, tail = remainder[:cut], remainder[cut:]
    return f"{written}://{_dots(authority)}{tail}"


def _ipv6(value: str) -> str:
    if "[:]" in value:
        return value
    return value.replace(":", "[:]", 1)


def _email(value: str) -> str:
    local, at, domain = value.replace("[@]", "@").rpartition("@")
    if not at:
        return value
    return f"{local}[@]{_dots(domain)}"


def defang(value: str, kind: str) -> str:
    """``value`` written for reading, by the rule for ``kind``.

    Idempotent: a value already defanged comes back as it went in. A kind this
    function does not name is returned unchanged, which is the rule for every
    kind that is not a network indicator.
    """
    if not value:
        return value
    key = str(kind or "").strip().lower()
    if key in _URL_KINDS:
        return _url(value)
    if key in _DOMAIN_KINDS or key in _IPV4_KINDS:
        return _dots(value)
    if key in _IPV6_KINDS:
        return _ipv6(value)
    if key in _IP_KINDS:
        return _ipv6(value) if ":" in value.replace("[:]", ":") else _dots(value)
    if key in _EMAIL_KINDS:
        return _email(value)
    return value


def _dotted_spellings(value: str) -> tuple[str, ...]:
    """``value``, and with a dotted capital I its lower-cased spelling, or the other way round.

    That letter alone lower-cases to two characters (an ``i`` and a combining
    dot), which no case-blind pattern reads as the one it came from.
    """
    capital, lowered = "\u0130", "i\u0307"
    return (value, value.replace(capital, lowered), value.replace(lowered, capital))


class ProseDefanger:
    """Defangs exactly the given indicators wherever they occur in a text.

    Model prose names the run's endpoints in passing, and a sentence carrying a
    live URL is the same hazard a table cell is. Only the values the run's own
    network block and IOC table hold are touched, and only where one stands as
    a whole token, so an ordinary word, a file name or a version number is
    never rewritten: this changes how a value is written, never which value.
    The longest value is tried first, so a URL is defanged as a URL and not as
    the domain inside it. Built once per rendering and applied to every piece
    of prose in it.
    """

    def __init__(self, indicators: Iterable[tuple[str, str]]) -> None:
        # The kinds by the key every match shares with its value: the pattern
        # is case-blind for any alphabet, which ``lower`` alone is not.
        self._kinds: dict[str, str] = {}
        spellings: dict[str, None] = {}
        for value, kind in indicators:
            written = str(value or "").strip()
            if written and defang(written, kind) != written:
                for spelling in _dotted_spellings(written):
                    spellings[spelling] = None
                    self._kinds.setdefault(case_key(spelling), kind)
        self._pattern: re.Pattern[str] | None = None
        if spellings:
            # Each value as it was written: a text matches itself, which its
            # lower-cased form does not for every letter.
            alternatives = "|".join(
                re.escape(value) for value in sorted(spellings, key=len, reverse=True)
            )
            self._pattern = re.compile(
                rf"(?<![A-Za-z0-9_.@-])(?:{alternatives})(?![A-Za-z0-9_-]|\.[A-Za-z0-9])",
                re.IGNORECASE,
            )

    def __call__(self, text: str) -> str:
        if not text or self._pattern is None:
            return text
        written = self._pattern.sub(
            lambda m: defang(m.group(0), self._kinds.get(case_key(m.group(0)), "url")), text
        )
        # A host defanged inside a URL the index does not hold would otherwise
        # leave the URL's scheme live in front of it.
        return _LIVE_SCHEME_BEFORE_DEFANGED_RE.sub(_renamed_scheme, written)


def _renamed_scheme(match: re.Match[str]) -> str:
    scheme = match.group("scheme")
    written = _SCHEMES.get(case_key(scheme), "hxxp")
    return (written.upper() if scheme.isupper() else written) + "://"


def defang_text(text: str, indicators: Iterable[tuple[str, str]]) -> str:
    """``text`` with exactly the given indicators defanged; see :class:`ProseDefanger`."""
    return ProseDefanger(indicators)(text)


# What :func:`inert_text` rewrites: a dot (an ideographic or full-width one too,
# which a browser reads as one) with text after it, a mailbox's ``@``, the colon
# of a scheme, the colons of an address, the ``&`` that opens a character
# reference and the ``]`` a link's target follows, on the spot or after the
# colon of a reference's definition, whatever that target is; each already
# bracketed form first, which stays as it is where no target follows it (the
# colon and digits after ``[:]`` are the rest of an address).
_ANY_LIVE_MARK_RE = re.compile(
    r"\[(?:\.|@|://)\](?![(:])|\[:\](?!\(|:(?![0-9A-Fa-f:]++(?![^\W_])))"
    r"|[.\u3002\uff0e\uff61](?=\S)|@|:(?=//)|(?<=[0-9A-Fa-f:]):(?=[0-9A-Fa-f:])"
    r"|&(?=[#A-Za-z])|\](?=[(:])"
)
_INERT_DOTS = frozenset(".\u3002\uff0e\uff61")


def _inert_mark(match: re.Match[str]) -> str:
    mark = match.group(0)
    if len(mark) > 1:
        return mark
    if mark == "&":
        return "&amp;"
    if mark == "]":
        return "] "
    return "[.]" if mark in _INERT_DOTS else f"[{mark}]"


def inert_text(text: str) -> str:
    """``text`` with every mark a viewer could make an address of bracketed, whatever it is in.

    The strict rule, for where the reading by kind could not be made: it knows
    no indicator, looks nothing up and spares nothing, so a version number, a
    time or a file name is bracketed too. Linear in the text.
    """
    return _ANY_LIVE_MARK_RE.sub(_inert_mark, text)
