"""Which act a denied clause denies, and whether a row of an entry shows it.

An entry holding a named value does not settle a denial about it: the row may record another
act on it, say that the act failed, or be a list the value merely stands in. These readers
compare the act alone, by the words an act is written with:

- :func:`acts_of` gives the acts a clause names, :data:`UNNAMED` for a denied act no word
  here writes, and ``None`` for one naming no act at all;
- :func:`shows_acts` says whether a row records every one of them on a value it holds, and
  :func:`says_it_failed` whether the row says the act did not succeed.

Where the words do not say, the answer is that the row does not show the act: the caller then
decides nothing on it. English texts of a model and of tools; one pass over each text.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Sequence

from malspark.reporting.unread_denials import denied_act
from malspark.schemas.sandbox_report import COMMAND_LINE_KEY

# A denied act no family below writes: no row shows it.
UNNAMED = "unnamed"
RUN = "run"
# Per act: the forms that name it wherever they stand, the forms that are other words as well
# ("the run", "the listings read") and name it only beside :data:`_LEAD` or :data:`_AFTER`,
# and the beginnings of the words a row records it by.
_ACTS: dict[str, tuple[str, str, str]] = {
    RUN: (r"execut(?:e|ed|es|ion|ions|ing)|invo[ck]\w+|launch\w*|ran|running|spawn\w*",
          r"run|runs|start|starts|started|starting", r"execut|invo[ck]|launch|spawn"),
    "write": (r"writes|writing|written|wrote", r"write", r"writ|wrote"),
    "create": (r"creat\w+|drops|dropped|dropping", r"drop", r"creat|drop"),
    "delete": (r"delet\w+|remov\w+|eras\w+|wip(?:es|ed|ing)|clear(?:s|ed|ing)", r"wipe|clear",
               r"delet|remov|eras|wip|clear"),
    "change": (r"chang\w+|modif\w+|alter(?:s|ed|ing|ation)|add(?:s|ed|ing)|sets",
               r"change|set|add|setting", r"chang|modif|alter|add|set"),
    "read": (r"reads|quer(?:y|ies|ied|ying)", r"read|reading", r"read(?!\W*only)|quer"),
    "open": (r"opens|opened|opening", r"open", r"open"),
    "load": (r"loads|loaded|loading", r"load", r"load"),
    "stop": (r"stops|stopped|stopping|kill\w*|terminat\w+|disabl\w+", r"stop",
             r"stop|kill|terminat|disabl"),
    "send": (r"sends|sent|sending|transmi\w+", r"send", r"sen[dt]|transmi"),
    "copy": (r"copies|copied|copying", r"copy", r"cop(?:y|ie)"),
    "move": (r"moves|moved|moving|renam\w+", r"move", r"mov|renam"),
    **{
        stem: (rf"{stem}\w*", "", stem)
        for stem in (
            "inject", "connect", "contact", "resolv", "download", "upload", "exfiltrat",
            "encrypt", "decrypt", "decod", "register", "schedul", "allocat", "enumerat", "install",
        )
    },
}  # fmt: skip
# What stands before or after a form that is another word as well, where it names an act.
_LEAD = (
    r"\b(?:to|not|never|no|or|nor|be|been|being|was|were|is|are|did|does|do|ever|sample|it"
    r"|itself)\s+"
)
_AFTER = r"\s+(?:of|into|to|was|were)\b"
_NAMED = {
    act: re.compile(
        rf"\b(?:{free})\b" + (rf"|{_LEAD}(?:{bare})\b|\b(?:{bare}){_AFTER}" if bare else ""),
        re.IGNORECASE,
    )
    for act, (free, bare, _row) in _ACTS.items()
}
_RECORDED = {act: re.compile(rf"\b(?:{row})") for act, (_f, _b, row) in _ACTS.items()}
# Where a name joins two words: in mixed case, or by a low line.
_JOINED = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|_")
# The words a row says by that an act did not succeed, and the keys that state it.
_FAILED = re.compile(
    r"\b(?:fail(?:ed|s|ure)?|errors?|denied|refused|rejected|cannot|unsuccessful\w*|no such|"
    r"not (?:\w+ ){0,2}?(?:\w+ed|found|run|written)|(?:could|did|was|were|is) not)\b"
)
_ERROR_KEYS = frozenset({"error", "errors", "err", "error_code", "exception"})
_SUCCESS_KEYS = frozenset({"success", "succeeded", "successful", "ok"})
_NOTHING = frozenset({"", "0", "0x0", "false", "none", "null"})
# A field longer than this speaks of its value only within this reach of it.
_FIELD = 300
_REACH = 150


def acts_of(clause: str) -> frozenset[str] | None:
    """The acts ``clause`` names, or ``None`` where it names none."""
    found = frozenset(act for act, named in _NAMED.items() if named.search(clause))
    if found:
        return found
    return frozenset({UNNAMED}) if denied_act(clause) and not _SEEN_ONLY.search(clause) else None


# A denial of a sighting alone ("was not observed"): it names no act.
_SEEN_ONLY = re.compile(
    r"\b(?:not|never)\s+(?:[\w'-]+\s+){0,2}?(?:observed|seen|recorded|attributed)\b", re.IGNORECASE
)


def _near(text: str, value: str) -> str:
    """What a field says of ``value``: itself, or where it is long the text round the value."""
    if len(text) <= _FIELD:
        return text
    at = text.lower().find(value.lower())
    return text[max(0, at - _REACH) : at + len(value) + _REACH] if at >= 0 else ""


def _said(fields: Iterable[tuple[str, str]], value: str) -> str:
    return " ; ".join(_JOINED.sub(" ", _near(text, value)).lower() for _key, text in fields)


def shows_acts(fields: Sequence[tuple[str, str]], value: str, acts: Collection[str]) -> bool:
    """Whether a row records every one of ``acts``: by a word of it in what the row says of
    ``value``, and a run by the row being of a process with its command line."""
    said = _said(fields, value)
    ran = any(key.rsplit(".", 1)[-1] == COMMAND_LINE_KEY and text for key, text in fields)
    return bool(acts) and all(
        (act == RUN and ran) or (act in _RECORDED and _RECORDED[act].search(said) is not None)
        for act in acts
    )


def says_it_failed(fields: Sequence[tuple[str, str]], value: str) -> bool:
    """Whether a row says that what it records of ``value`` did not succeed."""
    for key, text in fields:
        leaf, stated = key.rsplit(".", 1)[-1].lower(), text.strip().lower()
        if (leaf in _ERROR_KEYS and stated not in _NOTHING) or (
            leaf in _SUCCESS_KEYS and stated in _NOTHING
        ):
            return True
    return _FAILED.search(_said(fields, value)) is not None
