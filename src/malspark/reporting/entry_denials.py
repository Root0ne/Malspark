"""What the entries a sentence cites hold of a denial a rewrite adds or takes away.

A sentence of the report affirms something of a named value and cites the entry that
holds it; an answer of the agreement round turns it into a denial on another section's
words, or a denial into an act. The entry decides such a question, not the section, and the
model reads the entry: which act a row shows is not read here from its words. These readers
say when to ask and what to show (``section_agreement``):

- :func:`affirmed_values` gives the named values the clauses of a sentence that deny
  nothing write: a path or a registry key, a command option, a name written in mixed
  case, a file's name, a hex number, an id of four digits or more;
- :func:`new_denials` gives what a rewrite denies that its sentence did not;
- :func:`stated_values` gives those a text writes outside what it denies, names in
  capitals or with an underscore among them, and :func:`new_hedge` says whether a rewrite is
  less sure than its sentence;
- :func:`called_unshown` gives the values a rewrite takes out by calling them, or the noun the
  sentence calls them by, not shown;
- :func:`only_values` says whether a cell states values and no act, and :func:`value_held`
  whether an entry holds one;
- :class:`HeldValues` says which values are too common to pick a row by;
- :func:`held_rows` gives the rows of an entry that hold a value, and :func:`entry_shown`
  what a question shows of an entry, each row cut round the value.

No tool, field or product is named here: a row is any object standing in a list of the
entry's answer, and a line of an answer that is no JSON. Every reader is one pass over
its text.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from malspark.agents.tool_fence import quoted_value
from malspark.pipeline.events import safe_finding_value
from malspark.pipeline.validation import (
    _COMMON_EXECUTABLES,
    _HOST_AND_PORT_RE,
    _LISTED_PART_FLOOR,
    _only_named_in,
    _prose_word,
    _stated_spellings,
)
from malspark.reporting.absence_answers import (
    _NUMBERS,
    _OBSERVATION_FRAME,
    CLAUSE_SPLIT,
    PREPOSITIONS,
    carries_negation,
    content_words,
    said_of,
)
from malspark.reporting.entry_fields import _answer, _rows, plain_numbers
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY

if TYPE_CHECKING:
    from malspark.pipeline.validation import EntryTexts

# A cited entry's id, with or without its bracket: no value of a sentence.
_CITED = re.compile(r"\[?\bev_\w+\]?,?", re.IGNORECASE)
# Where one statement of a sentence ends and the next, which may deny, begins. A comma or
# a bracket ends none: it stands inside commands and lists of values.
_STATEMENT_END = re.compile(r";|[.!?](?=\s|$)")
# A value a sentence names by its shape. Each branch is bounded, so the reading is linear.
_NAMED = re.compile(
    r"""(?<![\w\\/.%-])(?:
        (?P<path>(?:[A-Za-z]:|%\w{2,40}%|HK[A-Z_]{2,30}|\\\\[\w.-]{1,80})\\[^\s"'`,;<>|()\[\]]{1,260})
      | (?P<hex>0x[0-9a-fA-F]{3,16})(?!\w)
      | (?P<option>-{1,2}[A-Za-z][\w-]{2,60})(?!\w)
      | (?P<file>[\w-]{1,120}\.[A-Za-z][A-Za-z0-9]{1,4})(?![\w.])
      | (?P<name>(?=[\w-]{0,80}?[a-z][A-Z])[A-Za-z_][\w-]{2,120})(?!\w)
    )""",
    re.VERBOSE,
)
# A backslash written twice between two parts of a path, not the two a host's share opens with.
_DOUBLED = re.compile(r"(?<=[\w:.%$)-])\\\\(?=[\w.%$(-])")
# The fewest digits of a number that names something (a process id, a port, an offset).
_ID_DIGITS = 4
# A value standing in more than this share of the entries tells none of them apart.
_COMMON_SHARE = 0.5
_COMMON_LEAST = 4
# The share of a denied clause's words the sentence must already deny for it to be old.
_OLD_SHARE = 0.7


def affirmed_values(sentence: str, *, denied: bool = False) -> dict[str, str]:
    """The named values the statements of ``sentence`` that deny nothing write, each with
    the first statement writing it; with ``denied``, those of every statement."""
    out: dict[str, str] = {}
    for statement in _STATEMENT_END.split(_CITED.sub(" ", _unescaped(sentence))):
        if not statement or (carries_negation(statement) and not denied):
            continue
        for match in _NAMED.finditer(statement):
            value = match.group(0).rstrip(".:-")
            if match.lastgroup == "name" and value[0] == "-":
                continue
            out.setdefault(value, statement)
        for number in plain_numbers(statement):
            if len(number) >= _ID_DIGITS:
                out.setdefault(number, statement)
    return out


# A name written in capitals or with an underscore in it.
_MARKED = re.compile(
    r"(?<![\w\\-])(?:[A-Z]{5,60}|(?=[A-Za-z0-9]{1,60}_)[A-Za-z]\w{2,120})(?![\w-]|\.\w)"
)
# A name a tool made of an address, which says where and not what.
_PLACE_NAME = re.compile(r"_[0-9a-fA-F]{5,16}$")
# A word that lowers how sure a sentence is of what it says.
_HEDGE = re.compile(
    r"\b(?:suggest(?:s|ed|ing)?|appears?|seems?|likely|probabl[ey]|possibl[ey]|may|might|could"
    r"|(?:low|moderate|medium)(?:[- ]to[- ]\w+)?[- ]confidence)\b",
    re.IGNORECASE,
)


def stated_values(text: str) -> list[str]:
    """The named values ``text`` writes outside what it denies: those of
    :func:`affirmed_values`, a name in capitals and one with an underscore, each once. A
    value it writes in a denied clause alone (:func:`denied_parts`) is none."""
    plain = _CITATIONS.sub(" ", _unescaped(text))
    denied: list[str] = []
    at = 0
    for part in denied_parts(plain):
        found = plain.find(part[:_PART_READ], at)
        at = max(found, at)
        denied.append(plain[_subject_start(plain, found, part) : max(found, 0)] + part)
    return list(_values_in(plain) - _values_in("\n".join(denied)))


# A citation with the comma or bracket of its own list, never the comma after it, which ends a
# clause.
_CITATIONS = re.compile(r"\[(?:[\s,;]*\bev_\w+)+[\s,;]*\]|\bev_\w+", re.IGNORECASE)
# A denial that its subject is shown, and nothing after it but where: "is not shown in the
# listings", never "is not shown as executed", "was not seen running".
_RECORD = (
    r"(?:in|by|from|among)\s+(?:[\w'-]+\s+){0,3}?"
    r"(?:listings?|entry|entries|strings?|code|rows?|evidence|outputs?|answers?)\b"
)
_CLAUSE_ENDS = r"\s*(?:$|[.,;:)])"
_UNSHOWN = (
    rf"(?:(?:shown|named|given|stated|listed)(?={_CLAUSE_ENDS}|\s+{_RECORD})"
    rf"|confirmed(?=\s+{_RECORD}))"
)
_COPULA = r"(?:is|are|was|were|has\s+been|have\s+been|be|been)"
_NOT_SHOWN = re.compile(
    rf"^(?P<subject>.{{1,300}}?)\s+{_COPULA}\s+(?:also\s+)?not\s+(?:\w+ly\s+)?{_UNSHOWN}"
    rf"|(?:^|\s)(?:no|none\s+of|neither)\s+(?P<none>[^.;]{{1,300}}?)\s+{_COPULA}\s+{_UNSHOWN}",
    re.IGNORECASE | re.DOTALL,
)
# The nouns a value is called by without a determiner before them ("values A and B").
_NAMING = frozenset({"name", "value", "setting"})
# What opens a noun, what may stand between the two, and each other word of a denied subject
# that names nothing.
_OPENING = frozenset("the a an its their each every any such no".split())
_BETWEEN = frozenset("exact actual stored own".split())
_NAMELESS = _OPENING | _BETWEEN | frozenset("this that these those and or".split())
# One piece of a sentence: a bracket, a mark of a list, or a word with the marks inside it.
_PIECE = re.compile(r"[()]|[,;/]|[^\s()\[\]{}\"'`“”‘’,;/]+")
_JOINS = frozenset({",", "/", "and", "or", "&"})
_ATOM = re.compile(r"[\w-]+")


def _singular(word: str) -> str:
    word = word.lower()
    return word[:-1] if len(word) > 3 and word.endswith("s") and word[-2] != "s" else word


def called_unshown(sentence: str, rewrite: str) -> list[str]:
    """The values ``sentence`` states that ``rewrite`` takes out by calling them not shown.

    Read are the clauses the rewrite newly denies in the words of :data:`_NOT_SHOWN`, whose
    subject is the value itself ("ONLOGON is not shown", "the settings (A, B) are not
    confirmed in the listings") or the noun the sentence calls it by (:func:`_called`: "the
    value names are not shown" of "writes the values A and B"). A denial of what was done with
    a value, of an entry made, of another thing or of anything seen in a run is none, nor is
    one in other words; and a value the rewrite writes elsewhere is not taken out."""
    sentence, rewrite = (_CITATIONS.sub(" ", _unescaped(text)) for text in (sentence, rewrite))
    stated = {value.lower(): value for value in stated_values(sentence)}
    if not stated:
        return []
    called = _called(sentence, stated)
    said = {_singular(word) for word in re.findall(r"[^\W_]+", sentence)}
    out: dict[str, None] = {}
    taken: set[str] = set()
    # What the rewrite writes beside the clauses whose subject is a value itself.
    rest: list[str] = []
    at = after = 0
    for part in new_denials(sentence, rewrite):
        begin = rewrite.find(part[:_PART_READ], at)
        if begin < 0:
            continue
        at = begin + 1
        # The clause as it stands: a bracket of its subject or behind it is read apart.
        start, end = _subject_start(rewrite, begin, part), begin + len(part)
        clause = rewrite[start:begin] + rewrite[begin : end + _BRACKET_REACH].split(";")[0]
        found = _NOT_SHOWN.search(" ".join(_BRACKET.sub(" ", clause).split()))
        if found is None or _OBSERVATION_FRAME.search(part):
            continue
        phrase = _pieces(_own_phrase(found.group("subject") or found.group("none") or ""))
        own = [_singular(p) for p in phrase if p not in stated and p not in _NAMELESS]
        noun = own[-1] if own else ""
        inside = [stated[p] for p in phrase if p in stated]
        listed = [stated[p] for b in _BRACKET.findall(clause) for p in _pieces(b) if p in stated]
        if inside or listed:
            # "The stored ONLOGON setting", never "the ONLOGON run" nor "its output file name".
            here = [
                value
                for value in (*(inside if len(own) < 2 else ()), *listed)
                if noun in ("", *_NAMING) or value in called.get(noun, ())
            ]
            out.update(dict.fromkeys(here))
            if here:
                rest.append(rewrite[after : max(start, after)])
                after = max(end, after)
            continue
        if noun == "name" and len(own) > 1:
            # "The Run value names": the names of what the sentence calls so.
            noun = own[-2]
        # A word the sentence does not hold speaks of another thing ("the backup trigger").
        if noun not in taken and all(word in said for word in own if word != "name"):
            taken.add(noun)
            out.update(called.get(noun, {}))
    written = _whole_in(" ".join([*rest, rewrite[after:]]))
    return [value for value in out if not written(value)]


_BRACKET = re.compile(r"\([^()]{0,300}\)")
_BRACKET_REACH = 40


def _pieces(text: str) -> list[str]:
    """The words and values of ``text``, lowered, without the mark that ends each."""
    return [p.rstrip(".:!?-").lower() for p in _PIECE.findall(text) if _ATOM.search(p)]


def _called(sentence: str, stated: Mapping[str, str]) -> dict[str, dict[str, None]]:
    """The values of ``stated`` under each noun ``sentence`` calls them by, in order.

    A noun right before a value, before the list it stands in or before a bracket holding it,
    with a determiner of its own ("the trigger ONLOGON") or one of :data:`_NAMING` ("values A
    (x) and B"); and one of those right behind it ("the ONLOGON setting"). A verb is no noun:
    "writes A" calls A by none. One pass."""
    out: dict[str, dict[str, None]] = {}
    noun = last = value = ""
    opened = False
    # The brackets open behind a value: what stands in them is said of it, not listed with it.
    behind = 0
    for piece in _PIECE.findall(sentence):
        word = piece.rstrip(".:!?-").lower()
        if behind or (piece == "(" and last != "noun"):
            behind += {"(": 1, ")": -1}.get(piece, 0)
        elif piece == "(" or (word in _JOINS and last in ("value", "join")):
            last = "join"
        elif word in stated:
            value = stated[word]
            if noun:
                out.setdefault(noun, {})[value] = None
            last = "value"
        elif opened and word in _BETWEEN:
            continue
        else:
            named = _singular(word)
            if last == "value" and named in _NAMING:
                out.setdefault(named, {})[value] = None
                noun = last = ""
            else:
                noun = named if word and (opened or named in _NAMING) else ""
                last = "noun" if noun else ""
        if piece[-1] in ".!?":
            noun = last = ""
        opened = word in _OPENING
    return out


def _whole_in(text: str) -> Callable[[str], bool]:
    """Whether ``text``, read once, writes a value whole, in any case."""
    low = text.lower()
    places: dict[str, list[int]] = {}
    for atom in _ATOM.finditer(low):
        places.setdefault(atom.group(0), []).append(atom.start())

    def holds(value: str) -> bool:
        value = value.lower()
        # Looked for at its rarest part.
        rarest = min(_ATOM.finditer(value), key=lambda a: len(places.get(a.group(0), ())))
        for place in places.get(rarest.group(0), ()):
            begin = place - rarest.start()
            end = begin + len(value)
            if (
                begin >= 0
                and low.startswith(value, begin)
                and not _ATOM.match(low[max(begin - 1, 0) : begin])
                and not _ATOM.match(low[end : end + 1])
            ):
                return True
        return False

    return holds


_NEW_SUBJECT = re.compile(r",\s|\b(?:and|but|so|while|though|that)\s+(?=(?:the|its|no)\b)")


def _own_phrase(subject: str) -> str:
    """The noun phrase a clause denies something of: what stands before its first preposition,
    behind its last join of clauses; "the names of the values" is "the values name"."""
    words = _NEW_SUBJECT.split(subject)[-1].split()
    ends = [n for n, word in enumerate(words) if n and word.lower() in PREPOSITIONS]
    first, second = [*ends, len(words), len(words)][:2]
    if words[first : first + 1] == ["of"] and _singular(words[first - 1]) == "name":
        return " ".join([*words[first + 1 : second], "name"])
    return " ".join(words[:first])


# How much of a denied clause finds its place, and how far back its subject is read.
_PART_READ = 60
_SUBJECT_REACH = 300


def _values_in(text: str) -> Counter[str]:
    """Each named value of ``text``, with how often it is written, in order."""
    named: Counter[str] = Counter()
    for match in _NAMED.finditer(text):
        value = match.group(0).rstrip(".:-")
        if match.lastgroup != "name" or value[0] != "-":
            named[value] += 1
    named.update(number for number in plain_numbers(text) if len(number) >= _ID_DIGITS)
    named.update(
        value for match in _MARKED.finditer(text) if (value := match.group(0)) not in named
    )
    return named


def _subject_start(text: str, at: int, part: str) -> int:
    """Where the subject begins that a bracket parts from the denied clause at ``at`` ("the
    settings (A, B)" of "are not confirmed"); ``at`` where the clause has its own."""
    at = max(at, 0)
    begin = max(at - _SUBJECT_REACH, 0)
    before = text[begin:at].rstrip()
    if not before.endswith(")") or _PREDICATE.match(part) is None:
        return at
    opened = max(before.rfind("("), 0)
    return begin + max(before.rfind(mark, 0, opened) for mark in (";", ",", ". ")) + 1


# ---------------------------------------------------------------------------
# A cell of values
# ---------------------------------------------------------------------------

# One token of a sentence: a quoted text, or what stands between two spaces.
_TOKEN = re.compile(
    r"""["“](?P<q>[^"“”\n]{1,400})["”]|`(?P<b>[^`\n]{1,400})`|(?<!\w)'(?P<s>[^'\n]{1,400})'(?!\w)|\S+"""
)
_NUMBER = re.compile(r"0x[0-9a-f]+|\d[\d,]*", re.IGNORECASE)
# A word with a verb's ending.
_INFLECTED = re.compile(r"(?:[^su]s|ed|ing|en)$")


def checkable_values(text: str) -> list[str]:
    """Every value of ``text`` a reader can check, in order, whole: a quoted text, and each
    token that is no plain word (an address, a domain, a URL, a digest, a path, a number as
    digits or as a word, a name with a mark, a digit or a capital inside), and a word written
    with a capital inside its sentence. No citation is one."""
    out: list[str] = []
    text = _CITATIONS.sub(" ", _unescaped(text))
    opens = True
    for match in _TOKEN.finditer(text):
        quoted = match.group("q") or match.group("b") or match.group("s")
        if quoted:
            out.append(" ".join(quoted.split()))
            opens = False
            continue
        token = match.group(0).lstrip("([{<'\"“*").rstrip(".,;:!?)]}>'\"”*")
        if any(ch.isalnum() for ch in token):
            plain = _prose_word(token)
            if (
                not plain
                or token.lower() in _NUMBERS
                or (token[0].isupper() and len(token) > 1 and not opens)
            ):
                out.append(token)
        opens = match.group(0).rstrip(")]\"'”*")[-1:] in {".", "!", "?", ":"}
    return list(dict.fromkeys(out))


def _as_number(value: str) -> int | None:
    if value.lower() in _NUMBERS:
        return _NUMBERS[value.lower()]
    if _NUMBER.fullmatch(value) is None or len(value) > _NUMBER_LENGTH:
        return None
    return int(value, 16) if value[:2].lower() == "0x" else int(value.replace(",", ""))


_NUMBER_LENGTH = 40


def only_values(cell: str) -> bool:
    """Whether ``cell`` states values and no act: it denies nothing, holds no auxiliary and no
    word with a verb's ending but a plural at the end of its phrase, and names a value."""
    plain = _CITATIONS.sub(" ", _unescaped(cell))
    if carries_negation(plain) or _PREDICATE.search(plain) or not checkable_values(plain):
        return False
    tokens = plain.split()
    for n, token in enumerate(tokens):
        word = token.strip("()[]{}.,;:!?'\"`")
        if not word or not _prose_word(word) or not _INFLECTED.search(word.lower()):
            continue
        after = tokens[n + 1].lower() if n + 1 < len(tokens) else ""
        ends = token[-1] in ".,;:!?)" or not after or after in PREPOSITIONS
        if not word.lower().endswith("s") or not ends:
            return False
    return True


def value_held(
    texts: EntryTexts, entry_id: str, value: str, *, failed: bool = False, denied: bool = False
) -> bool:
    """Whether one entry holds ``value`` whole as the table check reads a value: as text or as
    the bytes it writes, a number in decimal or hex, a host and its port each. A number of one
    or two digits is held by almost any text, and holds nothing. Nor does an answer that names
    it only as what its call asked for (``validation._only_named_in``), or an entry whose call
    failed; ``failed`` reads the text of one too, for a reader that says beside it that it did.
    With ``denied``, for a reader that would say that the entry does not hold the value, an
    answer that names it holds it."""

    def _held(form: str) -> bool:
        if not texts.holds(entry_id, form, fields=True):
            return False
        return denied or not _only_named_in(texts, entry_id, form, failed=not failed)

    if entry_id in texts.failed and not failed:
        return False
    number = _as_number(value)
    if number is not None and len(str(number)) < _LISTED_PART_FLOOR:
        return False
    if any(map(_held, _stated_spellings(value, numbers=True))) or texts.holds_as_bytes(
        entry_id, value
    ):
        return True
    endpoint = _HOST_AND_PORT_RE.fullmatch(value)
    return endpoint is not None and all(map(_held, endpoint.groups()))


def says_what(value: str) -> bool:
    """Whether a named value says what a thing is, not where in the file it stands: no number
    and no name made of an address."""
    return not value[:1].isdigit() and _PLACE_NAME.search(value) is None


def new_hedge(sentence: str, rewrite: str) -> bool:
    """Whether ``rewrite`` lowers how sure ``sentence`` is: a word of doubt it does not hold."""
    return _HEDGE.search(rewrite) is not None and _HEDGE.search(sentence) is None


def _unescaped(text: str) -> str:
    """``text`` with a doubled backslash inside a path read as the one it writes."""
    return _DOUBLED.sub(r"\\", text)


def denied_parts(text: str) -> list[str]:
    """The clauses of ``text`` that deny something, each with the bracket opened at its end,
    which says of what ("not A writing into B (12 to 34)")."""
    out: list[str] = []
    begin = 0
    ends = [
        (m.start(), m.end(), m.group(0))
        for m in CLAUSE_SPLIT.finditer(text)
        if not _INSIDE.match(text, max(m.start() - 1, 0))
    ]
    ends.append((len(text), len(text), ""))
    closes = -1
    for start, end, mark in ends:
        if start < closes:
            continue
        clause = text[begin:start]
        begin = end
        if not carries_negation(clause):
            continue
        if mark == "(":
            closes = text.find(")", end)
            clause += " " + text[end : closes if closes >= 0 else len(text)]
            closes = closes if closes >= 0 else len(text)
            begin = min(closes + 1, len(text))
        out.append(_denied_alone(clause).strip())
    return out


# A mark that ends no clause: a drive's colon, and the marks inside a number or a time.
_INSIDE = re.compile(r"[A-Za-z]:[\\/]|\d[,:]\d")
_JOIN = re.compile(r"\s(?:and|or)\s", re.IGNORECASE)
# What a new statement begins with after "and": a subject of its own, or a denial.
_SUBJECT = re.compile(r"(?:the|its|it|this|these|their|a|an)\s", re.IGNORECASE)
_DENYING = re.compile(
    r"(?:no|none|nothing|neither|never|not|did|does|do|was|were|is|are|has|have|cannot|could)\b",
    re.IGNORECASE,
)
_PREDICATE = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|do|does|did|can|could)\b", re.IGNORECASE
)


def _denied_alone(clause: str) -> str:
    """``clause`` without the statements joined to its denial that deny nothing: "no A was
    seen" of "no A was seen and the B reads C", "no A was seen" of "B reads C and no A was
    seen". A value they name is affirmed."""
    begin, end = 0, len(clause)
    for join in _JOIN.finditer(clause):
        before, after = clause[begin : join.start()], clause[join.end() :]
        whole = _PREDICATE.search(before) is not None
        if carries_negation(before):
            if not carries_negation(after) and (whole or _SUBJECT.match(after)):
                end = join.start()
                break
        elif whole or _DENYING.match(after):
            begin = join.end()
    return clause[begin:end]


def new_denials(sentence: str, rewrite: str) -> list[str]:
    """The clauses of ``rewrite`` that deny something ``sentence`` does not deny already."""
    held = [said_of(part) for part in denied_parts(sentence)]
    out = []
    for part in denied_parts(rewrite):
        words = content_words(part)
        if words and not any(said.count(words) >= _OLD_SHARE * len(words) for said in held):
            out.append(part)
    return out


def names_no_one(value: str, given: Collection[str] = ()) -> bool:
    """Whether ``value`` is a name the platform gave (``given``) or a bare program every
    Windows host carries: whoever acted, the records hold it."""
    key = value.lower()
    return (
        key in {str(name).lower() for name in given}
        or key in _COMMON_EXECUTABLES
        or f"{key}.exe" in _COMMON_EXECUTABLES
    )


@dataclass
class HeldValues:
    """The entries of the run, and which named values pick no row out of them.

    ``given`` are the names the platform gave (the submitted file's name, the members of an
    archive it built): every record of a run holds them, whoever acted.
    """

    entries: EntryTexts
    given: Collection[str] = ()
    _common: dict[str, bool] = field(default_factory=dict, repr=False)

    def common(self, value: str) -> bool:
        """Whether ``value`` is too common to tell: a name the platform gave, a bare program
        every Windows host carries, or a value standing in most of the run's entries."""
        key = value.lower()
        if key not in self._common:
            texts = self.entries.texts
            few = len(texts) < _COMMON_LEAST
            self._common[key] = names_no_one(key, self.given) or (
                not few
                and sum(1 for text in texts.values() if key in text) > _COMMON_SHARE * len(texts)
            )
        return self._common[key]


# ---------------------------------------------------------------------------
# The rows shown
# ---------------------------------------------------------------------------

# The characters of one field's value a row shows, and what a cut leaves in its place.
_FIELD_CHARS = 400
_CUT = "[…]"


def _leaves(node: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """Each scalar of a record with the path of keys to it, a list of scalars as one; a list
    of records inside it is those records' own, not this one's."""
    if depth > 6:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, f"{path}.{key}" if path else str(key), depth + 1)
    elif isinstance(node, list):
        if not any(isinstance(item, dict) for item in node):
            yield path, ", ".join(str(item) for item in node if not isinstance(item, list))
    elif node is not None:
        yield path, str(node)


def _round(text: str, values: Sequence[str], room: int) -> str:
    """``text`` on one line, cut to ``room`` characters round the first value it writes."""
    text = " ".join(text.split())
    if len(text) <= room:
        return text
    low = text.lower()
    at = min((p for v in values if (p := low.find(v.lower())) >= 0), default=0)
    begin = max(0, min(at - room // 3, len(text) - room))
    return (
        (_CUT if begin else "")
        + text[begin : begin + room]
        + (_CUT if begin + room < len(text) else "")
    )


@dataclass(frozen=True)
class HeldRow:
    """One row of an entry: its fields, how many of the values asked it holds, and whether the
    platform marked every process it names as of the sample's tree."""

    fields: tuple[tuple[str, str], ...]
    hits: int
    in_tree: bool = False

    def text(self, values: Sequence[str], room: int) -> str:
        """The row on one line in ``room`` characters: the fields holding a value first, then
        whose process it is."""
        low = [value.lower() for value in values]

        def _rank(item: tuple[str, str]) -> int:
            if any(value in item[1].lower() for value in low):
                return 0
            return 1 if item[0].rsplit(".", 1)[-1] == SAMPLE_TREE_KEY else 2

        said: list[str] = []
        used = 0
        ordered = sorted(self.fields, key=_rank)
        for key, value in ordered:
            shown = _shown(value, values, min(_FIELD_CHARS, room))
            one = f"{_plain(key)} {shown}" if key else shown
            if said and used + len(one) + 2 > room:
                break
            said.append(one)
            used += len(one) + 2
        left = len(ordered) - len(said)
        return "(" + "; ".join(said) + (f"; and {left} more fields" if left else "") + ")"


def _plain(key: str) -> str:
    return safe_finding_value(re.sub(r"[^\w.$ -]", "_", key)[:80])


def _shown(text: str, values: Sequence[str], room: int) -> str:
    return quoted_value(safe_finding_value(_round(text, values, room), whole=True))


def held_rows(entry: Any, values: Sequence[str]) -> list[HeldRow]:
    """The rows of ``entry`` holding one of ``values``, those holding the most first: each
    record standing in a list of its answer, else its answer whole, else the lines of a text."""
    low = [value.lower() for value in values if value]
    if not low:
        return []

    def _hits(text: str) -> int:
        text = text.lower()
        return sum(1 for value in low if value in text)

    def _row(record: Any) -> HeldRow | None:
        fields = tuple(_leaves(record))
        hits = _hits("\n".join(value for _key, value in fields))
        if not hits:
            return None
        marks = [value for key, value in fields if key.rsplit(".", 1)[-1] == SAMPLE_TREE_KEY]
        return HeldRow(
            fields,
            hits,
            in_tree=bool(marks) and all(value == "True" for value in marks),
        )

    data = _answer(entry)
    found: list[HeldRow] = []
    if data is not None:
        records, _cut = _rows(data)
        found = [row for record in records or [data] if (row := _row(record)) is not None]
        if not found and records and isinstance(data, dict):
            found = [row] if (row := _row(data)) is not None else []
    else:
        for line in str(getattr(entry, "output", "") or "").splitlines():
            if hits := _hits(line):
                found.append(HeldRow((("", line.strip()),), hits))
    return sorted(found, key=lambda row: -row.hits)


def rows_text(
    entry: Any, values: Sequence[str], *, rows: int = 4, room: int = 600
) -> tuple[str, int]:
    """The rows of ``entry`` holding ``values`` as a question shows them, at most ``rows`` of
    ``room`` characters each, and how many more hold one; ``("", 0)`` where none does."""
    held = held_rows(entry, values)
    return " ".join(row.text(values, room) for row in held[:rows]), max(len(held) - rows, 0)


# An entry this short is shown whole; of a longer one, its rows holding a value.
ENTRY_WHOLE_CHARS = 5_000


def entry_shown(entry_id: str, entry: Any, values: Sequence[str], room: int) -> tuple[str, bool]:
    """What a question shows of ``entry`` in ``room`` characters: its answer whole where it is
    short, else its rows holding ``values``, how many more hold one said; that none does, or
    that the room left was too small, said as well. And whether anything of it is shown."""
    name = safe_finding_value(entry_id)
    output = " ".join(str(getattr(entry, "output", "") or "").split())
    if output and len(output) <= min(ENTRY_WHOLE_CHARS, room):
        return f"{name}, whole: {quoted_value(safe_finding_value(output, whole=True))}", True
    said, more = rows_text(entry, values) if values else ("", 0)
    if not said:
        return f"{name}: no row of it writes a value named here", False
    said = f"{name}: {said}" + (f"; {more} more rows in {name}, not shown" if more else "")
    if len(said) > room:
        return f"{name}: its rows are not shown, for their length", False
    return said, True
