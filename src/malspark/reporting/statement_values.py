"""The values a sentence states, each held whole against an entry.

A sentence written anew states no value its entry does not hold (:func:`not_held`). A value is a
number, in digits or in words, a quoted text, a host, a path, a name (``checkable_values``). It is
compared whole: "17" does not stand in ``[1, 7]``, nor "402" in ``0x4021``. The words of a number
are read as a class: "twenty-one", "a dozen", "the third", "twice". One that gives no exact number
("several", "hundreds") needs itself or a number that bears it out. With ``forms`` an address is
one value however it is written ("0x53568c", "0x0053568c", "0053568c"), and a name goes on being
itself before a word joined to it.

What a number counts or measures is the word after it (:func:`amounts_in`): "30 seconds" is not
"30 minutes" (:func:`in_another_unit`), and of "3 files and 3 keys" the text "3 files" lost a
number (:func:`values_gone`).

Every reader is one pass over its text.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass, replace
from decimal import Decimal, InvalidOperation

from malspark.reporting.absence_answers import content_words
from malspark.reporting.entry_denials import checkable_values

# ---------------------------------------------------------------------------
# Numbers and names, whole
# ---------------------------------------------------------------------------

_UNIT = (
    r"(?:[kmgt]i?b|bytes?|bits?|%|percent|m?s|secs?|seconds?|minutes?|hours?|days?|weeks?|months?"
    r"|years?)"
)
_THOUSANDS = r"\d{1,3}(?:,\d{3})+"
_DIGITS = rf"(?:0x[0-9a-f]+|{_THOUSANDS}(?![\d,])(?:\.\d+)?|\d+(?:\.\d+)*)"

_ONES = "one two three four five six seven eight nine".split()
_TEENS = "ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS = "twenty thirty forty fifty sixty seventy eighty ninety".split()
_NTHS = "first second third fourth fifth sixth seventh eighth ninth".split()
_TEENTHS = ["tenth", "eleventh", "twelfth", *(f"{word}th" for word in _TEENS[3:])]
_WORTH = {
    "zero": 0,
    "a": 1,
    "an": 1,
    **{word: n for words in (_ONES, _NTHS) for n, word in enumerate(words, 1)},
    **{word: n for words in (_TEENS, _TEENTHS) for n, word in enumerate(words, 10)},
    **{word: 10 * n for n, word in enumerate(_TENS, 2)},
    **{f"{word[:-1]}ieth": 10 * n for n, word in enumerate(_TENS, 2)},
    **{"once": 1, "twice": 2, "thrice": 3, "hundredth": 100, "thousandth": 1000},
}
_SCALES = {"dozen": 12, "hundred": 100, "thousand": 1000, "million": 10**6, "billion": 10**9}
_SCALE = "|".join(_SCALES)
_GAP = r"(?:\s+|-)"
_SMALL = (
    rf"(?:(?:{'|'.join(_TENS)})(?:[-\s]?(?:{'|'.join(_ONES)}))?|{'|'.join([*_TEENS, *_ONES])}|zero)"
)
_LARGE = rf"(?:{_SMALL}|an?)(?:{_GAP}(?:{_SCALE}))+"
_COUNTED = (
    rf"(?:half{_GAP}an?{_GAP}(?:{_SCALE})"
    rf"|{_LARGE}(?:{_GAP}(?:and{_GAP})?{_LARGE})*(?:{_GAP}(?:and{_GAP})?{_SMALL})?"
    rf"|{_SMALL}|dozen|once|twice|thrice)"
)
_ORDINAL = (
    rf"(?:(?:{'|'.join(_TENS)})[-\s]?(?:{'|'.join(_NTHS)})"
    rf"|{'|'.join([*_TEENTHS, *_NTHS])}|(?:{'|'.join(word[:-1] for word in _TENS)})ieth"
    r"|hundredth|thousandth)"
)
# An amount that gives no exact number, with the least and the most that bear it out.
_LOOSE: dict[str, tuple[int, int | None]] = {
    "couple": (2, 2),
    "pair": (2, 2),
    "few": (2, 20),
    "handful": (3, 20),
    "several": (3, 99),
    "multiple": (2, None),
    "various": (2, None),
    "many": (5, None),
    "numerous": (5, None),
    "countless": (100, None),
    "tens": (20, 99),
    "dozens": (24, 999),
    "hundreds": (200, 9_999),
    "thousands": (2_000, 999_999),
    "millions": (2 * 10**6, 10**9),
    "billions": (2 * 10**9, None),
}
_HALVES = {"half": (Decimal("0.5"), Decimal(50)), "halves": (Decimal("0.5"), Decimal(50))}
_LOOSELY = "|".join([*_LOOSE, *_HALVES])
# A number by itself, its sign before it: no part of a name, an address or a version, but with a
# unit or a word joined to it ("10KB", "64-bit", "seventeen-byte", "2nd").
_NUMBER = re.compile(
    rf"(?<![\w.\\/])(?:(?<![\w)\]])-)?{_DIGITS}(?:{_GAP}(?:{_SCALE})(?!\w))?"
    rf"(?=(?:{_UNIT}|st|nd|rd|th)?(?![\w\\/]|\.\w|:\d)|-[a-z]{{2,}})"
    rf"|(?<![\w-])(?:{_COUNTED})(?!\w|[-\s](?:{'|'.join(_NTHS)})\b)",
    re.IGNORECASE,
)
_IN_ORDER = re.compile(rf"(?<![\w-])(?:{_ORDINAL})(?!\w)", re.IGNORECASE)
_LOOSE_AMOUNT = re.compile(rf"(?<![\w-])(?:{_LOOSELY})(?![\w-])", re.IGNORECASE)
# "Second" as a time, after what counts it.
_COUNTS_TIME = re.compile(rf"\b(?:per|each|every|{_DIGITS}|{_SMALL})[-\s]+$", re.IGNORECASE)
_ONLY_ONCE = re.compile(
    r"(?<!\bat )\bonce\b(?=\s*(?:$|[.,;:)]|(?:and|or|but|only|per|every|an?|in|at|by|for|with)\b))",
    re.IGNORECASE,
)
_DEFANGED = re.compile(r"[\[({](\.|:|://|@)[\])}]")
_SLASHES = re.compile(r"\\+")
# A line's break written out in an entry's text.
_BREAKS = re.compile(r"\\+[nrt]")
_SPACE = re.compile(r"\s+")


def _same(text: str) -> str:
    """``text`` as values are compared: lower case, one space, one backslash, no defanging."""
    text = _DEFANGED.sub(r"\1", text.lower().replace("’", "'")).replace("hxxp", "http")
    return _SPACE.sub(" ", _SLASHES.sub(r"\\", text))


def _in_words(number: str) -> Decimal:
    """The number words give: "two hundred and five", "twenty-one", "the third"."""
    whole, part = Decimal(0), Decimal(0)
    words = re.findall(r"[a-z]+", number)
    for word in words:
        if word == "half":
            part = Decimal("0.5")
        elif word in ("a", "an") and part:
            continue
        elif word in _SCALES:
            part = (part or Decimal(1)) * _SCALES[word]
            if _SCALES[word] >= 1000:
                whole, part = whole + part, Decimal(0)
        elif word in _WORTH:
            part += _WORTH[word]
        elif word != "and":
            # Two words written as one: "twentyone".
            tens = next(one for one in _TENS if word.startswith(one))
            part += _WORTH[tens] + _WORTH[word.removeprefix(tens)]
    return whole + part


def _value(number: str) -> Decimal | str:
    low = number.lower()
    if low[0].isalpha():
        return _in_words(low)
    scale = re.search(rf"{_GAP}({_SCALE})$", low)
    low = low[: scale.start()] if scale else low
    sign, digits = ("-", low[1:]) if low.startswith("-") else ("", low)
    if digits.startswith("0x"):
        return Decimal(int(f"{sign}{digits}", 16))
    try:
        said = Decimal(sign + digits.replace(",", ""))
    except InvalidOperation:
        # A number of several parts: an address or a version, itself.
        return sign + digits
    return said * _SCALES[scale.group(1)] if scale else said


def numbers_in(text: str) -> set[Decimal | str]:
    """The numbers ``text`` states, by their value: "0x10", "16" and "sixteen" are one."""
    out: set[Decimal | str] = set()
    for match in _NUMBER.finditer(text):
        said = match.group()
        if "," in said and text[match.start() - 1 : match.start()] == "[":
            # The items of a list written with no space.
            out.update(map(_value, said.split(",")))
            continue
        out.add(_value(said))
    return out


def _places_in(text: str) -> dict[str, Decimal]:
    """The places in an order ``text`` names ("the third"), each as written with its number."""
    return {
        match.group(): _in_words(match.group().lower())
        for match in _IN_ORDER.finditer(text)
        if match.group().lower() != "second"
        or not _COUNTS_TIME.search(text[max(match.start() - 40, 0) : match.start()])
    }


def _borne_out(amount: str, words: set[str], numbers: Collection[Decimal | str]) -> bool:
    """Whether an amount that gives no exact number is stated by one of ``words``, or by one of
    ``numbers`` it may stand for."""
    low = amount.lower()
    if low in words:
        return True
    if low in _HALVES:
        return any(value in numbers for value in _HALVES[low])
    least, most = _LOOSE[low]
    return any(
        isinstance(number, Decimal) and least <= number <= (number if most is None else most)
        for number in numbers
    )


# The ending of a file's or a host's name (".onion", ".4b7f"), no fraction of a number. What
# follows a number's dot (".5x" in "1.5x") is none either (:func:`_after_a_number`).
_ENDING = re.compile(rf"\.(?!\d[\d.]*{_UNIT}?(?!\w))\w", re.IGNORECASE)


# The characters before a dot in which a number's beginning is looked for.
_NUMBER_REACH = 64


def _after_a_number(text: str, at: int) -> bool:
    """Whether what stands before ``at`` in ``text`` is a number or a version ("1", "v1.2"), no
    end of a name ("a1")."""
    before = text[max(at - _NUMBER_REACH, 0) : at]
    head = before.rstrip("0123456789.")
    if not before[len(head) :].strip("."):
        return False
    if head.endswith("v"):
        head = head[:-1]
    return not (head[-1:].isalnum() or head.endswith("_"))


def _stands_whole(value: str, text: str) -> bool:
    """Whether ``value`` stands in ``text`` (both as :func:`_same`), no part of a longer name.
    An ending stands where a longer name ends with it: ".onion" in "x.onion". A name written
    with a dot before it (".text") is told from an ending by nothing, and is read as one."""
    dotted, ending = "." in value, _ENDING.match(value) is not None
    at = text.find(value)
    while at >= 0:
        before, after = text[at - 1 : at], text[at + len(value) : at + len(value) + 2]
        begins = not (before.isalnum() or before == "_" or (dotted and before in (".", "-")))
        begins = begins or (ending and not (value[1].isdigit() and _after_a_number(text, at)))
        # A break written as an escape in an entry's text ends no name: "\\nOpenThing".
        begins = begins or (before in ("n", "r", "t") and text[at - 2 : at - 1] == "\\")
        ends = not (after[:1].isalnum() or after[:1] == "_") and not (
            dotted and after[:1] in (".", "-") and after[1:].isalnum()
        )
        if begins and ends:
            return True
        at = text.find(value, at + 1)
    return False


def _named(text: str) -> list[tuple[str, str]]:
    """The values of ``text`` that are no number alone, each without the marks around it, and
    with the underscores it is written with: a mark of emphasis, or its own."""
    out = []
    for value in checkable_values(text):
        said, own = (re.sub(r"(?:'s|\(\))$", "", value.strip(marks)) for marks in ("()*_`", "()*`"))
        if said and not _NUMBER.fullmatch(
            re.sub(rf"(?<=\d){_UNIT}$|(?:-[a-z]+)+$", "", said.lower())
        ):
            out.append((said, own))
    return out


# An address as a listing writes it: after "0x", or without it with a letter among its digits,
# padded, or longer than an amount is.
_AN_ADDRESS = re.compile(
    r"(?<![0-9a-z])(?:0x([0-9a-f]{1,16})"
    r"|((?=\d*[a-f]|0)(?=[a-f]*\d)[0-9a-f]{6,16}|\d{8,16}))(?![0-9a-z])",
    re.IGNORECASE,
)
_JOINED_WORD = re.compile(r"(?<=\w)-[a-z]+$")


def addresses_in(text: str) -> set[str]:
    """The addresses ``text`` writes, each by its digits without what pads them: "0x53568c",
    "0053568c" and the end of "DAT_0053568c" are one."""
    found = (match.group(1) or match.group(2) for match in _AN_ADDRESS.finditer(text))
    return {said.lower().lstrip("0") or "0" for said in found}


def _address(value: str) -> str:
    """The digits of an address that is the whole of ``value``, "" for any other value."""
    return next(iter(addresses_in(value)), "") if _AN_ADDRESS.fullmatch(value) else ""


# What a value stands between in an entry's text or in a sentence, and its middle left out.
_TOKENS = re.compile(r"[^\s\"'`,;=()\[\]{}<>|]+")
_LEFT_OUT = re.compile(r"\.{3}|…")
_A_SIDE = 4


def _shortened(value: str, text: str) -> bool:
    """Whether ``value``, written with its middle left out ("1234abcd...89abcdef"), is one of the
    values of ``text``: one that begins and ends so, each side long enough to tell it."""
    sides = _LEFT_OUT.split(value)
    if len(sides) != 2 or min(map(len, sides)) < _A_SIDE:
        return False
    begins, ends = sides
    return any(
        len(one) > len(begins) + len(ends) and one.startswith(begins) and one.endswith(ends)
        for one in _TOKENS.findall(text)
    )


def not_held(new: str, old: str, texts: Iterable[str], *, forms: bool = False) -> list[str]:
    """The values ``new`` states that neither ``old`` states nor one of an entry's ``texts``
    holds, in order. ``forms`` reads an address in each of its spellings, a name before a word
    joined to it ("OpenThing-based"), and a value whose middle is left out."""
    held = "\n".join(texts)
    said, was = _same(held), _same(old)
    known_at = addresses_in(f"{old}\n{held}") if forms else frozenset[str]()

    def _stands(name: str, own: str) -> bool:
        ways = [name, own]
        if forms:
            if _address(name) in known_at:
                return True
            ways.append(_JOINED_WORD.sub("", name))
            if _shortened(_same(name), said) or _shortened(_same(name), was):
                return True
            if (cut := name.lstrip(".…")) != name and name.startswith(("..", "…")):
                # The end of a longer name, as its writer shortened it.
                return bool(cut) and (_same(cut) in said or _same(cut) in was)
        return any(
            _stands_whole(_same(one), text) for one in dict.fromkeys(ways) for text in (was, said)
        )

    out = [name for name, own in _named(new) if not _stands(name, own)]
    told = f"{old}\n{_BREAKS.sub(' ', held)}"
    counts = numbers_in(told)
    # "One" is an article as often as a number, and "first" says "at first".
    known = {*counts, *_places_in(told).values(), Decimal(1)}
    out += [
        m.group()
        for m in _NUMBER.finditer(new)
        if _value(m.group()) not in known and _address(m.group()) not in known_at
    ]
    if Decimal(1) not in counts:
        # "Once" with no clause after it says how often, which "one" need not.
        out += [m.group() for m in _ONLY_ONCE.finditer(new)]
    out += [place for place, number in _places_in(new).items() if number not in known]
    # An address is no amount.
    amounts = numbers_in(re.sub(r"(?i)\b0x[0-9a-f]+", " ", told))
    loose = {m.group().lower() for m in _LOOSE_AMOUNT.finditer(told)}
    out += [
        m.group() for m in _LOOSE_AMOUNT.finditer(new) if not _borne_out(m.group(), loose, amounts)
    ]
    return list(dict.fromkeys(out))


# The word after a number, joined to it or not.
_AFTER = re.compile(r"[-\s]?(%|[a-z]+)", re.IGNORECASE)
_MEASURE = re.compile(rf"{_UNIT}(?!\w)", re.IGNORECASE)
_SHORT_MEASURES = {"s": "second", "sec": "second", "ms": "millisecond", "%": "percent"}


@dataclass(frozen=True)
class Amount:
    """A number of a text with what it counts or measures."""

    said: str
    value: Decimal | str
    # The word after it, "" where that names nothing, and whether it is a unit of measure.
    unit: str = ""
    measured: bool = False


def amounts_in(text: str) -> list[Amount]:
    """The numbers ``text`` states, each with the word after it."""
    out = []
    for match in _NUMBER.finditer(text):
        said, after = match.group(), _AFTER.match(text, match.end())
        word = after.group(1).lower() if after else ""
        measured = _MEASURE.fullmatch(word) is not None
        if measured:
            word = word.replace("ib", "b") if len(word) == 3 and word.endswith("ib") else word
            word = word if word in _SHORT_MEASURES else word.removesuffix("s")
            word = _SHORT_MEASURES.get(word, word)
        elif word:
            word = next(iter(content_words(word)), "").removesuffix("s")
        whole = text[match.start() : after.end()] if after and word else said
        out.append(Amount(whole, _value(said), word, measured))
    return out


def in_another_unit(new: str, old: str, rows: str) -> list[str]:
    """The measured numbers of ``new`` that ``rows`` state in another unit only, or that ``old``
    does while ``rows`` do not name the unit: each is another value."""
    shown: dict[Decimal | str, list[Amount]] = {}
    for one in amounts_in(_BREAKS.sub(" ", rows)):
        shown.setdefault(one.value, []).append(one)
    was = {(one.value, one.unit) for one in amounts_in(old) if one.measured}
    values_were = {value for value, _unit in was}
    low = rows.lower()
    out = []
    for one in amounts_in(new):
        if not one.measured or (one.value, one.unit) in was:
            continue
        held = shown.get(one.value, [])
        if any(row.unit == one.unit for row in held):
            continue
        if (held and all(row.measured for row in held)) or (
            one.value in values_were and one.unit not in low
        ):
            out.append(one.said)
    return list(dict.fromkeys(out))


def values_gone(old: str, new: str) -> tuple[list[str], list[str]]:
    """The names and the numbers ``old`` states that ``new`` does not, each in order. A place in
    an order and an amount that gives no exact number are neither. A number that stands in ``new``
    once for two things of ``old``, or in another unit, went (:func:`_amounts_gone`)."""
    names = {name for name, _own in _named(old)}
    numbers = {match.group() for match in _NUMBER.finditer(old)}
    left = not_held(old, new, (), forms=True)
    return (
        [value for value in left if value in names],
        [
            *(value for value in left if value in numbers and value not in names),
            *_amounts_gone(old, new),
        ],
    )


# Three digits, and an address: what a number names, not how many.
_LONG = re.compile(r"\d[\d,.]*\d[\d,.]*\d|^0x", re.IGNORECASE)


def _amounts_gone(old: str, new: str) -> list[str]:
    """The numbers ``new`` holds that are fewer things there than in ``old``, or measured in
    another unit, each with its unit. A number said twice of one thing is one."""
    left: dict[Decimal | str, dict[tuple[str, bool], None]] = {}

    def _things(text: str) -> list[Amount]:
        # A long number is a thing of its own, whatever word follows it.
        return [
            one if one.measured or not _LONG.search(one.said) else replace(one, unit="")
            for one in amounts_in(text)
        ]

    for one in _things(new):
        left.setdefault(one.value, {})[one.unit, one.measured] = None
    was = {
        (one.value, one.unit): one
        for one in reversed(_things(old))
        # "One" is an article as often as a number.
        if one.value in left and (one.measured or one.value != 1)
    }
    rest = []
    for one in reversed(was.values()):
        if (one.unit, one.measured) in left[one.value]:
            del left[one.value][one.unit, one.measured]
        else:
            rest.append(one)
    out = []
    for one in rest:
        # The thing counted may be called by another word; a unit of measure may not.
        other = next((key for key in left[one.value] if not (one.measured or key[1])), None)
        if other is None:
            out.append(one.said)
        else:
            del left[one.value][other]
    return out
