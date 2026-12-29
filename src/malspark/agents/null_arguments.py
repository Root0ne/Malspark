"""A ``null`` a tool's own schema does not allow, read as the argument left out.

A model that fills every optional argument of a call it makes writes ``null``
for the ones it has nothing to say about: ``{"address": "0x401000",
"program": null, "timeout": null}``. A server whose schema types ``timeout``
as an integer with no ``null`` in it refused the whole call, and the model lost
a call it had made correctly in every way that mattered. Leaving an optional
argument out is what that ``null`` means, so at the tool boundary of every tool
server it is read as exactly that.

What decides it is the schema the server declared, never the tool's name:

* a field that is **required** keeps its ``null`` and is refused as before;
* a field that **admits null** keeps an explicit ``null``: its ``type``
  includes ``"null"``, it says ``"nullable": true`` (OpenAPI 3.0), an
  ``anyOf``/``oneOf`` branch admits it, or nothing in its schema rules ``null``
  out. What this does not read (``allOf``, a ``$ref`` standing for the field's
  type) never rules ``null`` out, so such a field keeps its ``null``;
* any other optional field given ``null`` is **dropped**: the argument model
  removes it before it validates, so the field takes its declared default
  exactly as if the call had left it out, and what is sent, recorded and
  compared for a repeat is the same as for that call.

Nested objects follow the same rule where the schema describes them: an
object property with its own ``properties``, also behind a local ``$ref`` into
``$defs`` (or ``definitions``), and the object branch of an
``anyOf``/``oneOf``. Each definition is compiled once, so a recursive schema
costs its size; one walk over the arguments decides a call.

Nothing is hidden. A call's ledger entry names, by path segments, each field
dropped (``LedgerEntry.args_nulls_dropped``) and each top-level ``null`` the
tool's transport does not send although the schema admits it
(``LedgerEntry.args_nulls_withheld``: an MCP server is never sent a top-level
``null`` for an optional argument, so it applies its own default); the
``tool_call_started`` event names both. A withheld field is never sent and is
recorded as its default, exactly as a call that left it out is recorded. A
call with neither is recorded as it always was.

The same boundary reads an argument the tool's schema does not name. Where the
schema says it takes others (``additionalProperties``), or does not list them
all (:func:`_lists_its_arguments`), it is sent as the model wrote it.
Otherwise it is not sent, and the call is not what the
model asked for: the answer names it (:func:`not_sent_notice`) and the ledger
entry keeps the arguments as the model wrote them (``LedgerEntry.args_raw``).

And it reads a number inside quotes of its own (``"\"0x10\""``), given for an
argument whose schema takes a number, as that number (:func:`unquoted_numbers`).
An argument that takes text alone keeps its quotes: they may be part of what
is searched for. Each argument the platform repaired is named under the answer (:func:`repaired_notice`), and the ledger entry holds
the call as it was sent beside the arguments as the model wrote them
(``LedgerEntry.args_repaired``, ``LedgerEntry.args_raw``).
"""

from __future__ import annotations

import dataclasses
import json
import re
import types
import typing
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from functools import cache
from typing import Any

# One field's rule: whether its ``null`` is dropped, and the rule for the
# object it holds, where its schema describes one. A recursive schema gives a
# rule that holds itself.
NullRule = Mapping[str, tuple[bool, "NullRule | None"]]

# Where a tool's argument model keeps its :class:`NullRules`.
RULES_ATTRIBUTE = "__malspark_null_rules__"

# The key the boundary hands its :class:`CallNulls` to the tool's recording
# wrapper under. Only a value of that type is taken; anything else under this
# key (a model can write any key) is left where it is, as an argument.
DROPPED_KEY = "__malspark_nulls_dropped__"

Path = tuple[str, ...]


@dataclass(frozen=True)
class NullRules:
    """What one tool does with a ``null``.

    ``dropped`` is the rule its argument model applies while it validates;
    ``withheld`` the optional top-level fields that admit ``null`` and whose
    explicit ``null`` the tool's transport does not send. ``takes_others`` says
    an argument the tool's schema does not name is sent, and ``hidden`` names
    the ones taken out of the model the tool is offered with, which the
    platform fills and no call may.
    """

    dropped: NullRule | None = None
    withheld: frozenset[str] = frozenset()
    takes_others: bool = False
    hidden: frozenset[str] = frozenset()

    def __bool__(self) -> bool:
        return bool(self.dropped) or bool(self.withheld)


@dataclass(frozen=True)
class Repair:
    """One argument of a call the platform sent another value for: as given, as sent, and why.

    ``why`` completes the sentence that names the argument (:func:`repaired_notice`).
    """

    argument: str
    given: Any
    sent: Any
    why: str


# Why an argument was repaired, in the words its notice uses.
QUOTED_NUMBER = "was read as the number inside its quotes"
OWN_SAMPLE = "named this job's own sample and was read as the program this job opened from it"


@dataclass(frozen=True)
class CallNulls:
    """The fields of one call whose ``null`` was dropped or withheld, by path segments.

    ``unsent`` names the arguments the tool's schema does not name and that were not sent,
    and ``written`` is then the call's arguments as the model wrote them.
    ``repaired`` names the arguments the boundary read another way, and
    ``given`` is the call itself, for a repair made further on. Made
    only by the boundary (:func:`noting_class`): no tool call's arguments,
    which are JSON, can hold one.
    """

    dropped: tuple[Path, ...] = ()
    withheld: tuple[Path, ...] = ()
    unsent: tuple[str, ...] = ()
    written: str | None = None
    repaired: tuple[Repair, ...] = ()
    given: Any = dataclasses.field(default=None, compare=False, repr=False)

    def __bool__(self) -> bool:
        return bool(self.dropped or self.withheld or self.unsent or self.repaired)


NO_NULLS = CallNulls()

# The recorder of the call being made, and that call's nulls.
_CURRENT: ContextVar[tuple[Any, CallNulls]] = ContextVar(
    "malspark_call_nulls", default=(None, NO_NULLS)
)
# The repairs of that call, added to where one is made on its way to the server.
_REPAIRS: ContextVar[list[Repair] | None] = ContextVar("malspark_call_repairs", default=None)


def admits_null(schema: Any) -> bool:
    """Whether a JSON schema allows ``null``: nothing in it that this reads rules ``null`` out.

    A schema that is not an object (``true``, or a value nobody can read), one
    that states no type, and a keyword this does not read (``allOf``, ``$ref``)
    admit it, so a field this cannot read keeps the ``null`` it was given.
    """
    if not isinstance(schema, Mapping):
        return True
    if schema.get("nullable") is True:
        return True
    stated = schema.get("type")
    if stated is not None:
        types = stated if isinstance(stated, list) else [stated]
        if "null" not in types:
            return False
    listed = schema.get("enum")
    if isinstance(listed, list) and None not in listed:
        return False
    if "const" in schema and schema["const"] is not None:
        return False
    for key in ("anyOf", "oneOf"):
        branches = schema.get(key)
        if isinstance(branches, list) and branches and not any(map(admits_null, branches)):
            return False
    return True


class _Compiler:
    """Compiles an object schema's rule, each local definition once."""

    def __init__(self, root: Mapping[str, Any]) -> None:
        defs: dict[str, Any] = {}
        for key in ("definitions", "$defs"):
            found = root.get(key)
            if isinstance(found, Mapping):
                defs.update({f"#/{key}/{name}": value for name, value in found.items()})
        self.defs = defs
        self.compiled: dict[str, dict[str, Any]] = {}

    def object_rule(self, schema: Any) -> NullRule | None:
        """The rule for the object ``schema`` describes, or ``None`` when it describes none."""
        if not isinstance(schema, Mapping):
            return None
        ref = schema.get("$ref")
        if isinstance(ref, str):
            return self._ref_rule(ref)
        properties = schema.get("properties")
        if isinstance(properties, Mapping):
            return self._properties_rule(schema, properties, {})
        for key in ("anyOf", "oneOf"):
            branches = schema.get(key)
            if isinstance(branches, list):
                described = [r for r in map(self.object_rule, branches) if r is not None]
                if len(described) == 1:
                    return described[0]
        return None

    def _ref_rule(self, ref: str) -> NullRule | None:
        if ref in self.compiled:
            return self.compiled[ref]
        target = self.defs.get(ref)
        if not isinstance(target, Mapping):
            return None
        properties = target.get("properties")
        if not isinstance(properties, Mapping):
            return None
        # Held before it is filled, so a definition that holds itself reads
        # back this same rule rather than compiling again.
        rule: dict[str, Any] = {}
        self.compiled[ref] = rule
        return self._properties_rule(target, properties, rule)

    def _properties_rule(
        self, schema: Mapping[str, Any], properties: Mapping[str, Any], rule: dict[str, Any]
    ) -> NullRule:
        required = schema.get("required")
        needed = set(required) if isinstance(required, list) else set()
        for name, field in properties.items():
            dropped = name not in needed and not admits_null(field)
            nested = self.object_rule(field)
            # ``is not None``: a definition that holds itself is still empty
            # while its own fields compile, and is a rule all the same.
            if dropped or nested is not None:
                rule[str(name)] = (dropped, nested)
        return rule


# Where a schema states arguments beside its ``properties``: in alternatives, in
# parts put together, or by a pattern of their names.
_NAMED_ELSEWHERE = ("oneOf", "anyOf", "allOf", "patternProperties")


def _lists_its_arguments(schema: Mapping[str, Any]) -> bool:
    """Whether ``schema`` names in its ``properties`` every argument it says anything of."""
    properties = schema.get("properties")
    return (
        isinstance(properties, Mapping)
        and bool(properties)
        and not any(schema.get(key) for key in _NAMED_ELSEWHERE)
    )


def schema_rules(schema: Any, *, withholds_admitted_nulls: bool = False) -> NullRules:
    """The rules for a tool whose arguments a JSON object schema declares.

    ``withholds_admitted_nulls`` says the tool's transport does not send an
    optional top-level argument whose value is ``null``.
    """
    if not isinstance(schema, Mapping):
        return NullRules()
    # A schema that lists its arguments and is silent on others leaves open
    # whether the server reads one, and most servers ignore one without a word.
    # One that does not list them is no measure of what the model wrote.
    others = schema.get("additionalProperties")
    takes_others = others is not False and (
        others is True or isinstance(others, Mapping) or not _lists_its_arguments(schema)
    )
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return NullRules(takes_others=takes_others)
    compiler = _Compiler(schema)
    dropped = compiler._properties_rule(schema, properties, {})
    withheld: frozenset[str] = frozenset()
    if withholds_admitted_nulls:
        required = schema.get("required")
        needed = set(required) if isinstance(required, list) else set()
        withheld = frozenset(
            str(name)
            for name, field in properties.items()
            if name not in needed and admits_null(field)
        )
    return NullRules(dropped or None, withheld, takes_others)


def params_rules(params: Sequence[Mapping[str, Any]]) -> NullRules:
    """The rules for a REST tool's parameter list (``name``, ``type``, ``required``).

    A parameter list has no way to say a parameter admits ``null``, so every
    optional parameter given one is dropped.
    """
    rule = {
        str(p["name"]): (True, None)
        for p in params
        if isinstance(p, Mapping) and "name" in p and not p.get("required", False)
    }
    return NullRules(rule or None)


def drop_unset_nulls(args: Any, rule: NullRule | None) -> tuple[Any, tuple[Path, ...]]:
    """``(arguments, dropped)``: ``args`` without the ``null`` fields ``rule`` drops.

    Each field dropped is named by its path segments (``("options", "depth")``).
    ``args`` comes back as the same object when nothing was dropped, and is
    never changed in place.
    """
    if not rule or not isinstance(args, dict):
        return args, ()
    dropped: list[Path] = []
    return _drop(args, rule, (), dropped), tuple(dropped)


def _drop(
    args: dict[str, Any], rule: NullRule, prefix: Path, dropped: list[Path]
) -> dict[str, Any]:
    kept: dict[str, Any] | None = None
    for name, value in args.items():
        field = rule.get(name)
        if field is None:
            continue
        leave_out, nested = field
        if value is None:
            if leave_out:
                if kept is None:
                    kept = dict(args)
                del kept[name]
                dropped.append((*prefix, name))
        elif nested and isinstance(value, dict):
            inner = _drop(value, nested, (*prefix, name), dropped)
            if inner is not value:
                if kept is None:
                    kept = dict(args)
                kept[name] = inner
    return args if kept is None else kept


# How much of a call's arguments as the model wrote them an entry keeps, and
# how many names the notice under its answer lists.
_WRITTEN_CHARS = 4_000
_NAMES_LISTED = 8


def undeclared_arguments(
    args: Any, parsed: Any, model: Any
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """``(sent, unsent)``: the arguments of a call that ``model`` does not name.

    ``args`` is the call as the model wrote it and ``parsed`` what validation
    kept of it. An argument the tool's schema admits without naming is to be
    sent as written; not one the platform fills itself, nor one named as a
    keyword of the tool's own call, which could not reach the server.
    """
    from malspark.agents.server_names import _call_keywords, server_names

    fields = getattr(model, "model_fields", None)
    if not isinstance(args, dict) or not isinstance(fields, dict):
        return {}, ()
    named = {*fields, *server_names(model)}
    held = parsed if isinstance(parsed, dict) else {}
    others = [name for name in args if name not in named and name not in held]
    rules = rules_of(model)
    sent = {
        name: args[name]
        for name in others
        if rules.takes_others and name not in rules.hidden and name not in _call_keywords()
    }
    return sent, tuple(str(name) for name in others if name not in sent)


def as_written(args: Any) -> str:
    """A call's arguments as the model wrote them, as JSON held to a bound that is said."""
    try:
        text = json.dumps(args, ensure_ascii=False, default=str)
    except (TypeError, ValueError, RecursionError):
        text = str(args)
    if len(text) <= _WRITTEN_CHARS:
        return text
    return f"{text[:_WRITTEN_CHARS]} [{len(text) - _WRITTEN_CHARS} more characters]"


# A number inside quotes of its own, and nothing else: decimal, or hexadecimal
# after ``0x``. Bounded, as no number a tool takes is longer.
_NUMBER_IN_QUOTES = re.compile(
    r'"(-?[0-9]{1,40}(?:\.[0-9]{1,40})?|0[xX][0-9A-Fa-f]{1,40})"', re.ASCII
)


def _types_taken(annotation: Any) -> frozenset[Any]:
    """The plain types ``annotation`` takes, a union read as each of its members."""
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        return _types_taken(typing.get_args(annotation)[0])
    if origin is typing.Union or origin is types.UnionType:
        return frozenset().union(*map(_types_taken, typing.get_args(annotation)))
    return frozenset({annotation}) if isinstance(annotation, type) else frozenset()


def _number_sent(text: str, taken: frozenset[Any]) -> Any:
    """The number ``text`` writes, as an argument of the types ``taken`` is sent it, or ``None``."""
    if not taken & {int, float}:
        return None
    if str in taken:
        return text
    if "." in text:
        return float(text) if float in taken else None
    number = int(text, 16 if text[:2].lower() == "0x" else 10)
    # As the validated call holds it: a float may not equal the integer written.
    return number if int in taken else float(number)


def unquoted_numbers(args: Any, model: Any) -> tuple[Any, tuple[Repair, ...]]:
    """``(arguments, repairs)``: ``args`` with each quoted number ``model`` takes a number for read.

    A string that is a JSON string of a number, for an argument whose type
    takes one. Where the argument takes text too, the number is sent as the
    text the model wrote inside the quotes, which is what an unquoted call
    sends. ``args`` comes back as the same object when nothing was repaired.
    """
    fields = getattr(model, "model_fields", None)
    if not isinstance(args, dict) or not isinstance(fields, dict):
        return args, ()
    held = {str(f.alias): f for f in fields.values() if f.alias is not None}
    repairs: list[Repair] = []
    for name, value in args.items():
        found = _NUMBER_IN_QUOTES.fullmatch(value) if isinstance(value, str) else None
        named = (fields.get(name) or held.get(name)) if found is not None else None
        if found is None or named is None:
            continue
        sent = _number_sent(found[1], _types_taken(named.annotation))
        if sent is not None:
            repairs.append(Repair(str(name), value, sent, QUOTED_NUMBER))
    if not repairs:
        return args, ()
    return {**args, **{r.argument: r.sent for r in repairs}}, tuple(repairs)


def repaired_notice(repairs: Sequence[Repair]) -> str:
    """What stands under the answer to a call some of whose arguments the platform repaired.

    An argument's name is written where it is a plain identifier; the value
    sent is on the call's entry, beside the arguments as the model wrote them.
    """
    from malspark.agents.output_shortening import is_plain_name

    if not repairs:
        return ""
    said = "; ".join(
        f"{f'`{r.argument}`' if is_plain_name(r.argument) else 'an argument'} {r.why}"
        for r in repairs[:_NAMES_LISTED]
    )
    left = len(repairs) - _NAMES_LISTED
    more = f"; {left} more were repaired" if left > 0 else ""
    return f"\n\nRepaired in this call: {said}{more}."


def not_sent_notice(tool: str, unsent: Sequence[str], accepted: Sequence[str]) -> str:
    """What stands under the answer to a call that named arguments ``tool``'s schema does not.

    The names are the model's own text and the server's, so only a plain
    identifier is written; the rest are counted.
    """
    if not unsent:
        return ""
    from malspark.agents.output_shortening import is_plain_name

    def listed(names: Sequence[str]) -> str:
        plain = [f"`{name}`" for name in names if is_plain_name(name)][:_NAMES_LISTED]
        left = len(names) - len(plain)
        if left:
            plain.append(f"{left} more" if plain else f"{left} argument(s)")
        return ", ".join(plain)

    names = f"Its schema names {listed(accepted) if accepted else 'no arguments'}."
    return (
        f"\n\nNot sent: {listed(unsent)}. {tool} was called without it: its schema does not "
        f"name it. {names}"
    )


def call_nulls(args: Any, rules: NullRules, model: Any = None) -> CallNulls:
    """The nulls of one call's arguments as the model gave them, under ``rules``.

    ``rules`` name each argument by the server's name; an argument the model
    wrote by the name of the field of ``model`` that holds it is read by the
    server's (``agents.server_names``).
    """
    if not rules or not isinstance(args, dict):
        return NO_NULLS
    from malspark.agents.server_names import to_server_names

    args = to_server_names(model, args)
    dropped = drop_unset_nulls(args, rules.dropped)[1]
    withheld = tuple((name,) for name in args if name in rules.withheld and args[name] is None)
    return CallNulls(dropped, withheld) if dropped or withheld else NO_NULLS


def validators(rule: NullRule | None) -> dict[str, Any]:
    """The ``__validators__`` for ``create_model`` that drop ``rule``'s fields.

    A model validator run before the fields are read, so a field dropped takes
    its declared default and the JSON schema the model is offered is the same
    as without it. ``rule`` names each argument by the server's name, so an
    argument written by the name of the field that holds it is read by the
    server's first (``agents.server_names``).
    """
    if not rule:
        return {}
    from pydantic import model_validator

    from malspark.agents.server_names import to_server_names

    def leave_out_unset_nulls(cls: Any, data: Any) -> Any:
        if isinstance(data, dict):
            data = to_server_names(cls, data)
        return drop_unset_nulls(data, rule)[0]

    return {"leave_out_unset_nulls": model_validator(mode="before")(leave_out_unset_nulls)}


def argument_model(name: str, fields: Mapping[str, Any], rules: NullRules) -> Any:
    """A tool's argument model, carrying ``rules``. A tool without any is built exactly as it was.

    A field held under a name apart from the server's (``agents.server_names``)
    is read by either; ``rules`` name it by the server's, which is what a call
    is validated under.
    """
    from pydantic import create_model

    from malspark.agents.server_names import BY_EITHER_NAME, server_named

    config = BY_EITHER_NAME if server_named(fields.values()) else None
    model = create_model(  # type: ignore[call-overload]
        name, __config__=config, __validators__=validators(rules.dropped) or None, **fields
    )
    if rules or rules.takes_others or rules.hidden:
        model.__malspark_null_rules__ = rules  # type: ignore[attr-defined]  # RULES_ATTRIBUTE
    return model


def without_fields(rules: NullRules, hidden: Sequence[str]) -> NullRules:
    """``rules`` for a model with the top-level fields ``hidden`` taken out of it."""
    if not hidden:
        return rules
    gone = set(hidden)
    dropped = {k: v for k, v in (rules.dropped or {}).items() if k not in gone}
    return NullRules(
        dropped or None, rules.withheld - gone, rules.takes_others, rules.hidden | gone
    )


def rules_of(model: Any) -> NullRules:
    """The :class:`NullRules` an argument model carries; empty ones for a model without."""
    rules = getattr(model, RULES_ATTRIBUTE, None)
    return rules if isinstance(rules, NullRules) else NullRules()


@cache
def noting_class(base: type) -> type:
    """``base``, naming what each call holds that its tool is not sent.

    The boundary of every recorded tool (``agents.evidence_recorder``). The
    arguments are validated exactly as before; what changes is that the
    :class:`CallNulls` read off the call as the model wrote it are handed to
    the tool's own function under :data:`DROPPED_KEY`, which takes them off
    before anything reads the call, and that an argument the tool's schema
    admits without naming goes with the ones it names
    (:func:`undeclared_arguments`).
    """

    class _NotesUnsetNulls(base):  # type: ignore[misc, valid-type]
        def _parse_input(self, tool_input: Any, tool_call_id: Any) -> Any:
            args, repairs = unquoted_numbers(tool_input, self.args_schema)
            found = call_nulls(args, rules_of(self.args_schema), self.args_schema)
            if repairs:
                found = replace(found, repaired=repairs, written=as_written(tool_input))
            parsed = super()._parse_input(args, tool_call_id)
            return self._with_the_rest(tool_input, parsed, found)

        def _with_the_rest(self, tool_input: Any, parsed: Any, found: CallNulls) -> Any:
            if not isinstance(parsed, dict):
                return parsed
            sent, unsent = undeclared_arguments(tool_input, parsed, self.args_schema)
            if unsent:
                found = replace(found, unsent=unsent, written=as_written(tool_input))
            return {**parsed, **sent, DROPPED_KEY: replace(found, given=tool_input)}

        def _to_args_and_kwargs(self, tool_input: Any, tool_call_id: Any) -> Any:
            args, kwargs = super()._to_args_and_kwargs(tool_input, tool_call_id)
            # A tool that declares no argument is handed none, unparsed.
            if not args and not kwargs and isinstance(tool_input, dict) and tool_input:
                kwargs = self._with_the_rest(tool_input, {}, NO_NULLS)
            return args, kwargs

    _NotesUnsetNulls.__name__ = _NotesUnsetNulls.__qualname__ = f"{base.__name__}NotingNulls"
    return _NotesUnsetNulls


def take_call_nulls(kwargs: dict[str, Any], rules: NullRules) -> CallNulls:
    """The :class:`CallNulls` the boundary put in ``kwargs``, taken off; none otherwise.

    Only a value the boundary made is taken, and only the fields ``rules``
    name are kept from it; anything else under :data:`DROPPED_KEY` stays in
    ``kwargs`` as the argument it is.
    """
    found = kwargs.get(DROPPED_KEY)
    if not isinstance(found, CallNulls):
        return NO_NULLS
    del kwargs[DROPPED_KEY]
    withheld = tuple(p for p in found.withheld if len(p) == 1 and p[0] in rules.withheld)
    kept = replace(found, withheld=withheld)
    return kept if kept or kept.given is not None else NO_NULLS


@contextmanager
def nulls_of_call(recorder: Any, nulls: CallNulls) -> Iterator[None]:
    """For the length of one call ``recorder`` files: that call's nulls.

    Set for every call of a tool with rules, none included, so a call made
    inside another (an agent asked by a tool) never reads the outer call's.
    """
    token = _CURRENT.set((recorder, nulls))
    repairs = _REPAIRS.set(list(nulls.repaired))
    try:
        yield
    finally:
        _REPAIRS.reset(repairs)
        _CURRENT.reset(token)


def current_call_nulls(recorder: Any) -> CallNulls:
    """The nulls of the call ``recorder`` is filing, as :func:`nulls_of_call` set them."""
    holder, nulls = _CURRENT.get()
    return nulls if holder is recorder else NO_NULLS


def note_repair(argument: str, given: Any, sent: Any, why: str) -> None:
    """Say, for the call being made, that ``argument`` is sent as ``sent`` and not as given.

    Nothing outside a recorded call. The list is one object for the length of
    the call, so a thread or a task the call runs on adds to the same one.
    """
    repairs = _REPAIRS.get()
    if repairs is not None:
        repairs.append(Repair(str(argument), given, sent, why))


def current_call_repairs(recorder: Any) -> tuple[Repair, ...]:
    """The repairs of the call ``recorder`` is filing, the boundary's own first."""
    repairs = _REPAIRS.get()
    return tuple(repairs) if repairs and _CURRENT.get()[0] is recorder else ()
