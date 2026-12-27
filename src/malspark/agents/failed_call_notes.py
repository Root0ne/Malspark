"""What a failed call is told about the other calls that could answer it.

Two facts the run holds and a failing server does not say:

* **another reader of the same code** (:func:`other_readers_note`): a call
  that reads code and ran out of its time names the tools of this agent that
  read code another way, a listing of instructions, another server's
  decompiler or, for a combined call, the single one. Whether another
  server's tool reads the same code is only said where both declare it;
* **the call that takes a name** (:func:`handed_out_note`): a call refused
  for an address in a space of the server's own (``<space>:<digits>``), which
  an answer of the same server gave for a name, says which answer, which name,
  and which of the server's tools read references by a name. The name is left
  out where the run does not settle that both calls were about one program.

Every tool is picked by what it declares, or, for one that declares no kind,
by the readings of an undeclared tool (``core.undeclared_tools``); never by a
name written here. A tool of a server that would not be sent a call now, or
was last seen to answer nothing, is not named. A sentence is added beside the server's own answer and to
the entry's remediation, as the image range's is (``agents.image_range``); no
call is refused or changed by it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.core.undeclared_tools import (
    CODE_LISTING_KINDS,
    DECOMPILE_KINDS,
    address_arguments,
    code_kind,
    reads_xrefs,
)
from malspark.tools.errors import TIMEOUT, error_parts

# The declared kind of a tool that lists the callers of one function.
_CALLERS_KIND = "callers"
# The arguments a tool takes a function's name in.
_NAME_ARGUMENTS = ("name", "function_name")
# The argument an undeclared tool's call names its program in.
_PROGRAM_ARGUMENT = "program"
# The declared kind of a call that closes a program: another one is then current.
_CLOSES_KIND = "sample_close"
# An address in a named space, as a program-analysis server writes one.
_SPACED_ADDRESS = re.compile(r"[A-Za-z_]\w{0,31}:(?:0x)?[0-9A-Fa-f]{1,16}")
# A symbol's name that is safe in a platform sentence: it is the sample's
# text, so one with a space or any other character in it is not repeated.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.@?$~-]{1,128}")
# A failure's own words for a call that ran out of time, read only where no
# code and no client says it: whole words, so a symbol that has them inside
# its name (``SetCommTimeouts``) is none.
_OUT_OF_TIME = re.compile(
    r"\btimed?[ -]?out\b|\b(?:read|write|connect|pool)timeout\b"
    r"|\b\w*timeout(?:error|expired|exception)\b|\bwithin its budget\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class OfferedTool:
    """One tool an agent is offered: its name, where it is declared, what of, and its arguments.

    ``client`` is the token of the client it calls its server through
    (``providers.server_guard.client_token``), ``""`` for none.
    """

    name: str
    declared_name: str
    source: str
    facts: Any
    arguments: frozenset[str]
    client: str = ""

    @property
    def code(self) -> str:
        return code_kind(self.facts, self.declared_name)

    def references_by(self) -> str:
        """The argument it takes a name in, where it reads references to one; ``""`` else."""
        reads = getattr(self.facts, "kind", "") == _CALLERS_KIND
        if not reads and not reads_xrefs(self.facts, self.declared_name):
            return ""
        return next((a for a in _NAME_ARGUMENTS if a in self.arguments), "")

    def may_answer(self) -> bool:
        """Whether its server may answer a call of it now (``server_guard.may_answer``)."""
        from malspark.providers.server_guard import may_answer

        return may_answer(self.client, self.declared_name)

    def stated(self, field: str) -> frozenset[str]:
        """What it declares it reads under ``field`` (``runtimes``, ``routed_formats``)."""
        return frozenset(getattr(self.facts, field, None) or ())


def offered_tools(tools: Iterable[Any]) -> tuple[OfferedTool, ...]:
    """What the notes read of each tool of an agent's list."""
    from malspark.agents.server_names import server_names
    from malspark.agents.tool_pinning import (
        declared_facts_of,
        declared_name_of,
        declared_source_of,
    )
    from malspark.providers.server_guard import CLIENT_METADATA_KEY

    out: list[OfferedTool] = []
    for tool in tools:
        name = str(getattr(tool, "name", "") or "")
        if name:
            out.append(
                OfferedTool(
                    name,
                    declared_name_of(tool) or name,
                    declared_source_of(tool) or "",
                    declared_facts_of(tool),
                    frozenset(server_names(getattr(tool, "args_schema", None))),
                    str((getattr(tool, "metadata", None) or {}).get(CLIENT_METADATA_KEY) or ""),
                )
            )
    return tuple(out)


def _ran_out_of_time(said: str) -> bool:
    """Whether the failure ``said`` is a call that ran out of its time.

    By the code a structured error carries, else by the client's own marker
    (the class of the exception it met), else by the failure's words.
    """
    from malspark.providers.server_guard import named_as_timeout

    parts = error_parts(said)
    if parts is None:
        return bool(_OUT_OF_TIME.search(said))
    try:
        held = json.loads(said)
    except (ValueError, RecursionError):
        held = {}
    error = held.get("error")
    code = error.get("code") if isinstance(error, dict) else held.get("code")
    if code:
        return str(code) == TIMEOUT
    if held.get("tool_error") and held.get("type"):
        return named_as_timeout(str(held["type"]))
    return bool(_OUT_OF_TIME.search(parts[1]))


def _same_server(tool: OfferedTool, failed: OfferedTool) -> bool:
    return bool(failed.source) and tool.source == failed.source


def _may_read_it(tool: OfferedTool, failed: OfferedTool) -> bool:
    """Whether nothing declared says that ``tool`` reads other code than ``failed`` does.

    The runtimes both declare are the same (one that declares none is no
    match for one that does), and so are the formats, where both name some.
    """
    formats, asked = tool.stated("routed_formats"), failed.stated("routed_formats")
    return tool.stated("runtimes") == failed.stated("runtimes") and (
        not formats or not asked or formats == asked
    )


def _declared_the_same(tool: OfferedTool, failed: OfferedTool) -> bool:
    """Whether both declare one and the same runtime or format, of the ones either declares."""
    formats = tool.stated("routed_formats")
    return formats == failed.stated("routed_formats") and bool(formats | tool.stated("runtimes"))


def _reads_another_way(tool: OfferedTool, failed: OfferedTool) -> bool:
    # One with no source is of no server: an agent of the team, asked by a tool.
    if tool.name == failed.name or not tool.code or not tool.source:
        return False
    if _same_server(tool, failed):
        # The same server's decompiler is the one that ran out, except that a
        # combined call's single form does one part of its work.
        single = tool.declared_name in (getattr(failed.facts, "aggregate_of", None) or ())
        if not single and not (tool.code in CODE_LISTING_KINDS and failed.code in DECOMPILE_KINDS):
            return False
    return _may_read_it(tool, failed) and tool.may_answer()


def _with_formats(tool: OfferedTool, failed: OfferedTool) -> str:
    """``tool``'s name, with the formats it reads where ``failed`` declares none."""
    formats = tool.stated("routed_formats")
    if not formats or failed.stated("routed_formats"):
        return tool.name
    return f"{tool.name} (reads {', '.join(sorted(formats))})"


def other_readers_note(failed: OfferedTool, offered: Sequence[OfferedTool], said: str) -> str:
    """The sentence for a call reading code that ran out of time (``said``), else ``""``.

    A tool of the same server reads the same code, and so does one of another
    server that declares the runtime or format this one declares. Any other
    reader is named as one of which that is not declared.
    """
    if not failed.code or not _ran_out_of_time(said):
        return ""
    same: list[str] = []
    others: list[str] = []
    for tool in offered:
        if not _reads_another_way(tool, failed):
            continue
        known = _same_server(tool, failed) or _declared_the_same(tool, failed)
        (same if known else others).append(_with_formats(tool, failed))
    found = []
    if same:
        found.append(f"the same code can also be read with {', '.join(same)}")
    if others:
        found.append(
            "other servers' readers of code, not declared to read the same code: "
            + ", ".join(others)
        )
    return "; ".join(found)


def _rows(data: Any, declared: str) -> Iterator[Mapping[str, Any]]:
    """The rows of an answer: the ``declared`` ones, else its own list or each its object holds."""
    from malspark.core.tool_declarations import select

    if declared:
        yield from (row for row in select(data, declared) if isinstance(row, Mapping))
        return
    lists = data.values() if isinstance(data, Mapping) else (data,)
    for rows in lists:
        if isinstance(rows, list):
            yield from (row for row in rows if isinstance(row, Mapping))


def _names_given_with(entry: Any, address: str) -> set[str]:
    """The names ``entry``'s answer gives ``address`` (casefolded) for.

    A row gives its name for the address in its own address field, the one
    its tool declares or else ``address``; an address in any other field of
    the row (where a reference comes from or goes to) is another thing's.
    """
    from malspark.core.declared_reading import facts_of
    from malspark.core.tool_declarations import first

    output = str(getattr(entry, "output", "") or "")
    if address not in output.casefold():
        return set()
    facts = facts_of(entry)
    field = str((getattr(facts, "places", None) or {}).get("address") or "")
    names: set[str] = set()
    for row in _rows(getattr(entry, "structured", None), getattr(facts, "rows", "") or ""):
        held = first(row, field) if field else row.get("address")
        name = row.get("name") or row.get("label")
        if isinstance(held, str) and held.casefold() == address and isinstance(name, str):
            names.add(name)
    for line in output.splitlines():
        name, at, given = line.strip().rpartition(" @ ")
        if at and name and given.casefold() == address:
            names.add(name)
    return names


def _program_of(facts: Any, args: Any) -> str:
    """The program a call names, by its tool's declared argument for one; ``""`` for none."""
    roles = getattr(facts, "arguments", None)
    role = roles.get("program") if isinstance(roles, Mapping) else None
    value = args.get(str(role or _PROGRAM_ARGUMENT)) if isinstance(args, Mapping) else None
    return str(value or "").strip().replace("\\", "/")


def _one_program(named: str, other: str) -> bool:
    """Whether two calls are about one program: both name it, or both name none."""
    from malspark.agents.image_range import same_program

    if not named or not other:
        return named == other
    return same_program(named, other) or same_program(other, named)


def _changes_the_program(entry: Any) -> bool:
    """Whether another program may be the current one after ``entry``'s call."""
    from malspark.agents.image_range import opens_a_program
    from malspark.core.declared_reading import kind_of

    return opens_a_program(entry) or kind_of(entry) == _CLOSES_KIND


def _refused_address(failed: OfferedTool, args: Mapping[str, Any], said: str) -> str:
    """The spaced address the call was given and its refusal (``said``) repeats, else ``""``."""
    for name in address_arguments(failed.facts, args):
        value = args.get(name)
        if isinstance(value, str) and _SPACED_ADDRESS.fullmatch(value.strip()):
            given = value.strip()
            if given.casefold() in said.casefold() and not _ran_out_of_time(said):
                return given
    return ""


def handed_out_note(
    failed: OfferedTool,
    offered: Sequence[OfferedTool],
    args: Mapping[str, Any],
    said: str,
    entries: Sequence[Any],
) -> str:
    """The sentence for a call refused for an address an earlier answer gave, else ``""``.

    Only where the refusal (``said``) repeats the address: any other failure
    of a call given one says nothing of whether the server takes it. The name
    is given only from an answer about the same program, with no program
    opened, selected or closed since, and only where that answer gives the
    address one name; else the sentence names the calls that take a name alone.
    """
    from malspark.core.declared_reading import kind_free_facts

    given = _refused_address(failed, args, said)
    if not given:
        return ""
    calls = [
        f"{tool.name} ({by})"
        for tool in offered
        if _same_server(tool, failed)
        and tool.name != failed.name
        and (by := tool.references_by())
        and tool.may_answer()
    ]
    if not calls:
        return ""
    program = _program_of(failed.facts, args)
    changed = False
    for entry in reversed(entries):
        if (getattr(entry, "source", "") or "") != failed.source:
            continue
        changed = changed or _changes_the_program(entry)
        if getattr(entry, "ok", True) is False:
            continue
        names = _names_given_with(entry, given.casefold())
        if not names:
            continue
        about = _program_of(kind_free_facts(entry), getattr(entry, "args", None))
        if changed or len(names) > 1 or not _one_program(program, about):
            return (
                f"this call did not take {given}; where the name it stands for is known, "
                f"what refers to it is asked for by that name: {' or '.join(calls)}"
            )
        (name,) = names
        held = f"for {name}" if _PLAIN_NAME.fullmatch(name) else "beside a name"
        return (
            f"{given} is the address {entry.tool} gave {held}, and this call did not take it; "
            f"what refers to it is asked for by that name: {' or '.join(calls)}"
        )
    return ""
