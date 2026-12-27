"""What a failed call is told about the other calls that could answer it.

Two facts the run holds and a failing server does not say:

* **another reader of the same code** (:func:`other_readers_note`): a call
  that reads code and ran out of its time names the tools of this agent that
  read code another way, a listing of instructions, another server's
  decompiler or, for a combined call, the single one;
* **the call that takes a name** (:func:`handed_out_note`): a call refused
  for an address in a space of the server's own (``<space>:<digits>``), which
  an answer of the same server gave for a name, says which answer, which name,
  and which of the server's tools read references by a name.

Every tool is picked by what it declares, or, for one that declares nothing,
by the readings of an undeclared tool (``core.undeclared_tools``); never by a
name written here. A sentence is added beside the server's own answer and to
the entry's remediation, as the image range's is (``agents.image_range``); no
call is refused or changed by it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from malspark.core.undeclared_tools import (
    CODE_LISTING_KINDS,
    DECOMPILE_KINDS,
    XREF_KINDS,
    code_kind,
    named_as_xrefs,
)
from malspark.tools.errors import TIMEOUT, code_for_text, error_parts

# The declared kind of a tool that lists the callers of one function.
_CALLERS_KIND = "callers"
# The arguments a tool takes a function's name in.
_NAME_ARGUMENTS = ("name", "function_name")
# An address in a named space, as a program-analysis server writes one.
_SPACED_ADDRESS = re.compile(r"[A-Za-z_]\w{0,31}:(?:0x)?[0-9A-Fa-f]{1,16}")
# A symbol's name that is safe in a platform sentence: it is the sample's
# text, so one with a space or any other character in it is not repeated.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_.@?$~-]{1,128}")


@dataclass(frozen=True)
class OfferedTool:
    """One tool an agent is offered: its name, where it is declared, what of, and its arguments."""

    name: str
    declared_name: str
    source: str
    facts: Any
    arguments: frozenset[str]

    @property
    def code(self) -> str:
        return code_kind(self.facts, self.declared_name)

    def references_by(self) -> str:
        """The argument it takes a name in, where it reads references to one; ``""`` else."""
        kind = getattr(self.facts, "kind", "") if self.facts is not None else ""
        reads = kind == _CALLERS_KIND or kind in XREF_KINDS
        if self.facts is None:
            reads = named_as_xrefs(self.declared_name)
        return next((a for a in _NAME_ARGUMENTS if a in self.arguments), "") if reads else ""


def offered_tools(tools: Iterable[Any]) -> tuple[OfferedTool, ...]:
    """What the notes read of each tool of an agent's list."""
    from malspark.agents.server_names import server_names
    from malspark.agents.tool_pinning import (
        declared_facts_of,
        declared_name_of,
        declared_source_of,
    )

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
                )
            )
    return tuple(out)


def _code_of(said: str) -> str:
    parts = error_parts(said)
    return parts[0] if parts is not None else code_for_text(said)


def _reads_another_way(tool: OfferedTool, failed: OfferedTool) -> bool:
    if tool.name == failed.name or not tool.code:
        return False
    if tool.source == failed.source:
        # The same server's decompiler is the one that ran out, except that a
        # combined call's single form does one part of its work.
        single = tool.declared_name in (getattr(failed.facts, "aggregate_of", None) or ())
        return single or (tool.code in CODE_LISTING_KINDS and failed.code in DECOMPILE_KINDS)
    return True


def other_readers_note(failed: OfferedTool, offered: Sequence[OfferedTool], said: str) -> str:
    """The sentence for a call reading code that ran out of time (``said``), else ``""``."""
    if not failed.code or _code_of(said) != TIMEOUT:
        return ""
    names = [tool.name for tool in offered if _reads_another_way(tool, failed)]
    return f"the same code can also be read with {', '.join(names)}" if names else ""


def _rows(data: Any) -> Iterator[Mapping[str, Any]]:
    """The rows of an answer: its own list, or each list its object holds."""
    lists = data.values() if isinstance(data, Mapping) else (data,)
    for rows in lists:
        if isinstance(rows, list):
            yield from (row for row in rows if isinstance(row, Mapping))


def _name_given_with(entry: Any, address: str) -> str:
    """The name ``entry``'s answer gives ``address`` (casefolded) for, or ``""``."""
    output = str(getattr(entry, "output", "") or "")
    if address not in output.casefold():
        return ""
    for row in _rows(getattr(entry, "structured", None)):
        if any(isinstance(v, str) and v.casefold() == address for v in row.values()):
            return str(row.get("name") or row.get("label") or "")
    for line in output.splitlines():
        name, at, given = line.strip().rpartition(" @ ")
        if at and given.casefold() == address:
            return name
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
    of a call given one says nothing of whether the server takes it.
    """
    roles = getattr(failed.facts, "arguments", None)
    role = str(roles.get("address") or "") if isinstance(roles, Mapping) else ""
    value = args.get(role) if role else None
    if not isinstance(value, str) or not _SPACED_ADDRESS.fullmatch(value.strip()):
        return ""
    given = value.strip()
    address = given.casefold()
    if address not in said.casefold():
        return ""
    takers = [t for t in offered if t.source == failed.source and t.name != failed.name]
    calls = [f"{t.name} ({t.references_by()})" for t in takers if t.references_by()]
    if not calls:
        return ""
    for entry in reversed(entries):
        if getattr(entry, "ok", True) is False or (getattr(entry, "source", "") or "") != (
            failed.source
        ):
            continue
        name = _name_given_with(entry, address)
        if not name:
            continue
        held = f"for {name}" if _PLAIN_NAME.fullmatch(name) else "beside a name"
        return (
            f"{given} is the address {entry.tool} gave {held}, and this call does not take it; "
            f"what refers to it is asked for by that name: {' or '.join(calls)}"
        )
    return ""
