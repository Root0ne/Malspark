"""What a server lists is kept and read under the settings block that names the server.

An adapter may complete a block for its launch: the program found where its
installer puts it, a working directory. The listing is kept under the block's
own launch identity (``ServerHandle.block``), which is the one every reader of
the declarations holds, so a tool's entry stores what was read of it whichever
adapter drove the server. A block that names another program reads none of it.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.core import declared_reading, served_declarations
from malspark.core.config import MCPServerConfig, Settings
from malspark.core.derived_declarations import derived_readings, program_readings_of
from malspark.core.tool_declarations import ToolDeclarations
from malspark.providers.sandbox.cape2 import CAPE2SandboxProvider
from malspark.providers.servers import ServerHandle, ServerRegistry
from malspark.providers.static import r2 as r2_module
from malspark.providers.static.generic_mcp import GenericMCPStaticProvider
from malspark.providers.static.r2 import R2StaticProvider
from tests.conftest import r2_listing

KINDS = {
    "open_file": "open_sample",
    "decompile_function": "decompile",
    "list_imports": "import_listing",
    "xrefs_to": "xrefs",
}


@pytest.fixture(autouse=True)
def _nothing_listed_before() -> None:
    for source in ("provider:r2", "provider:cape2", "mcp:own"):
        served_declarations.forget_served(source)


def _toolkit() -> Any:
    """A toolkit whose server listed a reverser's tools and declared none of them."""
    listing = r2_listing()
    read, closed = derived_readings(listing)
    return SimpleNamespace(
        served_tool_facts={},
        derived_tool_facts=read,
        derived_closed=closed,
        derived_program=program_readings_of(listing),
    )


def _kinds(settings: Settings, source: str) -> dict[str, str]:
    held = ToolDeclarations.from_settings(settings)
    records = {tool: declared_reading.facts_record(source, tool, declared=held) for tool in KINDS}
    return {tool: str((record or {}).get("kind") or "") for tool, record in records.items()}


def _found_r2(monkeypatch: pytest.MonkeyPatch, path: Path, settings: Settings) -> ServerHandle:
    """The handle of a radare2 provider that found its program at ``path`` and opened."""
    found = r2_module.R2Binary(str(path), ())
    monkeypatch.setattr(r2_module, "resolve_r2_binary", lambda *_a, **_k: found)
    monkeypatch.setattr(GenericMCPStaticProvider, "open", lambda self, job: None)
    provider = R2StaticProvider.from_settings(settings)
    monkeypatch.setattr(provider, "get_tools", list)
    provider.open(None)
    assert provider._handle.config.command == str(path)
    return provider._handle


def test_radare2_s_entries_carry_their_kind_wherever_its_program_was_found(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings = Settings(_env_file=None)
    settings.static.r2.enabled = True
    program = tmp_path / "bin" / "r2mcp"
    program.parent.mkdir()
    program.touch()
    assert _kinds(settings, "provider:r2") == dict.fromkeys(KINDS, "")

    handle = _found_r2(monkeypatch, program, settings)
    handle._note_served_declarations(_toolkit())

    assert _kinds(settings, "provider:r2") == KINDS
    # The handle reads its own tools as the entries store them.
    assert {name: handle._tools_in_force()[name].kind for name in KINDS} == KINDS
    # A block that names another program is another server's.
    moved = settings.model_copy(deep=True)
    moved.static.r2.binary_path = str(tmp_path / "other" / "r2mcp")
    assert _kinds(moved, "provider:r2") == dict.fromkeys(KINDS, "")


def test_a_sandbox_server_started_in_the_project_root_is_read_under_its_block() -> None:
    settings = Settings(_env_file=None)
    block = settings.sandbox.cape2.mcp
    block.enabled, block.transport = True, "stdio"
    block.command, block.args = "python", ["serve.py"]
    block.roles = [*block.roles, "decompiler"]
    handle = CAPE2SandboxProvider.from_settings(settings)._server()
    assert handle.config.cwd and not block.cwd

    handle._note_served_declarations(_toolkit())

    assert _kinds(settings, "provider:cape2")["xrefs_to"] == "xrefs"


def _own(**more: Any) -> Settings:
    block = {
        "enabled": True,
        "transport": "stdio",
        "command": "own-reverser",
        "roles": ["disassembler"],
        **more,
    }
    return Settings(_env_file=None, mcp={"servers": {"own": block}})


def test_an_operator_s_server_is_read_so_by_every_handle_of_it() -> None:
    settings = _own()
    block = settings.mcp.servers["own"]

    class _Finds(GenericMCPStaticProvider):
        """An adapter that names its executable itself."""

        def server_command(self) -> str:
            return "/opt/own/bin/own-reverser"

    found = _Finds(block, label="own")
    assert found._handle.config.command != block.command
    registry = ServerRegistry(settings)
    first = registry._handles["own"]
    first.config = first.config.model_copy(update={"command": "/opt/own/bin/own-reverser"})
    first._owner_loop = object()
    replica = registry._handle_for(first, object())
    assert replica is not first
    found._handle.declared_source = "mcp:own"
    for handle in (found._handle, first, replica):
        served_declarations.forget_served("mcp:own")
        assert _kinds(settings, "mcp:own") == dict.fromkeys(KINDS, "")
        handle._note_served_declarations(_toolkit())
        assert _kinds(settings, "mcp:own") == KINDS


def test_a_trust_the_launch_no_longer_matches_is_dropped_of_what_is_read_too() -> None:
    block = MCPServerConfig(
        enabled=True,
        transport="stdio",
        command="own-reverser",
        trusts_served_declaration=True,
        trust_granted_for="0" * 16,
    )
    handle = ServerHandle("own", block.model_copy(update={"command": "/opt/own"}), block=block)
    handle._withdraw_a_grant_that_no_longer_holds()

    assert handle.config.trusts_served_declaration is False
    assert handle.block.trusts_served_declaration is False
    # The settings' own block is not written to.
    assert block.trusts_served_declaration is True
    assert json.loads(block.model_dump_json())["trust_granted_for"] == "0" * 16
