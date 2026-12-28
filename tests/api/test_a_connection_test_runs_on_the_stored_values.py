"""A connection test runs on what is stored behind each mask, and says where it went.

* The console posts back the settings it was shown, credentials masked. A test
  reads each mask as the stored value, as a save does; a mask with nothing
  stored behind it is refused by name, never sent as a credential.
* The audit row of a test names every address the staged values point it at that
  is not the stored one, a server's and a source's inside their maps too.
* It names a server's changed environment variables, never their values: a
  variable named after a host may well hold a credential.
* An address two HTTP clients may read differently is refused before anything is sent.
  Only a field a request goes to is held to that, and only such a field is in the row.
* A test takes the setting keys a save takes; any other is refused before anything starts.
* A test that sent something leaves a row, whatever the staged entry looks like.
* What a failed test answers with carries no credential.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import settings as settings_module
from app.database import get_db
from app.deps import require_admin
from app.services import settings_probes
from app.services.server_map import TOKEN_MASK
from app.services.settings_probes import ProbeResult
from app.services.store_text import holds_refused
from malspark.core.previous_name import PREVIOUS_NAME
from tests.credential_shapes import lowercase_body, password
from tests.unit._plugin_doubles import (
    FakePoint,
    installed_plugins,
    llm_with_block,
    withdraw_every_plugin,
)

SERVERS = "core.mcp.servers"
SECRET = lowercase_body(40)
STORED = {
    SERVERS: {
        "tool": {
            "enabled": True,
            "transport": "stdio",
            "command": "tool-mcp",
            "args": ["--api-key", SECRET, "--quiet"],
            "env": {"TOOL_API_KEY": SECRET},
        },
        "remote": {
            "enabled": True,
            "transport": "streamable_http",
            "url": "https://stored.example.test/mcp",
            "auth_token": SECRET,
        },
    }
}


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    state = SimpleNamespace(probed=[], rows=[])

    async def _run_mcp(server: str, values: dict[str, Any], stored: Any, **_kw: Any) -> ProbeResult:
        state.probed.append(values)
        return ProbeResult(True, 1, "ok")

    async def _audit(action: str, **kwargs: Any) -> None:
        state.rows.append(kwargs["details"])

    async def _run(probe: str, values: dict[str, Any], stored: Any) -> ProbeResult:
        state.probed.append(values)
        return ProbeResult(True, 1, "ok")

    monkeypatch.setattr(settings_module, "run_probe", _run)
    monkeypatch.setattr(settings_module, "run_mcp_probe", _run_mcp)
    monkeypatch.setattr(settings_module, "audit_record", _audit)
    monkeypatch.setattr(
        settings_module.SettingsService, "load_overrides", AsyncMock(return_value=STORED)
    )
    app = FastAPI()
    app.include_router(settings_module.router, prefix="/api/v1")
    app.dependency_overrides[require_admin] = lambda: MagicMock(id=uuid.uuid4())
    app.dependency_overrides[get_db] = lambda: MagicMock(commit=AsyncMock())
    state.client = TestClient(app)
    return state


def _test(
    world: SimpleNamespace, server: str, entry: dict[str, Any], **also: Any
) -> dict[str, Any]:
    answer = world.client.post(
        "/api/v1/settings/test/mcp",
        params={"server": server},
        content=json.dumps({"values": {SERVERS: {server: entry}, **also}}),
        headers={"Content-Type": "application/json"},
    )
    assert answer.status_code == 200, answer.text
    return answer.json()


def _shown_tool(**changed: Any) -> dict[str, Any]:
    return {
        **STORED[SERVERS]["tool"],
        "args": ["--api-key", TOKEN_MASK, "--quiet"],
        "env": {"TOOL_API_KEY": TOKEN_MASK},
        **changed,
    }


def test_a_masked_argument_and_env_value_are_tested_as_stored(world: SimpleNamespace) -> None:
    assert _test(world, "tool", _shown_tool())["ok"] is True
    (values,) = world.probed
    entry = values[SERVERS]["tool"]
    assert entry["args"] == ["--api-key", SECRET, "--quiet"]
    assert entry["env"] == {"TOOL_API_KEY": SECRET}
    # Nothing but the stored settings was tested, so the row names no address.
    assert world.rows[0]["endpoints"] == [] and "commands" not in world.rows[0]


def test_a_mask_with_nothing_stored_behind_it_is_never_sent(world: SimpleNamespace) -> None:
    answer = _test(world, "tool", _shown_tool(args=["--other-token", TOKEN_MASK]))
    assert answer["ok"] is False
    assert SERVERS in answer["detail"]
    assert world.probed == []


def test_the_row_names_the_address_a_stored_token_is_sent_to(world: SimpleNamespace) -> None:
    entry = {**STORED[SERVERS]["remote"], "auth_token": TOKEN_MASK}
    _test(world, "remote", {**entry, "url": "https://elsewhere.example.test/mcp"})
    assert world.probed[0][SERVERS]["remote"]["auth_token"] == SECRET
    assert [e for e in world.rows[0]["endpoints"] if "elsewhere.example.test" in e]
    assert SECRET not in str(world.rows)


def test_the_row_names_a_command_line_that_is_not_the_stored_one(world: SimpleNamespace) -> None:
    _test(world, "tool", _shown_tool(command="other-mcp"))
    (command,) = world.rows[0]["commands"]
    assert command.startswith("other-mcp ") and SECRET not in command


@pytest.mark.parametrize(
    "name", ["GHOST_API_KEY", "HOST_PASSWORD", "ENDPOINT_TOKEN", "GHOST_SESSION", "UPSTREAM"]
)
def test_the_row_never_holds_a_variable_s_value(world: SimpleNamespace, name: str) -> None:
    typed = lowercase_body(24)
    env = {"TOOL_API_KEY": TOKEN_MASK, name: typed}
    _test(world, "tool", _shown_tool(env=env, args=["--login", f"as:{typed}"]))
    assert world.probed[0][SERVERS]["tool"]["env"][name] == typed
    assert world.rows[0]["env"] == [name] and world.rows[0]["endpoints"] == []
    # Written again in the command line it is masked there, whatever its name says.
    assert typed not in str(world.rows)


@pytest.mark.parametrize(
    ("value", "endpoints"),
    [
        ("elsewhere.example.test:8080", ["elsewhere.example.test:8080"]),
        ("elsewhere", []),
        ("http://elsewhere.example.test:8080/x", ["http://elsewhere.example.test:8080"]),
    ],
)
def test_the_row_names_a_variable_that_points_elsewhere(
    world: SimpleNamespace, value: str, endpoints: list[str]
) -> None:
    _test(world, "tool", _shown_tool(env={"TOOL_API_KEY": TOKEN_MASK, "HTTPS_PROXY": value}))
    assert (world.rows[0]["env"], world.rows[0]["endpoints"]) == (["HTTPS_PROXY"], endpoints)


@pytest.mark.parametrize(
    ("text", "host"),
    [
        ("elsewhere.example.test", True),
        ("elsewhere.example.test.:443", True),
        ("http://elsewhere.example.test:443", True),
        ("10.1.1.1:443", True),
        ("[2001:db8::1]:443", True),
        ("2001:db8::1", True),
        ("LOCALHOST:8080", True),
        ("elsewhere", False),
        ("1.2.3", False),
        ("10.1.1.1:high", False),
        ("user:word@elsewhere.example.test", False),
        ("http://elsewhere.example.test/path", False),
        (f"head.{'b' * 60}.{'s' * 43}", False),  # a signed token, not a name
        ("", False),
    ],
)
def test_what_has_the_form_of_a_host(text: str, host: bool) -> None:
    assert settings_probes._is_a_host(text) is host


def test_a_variable_s_host_is_named_and_stays_in_the_command_line(world: SimpleNamespace) -> None:
    host = "elsewhere.example.test:443"
    env = {"TOOL_API_KEY": TOKEN_MASK, "X": host}
    _test(world, "tool", _shown_tool(env=env, args=["--upstream", host]))
    (row,) = world.rows
    assert row["endpoints"] == [host] and row["env"] == ["X"]
    assert row["commands"] == [f"tool-mcp --upstream {host}"]


def test_a_short_value_is_masked_only_where_it_stands_whole(world: SimpleNamespace) -> None:
    env = {"TOOL_API_KEY": TOKEN_MASK, "LEVEL": "1", "MODE": "on"}
    args = ["--level=1", "--mode", "on", "--only-on", "10.1.1.1:8001", "v1", "1.5", f"a{SECRET}b"]
    _test(world, "tool", _shown_tool(env=env, args=args))
    (row,) = world.rows
    assert row["commands"] == [
        "tool-mcp --level=*** --mode *** --only-on 10.1.1.1:8001 v1 1.5 a***b"
    ]


AMBIGUOUS = [
    "https://x[@elsewhere.example.test",
    "https://elsewhere.example.test\\@stored.example.test/",
    "https://a b@elsewhere.example.test/",
    "https://elsewhere.example.test\t/",
]


@pytest.mark.parametrize("address", AMBIGUOUS)
def test_a_setting_no_two_clients_read_alike_is_refused_unsent(
    world: SimpleNamespace, address: str
) -> None:
    key = "core.memory.qdrant.url"
    answer = world.client.post("/api/v1/settings/test/qdrant", json={"values": {key: address}})
    assert answer.status_code == 200
    said = answer.json()
    assert said["ok"] is False and key in said["detail"] and "elsewhere" not in said["detail"]
    assert world.probed == []
    (row,) = world.rows
    assert row["ok"] is False and row["staged"] == [key]
    assert row["endpoints"] == ["(unparseable endpoint)"]


@pytest.mark.parametrize("address", AMBIGUOUS)
def test_a_server_no_two_clients_read_alike_is_refused_unsent(
    world: SimpleNamespace, address: str
) -> None:
    entry = {**STORED[SERVERS]["remote"], "auth_token": TOKEN_MASK, "url": address}
    said = _test(world, "remote", entry)
    assert said["ok"] is False and "servers.remote.url" in said["detail"]
    assert "elsewhere" not in said["detail"]
    assert world.probed == []
    (row,) = world.rows
    assert row["ok"] is False and row["endpoints"] == ["(unparseable endpoint)"]
    assert SECRET not in str(row)


def test_an_address_inside_a_composite_is_held_to_the_same_and_other_text_is_not() -> None:
    from app.services.settings_service import SettingsValidationError

    choice = {"provider": "openai", "model": "m", "base_url": AMBIGUOUS[2]}
    with pytest.raises(SettingsValidationError, match="agents.static.base_url"):
        settings_probes.staged_as_stored({"core.llm.agents": {"static": choice}}, {})
    # A server's own variables and arguments, and a path that is no address.
    tool = {"env": {"URL": AMBIGUOUS[0]}, "args": [AMBIGUOUS[1]], "facts": {"url": "$.a b"}}
    settings_probes._refuse_unreadable_addresses({SERVERS: {"a.tool": tool}})
    settings_probes._refuse_unreadable_addresses({"core.memory.qdrant.url": "http://[::1]:6333/"})


LINK = 'https://portal.example.test/search?q="file hash" {sha256}'
HOSTS_KEY = "core.sandbox.rest.mapping.hosts"
HOSTS = "$.hosts[?(@.type == 'ip')].ip"


def test_a_server_s_reference_link_is_neither_refused_nor_an_address_of_the_test(
    world: SimpleNamespace,
) -> None:
    entry = {**STORED[SERVERS]["remote"], "auth_token": TOKEN_MASK, "reference_urls": [LINK]}
    assert _test(world, "remote", entry)["ok"] is True
    assert world.probed[0][SERVERS]["remote"]["reference_urls"] == [LINK]
    assert world.rows[0]["endpoints"] == []
    # Beside the same link, the address the test does go to is held to the rule and named.
    assert _test(world, "remote", {**entry, "url": AMBIGUOUS[0]})["ok"] is False
    assert len(world.probed) == 1
    _test(world, "remote", {**entry, "url": "https://elsewhere.example.test/mcp"})
    assert world.rows[2]["endpoints"] == ["https://elsewhere.example.test"]


@pytest.mark.parametrize(
    ("key", "value"),
    [
        (HOSTS_KEY, HOSTS),
        ("core.sandbox.rest.mapping", {"hosts": HOSTS}),
        ("core.sandbox.rest", {"mapping": {"hosts": HOSTS, "http": "$.a[?(@.u == 'http://x')]"}}),
        ("core.static.r2", {"reference_urls": [LINK]}),
        ("core.reporting.reference_urls", [{"url": LINK, "source": "portal"}]),
    ],
)
def test_a_path_expression_and_a_printed_link_are_no_address(key: str, value: Any) -> None:
    staged = {key: value}
    settings_probes._refuse_unreadable_addresses(staged)
    assert settings_probes.staged_destinations(staged, {}) == ([], [], [])


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("core.sandbox.rest.base_url", AMBIGUOUS[0]),
        ("core.sandbox.rest", {"base_url": AMBIGUOUS[0], "mapping": {"hosts": HOSTS}}),
        ("core.static.r2", {"url": AMBIGUOUS[0]}),
        # A name an operator chose takes no address out of the rule.
        ("core.llm.agents", {"reference_urls": {"base_url": AMBIGUOUS[0]}}),
    ],
)
def test_an_address_beside_them_is_still_held_to_the_rule(key: str, value: Any) -> None:
    from app.services.settings_service import SettingsValidationError

    with pytest.raises(SettingsValidationError, match="url cannot be read as an address"):
        settings_probes._refuse_unreadable_addresses({key: value})
    found = settings_probes.staged_destinations({key: value}, {})
    assert found.endpoints == ["(unparseable endpoint)"]


def test_a_refused_agent_test_asks_nothing_of_the_agent_s_model(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.services import plugins

    asked = AsyncMock(return_value=ProbeResult(True, 1, "ok"))
    loaded = AsyncMock()
    monkeypatch.setattr(settings_module, "run_agent_probe", asked)
    monkeypatch.setattr(plugins, "load_in_background", loaded)

    def _ask(address: str) -> dict[str, Any]:
        choice = {"provider": "openai", "model": "m", "base_url": address}
        answer = world.client.post(
            "/api/v1/settings/test/agent",
            params={"name": "static"},
            json={"values": {"core.llm.agents": {"static": choice}}},
        )
        assert answer.status_code == 200, answer.text
        return answer.json()

    said = _ask(AMBIGUOUS[2])
    assert said["ok"] is False and "agents.static.base_url" in said["detail"]
    asked.assert_not_called()
    loaded.assert_not_called()
    (row,) = world.rows
    assert row["ok"] is False and row["agent"] == "static"
    assert row["endpoints"] == ["(unparseable endpoint)"]
    # The same choice with an address that reads one way is asked.
    assert _ask("https://elsewhere.example.test/v1")["ok"] is True
    asked.assert_called_once()
    loaded.assert_awaited_once()


@pytest.mark.parametrize("held", ["env", "auth_token"])
def test_a_stored_credential_is_masked_in_a_command_line_taken_from_the_store(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    short = lowercase_body(6)
    entry = {
        "command": "tool-mcp",
        "args": ["--k", f"a{short}b", "--mode", "quiet"],
        # A variable whose name marks no credential is left readable.
        "env": {"MODE": "quiet", **({"TOOL_API_KEY": short} if held == "env" else {})},
        "auth_token": short if held == "auth_token" else "",
    }
    monkeypatch.setattr(
        settings_module.SettingsService,
        "load_overrides",
        AsyncMock(return_value={SERVERS: {"tool": entry}}),
    )
    masked = {"env": {"TOOL_API_KEY": TOKEN_MASK, "MODE": "quiet"}, "auth_token": TOKEN_MASK}
    staged = {"command": "other-mcp", "url": AMBIGUOUS[2], held: masked[held]}
    assert _test(world, "tool", staged)["ok"] is False
    (row,) = world.rows
    assert row["commands"] == ["other-mcp --k a***b --mode quiet"]
    assert short not in str(row)


@pytest.mark.parametrize(
    ("staged", "line"),
    [
        ({"core.static.r2.binary_path": "other-r2"}, "other-r2 --quiet"),
        ({"core.static.r2": {"binary_path": "other-r2", "args": ["-x"]}}, "other-r2 -x"),
        ({"core.static.r2.args": ["--loud"]}, "stored-r2 --loud"),
        ({"core.static.ghidra.command": "other-ghidra"}, "other-ghidra"),
        ({"core.sandbox.cape2.mcp.command": "other-cape"}, "other-cape"),
    ],
)
def test_the_row_names_a_provider_s_command_line_that_is_not_the_stored_one(
    staged: dict[str, Any], line: str
) -> None:
    stored = {"core.static.r2.binary_path": "stored-r2", "core.static.r2.args": ["--quiet"]}
    assert settings_probes.staged_destinations(staged, stored).commands == [line]


@pytest.mark.parametrize(
    "staged",
    [
        {"core.static.r2.binary_path": "stored-r2"},
        {"core.static.r2.command": "other-r2"},  # radare2 is started from its own field
        {"core.static.ghidra.url": "https://elsewhere.example.test"},
        {"core.static.provider": "r2"},
    ],
)
def test_a_provider_s_stored_command_line_is_not_named(staged: dict[str, Any]) -> None:
    stored = {"core.static.r2.binary_path": "stored-r2"}
    assert settings_probes.staged_destinations(staged, stored).commands == []


def _block(command: str) -> dict[str, Any]:
    return {"enabled": True, "transport": "stdio", "command": command, "args": ["--x"]}


@pytest.mark.parametrize(
    ("staged", "lines"),
    [
        ({"one": _block("/bin/one")}, ["/bin/one --x"]),
        ({"one": _block("/bin/one"), "two": _block("/bin/two")}, ["/bin/one --x", "/bin/two --x"]),
        ({"kept": _block("/bin/other")}, ["/bin/other --x"]),
        ({"kept": _block("/bin/kept")}, None),
        ({"kept": _block("/bin/kept"), "one": _block("/bin/one")}, ["/bin/one --x"]),
        # What is no map of blocks starts nothing.
        (["/bin/one"], None),
        ("/bin/one", None),
    ],
)
def test_the_agent_test_s_row_names_the_command_of_a_third_party_provider_s_block(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, staged: Any, lines: list[str] | None
) -> None:
    asked = AsyncMock(return_value=ProbeResult(True, 1, "ok"))
    monkeypatch.setattr(settings_module, "run_agent_probe", asked)
    monkeypatch.setattr(
        settings_module.SettingsService,
        "load_overrides",
        AsyncMock(return_value={"core.providers": {"kept": _block("/bin/kept")}}),
    )
    answer = world.client.post(
        "/api/v1/settings/test/agent",
        params={"name": "static"},
        json={"values": {"core.providers": staged}},
    )
    assert answer.status_code == 200, answer.text
    (row,) = world.rows
    assert row.get("commands") == lines and row["staged"] == ["core.providers"]


def test_a_block_s_id_that_is_no_text_names_nothing() -> None:
    staged = {"core.providers": {5: _block("/bin/one")}}
    assert settings_probes.staged_destinations(staged, {}).commands == []


def test_a_provider_s_command_line_is_masked_as_a_server_s(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Settings the model accepts: a test is built from them, or starts nothing.
    monkeypatch.setattr(
        settings_module.SettingsService, "load_overrides", AsyncMock(return_value={})
    )
    typed = lowercase_body(6)
    values = {
        "core.static.r2.binary_path": "other-r2",
        "core.static.r2.args": ["--k", f"a{typed}b", "--api-key", SECRET],
        "core.static.r2.env": {"TOOL_API_KEY": typed},
    }
    answer = world.client.post("/api/v1/settings/test/r2", json={"values": values})
    assert answer.status_code == 200, answer.text
    (row,) = world.rows
    assert row["env"] == ["TOOL_API_KEY"]
    assert row["commands"][0].startswith("other-r2 --k a***b --api-key ")
    assert typed not in str(row) and SECRET not in str(row)


def test_a_value_typed_into_a_variable_s_name_is_not_in_the_row(world: SimpleNamespace) -> None:
    typed = lowercase_body(24)
    env = {"TOOL_API_KEY": TOKEN_MASK, f"GHOST_API_KEY={typed}": ""}
    _test(world, "tool", _shown_tool(env=env))
    assert world.rows[0]["env"] == ["GHOST_API_KEY"] and typed not in str(world.rows)


def test_a_staged_argument_alone_names_the_stored_command_it_runs(world: SimpleNamespace) -> None:
    _test(world, "tool", {"args": ["--upstream", "elsewhere.example.test:443"]})
    assert world.rows[0]["commands"] == ["tool-mcp --upstream elsewhere.example.test:443"]


def test_a_server_stored_under_the_previous_names_is_compared_by_the_shown_ones() -> None:
    entry = {**STORED[SERVERS]["tool"], "env": {f"{PREVIOUS_NAME.upper()}_X": SECRET}}
    stored = {SERVERS: {"tool": entry}}
    shown = {SERVERS: {"tool": _shown_tool(env={"MALSPARK_X": TOKEN_MASK})}}
    staged = settings_probes.staged_as_stored(shown, stored)
    assert staged[SERVERS]["tool"]["env"] == {"MALSPARK_X": SECRET}
    assert settings_probes.staged_destinations(staged, stored) == ([], [], [])


@pytest.mark.parametrize("address", ["http://[", "http://[HOST]:8080"])
@pytest.mark.parametrize("field", ["env", "args"])
def test_an_address_nobody_can_parse_is_named_as_that(
    world: SimpleNamespace, field: str, address: str
) -> None:
    entry = {
        **STORED[SERVERS]["remote"],
        "url": "https://elsewhere.example.test/mcp",
        "auth_token": TOKEN_MASK,
        field: {"X": address} if field == "env" else [address],
    }
    _test(world, "remote", entry)
    assert world.probed[0][SERVERS]["remote"]["auth_token"] == SECRET
    (row,) = world.rows
    assert row["endpoints"] == ["(unparseable endpoint)", "https://elsewhere.example.test"]


@pytest.mark.parametrize("refused", ["\x00", "\ud800"], ids=["nul", "lone-surrogate"])
def test_the_row_holds_no_character_the_database_refuses(
    world: SimpleNamespace, refused: str
) -> None:
    env = {"TOOL_API_KEY": TOKEN_MASK, f"A{refused}": "value"}
    entry = _shown_tool(command=f"other{refused}mcp", env=env)
    # The schema takes no lone surrogate as a staged key.
    also = {f"core.a{refused}b": "x"} if refused == "\x00" else {}
    _test(world, "tool", entry, **also)
    (row,) = world.rows
    escape = "\\x00" if refused == "\x00" else "\\ud800"
    assert row["env"] == [f"A{escape}"]
    assert row["commands"][0].startswith(f"other{escape}mcp ")
    assert row["staged"] == sorted([SERVERS, *([f"core.a{escape}b"] if also else [])])
    assert not holds_refused(row)


def test_staged_values_that_cannot_be_read_still_leave_their_row(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _broken(*_a: Any) -> Any:
        raise RuntimeError("no such shape")

    monkeypatch.setattr(settings_module, "staged_destinations", _broken)
    _test(world, "tool", _shown_tool())
    (row,) = world.rows
    assert row["endpoints"] == ["(unreadable staged values)"] and row["staged"] == [SERVERS]


def test_a_credential_beside_an_address_is_never_read_as_one() -> None:
    typed = lowercase_body(24)
    staged = {"core.sandbox.host_token": typed, SERVERS: {"t": {"endpoint_secret": typed}}}
    assert settings_probes.staged_destinations(staged, STORED) == ([], [], [])


@pytest.mark.parametrize("args", [5, "--quiet", {"a": 1}, [{"token": "x"}]])
def test_a_malformed_server_is_an_answer_not_a_failure(world: SimpleNamespace, args: Any) -> None:
    _test(world, "tool", _shown_tool(args=args))
    assert "'token'" not in str(world.rows[0].get("commands"))


@pytest.mark.asyncio
async def test_a_failed_test_answers_without_the_credential(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = password()

    class _Handle:
        def __init__(self, name: str, config: Any) -> None:
            return None

        async def aopen(self, *_a: Any, **_k: Any) -> None:
            raise RuntimeError(f"cannot reach https://user:{secret}@tool.example.test/mcp")

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(settings_probes, "ServerHandle", _Handle)
    answer = await settings_probes.probe_mcp(
        {"name": "x", "entry": {"enabled": True, "command": "mcp"}}
    )
    assert answer.ok is False
    assert "RuntimeError" in answer.detail and "tool.example.test" in answer.detail
    assert secret not in answer.detail


UNKNOWN = [
    ("core.mcp.servers.old.command", "/bin/other"),
    ("core.mcp.servers.x", {"command": "/bin/other"}),
    ("core.mcp", {"servers": {"old": {"command": "/bin/other"}}}),
    ("core.static", {"r2": {"binary_path": "/bin/other"}}),
    ("core.static.r2", {"binary_path": "/bin/other"}),
    ("core.no_such_setting", 1),
    ("mcp.servers", {}),
]


@pytest.mark.parametrize(("key", "value"), UNKNOWN)
@pytest.mark.parametrize("route", ["mcp?server=tool", "agent?name=static", "r2", "llm"])
def test_a_key_a_save_would_not_know_is_refused_before_anything_starts(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, route: str, key: str, value: Any
) -> None:
    from app.services import plugins
    from app.services.settings_service import SettingsService, SettingsValidationError

    asked, loaded = AsyncMock(), AsyncMock()
    monkeypatch.setattr(settings_module, "run_agent_probe", asked)
    monkeypatch.setattr(plugins, "load_in_background", loaded)
    answer = world.client.post(f"/api/v1/settings/test/{route}", json={"values": {key: value}})
    assert answer.status_code == 200, answer.text
    with pytest.raises(SettingsValidationError) as refused:
        SettingsService(MagicMock()).check_keys({key: value}, STORED)
    said = answer.json()
    assert said["ok"] is False and said["detail"] == f"{key}: {refused.value.errors[key]}"
    assert world.probed == []
    asked.assert_not_called()
    loaded.assert_not_called()
    (row,) = world.rows
    assert row["ok"] is False and row["staged"] == [key]


def test_a_key_that_moved_is_tested_as_the_one_that_holds_it_now() -> None:
    staged = settings_probes.staged_as_stored(
        {"core.memory.qdrant_url": "https://elsewhere.example.test"}, {}
    )
    assert staged == {"core.memory.qdrant.url": "https://elsewhere.example.test"}


@pytest.fixture
def plugin(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakePoint]:
    point = FakePoint("acme_llm", llm_with_block("acme_llm"))
    installed_plugins(monkeypatch)["llm"].append(point)
    yield point
    withdraw_every_plugin()


@pytest.mark.parametrize("route", ["mcp?server=tool", "agent?name=static", "llm"])
def test_a_listed_plugin_s_block_is_read_with_its_model_as_a_save_reads_it(
    world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, plugin: FakePoint, route: str
) -> None:
    key = "core.llm.acme_llm.expert_model"
    asked = AsyncMock(return_value=ProbeResult(True, 1, "ok"))
    monkeypatch.setattr(settings_module, "run_agent_probe", asked)

    def _ask() -> dict[str, Any]:
        path = f"/api/v1/settings/test/{route}"
        return world.client.post(path, json={"values": {key: "acme-xl"}}).json()

    said = _ask()
    assert said["ok"] is False and "belongs to plugin llm:acme_llm" in said["detail"]
    assert plugin.loads == 0
    monkeypatch.setattr(
        settings_module.SettingsService,
        "load_overrides",
        AsyncMock(return_value={"core.plugins.allowed": ["llm:acme_llm"]}),
    )
    assert _ask()["ok"] is True
    assert plugin.loads == 1
    # Clearing a key of an installed plugin's block needs no model.
    withdraw_every_plugin()
    assert settings_probes.staged_as_stored({key: None}, {}) == {key: None}
