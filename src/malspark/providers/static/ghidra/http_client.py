"""HTTP client for GhidraMCP Headless Server.

Converts the server's REST API (/mcp/schema) into LangChain StructuredTool
objects so that StaticAnalyst can use Ghidra analysis endpoints without
requiring a local stdio subprocess.

Usage:
    client = GhidraHTTPClient(base_url="http://localhost:8089",
                              auth_token="secret")
    await client.initialize()
    tools = client.get_tools()
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

import httpx
from langchain_core.tools import BaseTool, StructuredTool

from malspark.agents.mcp_client import tool_error_marker
from malspark.agents.null_arguments import argument_model, params_rules
from malspark.agents.output_shortening import narrowing_arguments
from malspark.core.logger import logger
from malspark.providers.server_guard import (
    CALL_TIMEOUT_GRACE_SECONDS,
    CLIENT_METADATA_KEY,
    LOOK_SECONDS,
    NO_LONGER_TIME,
    client_token,
    transport_failure,
    unfinished_said,
)
from malspark.tools.errors import SERVER_WORDS_LIMIT

# What a character cut leaves behind, and the room kept back for it.
#
# The marker goes *inside* the limit rather than after it, which is the same
# rule ``output_shortening.shorten_target`` follows for the notice a shortened
# answer carries: the limit is how much may reach the model, and the marker
# reaches the model. Appended after the cut instead, it left twenty characters
# a call unaccounted — self-correcting between model turns, because the next
# measurement sees the true size, and not self-correcting inside one, where
# every answer of a wide fan-out leaked its own.
TRUNCATION_MARKER = "\n\n[OUTPUT TRUNCATED]"


# How long a request is waited for when its call states no time of its own.
REQUEST_WAIT_SECONDS = 60.0

# How long the server is given to answer a request for its listing. A call
# given a longer time asks for it in the last part of the ordinary wait, and
# only a server that answers is waited for past it; a call whose time is over
# asks once more, and only a server that does not answer is held to have
# failed it.
LIVENESS_SECONDS = LOOK_SECONDS

# The path of that listing.
LISTING_PATH = "/mcp/schema"

# What such a server's failure says beside the time waited: this call's one look,
# since an earlier one, or one another call made, may have been answered.
_LOOK_UNANSWERED = "a request for its tool list was not answered in time either"

# The names an argument that states a call's own time has, written without
# case or ``_``, and how many of its units make a second.
_TIME_ARGUMENTS: dict[str, int] = {
    "timeout": 1,
    "timeouts": 1,
    "timeoutsec": 1,
    "timeoutsecs": 1,
    "timeoutseconds": 1,
    "timeoutms": 1000,
    "timeoutmillis": 1000,
    "timeoutmilliseconds": 1000,
}


@dataclass(frozen=True)
class CallTime:
    """The time one call asks for and may be given.

    ``argument`` is the tool's own argument for it (``""``: it takes none),
    ``stated`` the seconds the call gave there, or the tool's own default
    where it gave none (``0``: neither), ``limit`` the most one call of the
    tool is given (infinity: no limit), and ``per_second`` how many of the
    argument's units make a second.
    """

    argument: str = ""
    stated: float = 0.0
    limit: float = 0.0
    per_second: int = 1

    def wait(self) -> float:
        """The seconds this call is waited for: the ordinary wait, or its own time where longer.

        Its own time is held to the limit and given the grace every deadline
        has, so a server that stops at that time can say so.
        """
        if self.stated <= 0:
            return REQUEST_WAIT_SECONDS
        return max(REQUEST_WAIT_SECONDS, min(self.stated, self.limit) + CALL_TIMEOUT_GRACE_SECONDS)

    def advice(self) -> str:
        """What a call that ran out of its time is told about asking for more.

        By the arithmetic of :meth:`wait`: the longest wait is the one of a
        call that states the limit, in whole units of the argument.
        """
        unlimited = math.isinf(self.limit)
        most = 0 if unlimited else math.floor(self.limit * self.per_second)
        longest = math.inf if unlimited else replace(self, stated=most / self.per_second).wait()
        if longest <= self.wait():
            return NO_LONGER_TIME
        if not self.argument:
            return "No argument of this tool is known to ask for a longer time."
        if unlimited:
            above = math.ceil(self.wait() * self.per_second)
            return f"With {self.argument} above {above} the call is waited for longer."
        return f"With {self.argument}={most} the call is waited for up to {longest:.10g} s."


def _default_number(param: Mapping[str, Any]) -> float | None:
    """The number a listed parameter's own default is, which a listing may give as text."""
    default = param.get("default")
    if isinstance(default, bool) or not isinstance(default, int | float | str):
        return None
    try:
        value = float(default)
    except (ValueError, OverflowError):
        return None
    return value if math.isfinite(value) else None


def call_time(
    params: Sequence[Mapping[str, Any]], given: Mapping[str, Any], limit: float
) -> CallTime:
    """The :class:`CallTime` of a call given ``given``, by the parameters its tool lists.

    The first numeric parameter whose name says it is the call's time
    (:data:`_TIME_ARGUMENTS`); one whose description says milliseconds is
    read in them. A call that gives none runs with the tool's own default,
    which then counts as stated. A value that is not a positive number states
    none.
    """
    for param in params:
        name = str(param.get("name") or "")
        per_second = _TIME_ARGUMENTS.get(name.replace("_", "").lower())
        if per_second is None or param.get("type") not in ("integer", "number"):
            continue
        if "millisecond" in str(param.get("description") or "").lower():
            per_second = 1000
        value = given.get(name)
        if value is None:
            value = _default_number(param)
        stated = 0.0
        if isinstance(value, int | float) and not isinstance(value, bool) and value > 0:
            # Held to a number of seconds no call lasts, so any integer is one.
            stated = float(min(value, 1e12)) / per_second
        return CallTime(name, stated, limit, per_second)
    return CallTime(limit=limit)


# The JSON schema type each ``/mcp/schema`` parameter type is, for a listing.
_JSON_TYPES: dict[str, str] = {
    "string": "string",
    "integer": "integer",
    "number": "number",
    "boolean": "boolean",
    "json": "string",
    "array": "array",
    "object": "object",
}


def tool_name_of_path(path: str) -> str:
    """The tool name an endpoint path becomes: the leading slash dropped, ``/`` read as ``_``."""
    return str(path).lstrip("/").replace("/", "_")


def schema_tool_names(schema: Any) -> list[str]:
    """The tool names this client derives from a server's ``/mcp/schema`` answer."""
    entries = schema.get("tools", []) if isinstance(schema, dict) else []
    names: list[str] = []
    for entry in entries:
        path = str(entry.get("path", "")) if isinstance(entry, dict) else ""
        if path:
            names.append(tool_name_of_path(path))
    return names


def truncation_target(limit: int) -> int:
    """How much of an answer a character cut keeps, so the marker fits the limit."""
    return max(0, int(limit) - len(TRUNCATION_MARKER))


# What Ghidra says, in some builds as bare text, when a call needs a program
# and none is current. Matched as the whole answer, case aside.
NO_PROGRAM_LOADED = "no program loaded"


def no_program_as_error(text: str, tool: str) -> str:
    """``text``, or the failure marker for a bare "No program loaded" answer.

    Ghidra answers a call made with no program current with HTTP 200. The
    JSON form, ``{"error": "No program loaded."}``, is already a failed call
    to the ledger (``tools.errors.error_parts``); a build that answers with the
    bare sentence reached the ledger as a successful call whose output was
    that sentence. It is handed on as the MCP client hands on a tool's error
    reply, with the server's words as the detail. Only an answer that is that
    sentence and nothing else, trimmed and with or without its full stop; any
    other answer, one that merely begins with it included, is returned exactly
    as it came.
    """
    stripped = text.strip()
    if stripped.rstrip(".").strip().lower() == NO_PROGRAM_LOADED:
        return tool_error_marker("tool_returned_error", tool, detail=stripped)
    return text


def _not_in_time(
    exc: httpx.ReadTimeout, waited: float, asked: CallTime | None, ran_out: int | None = None
) -> str:
    """What a call whose answer did not come in time is told: the time waited, and what to ask.

    ``ran_out`` is what the look after it found: how many calls of the tool in
    a row ended so on a server that is up, 0 for one that did not answer the
    look, ``None`` where none was made.
    """
    seconds = f"{waited:.{0 if waited >= 10 else 1}f} s"
    said = f"{type(exc).__name__}: no answer in {seconds}"
    if ran_out == 0 or str(exc) == _LOOK_UNANSWERED:
        return f"{said}; {_LOOK_UNANSWERED}."
    longer = asked.advice() if asked is not None else NO_LONGER_TIME
    if ran_out:
        said = f"{type(exc).__name__}: this call was not finished in {seconds}"
        return f"{said}; {unfinished_said(ran_out)} {longer}"
    return f"{said}. {longer}"


class GhidraHTTPClient:
    """Client that discovers and calls GhidraMCP headless REST endpoints."""

    def __init__(
        self,
        base_url: str,
        auth_token: str = "",
        output_guardrail: Any | None = None,
        max_output_chars: int = 0,
        truncation_ledger: Any | None = None,
        context_budget: Any | None = None,
        long_running_tools: frozenset[str] = frozenset(),
        explicit_call_timeout: float = 0.0,
        categories: Mapping[str, str] | None = None,
        guard: Any | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        # The rule every tool server's guard applies (``ServerGuard.call_timeout``),
        # for this client's own transport: a long-running tool (the open and
        # analysis tools the server's block declares, ``sample_open``) waits as
        # long as Ghidra takes, unless the operator set a per-call budget
        # (``mcp.breaker.call_timeout_seconds``); every other call keeps the
        # client's own request timeout, or the longer time it states itself, as
        # far as the server's limit for one call allows (:class:`CallTime`).
        self._long_running = frozenset(t for t in long_running_tools if t)
        self._explicit_call_timeout = max(0.0, float(explicit_call_timeout or 0.0))
        # The job's breaker and call cap for this server, the one every other
        # tool server's calls go through (``malspark.providers.server_guard``).
        # None outside a job's settings, and every call is then sent as it was.
        self._guard = guard
        # What the server was last seen to do (``may_answer``): when it last
        # answered a request, and whether one made since found it silent.
        self._answered_at = -math.inf
        self._silent = False
        # The tag each tool's description is shown with, as Ghidra's block
        # declares it (``ToolFacts.category``).
        self._categories = dict(categories or {})
        # Callers pass a plain string (``SecretStr.get_secret_value()`` already
        # unwrapped at the config boundary); stored plain here too, since this
        # client builds the header string itself.
        self.auth_token = auth_token
        self._tools: list[BaseTool] = []
        self._schema: list[dict[str, Any]] = []
        self._output_guardrail = output_guardrail
        # Zero is the ordinary case and means "ask the budget below". A
        # positive number is the operator's own cap and wins over it.
        self._max_output_chars = max_output_chars
        # Optional TruncationLedger (pitfall P6); None disables counting. This is
        # the production Ghidra transport, so this is where the numbers come from.
        self._truncation_ledger = truncation_ledger
        # The job's context budget, which knows the window the served model has
        # and what the conversation currently holds. None outside a job, and the
        # conservative window then answers.
        self._context_budget = context_budget
        # Single long-lived AsyncClient — re-using the connection pool across
        # tool calls cuts TLS/TCP handshake overhead and avoids the previous
        # "new client per tool call" anti-pattern.
        self._http: httpx.AsyncClient | None = None

    def may_answer(self, tool: str) -> bool:
        """Whether a call of ``tool`` would be sent now, to a server not last seen silent."""
        return not self._silent and (self._guard is None or self._guard.refusal(tool) is None)

    def _heard(self) -> None:
        """The server answered a request, whatever it said."""
        self._answered_at = time.monotonic()
        self._silent = False

    def _not_heard(self, since: float) -> None:
        """A request made at ``since`` found the server silent, unless it answered another after."""
        if self._answered_at < since:
            self._silent = True

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.auth_token}"} if self.auth_token else {}

    async def _get_http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(
                timeout=REQUEST_WAIT_SECONDS, headers=self._auth_headers()
            )
        return self._http

    async def aclose(self) -> None:
        """Close the underlying httpx client (idempotent)."""
        if self._http is not None:
            try:
                await self._http.aclose()
            finally:
                self._http = None

    async def initialize(self) -> None:
        """Fetch /mcp/schema and build LangChain tools."""
        client = await self._get_http()
        resp = await client.get(f"{self.base_url}/mcp/schema")
        resp.raise_for_status()
        schema = resp.json()

        self._schema = schema.get("tools", [])
        for tool_def in self._schema:
            lc_tool = self._create_langchain_tool(tool_def)
            self._tools.append(lc_tool)

        logger.info(
            "GhidraHTTPClient loaded %d tools from %s",
            len(self._tools),
            self.base_url,
        )

    def get_tools(self) -> list[BaseTool]:
        """Return the list of LangChain tools."""
        return self._tools

    def tool_definitions(self) -> list[dict[str, Any]]:
        """The server's ``/mcp/schema`` entries as MCP tool definitions, as a listing gives them.

        Each entry's tool name (:func:`tool_name_of_path`), its description
        and an ``inputSchema`` of its parameters (each one's JSON type, and
        the required ones), so what the platform reads of a listed tool
        (``core.derived_declarations``) reads this server's tools as it reads
        any MCP server's. The HTTP ``method`` is left out: the server serves
        reads by ``POST`` and changes by ``GET`` alike, so it says nothing of
        whether a call changes the program.
        """
        out: list[dict[str, Any]] = []
        for entry in self._schema:
            if not isinstance(entry, dict) or not entry.get("path"):
                continue
            properties: dict[str, Any] = {}
            required: list[str] = []
            for param in entry.get("params") or []:
                if not isinstance(param, dict) or not param.get("name"):
                    continue
                name = str(param["name"])
                ptype = str(param.get("type") or "string")
                properties[name] = {"type": _JSON_TYPES.get(ptype, "string")}
                if param.get("required"):
                    required.append(name)
            out.append(
                {
                    "name": tool_name_of_path(str(entry["path"])),
                    "description": str(entry.get("description") or ""),
                    "inputSchema": {
                        "type": "object",
                        "properties": properties,
                        "required": required,
                    },
                }
            )
        return out

    def _create_langchain_tool(self, tool_def: dict[str, Any]) -> BaseTool:
        """Convert a GhidraMCP schema entry into a LangChain StructuredTool."""
        path: str = tool_def["path"]
        method: str = tool_def.get("method", "GET").upper()
        description: str = tool_def.get("description", f"Call {path}")
        params: list[dict[str, Any]] = tool_def.get("params", [])

        # A category tag in front of the full description lets the model scan
        # tool families quickly.
        description = self._tag_description(path, description)

        # Build Pydantic args schema
        properties: dict[str, tuple[Any, Any]] = {}
        for p in params:
            name: str = p["name"]
            ptype: str = p.get("type", "string")
            required: bool = p.get("required", False)

            type_mapping = {
                "string": str,
                "integer": int,
                "number": float,
                "boolean": bool,
                "json": str,
                "array": list,
                "object": dict,
            }
            py_type = type_mapping.get(ptype, Any)
            default_val = ... if required else None
            properties[name] = (py_type, default_val)

        # An optional parameter given ``null`` is the parameter left out
        # (``agents.null_arguments``): it takes its default, ``None``, which
        # ``_call_endpoint`` does not send, so Ghidra applies its own. A
        # required one given ``null`` is refused as before.
        args_schema = argument_model(
            f"GhidraTool_{path.lstrip('/').replace('/', '_')}Schema",
            properties,
            params_rules(params),
        )

        async def arun_tool(
            _path: str = path,
            _method: str = method,
            _params: list[dict[str, Any]] = params,
            **kwargs: Any,
        ) -> str:
            return await self._call_endpoint(_path, _method, _params, kwargs)

        # Use the last path segment as a concise name
        tool_name = tool_name_of_path(path)

        return StructuredTool.from_function(
            func=None,
            coroutine=arun_tool,
            name=tool_name,
            description=description,
            args_schema=args_schema,
            metadata={CLIENT_METADATA_KEY: client_token(self)},
        )

    async def _send(
        self,
        method: str,
        url: str,
        query: dict[str, Any],
        body: dict[str, Any],
        tool: str,
        path: str,
        timeout: Any,
        *,
        on_failure: Any = None,
        asked: CallTime | None = None,
        on_life: Callable[[], None] | None = None,
        still_there: Callable[[], Awaitable[int]] | None = None,
    ) -> str:
        """One request, as the answer a model reads; ``on_failure`` hears of a transport failure.

        ``asked`` is the time the call asks for and may be given: a longer
        wait than the ordinary one is held by :meth:`_while_it_answers`, which
        tells ``on_life`` each time the server is seen to answer, and an
        answer that did not come in time says what may be asked for.
        ``still_there`` is asked once when the call's time is over, where no
        look has just gone unanswered, and gives the count :func:`_not_in_time`
        reads: a server that answers it did not fail the call, and
        ``on_failure`` hears nothing.
        """
        client = await self._get_http()
        wait = asked.wait() if asked is not None else 0.0
        longer = wait > REQUEST_WAIT_SECONDS
        if longer:
            timeout = httpx.Timeout(REQUEST_WAIT_SECONDS, read=None)
        began = time.monotonic()
        try:
            if method == "POST":
                request = client.post(
                    url,
                    params=query,
                    json=body,
                    headers={"Content-Type": "application/json"},
                    timeout=timeout,
                )
            else:
                request = client.get(url, params=query, timeout=timeout)
            resp = await (self._while_it_answers(request, wait, on_life) if longer else request)
            self._heard()
            resp.raise_for_status()
            return no_program_as_error(resp.text, tool)
        except httpx.HTTPStatusError as exc:
            return tool_error_marker(
                "http_status",
                tool,
                status=str(exc.response.status_code),
                path=path,
                detail=" ".join(exc.response.text.split())[:SERVER_WORDS_LIMIT],
            )
        except httpx.RequestError as exc:
            waited = time.monotonic() - began
            ran_out: int | None = None
            if (
                still_there is not None
                and isinstance(exc, httpx.ReadTimeout)
                and str(exc) != _LOOK_UNANSWERED
            ):
                ran_out = await still_there()
            if on_failure is not None and not ran_out:
                on_failure(exc)
            # An answer that did not come in time, or a pool with no connection
            # free, says nothing of whether the server is there; no connection does.
            if not isinstance(exc, httpx.ReadTimeout | httpx.PoolTimeout):
                self._not_heard(began)
            fields = {"type": type(exc).__name__, "path": path}
            if isinstance(exc, httpx.ReadTimeout):
                fields["detail"] = _not_in_time(exc, waited, asked, ran_out)
            return tool_error_marker("request_failed", tool, **fields)

    async def _while_it_answers(
        self,
        request: Awaitable[httpx.Response],
        wait: float,
        on_life: Callable[[], None] | None = None,
    ) -> httpx.Response:
        """``request``'s response, waited for ``wait`` seconds while the server is seen to answer.

        Before each stretch as long as the ordinary wait is over, the server is
        asked for its listing. One that answers is at work on the request and
        is waited for further; one that does not is given up when the ordinary
        wait ends, so a longer time is only ever spent on a server that is up.

        ``wait`` is a total, from the sending to the end of the answer, where
        the ordinary wait is one for each read: an answer that arrives in
        pieces is given up when it is over, though a piece came just before.
        """
        began = time.monotonic()
        task = asyncio.ensure_future(request)
        try:
            while (left := wait - (time.monotonic() - began)) > 0:
                stretch = time.monotonic() + REQUEST_WAIT_SECONDS
                await asyncio.wait(
                    {task}, timeout=min(left, REQUEST_WAIT_SECONDS - LIVENESS_SECONDS)
                )
                if task.done():
                    return task.result()
                if wait <= time.monotonic() - began:
                    break
                answers = await self._look()
                if not answers:
                    # Refused at once or not, the request has its whole ordinary wait.
                    await asyncio.wait({task}, timeout=max(0.0, stretch - time.monotonic()))
                if task.done():
                    return task.result()
                if not answers:
                    raise httpx.ReadTimeout(_LOOK_UNANSWERED)
                if on_life is not None:
                    on_life()
            raise httpx.ReadTimeout("")
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def _look(self) -> bool:
        """:meth:`_answers`, one at a time for all of the job's calls to this server."""
        return await (
            self._answers() if self._guard is None else self._guard.answers_now(self._answers)
        )

    async def _answers(self) -> bool:
        """Whether the server answers a request for its listing, with any status, right now."""
        client = await self._get_http()
        began = time.monotonic()
        try:
            async with asyncio.timeout(LIVENESS_SECONDS):
                await client.get(f"{self.base_url}{LISTING_PATH}")
        except (httpx.HTTPError, TimeoutError):
            self._not_heard(began)
            return False
        self._heard()
        return True

    async def _send_guarded(
        self,
        guard: Any,
        method: str,
        url: str,
        query: dict[str, Any],
        body: dict[str, Any],
        tool: str,
        path: str,
        timeout: Any,
        asked: CallTime | None = None,
    ) -> str:
        """:meth:`_send` through the server's breaker and call cap.

        A server that answered, even with its own error status, is up; a
        request that never got an answer counts toward the rest, as it does
        for every other tool server, unless the server answers a request for
        its listing when the call's time is over (:meth:`_look`): then it is
        up, and that ends a rest as any answer does. A sent call its caller's
        budget cut off counts as one the server did not answer, unless the tool is
        long-running (it has no clock of its own, so its caller stopping is no
        verdict on the server); one cancelled while it queued for a slot was
        never sent and is nothing. A trial after a rest that is still at work
        when the server answers something else ends the rest there: the other
        calls do not wait out its longer time.
        """
        refused, trial = guard.admit(tool)
        if refused is not None:
            return str(refused)
        sent = False
        settled = False
        ran_out = 0

        async def still_there() -> int:
            nonlocal ran_out
            if await self._look():
                ran_out = guard.ran_out(tool)
            return ran_out

        def failed(exc: BaseException) -> None:
            nonlocal settled
            reason = transport_failure(exc)
            if reason is not None:
                guard.failed(reason, trial=trial)
                settled = True

        def lives() -> None:
            nonlocal trial
            if trial:
                guard.answered()
                trial = False

        try:
            async with guard.slot():
                if not trial:
                    refused, trial = guard.admit(tool)
                    if refused is not None:
                        return str(refused)
                sent = True
                output = await self._send(
                    method,
                    url,
                    query,
                    body,
                    tool,
                    path,
                    timeout,
                    on_failure=failed,
                    asked=asked,
                    on_life=lives,
                    still_there=still_there,
                )
                if not settled:
                    guard.answered()
                    settled = True
                return output
        except BaseException as exc:
            if not settled:
                if (
                    sent
                    and isinstance(exc, asyncio.CancelledError)
                    and not guard.long_running(tool)
                ):
                    guard.failed("the call did not finish within its caller's budget", trial=trial)
                else:
                    guard.abandoned(trial=trial)
            raise
        finally:
            if sent and not ran_out:
                guard.ended(tool)

    async def _call_endpoint(
        self,
        path: str,
        method: str,
        param_defs: list[dict[str, Any]],
        kwargs: dict[str, Any],
    ) -> str:
        """Execute a single HTTP request against a GhidraMCP endpoint."""
        url = f"{self.base_url}{path}"
        query: dict[str, Any] = {}
        body: dict[str, Any] = {}

        for pdef in param_defs:
            pname = pdef["name"]
            psource = pdef.get("source", "query")
            if pname in kwargs and kwargs[pname] is not None:
                if psource == "body":
                    body[pname] = kwargs[pname]
                else:
                    query[pname] = kwargs[pname]

        tool = path.lstrip("/").replace("/", "_")
        timeout: Any = httpx.USE_CLIENT_DEFAULT
        guard = self._guard
        asked: CallTime | None = None
        if tool in self._long_running:
            timeout = self._explicit_call_timeout or None
        else:
            # With no guard only a limit the operator set is known: a stated
            # time past it, or with none, does not lengthen the wait.
            limit = guard.call_limit(tool) if guard is not None else self._explicit_call_timeout
            asked = call_time(param_defs, kwargs, limit)
        if guard is None:
            output = await self._send(method, url, query, body, tool, path, timeout, asked=asked)
        else:
            output = await self._send_guarded(
                guard, method, url, query, body, tool, path, timeout, asked
            )

        if path == "/load_program":
            await self._activate_loaded_program(output)

        # On a thread: shortening a large answer is CPU-bound and synchronous,
        # and this is a coroutine serving an agent.
        narrowing = narrowing_arguments(pdef["name"] for pdef in param_defs)
        return await asyncio.to_thread(self._apply_output_guardrail, output, narrowing)

    async def _activate_loaded_program(self, load_output: str) -> None:
        """Make a freshly loaded program the *current* one.

        ``load_program`` imports the binary and reports success, but it only
        sets Ghidra's current program when nothing is current yet — the first
        load after a restart. Every later load leaves the server looking at the
        first binary of the container's lifetime, so an agent that loads its
        sample and then decompiles, lists imports or walks the call graph is
        reading a different file entirely, with no error anywhere to say so.

        Measured 2026-08-10: two samples of 241 KB and 139 KB yielded call
        graphs identical to the character until this call was added.

        Best-effort by construction. A stale current program is a wrong answer;
        an exception raised here would be a failed analysis, which is worse.
        """
        from malspark.providers.static.ghidra.program import (
            program_name_from_load,
            switch_is_confirmed,
        )

        name = program_name_from_load(load_output)
        if not name:
            return
        try:
            text = await self._switch_program(name)
            if not switch_is_confirmed(text, name):
                logger.warning(
                    "Ghidra switch_program did not confirm '%s' (%s) — subsequent tool "
                    "calls may read the previously loaded program.",
                    name,
                    text[:160],
                )
        except Exception as exc:  # noqa: BLE001 — never fail an analysis over this
            logger.warning("Ghidra switch_program failed for '%s' (non-fatal): %s", name, exc)

    async def _switch_program(self, name: str) -> str:
        """The answer of ``switch_program`` for ``name``, through the guard when there is one."""
        from malspark.providers.static.ghidra.program import SWITCH_PARAM, SWITCH_PATH

        tool = SWITCH_PATH.lstrip("/").replace("/", "_")
        url = f"{self.base_url}{SWITCH_PATH}"
        query = {SWITCH_PARAM: name}
        if self._guard is None:
            client = await self._get_http()
            resp = await client.post(
                url, params=query, json={}, headers={"Content-Type": "application/json"}
            )
            return resp.text
        return await self._send_guarded(
            self._guard, "POST", url, query, {}, tool, SWITCH_PATH, httpx.USE_CLIENT_DEFAULT
        )

    def _tag_description(self, path: str, description: str) -> str:
        """Prefix the description with its category tag; the text itself is kept whole.

        The tag Ghidra's block declares for the tool, else the one its name's
        first word gives (``core.undeclared_tools.category_tag``).
        """
        from malspark.core.undeclared_tools import category_tag

        name = path.lstrip("/").replace("/", "_")
        clean = " ".join(description.split())
        return f"[{category_tag(name, self._categories.get(name, ''))}] {clean}"

    def _charge_overage(self, kept: int, limit: int) -> str:
        """Charge what a result is longer than the cap it was measured against.

        The budget reserved ``limit`` when it granted the cap, and two branches
        can hand back more than that: the character cut appends its marker
        after cutting, and a summariser may legitimately expand a short input.
        Twenty characters a call sounds like nothing and is not — within one
        model turn, where no measurement intervenes, every granted answer leaks
        its marker, and the run's own account of what the conversation holds
        drifts from what is in it. The ledger already records the real length;
        this makes the budget agree with it.

        Returns nothing useful; it is called for the charge.
        """
        from malspark.llm.context_window import ContextBudget

        budget = getattr(self, "_context_budget", None)
        over = max(0, int(kept) - int(limit))
        if over and isinstance(budget, ContextBudget):
            budget.charge(over)
        return ""

    def _no_room(self, chars_in: int) -> str:
        """The sentence a conversation with no room left gets, said once.

        Charged to the budget, because it is text that enters the conversation
        like any answer, and the agent is marked so its tool phase ends rather
        than paying for this sentence on every remaining round.

        Withheld when it would not fit, on the same rule as the shorter line a
        later call gets: a conversation already at its budget took a constant
        few hundred characters to be told it had none, which is the one claim
        this design makes about its own text and has to hold for the long
        sentence as well as the short one. The agent is marked either way —
        the phase ends whether or not there was room to say so.
        """
        from malspark.llm.context_window import ContextBudget, no_room_sentence

        said = no_room_sentence(chars_in)
        budget = getattr(self, "_context_budget", None)
        if not isinstance(budget, ContextBudget):
            return said
        budget.note_no_room()
        if not budget.room_for(len(said)):
            return ""
        budget.charge(len(said))
        return said

    def _apply_output_guardrail(self, output: str, narrowing: Sequence[str] = ()) -> str:
        """Limit tool output size to prevent LLM context overflow.

        The limit is ``_max_output_chars`` when the operator set one, and
        otherwise what the served model's context window has left for one
        answer at this moment (``malspark.llm.context_window.output_limit``),
        read once so the whole of one call's decision is taken against one
        number.

        A limit of zero is not "cut to nothing": it is the conversation having
        no room left for a tool answer at all. The model is handed one sentence
        saying so — a deterministic fact about this conversation — and the call
        is said to be cut (``note_answer_not_shown``), so its ledger entry is
        recorded as cut rather than as a successful empty answer.

        ``narrowing`` names this tool's own arguments that reach what a
        shortening leaves out. The recorder appends a sentence naming them to a
        shortened answer, and the room that sentence needs is kept back here
        through the same ``shorten_target`` the MCP toolkit uses, so the claim
        that an answer and its notice fit the limit holds on both tool paths.

        Every outcome is recorded on ``_truncation_ledger`` when one is attached,
        including the pass-through: pitfall P6 asks for truncation *frequency*,
        and a frequency needs its denominator.

        A JSON answer over the limit only because of its whitespace is handed
        over whole, written without it, and counted as ``compacted``; only a
        compact form that still does not fit is shortened.

        A JSON object is shortened as a document: elements come off the end of
        its largest lists, then characters off the end of its largest long
        strings, until it fits, and one reserved key says what was left out
        (``malspark.agents.output_shortening``). A cut made in characters ends a
        document mid-array, which reaches the model as a prefix it cannot read
        the metadata of and the ledger as prose with no ``structured`` at all.

        This runs **before** the summariser, and for a JSON object it is the
        better of the two: the summariser answers in English prose, and prose
        is exactly what leaves the record with nothing structured in it. A
        decompilation that arrives as plain text still reaches the summariser
        and then the character cut, which keeps back the room of the
        completeness line the recorder appends to a cut answer
        (``schemas.answer_completeness.cut_line_room``).
        """
        from malspark.agents.output_shortening import shorten_json_document, shorten_target
        from malspark.agents.tool_fence import cut_length, view_room
        from malspark.core.truncation_ledger import record_guardrail_outcome
        from malspark.llm.context_window import (
            note_answer_line_room,
            note_answer_not_shown,
            note_answer_whole,
            output_limit,
        )
        from malspark.schemas.answer_completeness import cut_line_room, shortened_line_room

        chars_in = len(output)
        limit = output_limit(self._max_output_chars, self._context_budget)

        if limit <= 0:
            note_answer_whole(output)
            note_answer_not_shown(chars_in)
            said = self._no_room(chars_in)
            record_guardrail_outcome(
                self._truncation_ledger,
                chars_in=chars_in,
                chars_kept=len(said),
                over_limit=True,
                no_room=True,
                limit=limit,
            )
            return said

        # An answer is shown through one view (``agents.tool_fence``): a text
        # answer fenced, a JSON one with its raw breaks escaped. The answer and
        # what the view adds together are what has to fit.
        fence = view_room(output)
        if chars_in + fence <= limit:
            record_guardrail_outcome(
                self._truncation_ledger,
                chars_in=chars_in,
                chars_kept=chars_in,
                over_limit=False,
                limit=limit,
            )
            return output

        # The answer as the tool gave it, for the call's entry to keep whole
        # when what follows cuts it (``schemas.evidence_spill``).
        note_answer_whole(output)
        logger.warning(
            "Ghidra tool output exceeds limit (%d > %d chars). Applying guardrail.",
            chars_in,
            limit,
        )

        # The completeness line under a shortened document is kept back from
        # the shortening's target as its sentence is, so the answer, the
        # sentence and the line together are inside the limit; the compact
        # form is still measured against the limit itself.
        # Kept back only while the shortening still has a target left;
        # otherwise the line is charged by the recorder.
        target = shorten_target(limit, narrowing) - shortened_line_room(output, narrowing)
        line_kept_back = target >= 1
        if not line_kept_back:
            target = shorten_target(limit, narrowing)
        attempt = shorten_json_document(output, target, cap=limit)
        if attempt.shortened and line_kept_back:
            note_answer_line_room()
        if attempt.compacted:
            record_guardrail_outcome(
                self._truncation_ledger,
                chars_in=chars_in,
                chars_kept=len(attempt.text),
                over_limit=True,
                compacted=True,
                limit=limit,
            )
            return attempt.text
        if attempt.shortened:
            self._charge_overage(len(attempt.text), limit)
            record_guardrail_outcome(
                self._truncation_ledger,
                chars_in=chars_in,
                chars_kept=len(attempt.text),
                over_limit=True,
                shortened=True,
                limit=limit,
            )
            return attempt.text

        if self._output_guardrail is not None:
            try:
                summarised: str = self._output_guardrail(output)
            except Exception as exc:
                logger.warning("Output guardrail failed: %s - falling back to truncation.", exc)
            else:
                # The completeness line the recorder appends to a cut answer
                # (``schemas.answer_completeness``) enters the conversation too.
                self._charge_overage(
                    len(summarised) + view_room(summarised) + cut_line_room(chars_in, narrowing),
                    limit,
                )
                note_answer_line_room()
                record_guardrail_outcome(
                    self._truncation_ledger,
                    chars_in=chars_in,
                    chars_kept=len(summarised),
                    over_limit=True,
                    summarised=True,
                    limit=limit,
                )
                return summarised

        # The kept part is text and fenced: the fence and the escapes inside
        # the kept part, never the whole answer's, are kept back, and so is the
        # completeness line the recorder appends to it, so the answer and the
        # line together are inside the limit.
        # Kept back only while some of the answer still fits beside it; a
        # limit too small for both keeps the answer's place, as it always
        # did, and the recorder charges the line instead.
        room = cut_line_room(chars_in, narrowing)
        kept = cut_length(output, max(0, truncation_target(limit) - room))
        if kept > 0:
            note_answer_line_room()
        else:
            kept = cut_length(output, truncation_target(limit))
        result = output[:kept] + TRUNCATION_MARKER
        self._charge_overage(len(result) + view_room(result), limit)
        record_guardrail_outcome(
            self._truncation_ledger,
            chars_in=chars_in,
            chars_kept=len(result),
            over_limit=True,
            hard_truncated=True,
            shortening_timed_out=attempt.timed_out,
            limit=limit,
        )
        return result
