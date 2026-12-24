"""Whether the model calls of this process are traced, and the one place the platform switches it.

The tracing library decides from the process environment alone: the first
non-empty of ``LANGSMITH_TRACING_V2`` and ``LANGCHAIN_TRACING_V2``, else of
``LANGSMITH_TRACING`` and ``LANGCHAIN_TRACING``, and tracing is on when that
value is ``true`` (:func:`tracing_in_environment` reads it the same way). The
setting ``langchain_tracing_v2`` is the platform's switch, and a job turns it
into the environment through :func:`apply_tracing_setting`.

The environment is the process's, shared by every job the process runs, so
the switch is undone as well as made: a job with the setting off puts every
variable the platform set back to what the environment held before the
platform first set it, unsetting what the platform added and never clearing
what the operator's own environment holds. The library also keeps one client,
made with the key and the address of its first use; it is let go where either
changed, so no job is sent under an earlier job's. An environment that traces with
the setting off is said in a warning, and the run's disclosure block reads
the effective state (``analysis.disclosure``), not the setting alone.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Mapping, MutableMapping
from typing import Any

from malspark.core.logger import logger

# The variables the tracing library reads, in the order it reads them.
TRACING_V2_NAMES: tuple[str, ...] = ("LANGSMITH_TRACING_V2", "LANGCHAIN_TRACING_V2")
TRACING_NAMES: tuple[str, ...] = ("LANGSMITH_TRACING", "LANGCHAIN_TRACING")
# What decides whom a client of the library sends to, and as whom.
KEY_NAMES: tuple[str, ...] = ("LANGSMITH_API_KEY", "LANGCHAIN_API_KEY")
ADDRESS_NAMES: tuple[str, ...] = (
    "LANGSMITH_ENDPOINT",
    "LANGCHAIN_ENDPOINT",
    "LANGSMITH_RUNS_ENDPOINTS",
)
# What the platform writes when the setting is on.
PLATFORM_NAMES: tuple[str, ...] = ("LANGCHAIN_TRACING_V2", "LANGCHAIN_PROJECT", "LANGCHAIN_API_KEY")

_LOCK = threading.Lock()
# What the environment held for each of ``PLATFORM_NAMES`` before the platform
# first set them; ``None`` while the platform has set nothing.
_BEFORE: dict[str, str | None] | None = None
# The key and the address in force when the setting was last applied; ``None``
# before the first.
_IN_FORCE: tuple[str | None, ...] | None = None
# How long a client that was let go may take to send what it still holds.
_LAST_SENDS_SECONDS = 60.0


def _first(environ: Mapping[str, str], names: tuple[str, ...]) -> str:
    for name in names:
        value = environ.get(name)
        if value is not None and value.strip() != "":
            return value
    return ""


def tracing_in_environment(environ: Mapping[str, str] | None = None) -> bool:
    """Whether ``environ`` (the process's by default) turns tracing on, as the library reads it."""
    held = os.environ if environ is None else environ
    return (_first(held, TRACING_V2_NAMES) or _first(held, TRACING_NAMES)) == "true"


def _forget_the_library_reading() -> None:
    """Make the tracing library read the environment again. Never raises.

    It caches each variable it reads, and the project beside them, so a
    variable changed after its first read would otherwise go unseen for the
    life of the process.
    """
    for cached in ("get_env_var", "get_tracer_project"):
        try:
            from langsmith import utils as library

            clear = getattr(getattr(library, cached, None), "cache_clear", None)
            if callable(clear):
                clear()
        except Exception as exc:  # noqa: BLE001 — a library that is absent traces nothing
            logger.debug("tracing: %s was not refreshed (%s).", cached, type(exc).__name__)


def _sends_as(environ: Mapping[str, str]) -> tuple[str | None, ...]:
    """The key and the address a client made from ``environ`` would send with."""
    return tuple(environ.get(name) for name in (*KEY_NAMES, *ADDRESS_NAMES))


def _send_what_is_held(client: Any) -> None:
    """Let a client that is no longer used send what it still holds. Never raises."""
    try:
        try:
            client.flush(timeout=_LAST_SENDS_SECONDS)
        except TypeError:  # A library whose flush takes no limit.
            client.flush()
    except Exception as exc:  # noqa: BLE001 — a trace that is lost fails no job
        logger.debug("tracing: the earlier client was not flushed (%s).", type(exc).__name__)


def _let_the_held_client_go() -> None:
    """Have the library make its next client from the environment as it is now. Never raises.

    The one it holds sends what it still has under its own key, in a thread of
    its own, so the job that starts does not wait for the service.
    """
    try:
        from langsmith import run_trees as library
    except Exception as exc:  # noqa: BLE001 — a library that is absent holds no client
        logger.debug("tracing: no client to let go (%s).", type(exc).__name__)
        return
    client = getattr(library, "_CLIENT", None)
    if client is None:
        return
    try:
        library.configure(client=None)
    except Exception as exc:  # noqa: BLE001 — a library without it is told directly below
        logger.debug("tracing: the library was not configured (%s).", type(exc).__name__)
    try:
        if getattr(library, "_CLIENT", None) is client:
            library._CLIENT = None
        threading.Thread(
            target=_send_what_is_held, args=(client,), name="tracing-last-sends", daemon=True
        ).start()
    except Exception as exc:  # noqa: BLE001 — tracing never fails a job
        logger.debug("tracing: the earlier client was not flushed (%s).", type(exc).__name__)


def _put(held: MutableMapping[str, str], name: str, value: str | None) -> None:
    """Set ``name``, or unset it where there is no value."""
    if value is None:
        held.pop(name, None)
    else:
        held[name] = value


def apply_tracing_setting(
    enabled: bool,
    *,
    project: str = "",
    api_key: str = "",
    environ: MutableMapping[str, str] | None = None,
) -> bool:
    """Turn the setting into the environment, or undo what the platform set. Answer the effect.

    On: the variables are saved, once, as the environment held them, and set;
    a project or a key this job does not give is what the environment held, not
    what an earlier job gave.
    Off: each variable the platform set is put back as it was before, unset
    where it was absent. The answer is whether tracing is on afterwards, as
    the library reads the environment; with the setting off and tracing still
    on, the environment's own variables turned it on, which is said in a
    warning.
    """
    global _BEFORE, _IN_FORCE
    held = os.environ if environ is None else environ
    with _LOCK:
        in_force = _IN_FORCE or _sends_as(held)
        if enabled:
            if _BEFORE is None:
                _BEFORE = {name: held.get(name) for name in PLATFORM_NAMES}
            held["LANGCHAIN_TRACING_V2"] = "true"
            for name, value in (("LANGCHAIN_PROJECT", project), ("LANGCHAIN_API_KEY", api_key)):
                _put(held, name, value or _BEFORE[name])
        elif _BEFORE is not None:
            for name, before in _BEFORE.items():
                _put(held, name, before)
            _BEFORE = None
        _forget_the_library_reading()
        if environ is None:  # The library reads the process's environment alone.
            _IN_FORCE = _sends_as(held)
            if _IN_FORCE != in_force:
                _let_the_held_client_go()
        traced = tracing_in_environment(held)
    if not enabled and traced:
        logger.warning(
            "LangSmith tracing is on through the process environment while "
            "langchain_tracing_v2 is off: every prompt and answer of this job is sent to the "
            "tracing service, and the run's disclosure block says so."
        )
    return traced


def forget_saved_environment() -> None:
    """Drop what was saved of the environment. For a test that sets the variables itself."""
    global _BEFORE, _IN_FORCE
    with _LOCK:
        _BEFORE = _IN_FORCE = None
