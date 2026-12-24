"""The process a launcher became is claimed by the attach that started it, and only when certain.

A launcher runs another argv under the pid it was started with. The new child
that leads a session of its own and was handed the attach's environment is
that process; with two such children none is claimed, since a signal goes only
to a process known to be the handle's.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from malspark.core.config import MCPServerConfig
from malspark.providers import servers
from malspark.providers.servers import ServerHandle

pytestmark = [
    pytest.mark.posix,
    pytest.mark.skipif(not Path("/proc/self/task").is_dir(), reason="needs a process table"),
]

NAME = "MALSPARK_TEST_HANDED"


@pytest.fixture
def started() -> Iterator[list[subprocess.Popen[bytes]]]:
    held: list[subprocess.Popen[bytes]] = []
    yield held
    for process in held:
        process.kill()
        process.wait(10)


def _child(*, session: bool = True, handed: bool = True) -> subprocess.Popen[bytes]:
    env = {"PATH": os.environ.get("PATH", ""), **({NAME: "1"} if handed else {})}
    process = subprocess.Popen(  # noqa: S603
        ["/bin/sleep", "60"], start_new_session=session, env=env
    )
    # The environment and argv are the program's own once it was executed.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if Path(f"/proc/{process.pid}/cmdline").read_bytes().startswith(b"/bin/sleep"):
            break
        time.sleep(0.01)
    return process


@pytest.fixture
def handle() -> Iterator[ServerHandle]:
    made = ServerHandle("kit", MCPServerConfig(transport="stdio", command="launcher"))
    made._launch_argv = ("launcher", "server")
    made._launch_env_names = (NAME,)
    yield made
    made._release_claims()


def test_the_one_child_that_fits_is_claimed(
    handle: ServerHandle, started: list[subprocess.Popen[bytes]]
) -> None:
    before = servers._own_child_pids()
    started += [_child(), _child(session=False), _child(handed=False)]
    handle._claim_a_launcher_s_child(before)
    assert handle._child_pids == (started[0].pid,)
    assert handle._launcher_child == started[0].pid


def test_of_two_that_fit_neither_is(
    handle: ServerHandle, started: list[subprocess.Popen[bytes]]
) -> None:
    before = servers._own_child_pids()
    started += [_child(), _child()]
    handle._claim_a_launcher_s_child(before)
    assert handle._child_pids == () and handle._launcher_child is None


def test_a_child_from_before_the_attach_is_not(
    handle: ServerHandle, started: list[subprocess.Popen[bytes]]
) -> None:
    started.append(_child())
    handle._claim_a_launcher_s_child(servers._own_child_pids())
    assert handle._child_pids == ()
