"""A parametrized test's id has at most 100 characters, whatever values it is built from.

pytest writes the running test's id into an environment variable, and Windows
refuses one over 32,767 characters: a test over a longer text failed there
before its first line ran. ``tests/conftest.py`` cuts a long id to its start
and a digest of the whole.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TEXT = "a hostile text, " * 10_000


def _id(request: pytest.FixtureRequest) -> str:
    """The running test's id, which pytest has also put into the environment."""
    nodeid = str(request.node.nodeid)
    assert os.environ["PYTEST_CURRENT_TEST"] == f"{nodeid} (call)"
    return nodeid.partition("[")[2].removesuffix("]")


# The digests are written out here: an id is the same in every run, on every system.
@pytest.mark.parametrize("text", [TEXT, f"{TEXT}and its end"])
def test_two_long_values_with_one_start_keep_ids_of_their_own(
    request: pytest.FixtureRequest, text: str
) -> None:
    digest = "3e158a85fcb2" if text == TEXT else "0e6fc18107ce"
    assert _id(request) == f"{TEXT[:87]}~{digest}"


@pytest.mark.parametrize("left", ["l" * 60])
@pytest.mark.parametrize("right", ["r" * 60])
def test_values_that_are_long_only_together_are_cut(
    request: pytest.FixtureRequest, left: str, right: str
) -> None:
    assert _id(request) == f"{right}-{left[:26]}~15bc16e368b4"


@pytest.mark.parametrize(
    "length", [pytest.param(100, id="w" * 100), pytest.param(101, id="w" * 101)]
)
def test_an_id_written_by_hand_is_cut_only_past_the_limit(
    request: pytest.FixtureRequest, length: int
) -> None:
    assert len(_id(request)) == 100
    assert ("~" in _id(request)) is (length > 100)


@pytest.mark.parametrize("text", [TEXT])
def test_the_short_id_selects_its_test_on_the_command_line(
    request: pytest.FixtureRequest, text: str
) -> None:
    # The argument is this test's own id, given as a list: no shell reads it.
    # nosemgrep: python.django.security.injection.command.subprocess-injection.subprocess-injection
    found = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", request.node.nodeid],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert found.stdout.splitlines()[0] == request.node.nodeid, found.stdout + found.stderr
