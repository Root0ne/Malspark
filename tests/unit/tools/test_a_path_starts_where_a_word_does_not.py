"""A slash inside a word separates a list or a relative path and starts no path of its own."""

from __future__ import annotations

import pytest

from malspark.tools.strings import _PATH_RE
from tests.linear_cost import assert_scales_grown


def _paths(text: str) -> list[str]:
    return [found.decode() for found in _PATH_RE.findall(text.encode())]


@pytest.mark.parametrize(
    "text", ["output/error/progress line", "src/core/main.c", "and/or/not", "v1.2/a/b"]
)
def test_the_tail_of_a_word_list_is_no_path(text: str) -> None:
    assert _paths(text) == []


@pytest.mark.parametrize(
    ("text", "path"),
    [
        ("/etc/cron.d/job", "/etc/cron.d/job"),
        ("log=/var/log/a.log", "/var/log/a.log"),
        ("~/.ssh/known_hosts", "/.ssh/known_hosts"),
        ("$HOME/.config/a/b", "/.config/a/b"),
        (r"C:\Users\a\b.exe", r"C:\Users\a\b.exe"),
        ("in/out /etc/hosts", "/etc/hosts"),
    ],
)
def test_a_path_that_starts_a_word_is_read_whole(text: str, path: str) -> None:
    assert _paths(text) == [path]


def test_a_long_list_costs_in_step_with_its_length() -> None:
    assert_scales_grown(lambda n: b"a/" * n + b"/" * n, 2_000, _PATH_RE.findall)
