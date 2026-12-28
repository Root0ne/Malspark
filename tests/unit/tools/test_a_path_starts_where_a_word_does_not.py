"""A slash inside a word separates a list or a relative path and starts no path of its own.

A variable, a home, a format verb or a one-letter option before the slash is no word, dots
alone are none, and a system directory starts a path behind any word: a program may store
its literals end to end.
"""

from __future__ import annotations

import pytest

from malspark.tools.ioc_spans import string_iocs_with_spans
from malspark.tools.strings import iter_string_iocs, paths_in
from tests.linear_cost import assert_scales_grown


def _paths(text: str) -> list[str]:
    return [found.group().decode() for found in paths_in(text.encode())]


@pytest.mark.parametrize(
    "text",
    [
        "output/error/progress line",
        "src/core/main.c",
        "and/or/not",
        "v1.2/a/b",
        "a/x/sys/unix.go",
        "tool@v1.2/a/b",
        "PROGRA~1/a/b",
        "built-o/a/b",
        "--o/a/b",
        "-h/-s/-t",
        "-y/n",
        "2*3/a/b",
    ],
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
        ("%s/.ssh/authorized_keys", "/.ssh/authorized_keys"),
        ("%s/.config/autostart/up.desktop", "/.config/autostart/up.desktop"),
        ("%s%s/etc/rc.local", "/etc/rc.local"),
        ("%-10s/a/b", "/a/b"),
        ("$XDG_CONFIG_HOME/autostart/up.desktop", "/autostart/up.desktop"),
        ("${HOME}/.config/a", "/.config/a"),
        ("~user/.ssh/config", "/.ssh/config"),
        ("@rpath/lib/a.dylib", "/lib/a.dylib"),
        ("../../etc/passwd", "/../etc/passwd"),
        ("./a/b", "/a/b"),
        ("not supported/proc/self/exe", "/proc/self/exe"),
        ("open error/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys"),
        ("stopped/opt/.cache/worker", "/opt/.cache/worker"),
        ("a word/bin/busybox", "/bin/busybox"),
        ("a word/sbin/init", "/sbin/init"),
        ("port/tmp/.X11-unix/x", "/tmp/.X11-unix/x"),
        ("refused/home/user/.bashrc", "/home/user/.bashrc"),
        ("a word/run/lock/x", "/run/lock/x"),
        ("a word/boot/grub/grub.cfg", "/boot/grub/grub.cfg"),
        ("%.*s/tmp/a", "/tmp/a"),
        ("%.*s/srv/a", "/srv/a"),
        ("%-*.*s/srv/a", "/srv/a"),
        ("*/srv/a", "/srv/a"),
        ("-o/tmp/out.bin", "/tmp/out.bin"),
        ("fetch -O/srv/out.bin", "/srv/out.bin"),
    ],
)
def test_a_path_that_starts_a_word_is_read_whole(text: str, path: str) -> None:
    assert _paths(text) == [path]


def test_both_readers_of_a_file_s_strings_list_the_same_paths() -> None:
    text = "%s/.ssh/authorized_keys output/error/progress"
    listed = [row["value"] for row in iter_string_iocs(text.encode()) if row["kind"] == "path"]
    spans = string_iocs_with_spans(text.encode(), {"path"})
    assert listed == [row["value"] for row in spans]
    assert listed == ["/.ssh/authorized_keys output/error/progress"]


@pytest.mark.parametrize(
    "piece", [b"a/", b"/", b"a", b"%s/", b"a//", b"a/etc/ :", b"*", b"%*/", b"-o/"]
)
def test_a_long_list_costs_in_step_with_its_length(piece: bytes) -> None:
    assert_scales_grown(lambda n: piece * n, 2_000, lambda data: list(paths_in(data)))
