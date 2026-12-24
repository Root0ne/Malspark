"""A server sent no sample still sweeps its staging base, and a sample is staged whole or not.

Where the samples are mounted nothing is ever uploaded, so the calls that run a
reading and that end a job sweep too, now and then, and never take the directory
of a job that is calling. A write that took only part of the bytes goes on, one
that cannot be finished leaves no file, and a sample already there is not
written again.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import importlib.util
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from malspark.tools import staging

ROOT = Path(__file__).resolve().parents[3]
BLOB = bytes(range(256)) * 40


def _load(service: str) -> Any:
    name = f"{service.replace('-', '_')}_swept"
    spec = importlib.util.spec_from_file_location(name, ROOT / "services" / service / "server.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    held = tmp_path / "staging"
    held.mkdir(mode=0o700)
    monkeypatch.setenv(staging.STAGING_DIR_ENV, str(held))
    monkeypatch.setenv(staging.STAGING_TTL_ENV, "1")
    monkeypatch.delenv(staging.STAGING_JOB_ENV, raising=False)
    return held


def _stale_job(base: Path, job: str) -> Path:
    directory = staging.job_staging_dir(base, job)
    directory.mkdir(parents=True)
    upload = directory / "old.bin"
    upload.write_bytes(b"OLD")
    then = time.time() - 7200
    for entry in (upload, directory):
        os.utime(entry, (then, then))
    return directory


@pytest.mark.parametrize("service", ["analysis-mcp", "network-mcp"])
@pytest.mark.parametrize("entry", ["run_reader", "release_job"])
def test_a_reading_and_a_release_sweep_now_and_then(service: str, entry: str, base: Path) -> None:
    server = _load(service)

    def call() -> None:
        if entry == "run_reader":
            assert "error" in server.run_reader("no such reading", {}, "job-now")
        else:
            server.release_job("job-now")

    stale = _stale_job(base, "left-behind")
    call()
    assert not stale.exists()
    # The next one is not due yet, whatever it would find.
    again = _stale_job(base, "left-later")
    call()
    assert again.exists()


def test_a_directory_just_made_is_not_swept_from_under_its_call(base: Path) -> None:
    server = _load("analysis-mcp")
    tree = base / server.CARVED_DIRECTORY
    fresh, old = tree / ("a" * 64), tree / ("b" * 64)
    for directory in (fresh, old):
        directory.mkdir(parents=True)
    then = time.time() - 7200
    os.utime(old, (then, then))
    server._prune_staging(base)
    assert fresh.is_dir() and not old.exists()


@pytest.mark.parametrize("service", ["analysis-mcp", "network-mcp"])
def test_a_call_that_uses_its_job_s_directory_keeps_it(service: str, base: Path) -> None:
    server = _load(service)
    running, left = _stale_job(base, "job-now"), _stale_job(base, "left-behind")

    server.run_reader("no such reading", {}, "job-now")

    assert running.exists() and not left.exists()


def test_a_path_in_a_job_s_directory_says_the_job_is_running(base: Path) -> None:
    held, other = _stale_job(base, "job-now"), _stale_job(base, "left-behind")

    staging.confined_to_this_job(held / "old.bin")

    assert staging.sweep_stale_jobs() == 1
    assert held.exists() and not other.exists()


def test_an_upload_into_an_old_job_directory_finds_it_there(
    base: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = _load("analysis-mcp")
    held = _stale_job(base, "job-now")
    monkeypatch.setenv(staging.STAGING_JOB_ENV, held.name)

    staged = server._write_sample("s.bin", BLOB, hashlib.sha256(BLOB).hexdigest())

    assert Path(staged["path"]).read_bytes() == BLOB


class TestASampleIsWrittenWhole:
    def test_one_already_there_is_not_written_again(
        self, base: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _load("analysis-mcp")
        digest = hashlib.sha256(BLOB).hexdigest()
        path = Path(server._write_sample("s.bin", BLOB, digest)["path"])
        then = time.time() - 1800
        os.utime(path, (then, then))
        before = path.stat()

        def refused(_fd: int, _data: Any) -> int:
            raise AssertionError("the sample was written again")

        monkeypatch.setattr(server.os, "write", refused)
        again = server._write_sample("s.bin", BLOB, digest)

        assert again == {"path": str(path), "sha256": digest, "size": len(BLOB)}
        assert path.stat().st_ino == before.st_ino
        assert path.stat().st_mtime > before.st_mtime, "it is staged anew for the sweep"

    def test_a_reader_never_sees_half_of_it_and_a_failure_leaves_what_was_there(
        self, base: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _load("analysis-mcp")
        digest = hashlib.sha256(BLOB).hexdigest()
        path = Path(server._write_sample("s.bin", BLOB, digest)["path"])
        path.write_bytes(b"what another call reads")
        whole, seen = os.write, []

        def watched(fd: int, data: Any) -> int:
            seen.append(path.read_bytes())
            if len(seen) == 2:
                raise OSError(errno.ENOSPC, "no space left")
            return whole(fd, bytes(data)[:1000])

        monkeypatch.setattr(server.os, "write", watched)
        with pytest.raises(OSError):
            server._write_sample("s.bin", BLOB, digest)
        assert seen == [b"what another call reads"] * 2
        assert [p for p in base.rglob("*") if p.is_file()] == [path]

        monkeypatch.undo()
        monkeypatch.setenv(staging.STAGING_DIR_ENV, str(base))
        server._write_sample("s.bin", BLOB, digest)
        assert path.read_bytes() == BLOB

    @pytest.mark.parametrize("there", [True, False], ids=["the-same", "another"])
    def test_a_file_that_cannot_be_put_in_place_is_staged_where_the_same_one_came_first(
        self, base: Path, monkeypatch: pytest.MonkeyPatch, there: bool
    ) -> None:
        """A system may refuse to replace a file another call is reading."""
        server = _load("analysis-mcp")
        digest = hashlib.sha256(BLOB).hexdigest()
        put: list[Path] = []

        def refused(_partial: Any, destination: Any) -> None:
            put.append(Path(destination))
            put[0].write_bytes(BLOB if there else BLOB[:-1] + b"x")
            raise PermissionError(errno.EACCES, "in use")

        monkeypatch.setattr(server.os, "replace", refused)
        if there:
            staged = server._write_sample("s.bin", BLOB, digest)
            assert staged == {"path": str(put[0]), "sha256": digest, "size": len(BLOB)}
        else:
            with pytest.raises(PermissionError):
                server._write_sample("s.bin", BLOB, digest)
        assert [p for p in base.rglob("*") if p.is_file()] == put

    def test_a_write_that_took_a_part_goes_on(
        self, base: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _load("analysis-mcp")
        whole = os.write
        monkeypatch.setattr(server.os, "write", lambda fd, data: whole(fd, bytes(data)[:1000]))
        staged = server._write_sample("s.bin", BLOB, hashlib.sha256(BLOB).hexdigest())
        assert Path(staged["path"]).read_bytes() == BLOB

    def test_one_that_cannot_be_finished_leaves_no_file(
        self, base: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = _load("analysis-mcp")
        whole, sizes = os.write, []

        def full(fd: int, data: Any) -> int:
            sizes.append(len(data))
            if len(sizes) > 1:
                raise OSError(errno.ENOSPC, "no space left")
            return whole(fd, bytes(data)[:1000])

        monkeypatch.setattr(server.os, "write", full)
        with pytest.raises(OSError):
            server._write_sample("s.bin", BLOB, hashlib.sha256(BLOB).hexdigest())
        monkeypatch.undo()
        assert sizes == [len(BLOB), len(BLOB) - 1000]
        assert [p for p in base.rglob("*") if p.is_file()] == []


def test_the_readings_are_published_as_calls_the_server_awaits() -> None:
    for service in ("analysis-mcp", "network-mcp"):
        server = _load(service)
        tool = server.mcp._tool_manager.get_tool("run_reader")
        assert tool.is_async and not asyncio.iscoroutinefunction(server.run_reader)
        assert set(tool.parameters["properties"]) == {"reader", "arguments", "job"}
