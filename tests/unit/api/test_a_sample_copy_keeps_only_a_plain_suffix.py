"""Every copy of a sample the platform writes keeps the upload's suffix only when it is plain.

The copies (the download, each provider's mirror) are named by the SHA-256
plus the upload's suffix, so a sandbox can pick its profile from ``.elf`` or
``.exe``. The suffix is the uploader's text; one with a percent sign, a
backslash, a control character or anything else outside ``[A-Za-z0-9._-]`` is
dropped, so every path a tool is handed is plain. An uploader could otherwise
name a sample so that a tool reads its path another way. One longer than any
known type's is dropped whole, so a copy's name and a hold on it fit the 255
bytes a file name may take. The log says when a suffix was dropped and why.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.worker import sample_files
from app.worker.sample_files import safe_suffix


@pytest.mark.parametrize(
    ("filename", "suffix"),
    [
        ("invoice.exe", ".exe"),
        ("loader.ELF", ".ELF"),
        ("a.b-c_d", ".b-c_d"),
        ("archive.tar.gz", ".gz"),
        ("no_suffix", ""),
    ],
)
def test_a_plain_suffix_is_kept(filename: str, suffix: str) -> None:
    assert safe_suffix(filename) == suffix


@pytest.mark.parametrize(
    "filename",
    [
        "invoice.e%78e",
        "report.%TEMP%",
        "payload.e\\xe",
        "payload.ex\x7fe",
        "payload.ex\x00e",
        "payload.ex e",
        "payload.exe‮",
        "payload.еxe",
    ],
)
def test_any_other_suffix_is_dropped(filename: str) -> None:
    assert safe_suffix(filename) == ""


def test_a_suffix_longer_than_a_copy_keeps_is_dropped_whole() -> None:
    assert safe_suffix("a." + "x" * 31) == "." + "x" * 31
    assert safe_suffix("a." + "x" * 32) == ""
    assert safe_suffix("invoice.pdf" + "_" * 150) == ""


@pytest.mark.parametrize(
    ("filename", "why"),
    [
        ("invoice.pdf" + "_" * 150, "154 characters"),
        ("payload.ex e", "a character outside"),
    ],
)
def test_the_log_says_why_a_suffix_was_dropped(
    filename: str, why: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    said: list[str] = []
    monkeypatch.setattr(
        sample_files.logger, "warning", lambda text, *args, **_: said.append(text % args)
    )
    safe_suffix(filename)
    [line] = said
    assert why in line and filename.rpartition(".")[2] not in line
    safe_suffix("a.exe")
    safe_suffix("no_suffix")
    assert len(said) == 1


@pytest.mark.posix
def test_a_copy_with_the_longest_suffix_is_held_and_opened(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"x")
    job = "j" * 64
    for name in ("a." + "x" * 31, "a." + "x" * 200):
        copy = tmp_path / sample_files.copy_name("ab" * 32, safe_suffix(name), job)
        sample_files.held_copy(source, copy, job_id=job)
        assert copy.read_bytes() == b"x"
        assert sample_files.release_copy(copy, job_id=job)


@pytest.mark.posix
def test_a_mirror_is_named_with_the_safe_suffix() -> None:
    from types import SimpleNamespace

    from app.worker.analysis_worker import mirror_target_for

    spec = SimpleNamespace(work_subdir=".work", container_prefix="/data/samples")
    provider = SimpleNamespace(
        capabilities=SimpleNamespace(needs_sample_mirror=True), mirror_spec=lambda: spec
    )
    target = mirror_target_for(provider, sha256="ab" * 32, extension=safe_suffix("x.e%78e"))
    assert target is not None
    assert target[1].endswith("/.work/" + "ab" * 32)
