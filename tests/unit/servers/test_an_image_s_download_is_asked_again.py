"""A pinned file an image build fetches is asked for again where the other side refuses once.

``services/cli-sidecar/fetch.py`` is run as the Dockerfiles run it, against a
server on this machine; the digest check behind it still decides.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]
FETCH = ROOT / "services" / "cli-sidecar" / "fetch.py"
DOCKERFILES = [ROOT / "docker" / "Dockerfile.backend", *(ROOT / "services").glob("*/Dockerfile")]
CONTENT = b"the pinned file\n"
# Where an image holds its programs: the step is looked up and run along this path alone.
IMAGE_PATH = "/usr/bin:/bin"


class _Server:
    """Answers each request with the next of ``answers``, then with the file."""

    def __init__(self) -> None:
        self.answers: list[str] = []
        self.asked = 0
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 — the handler's own name
                outer.asked += 1
                answer = outer.answers.pop(0) if outer.answers else "file"
                if answer.isdigit():
                    self.send_error(int(answer))
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(CONTENT)))
                self.end_headers()
                self.wfile.write(CONTENT[:5] if answer == "cut" else CONTENT)

            def log_message(self, *_args: object) -> None:
                return

        self._http = HTTPServer(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self._http.server_port}/file"
        threading.Thread(target=self._http.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._http.shutdown()
        self._http.server_close()


@pytest.fixture
def server() -> Iterator[_Server]:
    held = _Server()
    yield held
    held.close()


@pytest.fixture
def fetch(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    spec = importlib.util.spec_from_file_location("image_fetch", FETCH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.waited = []  # type: ignore[attr-defined]
    monkeypatch.setattr(module.time, "sleep", module.waited.append)
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    return module


@pytest.mark.parametrize("answer", ["403", "503", "cut"])
def test_a_download_refused_or_cut_once_is_asked_again(
    answer: str, server: _Server, fetch: ModuleType, tmp_path: Path
) -> None:
    server.answers = [answer]
    fetch.fetch(server.url, str(tmp_path / "file"))
    assert (tmp_path / "file").read_bytes() == CONTENT
    assert server.asked == 2
    assert fetch.waited == [fetch.PAUSES[0]]


def test_a_download_refused_each_time_ends_the_step(
    server: _Server, fetch: ModuleType, tmp_path: Path
) -> None:
    server.answers = ["403"] * 20
    with pytest.raises(OSError, match="403"):
        fetch.fetch(server.url, str(tmp_path / "file"))
    assert server.asked == fetch.ATTEMPTS
    assert fetch.waited == list(fetch.PAUSES) == sorted(fetch.PAUSES)


def test_only_a_web_address_is_fetched(fetch: ModuleType, tmp_path: Path) -> None:
    kept = tmp_path / "kept"
    kept.write_bytes(CONTENT)
    with pytest.raises(SystemExit, match="not an http"):
        fetch.fetch(kept.as_uri(), str(tmp_path / "file"))
    assert not (tmp_path / "file").exists()


@pytest.mark.skipif(
    shutil.which("sha256sum", path=IMAGE_PATH) is None, reason="the images' own digest check"
)
@pytest.mark.parametrize("right", [True, False])
def test_the_digest_check_behind_it_still_decides(
    right: bool, server: _Server, tmp_path: Path
) -> None:
    server.answers = ["403"]
    digest = hashlib.sha256(CONTENT if right else b"another file").hexdigest()
    done = subprocess.run(
        [
            "sh",
            "-c",
            f'"{sys.executable}" "{FETCH}" "{server.url}" file && '
            f'echo "{digest}  file" | sha256sum -c -',
        ],
        cwd=tmp_path,
        env={"PATH": IMAGE_PATH},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode == 0) is right, done.stderr
    assert "attempt 1 of" in done.stderr
    assert (tmp_path / "file").read_bytes() == CONTENT


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda path: path.parent.name)
def test_every_image_fetches_its_pinned_files_through_the_one_step(dockerfile: Path) -> None:
    text = dockerfile.read_text(encoding="utf-8")
    assert "urlretrieve" not in text and "urlopen" not in text
    # Each step that runs it mounts it, and a digest check follows in the same step.
    for step in re.split(r"(?m)^(?=[A-Z]+ )", text):
        if "/tmp/fetch.py \\\n" not in step:
            continue
        assert re.match(r"RUN --mount=type=bind,source=\S*cli-sidecar/fetch\.py,", step)
        assert re.search(r"sha(?:256|512)sum -c -", step.split("python3 /tmp/fetch.py", 1)[1])
