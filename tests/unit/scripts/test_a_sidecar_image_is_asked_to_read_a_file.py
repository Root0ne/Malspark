"""Each sidecar image is asked to read a file, and only an answer read from it passes.

The script runs in CI on the images it is given. Here its client and its
judgement run against a sidecar started in this process on loopback, behind
the shared plumbing's own token gate, and its table is held to the images the
repository builds. No Docker, and no file of the table is run.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import socket
import struct
import sys
import tarfile
import threading
import time
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import yaml
from mcp.server.fastmcp import FastMCP
from scripts.ci import sidecar_reads
from scripts.ci.sidecar_reads import READS, failures, missing, values_at, write_files

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github" / "workflows" / "native-images.yml"
TOKEN = "a-token-of-this-test"
IMAGES = sorted(path.parent.name for path in (ROOT / "services").glob("*/Dockerfile"))


def _gate() -> Any:
    path = ROOT / "services" / "cli-sidecar" / "cli_sidecar.py"
    spec = importlib.util.spec_from_file_location("cli_sidecar_of_the_reads", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # Its dataclasses look their module up by name.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.BearerGate


@pytest.fixture
def serve() -> Iterator[Callable[[Callable[[str], dict[str, Any]]], str]]:
    """Start a sidecar whose ``container_extract`` is the function given; its address."""
    running: list[tuple[uvicorn.Server, threading.Thread, socket.socket]] = []

    def start(extract: Callable[[str], dict[str, Any]]) -> str:
        mcp = FastMCP("InProcess", stateless_http=True)

        @mcp.tool()
        def container_extract(path: str) -> dict[str, Any]:
            return extract(path)

        @mcp.tool()
        def capabilities() -> dict[str, Any]:
            return {"tools": []}

        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        server = uvicorn.Server(
            uvicorn.Config(_gate()(mcp.streamable_http_app(), TOKEN), log_level="warning")
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [held]}, daemon=True)
        thread.start()
        running.append((server, thread, held))
        return f"http://127.0.0.1:{held.getsockname()[1]}/mcp"

    yield start
    for server, thread, held in running:
        server.should_exit = True
        thread.join(timeout=10)
        held.close()


def _read_the_tar(path: str) -> dict[str, Any]:
    with tarfile.open(path) as tar:
        rows = [
            {"name": m.name, "sha256": hashlib.sha256(tar.extractfile(m).read()).hexdigest()}  # type: ignore[union-attr]
            for m in tar.getmembers()
        ]
    return {"tool": "container_extract", "files": rows}


def _asked(url: str, tmp_path: Path, token: str = TOKEN) -> list[str]:
    # The archive alone: the reader here is a stand-in for that one format.
    sidecar = replace(READS["unblob-mcp"], reads=READS["unblob-mcp"].reads[:1])
    samples, rules = tmp_path / "samples", tmp_path / "rules"
    samples.mkdir()
    rules.mkdir()
    names = write_files(sidecar, samples, rules, tmp_path)
    return failures(sidecar, url, token, names, root=str(samples))


def test_a_server_that_reads_the_file_passes(serve: Any, tmp_path: Path) -> None:
    url = serve(_read_the_tar)
    sidecar_reads.wait_until_it_answers(url, TOKEN, 30)
    assert _asked(url, tmp_path) == []


def test_an_answer_that_was_not_read_from_the_file_fails(serve: Any, tmp_path: Path) -> None:
    found = _asked(serve(lambda path: {"tool": "container_extract", "files": []}), tmp_path)
    assert len(found) == 2 and "harbour/lanterns.txt" in found[0]


def test_a_failure_in_the_shared_shape_is_a_failure(serve: Any, tmp_path: Path) -> None:
    refused = {"error": {"code": "missing_dependency", "message": "no program"}, "tool": "x"}
    (found,) = _asked(serve(lambda path: refused), tmp_path)
    assert "missing_dependency" in found


def test_a_tool_that_raises_fails(serve: Any, tmp_path: Path) -> None:
    def broken(path: str) -> dict[str, Any]:
        raise RuntimeError("the reader broke")

    (found,) = _asked(serve(broken), tmp_path)
    assert "the reader broke" in found


def test_a_server_that_refuses_the_call_fails(serve: Any, tmp_path: Path) -> None:
    (found,) = _asked(serve(_read_the_tar), tmp_path, token="another")
    assert "gave no answer" in found and "401" in found


def test_a_server_that_never_answers_is_given_up_on() -> None:
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{held.getsockname()[1]}/mcp"
        began = time.monotonic()
        with pytest.raises(SystemExit, match="did not answer"):
            sidecar_reads.wait_until_it_answers(url, TOKEN, 0.1)
        assert time.monotonic() - began < 60


# ----------------------------------------------------------------- the table


def test_a_sidecar_the_table_does_not_name_fails(capsys: pytest.CaptureFixture[str]) -> None:
    assert sidecar_reads.main(["--sidecar", "other-mcp", "--image", "none"]) == 1
    assert "other-mcp has no read" in capsys.readouterr().out


def test_every_sidecar_image_is_in_the_table_and_in_the_workflow() -> None:
    assert sorted(READS) == IMAGES
    matrix = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["build"]["strategy"][
        "matrix"
    ]
    built = [*matrix["image"], *(row["image"] for row in matrix["include"])]
    assert sorted(i["name"] for i in built if i["name"].endswith("-mcp")) == IMAGES


@pytest.mark.parametrize("name", sorted(READS))
def test_no_answer_can_be_held_by_repeating_the_call(name: str) -> None:
    for read in READS[name].reads:
        assert read.holds
        said = json.dumps(dict(read.arguments))
        for _place, text in read.holds:
            assert text not in said


@pytest.mark.parametrize("name", sorted(READS))
def test_each_tool_is_one_its_server_offers(name: str) -> None:
    source = (ROOT / "services" / name / "server.py").read_text(encoding="utf-8")
    for read in READS[name].reads:
        assert f"async def {read.tool}(" in source


def test_a_container_is_held_to_what_compose_holds_a_sidecar_to(tmp_path: Path) -> None:
    compose = yaml.safe_load((ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8"))
    held = compose["x-cli-sidecar"]
    said = sidecar_reads.run_arguments("an-image", 8096, tmp_path, tmp_path, "3g")
    options = dict(zip(said, said[1:], strict=False))
    assert held["read_only"] is True and "--read-only" in said
    assert [options["--cap-drop"]] == held["cap_drop"]
    assert [options["--security-opt"]] == held["security_opt"]
    assert options["--pids-limit"] == str(held["pids_limit"])
    assert options["--memory"] == options["--memory-swap"] == "3g"
    assert options["--tmpfs"].split(":")[0] in held["tmpfs"]
    # The image's own command runs, on this machine's loopback alone.
    assert said[-1] == "an-image" and "--entrypoint" not in said
    assert options["--publish"].startswith("127.0.0.1:")
    assert all(part.endswith(":ro") for part in said if part.startswith(str(tmp_path)))


@pytest.mark.parametrize("name", sorted(READS))
def test_a_container_gets_the_memory_its_service_gets(name: str) -> None:
    compose = yaml.safe_load((ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8"))
    service = compose["services"][name]
    for limit in ("mem_limit", "memswap_limit"):
        assert re.fullmatch(r"\$\{\w+:-(\w+)\}", service[limit])[1] == READS[name].memory  # type: ignore[index]


def test_a_place_is_read_through_rows_and_a_missing_one_is_empty() -> None:
    answer = {"rows": [{"name": "a", "in": [{"x": 1}]}, {"name": "b"}, 3]}
    assert values_at(answer, "rows.*.name") == ["a", "b"]
    assert values_at(answer, "rows.*.in.*.x") == [1]
    assert values_at(answer, "none.*.x") == []


# ----------------------------------------------------------------- the files


def test_the_go_toolchain_is_the_newest_release_the_sidecar_says_it_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Windows has neither; the command itself runs on CI's Linux alone.
    for name in ("getuid", "getgid"):
        monkeypatch.setattr(sidecar_reads.os, name, lambda: 1000, raising=False)
    source = (ROOT / "services" / "goresym-mcp" / "server.py").read_text(encoding="utf-8")
    (newest,) = re.findall(r'^NEWEST_GO = "([\d.]+)"$', source, re.MULTILINE)
    command = sidecar_reads.go_command(tmp_path)
    assert re.fullmatch(rf"golang:{re.escape(newest)}\.\d+-\S+@sha256:[0-9a-f]{{64}}", command[-2])
    assert command[command.index("--network") + 1] == "none"


def test_the_dex_file_s_sums_and_size_are_its_own(tmp_path: Path) -> None:
    dex = sidecar_reads._dex(tmp_path)
    assert int.from_bytes(dex[8:12], "little") == zlib.adler32(dex[12:])
    # The DEX format itself names SHA-1 for this field.
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    assert dex[12:32] == hashlib.sha1(dex[32:], usedforsecurity=False).digest()
    assert int.from_bytes(dex[32:36], "little") == len(dex)


def test_the_assembly_is_a_managed_library(tmp_path: Path) -> None:
    import pefile

    image = pefile.PE(data=sidecar_reads._assembly(tmp_path))
    directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    assert image.is_dll() and directory.Size == 72
    cli = image.get_data(directory.VirtualAddress, 72)
    metadata = image.get_data(int.from_bytes(cli[8:12], "little"), 4)
    assert metadata == b"BSJB"


def test_the_encrypted_archive_says_so_in_its_directory(tmp_path: Path) -> None:
    held = zipfile.ZipFile(io.BytesIO(sidecar_reads._encrypted_archive(tmp_path)))
    (entry,) = held.infolist()
    assert entry.flag_bits & 1
    with pytest.raises(RuntimeError, match="encrypted"):
        held.read(entry)


def test_the_lzfse_stream_is_whole_blocks(tmp_path: Path) -> None:
    stream = sidecar_reads._lzfse_stream(tmp_path)
    size = int.from_bytes(stream[4:8], "little")
    assert (stream[:4], stream[8 + size :]) == (b"bvx-", b"bvx$")
    assert stream[8 : 8 + size] == sidecar_reads.NOTE


def test_the_universal_binary_holds_two_programs_apart(tmp_path: Path) -> None:
    fat = sidecar_reads._universal_binary(tmp_path)
    magic, count = struct.unpack_from(">II", fat)
    end = 8 + 20 * count
    assert (magic, count) == (0xCAFEBABE, 2)
    for number in range(count):
        cpu, kind, at, size, align = struct.unpack_from(">5I", fat, 8 + 20 * number)
        assert at >= end and at % (1 << align) == 0
        assert struct.unpack_from("<3I", fat, at) == (0xFEEDFACF, cpu, kind)
        end = at + size
    assert end == len(fat) and fat.endswith(sidecar_reads._archive(tmp_path))


def test_the_program_s_one_segment_holds_the_archive(tmp_path: Path) -> None:
    program = sidecar_reads._program_with_an_archive(tmp_path)
    commands, length = struct.unpack_from("<2I", program, 16)
    command, size = struct.unpack_from("<2I", program, 32)
    assert (commands, length, command, size) == (1, 72, 0x19, 72)
    start, held = struct.unpack_from("<2Q", program, 32 + 40)
    assert (start, held) == (0, len(program))
    at = program.index(sidecar_reads._archive(tmp_path))
    assert 32 + 72 <= at < held


def test_the_decoded_text_is_not_in_the_script(tmp_path: Path) -> None:
    (read,) = READS["webcrack-mcp"].reads
    ((_place, text),) = read.holds
    assert text.encode() not in read.file(tmp_path)
    assert missing({"scripts": [{"code": f'var said = "{text}";'}]}, read) == []
