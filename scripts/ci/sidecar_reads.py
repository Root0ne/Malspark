"""Start a sidecar image as it ships and have it read one small file made here.

    python scripts/ci/sidecar_reads.py --sidecar yarax-mcp --image malspark-yarax-mcp:native-ci

The image runs its own command under what ``docker/docker-compose.yml`` holds
every sidecar to: an unprivileged id, no capability, a read-only root with a
scratch ``/tmp``, the sample directory mounted read-only, a bearer token. Only
its network differs: the port is published on this machine's loopback. The
script asks it over its MCP endpoint, as the platform does, to read a file,
and holds the answer to a value the program can only have found in the file.

:data:`READS` names, for each sidecar image, the file, the tool, its arguments
and what the answer must hold. A sidecar it does not name fails: an image is
never passed without a read. The files are harmless, built at run time by the
functions below, and no program here runs one. Needs the packages of
``services/cli-sidecar/requirements.txt``.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import hashlib
import io
import json
import os
import secrets
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
# Where every sidecar image reads samples, and YARA-X its rules.
SAMPLES = "/data/samples"
RULES = "/data/rules"
RULE_FILE = "harbour.yar"
START_SECONDS = 90.0
CALL_SECONDS = 180.0

NOTE = b"nine lanterns over a quiet harbour\n"


# ----------------------------------------------------------------- the files


def _note(_work: Path) -> bytes:
    return NOTE


def _archive(_work: Path) -> bytes:
    held = io.BytesIO()
    with tarfile.open(fileobj=held, mode="w") as tar:
        info = tarfile.TarInfo("harbour/lanterns.txt")
        info.size = len(NOTE)
        tar.addfile(info, io.BytesIO(NOTE))
    return held.getvalue()


def _encrypted_archive(_work: Path) -> bytes:
    """A ZIP archive whose one entry is marked encrypted, in both of its headers."""
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as archive:
        archive.writestr("lanterns.txt", NOTE)
    marked = bytearray(held.getvalue())
    for header, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        marked[marked.index(header) + flags] |= 1
    return bytes(marked)


def _lzfse_stream(_work: Path) -> bytes:
    """:data:`NOTE` as an LZFSE stream of one stored block and the end block."""
    return b"bvx-" + struct.pack("<I", len(NOTE)) + NOTE + b"bvx$"


X86_64, ARM64 = (0x1000007, 3), (0x100000C, 0)


def _program(architecture: tuple[int, int], held: bytes) -> bytes:
    """A Mach-O program of one architecture whose one segment is the file, ``held`` in it."""
    size = 128 + len(held)
    head = struct.pack("<8I", 0xFEEDFACF, *architecture, 2, 1, 72, 0, 0)
    head += struct.pack("<II16s4Q4I", 0x19, 72, b"__DATA", 0, size, 0, size, 3, 3, 0, 0)
    return head.ljust(128, b"\0") + held


def _program_with_an_archive(work: Path) -> bytes:
    return _program(ARM64, _archive(work))


def _universal_binary(work: Path) -> bytes:
    """A Mach-O universal binary of two programs, the archive inside the second."""
    slices = [(X86_64, _program(X86_64, NOTE)), (ARM64, _program(ARM64, _archive(work)))]
    align = 7
    heads, held = struct.pack(">II", 0xCAFEBABE, len(slices)), b"".ljust(1 << align, b"\0")
    for architecture, program in slices:
        held += bytes(-len(held) % (1 << align))
        heads += struct.pack(">5I", *architecture, len(held), len(program), align)
        held += program
    return heads + held[len(heads) :]


def _script(_work: Path) -> bytes:
    return b'var said = atob("%s"); console.log(said);\n' % base64.b64encode(NOTE.strip())


def _macro(_work: Path) -> bytes:
    return b'Sub AutoOpen()\r\n  MsgBox "a quiet harbour"\r\nEnd Sub\r\n'


def _rtf_with_a_package(_work: Path) -> bytes:
    """An RTF document with :data:`NOTE` embedded as an OLE 1.0 Package object."""

    def text(value: bytes) -> bytes:
        return struct.pack("<I", len(value) + 1) + value + b"\0"

    path = b"C:\\harbour\\lanterns.txt"
    package = struct.pack("<H", 2) + b"lanterns.txt\0" + path + b"\0" + struct.pack("<HH", 0, 3)
    package += text(path) + struct.pack("<I", len(NOTE)) + NOTE
    ole = struct.pack("<II", 0x501, 2) + text(b"Package") + struct.pack("<II", 0, 0)
    ole += struct.pack("<I", len(package)) + package
    objdata = ole.hex().encode()
    return (
        b"{\\rtf1 A note.{\\object\\objemb{\\*\\objclass Package}{\\*\\objdata " + objdata + b"}}}"
    )


def _dex(_work: Path) -> bytes:
    """A dex file of one class, ``quiet.Harbour``, whose one method returns 41."""

    def uleb(value: int) -> bytes:
        out = bytearray()
        while value > 0x7F:
            out.append(value & 0x7F | 0x80)
            value >>= 7
        return bytes([*out, value])

    strings = [b"I", b"Ljava/lang/Object;", b"Lquiet/Harbour;", b"lanterns"]
    at_types = 0x70 + 4 * len(strings)
    at_protos = at_types + 4 * 3
    at_methods = at_protos + 12
    at_classes = at_methods + 8
    at_data = at_code = at_classes + 32
    # One register: const/16 v0, 41; return v0.
    data = struct.pack("<4H2I3H", 1, 0, 0, 0, 0, 3, 0x0013, 41, 0x000F)
    at_class_data = at_data + len(data)
    # No field, one direct method (public static), no virtual one.
    data += bytes([0, 0, 1, 0, 0, 0x09]) + uleb(at_code)
    at_strings = []
    for value in strings:
        at_strings.append(at_data + len(data))
        data += uleb(len(value)) + value + b"\0"
    data += bytes(-len(data) % 4)
    at_map = at_data + len(data)
    sections = [
        (0x0000, 1, 0),
        (0x0001, len(strings), 0x70),
        (0x0002, 3, at_types),
        (0x0003, 1, at_protos),
        (0x0005, 1, at_methods),
        (0x0006, 1, at_classes),
        (0x2001, 1, at_code),
        (0x2000, 1, at_class_data),
        (0x2002, len(strings), at_strings[0]),
        (0x1000, 1, at_map),
    ]
    data += struct.pack("<I", len(sections))
    data += b"".join(struct.pack("<HHII", kind, 0, n, at) for kind, n, at in sections)
    ids = struct.pack(f"<{len(strings)}I", *at_strings) + struct.pack("<3I", 0, 1, 2)
    ids += struct.pack("<3I", 0, 0, 0) + struct.pack("<HHI", 2, 0, 3)
    ids += struct.pack("<8I", 2, 0x1, 1, 0, 0xFFFFFFFF, 0, at_class_data, 0)
    header = struct.pack("<3I", at_data + len(data), 0x70, 0x12345678)
    header += struct.pack("<3I", 0, 0, at_map)
    for count, at in ((len(strings), 0x70), (3, at_types), (1, at_protos), (0, 0)):
        header += struct.pack("<2I", count, at)
    header += struct.pack("<6I", 1, at_methods, 1, at_classes, len(data), at_data)
    signed = header + ids + data
    # The format names SHA-1 for the signature in its header.
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    summed = hashlib.sha1(signed, usedforsecurity=False).digest() + signed
    return b"dex\n035\0" + struct.pack("<I", zlib.adler32(summed)) + summed


def _assembly(_work: Path) -> bytes:
    """A .NET library of one type, ``Quiet.Harbour``, whose one method returns 41."""
    rva, raw = 0x2000, 0x200
    # A tiny method body: ldc.i4.s 41; ret.
    body = bytes([3 << 2 | 2, 0x1F, 41, 0x2A])
    names = b"\0"
    at: dict[str, int] = {}
    for name in ("harbour", "<Module>", "Quiet", "Harbour", "CountLanterns", "System", "Object"):
        at[name] = len(names)
        names += name.encode() + b"\0"
    at["mscorlib"] = len(names)
    names += b"mscorlib\0"
    names += bytes(-len(names) % 4)
    # The static method's signature: no argument, returns int32.
    blobs = b"\0\x03\x00\x00\x08"
    blobs += bytes(-len(blobs) % 4)
    at_body = rva + 72
    rows = struct.pack("<5H", 0, at["harbour"], 1, 0, 0)  # Module
    rows += struct.pack("<3H", 1 << 2 | 2, at["Object"], at["System"])  # TypeRef
    rows += struct.pack("<I5H", 0, at["<Module>"], 0, 0, 1, 1)  # TypeDef
    rows += struct.pack("<I5H", 0x00100181, at["Harbour"], at["Quiet"], 1 << 2 | 1, 1, 1)
    rows += struct.pack("<I5H", at_body, 0, 0x0096, at["CountLanterns"], 1, 1)  # MethodDef
    rows += struct.pack("<I4HI3H", 0x8004, 1, 0, 0, 0, 0, 0, at["harbour"], 0)  # Assembly
    rows += struct.pack("<4HI4H", 4, 0, 0, 0, 0, 0, at["mscorlib"], 0, 0)  # AssemblyRef
    present = 1 << 0x00 | 1 << 0x01 | 1 << 0x02 | 1 << 0x06 | 1 << 0x20 | 1 << 0x23
    tables = struct.pack("<I4B2Q", 0, 2, 0, 0, 1, present, 0)
    tables += struct.pack("<6I", 1, 1, 2, 1, 1, 1) + rows
    tables += bytes(-len(tables) % 4)
    streams = [
        (b"#~\0\0", tables),
        (b"#Strings\0\0\0\0", names),
        (b"#GUID\0\0\0", bytes(range(1, 17))),
        (b"#Blob\0\0\0", blobs),
    ]
    version = b"v4.0.30319\0\0"
    root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(version)) + version
    root += struct.pack("<HH", 0, len(streams))
    offset = len(root) + sum(8 + len(name) for name, _ in streams)
    heads = held = b""
    for name, content in streams:
        heads += struct.pack("<II", offset + len(held), len(content)) + name
        held += content
    metadata = root + heads + held
    at_metadata = at_body + len(body)
    # ILOnly, no entry point; the other directories are empty.
    cli = struct.pack("<IHHIIII", 72, 2, 5, at_metadata, len(metadata), 1, 0) + bytes(48)
    text = cli + body + metadata
    size = -(-len(text) // 0x200) * 0x200
    directories = bytearray(16 * 8)
    struct.pack_into("<II", directories, 14 * 8, rva, 72)
    optional = struct.pack("<HBBIIIIII", 0x10B, 8, 0, size, 0, 0, 0, rva, 0x4000)
    optional += struct.pack("<III6HI", 0x400000, 0x2000, 0x200, 4, 0, 0, 0, 4, 0, 0)
    optional += struct.pack("<IIIHH", 0x4000, raw, 0, 3, 0x8540)
    optional += struct.pack("<6I", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + directories
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(optional), 0x2102)
    section = b".text\0\0\0" + struct.pack("<IIII", len(text), rva, size, raw)
    section += struct.pack("<IIHHI", 0, 0, 0, 0, 0x60000020)
    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    image = dos + b"PE\0\0" + coff + optional + section
    return image.ljust(raw, b"\0") + text.ljust(size, b"\0")


GO_SOURCE = """package main

//go:noinline
func countLanterns(n int) int { return n * n }

func main() { println(countLanterns(3)) }
"""


# A toolchain of the newest Go release the pinned GoReSym reads (``NEWEST_GO``
# in ``services/goresym-mcp/server.py``), which is older than the one that
# image is compiled with. Dependabot does not read it: it moves by hand, with
# GoReSym.
GO_IMAGE = (
    "golang:1.26.12-alpine3.24"
    "@sha256:331a6c8bb44067c328e5bf9b1dece056b1583432ece8f14fd160166c12fc98ef"
)


def go_command(work: Path) -> list[str]:
    """``go`` in that image, on ``work``, with no network."""
    return [
        "docker", "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}",
        "--volume", f"{work}:/work", "--workdir", "/work", "--env", "HOME=/tmp",
        "--env", "CGO_ENABLED=0", "--env", "GOTOOLCHAIN=local", GO_IMAGE, "go",
    ]  # fmt: skip


def _go_program(work: Path) -> bytes:
    """A Go program, stripped of its symbol table: its names are in the runtime's own."""
    (work / "main.go").write_text(GO_SOURCE, encoding="utf-8")
    subprocess.run(
        [*go_command(work), "build", "-ldflags=-s -w", "-o", "program", "main.go"],
        cwd=work,
        check=True,
        timeout=600,
    )
    return (work / "program").read_bytes()


# ----------------------------------------------------------------- the table


@dataclass(frozen=True)
class Read:
    """One file, the tool that reads it, and what its answer must hold.

    ``holds`` pairs a place in the answer (keys joined by ``.``, ``*`` for any
    row) with a text one value there must contain. None of them is in the
    call's arguments, which an answer may repeat.
    """

    file: Callable[[Path], bytes]
    tool: str
    holds: tuple[tuple[str, str], ...]
    arguments: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Sidecar:
    reads: tuple[Read, ...]
    # Its service's ``mem_limit`` and ``memswap_limit`` in the compose file.
    memory: str = "2g"
    # Files the operator mounts under ``/data/rules``.
    rules: Mapping[str, str] = field(default_factory=dict)


_NOTE_SHA256 = hashlib.sha256(NOTE).hexdigest()

READS: dict[str, Sidecar] = {
    "die-mcp": Sidecar((Read(_assembly, "die_scan", (("detections.*.name", ".NET"),)),)),
    "goresym-mcp": Sidecar(
        (Read(_go_program, "go_symbols", (("functions.*.name", "main.countLanterns"),)),)
    ),
    "ilspy-mcp": Sidecar(
        (
            Read(
                _assembly,
                "dotnet_decompile_type",
                (("source", "int CountLanterns()"), ("source", "return 41;")),
                {"type_name": "Quiet.Harbour"},
            ),
        ),
        memory="4g",
    ),
    "jadx-mcp": Sidecar(
        (
            Read(
                _dex,
                "android_decompile_class",
                (("source", "int lanterns()"), ("source", "return 41;")),
                {"class_name": "quiet.Harbour"},
            ),
        ),
        memory="4g",
    ),
    "oletools-mcp": Sidecar(
        (
            Read(_macro, "ole_vba", (("indicators.*.keyword", "AutoOpen"),)),
            Read(
                _rtf_with_a_package,
                "rtf_objects",
                (
                    ("objects.*.filename", "lanterns.txt"),
                    ("objects.*.payload_sha256", _NOTE_SHA256),
                ),
            ),
        )
    ),
    "unblob-mcp": Sidecar(
        (
            Read(
                _archive,
                "container_extract",
                (("files.*.name", "harbour/lanterns.txt"), ("files.*.sha256", _NOTE_SHA256)),
            ),
            Read(
                _lzfse_stream,
                "container_extract",
                (("chunks.*.handler", "lzfse"), ("files.*.sha256", _NOTE_SHA256)),
            ),
            Read(
                _universal_binary,
                "container_extract",
                (
                    ("files.*.name", "arch_x86_64.macho"),
                    ("files.*.name", "arch_arm64.macho"),
                    ("files.*.sha256", _NOTE_SHA256),
                ),
            ),
            # Listed only where unblob does not set the whole program apart
            # (``services/unblob-mcp/unblob_plugin.py``).
            Read(
                _program_with_an_archive,
                "container_extract",
                (("chunks.*.handler", "tar"), ("files.*.sha256", _NOTE_SHA256)),
            ),
            Read(
                _encrypted_archive,
                "container_extract",
                (("chunks.*.encrypted", "True"), ("chunks.*.not_extracted", "Encrypted")),
            ),
        )
    ),
    # The text is in the script in Base64 alone.
    "webcrack-mcp": Sidecar(
        (Read(_script, "js_deobfuscate", (("scripts.*.code", NOTE.strip().decode()),)),)
    ),
    "yarax-mcp": Sidecar(
        (
            Read(
                _note,
                "yarax_scan",
                (("matches.*.rule", "quiet_harbour"), ("matches.*.strings.*.match", "lanterns")),
            ),
        ),
        rules={
            RULE_FILE: 'rule quiet_harbour { strings: $a = "lanterns" condition: $a at 5 }\n',
        },
    ),
}


# --------------------------------------------------------------- the question


def values_at(answer: Any, place: str) -> list[Any]:
    """Every value of ``answer`` at ``place``."""
    found = [answer]
    for key in place.split("."):
        if key == "*":
            found = [row for held in found if isinstance(held, list) for row in held]
        else:
            found = [held[key] for held in found if isinstance(held, dict) and key in held]
    return found


def missing(answer: Any, read: Read) -> list[str]:
    """What ``answer`` was to hold and does not; an answer that is a failure holds nothing."""
    if isinstance(answer, dict) and "error" in answer:
        return [f"{read.tool} answered a failure: {json.dumps(answer['error'])}"]
    return [
        f"{read.tool}: no {place} holds {text!r}"
        for place, text in read.holds
        if not any(text in str(value) for value in values_at(answer, place))
    ]


async def ask(url: str, token: str, tool: str, arguments: Mapping[str, Any]) -> Any:
    """The tool's answer over the sidecar's MCP endpoint."""
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    headers = {"Authorization": f"Bearer {token}"}
    async with (
        streamablehttp_client(url, headers=headers) as (reading, writing, _),
        ClientSession(reading, writing) as session,
    ):
        await session.initialize()
        result = await session.call_tool(tool, dict(arguments))
    text = "".join(getattr(part, "text", "") for part in result.content)
    if result.isError:
        return {"error": text}
    return json.loads(text)


def write_files(sidecar: Sidecar, samples: Path, rules: Path, work: Path) -> list[str]:
    """Each read's file and the rules, readable by any id; the files' names, in order."""
    names = []
    for number, read in enumerate(sidecar.reads):
        names.append(f"file-{number}.bin")
        (samples / names[-1]).write_bytes(read.file(work))
    for name, text in sidecar.rules.items():
        (rules / name).write_text(text, encoding="utf-8")
    for directory in (samples, rules):
        directory.chmod(0o755)
        for path in directory.iterdir():
            path.chmod(0o644)
    return names


def failures(
    sidecar: Sidecar, url: str, token: str, names: list[str], root: str = SAMPLES
) -> list[str]:
    """What the sidecar at ``url`` did not read out of its files."""
    found = []
    for read, name in zip(sidecar.reads, names, strict=True):
        arguments = {"path": f"{root}/{name}", **read.arguments}
        try:
            answer = asyncio.run(
                asyncio.wait_for(ask(url, token, read.tool, arguments), CALL_SECONDS)
            )
        except Exception as exc:  # noqa: BLE001 — a call that breaks off is a read that failed
            found.append(f"{read.tool} gave no answer: {_reason(exc)}")
            continue
        found += missing(answer, read)
        print(f"{read.tool}: {json.dumps(answer)[:2000]}", flush=True)
    return found


def _reason(exc: BaseException) -> str:
    """The first exception inside any groups, in words."""
    while isinstance(exc, BaseExceptionGroup):
        exc = exc.exceptions[0]
    return f"{type(exc).__name__}: {exc}"


# ------------------------------------------------------------- the container


def run_arguments(image: str, port: int, samples: Path, rules: Path, memory: str) -> list[str]:
    """``docker run`` with what the compose file holds a sidecar to; the token comes by name."""
    return [
        "docker", "run", "--detach", "--user", "10001:10001", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs", "/tmp:size=1536m",
        "--pids-limit", "256", "--memory", memory, "--memory-swap", memory,
        "--env", "MCP_AUTH_TOKEN",
        "--publish", f"127.0.0.1::{port}", "--volume", f"{samples}:{SAMPLES}:ro",
        "--volume", f"{rules}:{RULES}:ro", image,
    ]  # fmt: skip


def _docker(*arguments: str) -> str:
    done = subprocess.run(
        ["docker", *arguments], check=True, capture_output=True, text=True, timeout=120
    )
    return done.stdout.strip()


@contextlib.contextmanager
def started(image: str, samples: Path, rules: Path, token: str, memory: str) -> Iterator[str]:
    """The image running its own command; its MCP endpoint, once it answers a listing."""
    exposed = json.loads(
        _docker("image", "inspect", "--format", "{{json .Config.ExposedPorts}}", image)
    )
    (port,) = (int(name.split("/")[0]) for name in exposed)
    container = subprocess.run(
        run_arguments(image, port, samples, rules, memory),
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        timeout=120,
        env={**os.environ, "MCP_AUTH_TOKEN": token},
    ).stdout.strip()
    try:
        published = _docker("port", container, f"{port}/tcp").splitlines()[0]
        url = f"http://{published}/mcp"
        wait_until_it_answers(url, token)
        yield url
    finally:
        logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
        print(f"--- {image}\n{logs.stdout}{logs.stderr}", flush=True)
        subprocess.run(["docker", "rm", "--force", container], capture_output=True)


def wait_until_it_answers(url: str, token: str, seconds: float = START_SECONDS) -> None:
    """Return once the ``capabilities`` tool answers; raise with the last reason after that long."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            asyncio.run(asyncio.wait_for(ask(url, token, "capabilities", {}), 60))
            return
        except Exception as exc:  # noqa: BLE001 — not listening yet, in whatever words
            if time.monotonic() > deadline:
                raise SystemExit(f"the server did not answer: {_reason(exc)}") from exc
        time.sleep(1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--sidecar", required=True, help="its directory under services/")
    parser.add_argument("--image", required=True)
    args = parser.parse_args(argv)
    sidecar = READS.get(args.sidecar)
    if sidecar is None:
        print(f"{args.sidecar} has no read in scripts/ci/sidecar_reads.py: add one to READS")
        return 1
    token = secrets.token_hex(24)
    with tempfile.TemporaryDirectory(prefix="sidecar-reads-") as held:
        samples, rules, work = (Path(held) / name for name in ("samples", "rules", "work"))
        Path(held).chmod(0o755)
        for directory in (samples, rules, work):
            directory.mkdir()
        names = write_files(sidecar, samples, rules, work)
        with started(args.image, samples, rules, token, sidecar.memory) as url:
            found = failures(sidecar, url, token, names)
    for line in found:
        print(f"FAIL {args.sidecar}: {line}")
    if not found:
        print(f"{args.sidecar} read its {len(names)} file(s)")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
