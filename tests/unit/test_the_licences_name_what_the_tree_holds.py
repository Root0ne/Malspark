"""The licence files say what each part of the repository is under, and every copy carries them.

Each licence text stays the one its name and version stand for,
``THIRD-PARTY-NOTICES.md`` names the parts others publish, and the package metadata
and the images state the same licence.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAME = "Malspark Licence 1.0"
SPDX = "LicenseRef-" + NAME.replace(" Licence", "").replace(" ", "-")
NOTICES = (ROOT / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
GPL_LIBRARIES = ("oletools", "pcodedmp")
# What others publish, apart from the tables the leak check names.
PUBLISHED_BY_OTHERS = (
    "data/attck_case_corpus_v1.json",
    "data/family_fingerprints_mabel_v1.json",
    "data/english_stopwords_v1.json",
    "apps/web/src/app/fonts/",
    "CODE_OF_CONDUCT.md",
    "scripts/dev/patches/ghidra-mcp-v5.6.0.patch",
    "tests/fixtures/tools/ghidra_mcp_schema.json",
    "tests/fixtures/tools/reverser_ghidra_tool_definitions.json",
    "tests/fixtures/tools/r2mcp_tool_definitions.json",
    "tests/fixtures/virustotal_listing.json",
    "tests/fixtures/golden/mcp_tools/virustotal.json",
    "tests/fixtures/mcp_schema_corpus/schemas.json",
    "tests/fixtures/qwen3_chat_template.jinja",
)
TERMS = f"{NAME} <https://github.com/Root0ne/Malspark/blob/main/LICENSE>"
HOLDER = "Copyright (c) 2026 Düzgün Küçük (https://github.com/Root0ne/Malspark)"


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _digest(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def test_a_licence_text_stays_the_one_its_name_stands_for() -> None:
    code, docs = _text("LICENSE"), _text("LICENSE-docs")
    assert "No one may make money with it." in code[: code.index(f"# {NAME}\n")]
    assert _digest(code[code.index(f"# {NAME}\n") :]) == (
        "90b0ff0e390922309c6904239689421524b5e73b499edc11e4cfcb55248fbc2c"
    ), "changed terms need a version number of their own"
    assert _digest(docs[docs.index("Attribution-NonCommercial 4.0 International") :]) == (
        "db2e35513dbadcdc67f5819a3bfee2777786538dd3531620cd5fbd4b6ed6e538"
    )


def test_every_notice_names_the_one_copyright_holder() -> None:
    # The terms ask for the form "Required Notice:", which every copy must keep.
    assert _text("LICENSE").splitlines()[0] == f"Required Notice: {HOLDER}"
    assert _text("LICENSE-docs").splitlines()[0] == HOLDER
    assert _text("services/oletools-mcp/ole_report.py").splitlines()[0] == f"# {HOLDER}"
    # A tool sidecar's image holds this module, and the notice with it.
    module = _text("services/cli-sidecar/cli_sidecar.py")
    assert f"\nRequired Notice: {HOLDER}\n{TERMS}\n" in module


def test_every_package_states_the_licence() -> None:
    for manifest in ("pyproject.toml", "apps/api/pyproject.toml"):
        assert tomllib.loads(_text(manifest))["project"]["license"] == SPDX, manifest
    named = tomllib.loads(_text("pyproject.toml"))["project"]["license-files"]
    assert named == ["LICENSE", "LICENSE-docs", "THIRD-PARTY-NOTICES.md"]
    package = json.loads(_text("services/webcrack-mcp/package.json"))
    lock = json.loads(_text("services/webcrack-mcp/package-lock.json"))
    assert package["license"] == lock["packages"][""]["license"] == SPDX


def test_every_part_the_notices_name_is_in_the_tree() -> None:
    rows = [line for line in NOTICES.splitlines() if line.startswith("| ")][2:]
    parts = {row: re.findall(r"`([\w./-]+/[\w./-]*|[A-Z_]+\.md)`", row) for row in rows}
    named = {path for paths in parts.values() for path in paths}
    assert [row for row, paths in parts.items() if not paths] == []
    assert [path for path in sorted(named) if not (ROOT / path).exists()] == []
    assert [path for path in PUBLISHED_BY_OTHERS if path not in named] == []


def test_every_table_copied_from_a_third_party_is_in_the_notices() -> None:
    spec = importlib.util.spec_from_file_location(
        "leak_check_licences", ROOT / "scripts" / "calibration" / "leak_check.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    assert [path for path in module.THIRD_PARTY if f"`{path}`" not in NOTICES] == []


def test_a_program_that_loads_a_gpl_library_is_under_the_gpl() -> None:
    loads = re.compile(rf"(?m)^\s*(?:from|import) (?:{'|'.join(GPL_LIBRARIES)})\b")
    programs = [
        path.relative_to(ROOT).as_posix()
        for folder in ("src", "apps/api", "services", "scripts")
        for path in (ROOT / folder).rglob("*.py")
        if not {".venv", "node_modules"} & set(path.parts)
        and loads.search(path.read_text(encoding="utf-8"))
    ]
    assert programs == ["services/oletools-mcp/ole_report.py"]
    for program in programs:
        head = _text(program)[:400]
        assert "SPDX-License-Identifier: GPL-3.0-or-later" in head
        assert program in _text("LICENSE")
    assert _text("services/oletools-mcp/COPYING").split()[:6] == (
        "GNU GENERAL PUBLIC LICENSE Version 3,".split()
    )
    assert "oletools-mcp/COPYING" in _text("services/oletools-mcp/Dockerfile")
    # Its server runs it as a program of its own and takes nothing of it in.
    joined = re.compile(r"(?m)^\s*(?:from|import) ole_report\b")
    for module in ("services/oletools-mcp/server.py", "services/cli-sidecar/cli_sidecar.py"):
        assert not joined.search(_text(module)), module


def test_the_images_carry_the_licence_files() -> None:
    backend = re.findall(r"(?m)^COPY (.+) \./$", _text("docker/Dockerfile.backend"))
    assert any(
        {"LICENSE", "LICENSE-docs", "THIRD-PARTY-NOTICES.md"} <= set(c.split()) for c in backend
    )
    console = re.findall(r"(?m)^COPY (.+) /licenses/$", _text("docker/Dockerfile.frontend"))
    assert [set(files.split()) for files in console] == [
        {
            "LICENSE",
            "LICENSE-docs",
            "THIRD-PARTY-NOTICES.md",
            "apps/web/src/app/fonts/OFL.txt",
        }
    ]
    sidecars = sorted((ROOT / "services").glob("*/Dockerfile"))
    assert sidecars
    for dockerfile in sidecars:
        assert " cli-sidecar/cli_sidecar.py " in dockerfile.read_text(encoding="utf-8"), dockerfile
