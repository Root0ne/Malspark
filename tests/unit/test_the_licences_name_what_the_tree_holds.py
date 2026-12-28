"""The licence files say what the repository is under, and every copy carries them.

``LICENSE`` is the unchanged text of the GNU Affero General Public License, version 3,
``NOTICE`` names the copyright holder and ``THIRD-PARTY-NOTICES.md`` the parts others
publish, and the package metadata and the images state the same licence.
``REUSE.toml`` and ``LICENSES/`` say it again for a tool, file by file.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
SPDX = "AGPL-3.0-only"
NOTICES = (ROOT / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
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
    "tests/fixtures/mcp_schema_corpus/offered_on_dev.json",
    "apps/docs/public/assets/benchmark/evidence.json",
    "docs/assets/readme/analysis-overview.webp",
    "apps/web/postcss.config.mjs",
    "apps/api/alembic/script.py.mako",
    "tests/fixtures/qwen3_chat_template.jinja",
)
# One path of a notice's row, in backticks.
PART = r"`([\w./-]+/[\w./-]*|[A-Z_]+\.md)`"
HOLDER = "Copyright (c) 2026 Düzgün Küçük (https://github.com/Root0ne/Malspark)"


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_the_licence_is_the_unchanged_text_of_the_agpl() -> None:
    text = _text("LICENSE")
    assert hashlib.sha256(text.strip().encode("utf-8")).hexdigest() == (
        "0f1981d1a64e5d43a85ae08eedc779170dfbc38c5d65d95811f347bd7c65b370"
    ), "the text may not be changed; NOTICE holds what Malspark adds to it"
    # The sidecar images are built from services/ and carry this copy.
    assert _text("services/cli-sidecar/LICENSE") == text


def test_every_notice_names_the_one_copyright_holder() -> None:
    assert HOLDER in _text("NOTICE").splitlines()
    # A tool sidecar's image holds this module, and the notice with it.
    module = _text("services/cli-sidecar/cli_sidecar.py")
    assert f"\n{HOLDER}\nSPDX-License-Identifier: {SPDX}\n" in module


def test_the_notice_and_the_readme_name_the_licence() -> None:
    for path in ("NOTICE", "README.md"):
        text = " ".join(_text(path).split())
        assert "GNU Affero General Public License, version 3" in text, path
    assert "/badge/licence-AGPL--3.0-" in _text("README.md")
    # Section 7(e) allows a refusal of trademark rights only: the licence itself
    # covers the logo's file.
    assert "no rights under trademark law" in " ".join(_text("NOTICE").split())
    assert "[LICENSE](LICENSE)" in _text("CONTRIBUTING.md")


def test_every_package_states_the_licence() -> None:
    for manifest in ("pyproject.toml", "apps/api/pyproject.toml"):
        assert tomllib.loads(_text(manifest))["project"]["license"] == SPDX, manifest
    named = tomllib.loads(_text("pyproject.toml"))["project"]["license-files"]
    assert named == ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"]
    package = json.loads(_text("services/webcrack-mcp/package.json"))
    lock = json.loads(_text("services/webcrack-mcp/package-lock.json"))
    assert package["license"] == lock["packages"][""]["license"] == SPDX


def test_every_part_the_notices_name_is_in_the_tree() -> None:
    rows = [line for line in NOTICES.splitlines() if line.startswith("| ")][2:]
    parts = {row: re.findall(PART, row) for row in rows}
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


def _files(pattern: str) -> set[Path]:
    """The files a REUSE path or a notice's path names; a folder names what is in it."""
    folder = f"{pattern}**" if pattern.endswith("/") else pattern
    found = ROOT.glob(f"{folder}/*" if folder.endswith("**") else folder)
    return {path for path in found if path.is_file()}


def _rules() -> list[dict]:
    rules = tomllib.loads(_text("REUSE.toml"))["annotations"]
    for rule in rules:
        rule["path"] = [rule["path"]] if isinstance(rule["path"], str) else rule["path"]
    return rules


def test_the_default_reuse_rule_is_the_notice_s_holder_and_licence() -> None:
    default, *parts = _rules()
    assert default["path"] == ["**"]
    assert default["SPDX-FileCopyrightText"] == HOLDER
    assert default["SPDX-License-Identifier"] == SPDX
    # The last rule that matches a file decides, so a second one over the whole tree
    # would take the place of every rule before it.
    assert [rule["path"] for rule in parts if "**" in rule["path"]] == []
    # A copyright line inside a file, a printed notice or a test's text, is not the file's own.
    assert {rule["precedence"] for rule in [default, *parts]} == {"override"}


def _by_file(entries: list[tuple[list[str], set[str]]]) -> dict[str, set[str]]:
    """Each file the paths of ``entries`` name, with what every entry over it states."""
    stated: dict[str, set[str]] = {}
    for paths, values in entries:
        for file in set().union(*(_files(path) for path in paths)):
            stated.setdefault(str(file.relative_to(ROOT)), set()).update(values)
    return stated


def _licences(expression: str) -> set[str]:
    return set(re.split(r" (?:AND|OR|WITH) ", expression))


def _holders(rule: dict) -> set[str]:
    holders = rule["SPDX-FileCopyrightText"]
    return {holders} if isinstance(holders, str) else set(holders)


def test_the_reuse_rules_and_the_notices_say_the_same_of_each_file() -> None:
    rules = _rules()[1:]
    assert [path for rule in rules for path in rule["path"] if not _files(path)] == []
    # The last rule over a file decides for a tool, so a later one takes the earlier one's place.
    ruled: dict[str, tuple[set[str], set[str]]] = {}
    for rule in rules:
        said = (_holders(rule), _licences(rule["SPDX-License-Identifier"]))
        ruled |= dict.fromkeys(_by_file([(rule["path"], set())]), said)
    # Malspark's own holder and licence stand together, beside those of the part.
    assert [f for f, (who, terms) in ruled.items() if (HOLDER in who) != (SPDX in terms)] == []

    rows = [line for line in NOTICES.splitlines() if line.startswith("| ")][2:]
    cells = [[cell.strip() for cell in row.strip("|").split(" | ")] for row in rows]
    texts = {path.stem for path in (ROOT / "LICENSES").iterdir()}
    paths = [re.findall(PART, files) for _, files, _, _ in cells]
    holders = [set(holder.split("<br>")) for _, _, holder, _ in cells]
    terms = [
        {text for text in texts if re.search(rf"(?<![\w-]){re.escape(text)}(?![\w-])", said)}
        for _, _, _, said in cells
    ]
    assert _by_file(list(zip(paths, holders, strict=True))) == {
        file: who - {HOLDER} for file, (who, _) in ruled.items()
    }
    assert _by_file(list(zip(paths, terms, strict=True))) == {
        file: licences - {SPDX} for file, (_, licences) in ruled.items()
    }


def test_every_licence_a_reuse_rule_names_has_its_text_and_no_other_is_there() -> None:
    named = {licence for rule in _rules() for licence in _licences(rule["SPDX-License-Identifier"])}
    assert {path.name for path in (ROOT / "LICENSES").iterdir()} == {f"{x}.txt" for x in named}
    assert _text(f"LICENSES/{SPDX}.txt") == _text("LICENSE")
    # MITRE's terms ask that each copy reproduces them.
    terms = " ".join(_text("LICENSES/LicenseRef-MITRE-ATTACK.txt").split())
    assert terms in " ".join(NOTICES.split())


def test_ci_and_make_check_the_licence_data_the_same_way() -> None:
    command = re.search(r"(?m)^reuse:\n\t(.+)$", _text("Makefile"))
    assert command
    steps = yaml.safe_load(_text(".github/workflows/ci.yml"))["jobs"]["quality"]["steps"]
    assert command.group(1) in [step.get("run") for step in steps]


def test_the_images_carry_the_licence_files() -> None:
    files = {"LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"}
    backend = re.findall(r"(?m)^COPY (.+) \./$", _text("docker/Dockerfile.backend"))
    assert any(files <= set(copied.split()) for copied in backend)
    # data/ is in the backend image, and with it the names from Wine's .spec files.
    assert "\nCOPY LICENSES/LGPL-2.1-or-later.txt LICENSES/\n" in _text("docker/Dockerfile.backend")
    console = re.findall(r"(?m)^COPY (.+) /licenses/$", _text("docker/Dockerfile.frontend"))
    assert [set(copied.split()) for copied in console] == [
        files | {"apps/web/src/app/fonts/OFL.txt"}
    ]
    sidecars = sorted((ROOT / "services").glob("*/Dockerfile"))
    assert sidecars
    for dockerfile in sidecars:
        text = dockerfile.read_text(encoding="utf-8")
        assert "\nCOPY cli-sidecar/LICENSE cli-sidecar/cli_sidecar.py " in text, dockerfile


def test_each_published_image_states_the_licence_of_this_repository_s_own_files() -> None:
    jobs = yaml.safe_load(_text(".github/workflows/release.yml"))["jobs"]
    files = {row["name"]: row["file"] for row in jobs["images"]["strategy"]["matrix"]["include"]}
    (build,) = [step for step in jobs["images"]["steps"] if step.get("id") == "build"]
    (labels,) = [step for step in jobs["images"]["steps"] if step.get("id") == "meta"]
    (lists,) = [step for step in jobs["manifests"]["steps"] if step.get("id") == "meta"]
    key = "org.opencontainers.image.licenses="

    # Another project's program keeps the labels its own Dockerfile states.
    stated = {
        name: found.group(1)
        for name, file in files.items()
        if (found := re.search(r'image\.licenses="([^"]+)"', _text(file)))
    }
    assert stated == {"minio": "AGPL-3.0-or-later"}
    assert build["with"]["labels"] == (
        "${{ matrix.name != 'minio' && steps.meta.outputs.labels || '' }}"
    )
    assert labels["with"]["labels"].strip() == f"{key}${{{{ env.LICENSES }}}}"
    assert lists["with"]["annotations"].strip() == (
        f"{key}${{{{ matrix.name == 'minio' && '{stated['minio']}' || env.LICENSES }}}}"
    )
    for job in (jobs["images"], jobs["manifests"]):
        assert job["env"]["LICENSES"] == SPDX
