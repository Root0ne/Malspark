"""A capa pass that ended without an answer is stated on the bundle, never read as no match.

The bundle carries the reason to the run's degradation reasons. It is in the
platform's words: no host path and none of capa's own text.
"""

from __future__ import annotations

import builtins
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from malspark.core.config import Settings
from malspark.providers.static import capa_yara
from malspark.providers.static.capa_yara import CapaYaraStaticProvider

_LIBRARY = (
    "capa",
    "capa.capabilities",
    "capa.capabilities.common",
    "capa.helpers",
    "capa.loader",
    "capa.render",
    "capa.render.result_document",
    "capa.rules",
    "capa.rules.cache",
)


def _provider(tmp_path: Path) -> tuple[CapaYaraStaticProvider, Path]:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text("rule:\n  meta:\n    name: r\n", encoding="utf-8")
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"MZ")
    cfg = Settings(_env_file=None)
    cfg.static.provider = "capa_yara"
    cfg.static.capa.rules_dir = str(rules)
    cfg.static.capa.timeout_seconds = 1
    cfg.static.yara.rules_dir = str(tmp_path / "none")
    provider = CapaYaraStaticProvider.from_settings(cfg)
    provider._run_yara = lambda _path: []  # type: ignore[method-assign]
    return provider, sample


def _child(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: str) -> None:
    entry = tmp_path / "child.py"
    entry.write_text(code, encoding="utf-8")
    monkeypatch.setattr(capa_yara, "_CHILD_ENTRY", entry)
    # Whether or not the library is installed here: the child is a stand-in for it.
    for name in _LIBRARY:
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))


@pytest.mark.parametrize(
    ("code", "said"),
    [
        ("import time\ntime.sleep(60)\n", "stopped at its 1 s limit with no answer"),
        ("import os\nos._exit(3)\n", "ended without an answer"),
        (
            "import json, sys\n"
            "open(sys.argv[-1], 'w').write(json.dumps({'error': 'ValueError: /secret/place'}))\n",
            "ended with an error of its own",
        ),
    ],
)
def test_a_run_without_an_answer_says_why(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: str, said: str
) -> None:
    provider, sample = _provider(tmp_path)
    _child(monkeypatch, tmp_path, code)
    bundle = provider.collect_evidence(str(sample))
    assert bundle is not None
    [reason] = bundle.unavailable
    assert said in reason
    assert "/secret" not in reason and str(tmp_path) not in reason
    assert provider.capabilities.provides_evidence is True, "the next run asks capa again"


def test_a_library_that_is_not_installed_is_said(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    provider, sample = _provider(tmp_path)
    real_import = builtins.__import__

    def no_capa(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("capa"):
            raise ImportError("No module named 'capa'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_capa)
    for _run in range(2):
        bundle = provider.collect_evidence(str(sample))
        assert bundle is not None
        [reason] = bundle.unavailable
        assert "capa is not installed" in reason
