"""The version the API reports is the ``malspark`` package's, so one release has one version."""

from __future__ import annotations

import importlib.metadata

import pytest

from app import config


@pytest.fixture(autouse=True)
def _unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APP_VERSION", raising=False)


def test_unset_it_is_the_installed_package_s(monkeypatch: pytest.MonkeyPatch) -> None:
    assert config.APISettings().app_version == importlib.metadata.version("malspark")
    monkeypatch.setattr(config, "version", lambda name: f"9.8.7+{name}")
    assert config.APISettings().app_version == "9.8.7+malspark"


def test_the_environment_s_own_value_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_VERSION", "1.2.3-site")
    assert config.APISettings().app_version == "1.2.3-site"


def test_a_package_that_is_not_installed_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    def _absent(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(config, "version", _absent)
    assert config.APISettings().app_version == "unknown"
