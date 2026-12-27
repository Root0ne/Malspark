"""docker-compose.yml hands on what docker/.env says of the console, the cookie and the keys.

The values are read from the rendered file, from copies and an env file of the
test's own; nothing is started. What the files say about them is read as text,
so it is held on a host without docker too.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.unit._docker_cli import compose_stdout, docker_env

ROOT = Path(__file__).resolve().parents[2]
needs_docker = pytest.mark.skipif(shutil.which("docker") is None, reason="docker not installed")

REQUIRED = (
    "REDIS_PASSWORD",
    "MINIO_ROOT_USER",
    "MINIO_ROOT_PASSWORD",
    "JWT_SECRET_KEY",
    "SETTINGS_ENCRYPTION_KEY",
    "POSTGRES_PASSWORD",
)
ROTATION = {
    "JWT_KEY_ID": "v2",
    "JWT_PREVIOUS_SECRET_KEY": "o" * 32,
    "JWT_PREVIOUS_KEY_ID": "v1",
    "JWT_PREVIOUS_SECRET_NOT_AFTER": "2030-01-01T00:00:00Z",
}
SHIPPED = "docker-compose.yml"
OVERLAY = "docker-compose.dev.yml"


def _services(tmp_path: Path, files: tuple[str, ...] = (SHIPPED,), **values: str) -> dict[str, Any]:
    """The services compose renders when docker/.env holds ``values`` beside the secrets."""
    docker = tmp_path / "docker"
    docker.mkdir()
    flags: list[str] = []
    for name in files:
        shutil.copy(ROOT / "docker" / name, docker / name)
        flags += ["-f", str(docker / name)]
    env_file = tmp_path / "values.env"
    lines = {**dict.fromkeys(REQUIRED, "x" * 32), **values}
    env_file.write_text("".join(f"{key}={value}\n" for key, value in lines.items()))
    out = compose_stdout(
        [
            *("docker", "compose", "-p", "malspark-config-check"),
            *("--env-file", str(env_file), *flags, "config"),
        ],
        env=docker_env({}),
    )
    services = yaml.safe_load(out)["services"]
    assert isinstance(services, dict)
    return services


def _console(services: dict[str, Any]) -> tuple[str, str]:
    held = services["frontend"]["build"]["args"]
    return held["NEXT_PUBLIC_API_URL"], held["NEXT_PUBLIC_WS_URL"]


@needs_docker
class TestTheConsoleIsBuiltForTheAddressDockerEnvNames:
    def test_unset_it_is_localhost_on_the_api_s_default_port(self, tmp_path: Path) -> None:
        assert _console(_services(tmp_path)) == ("http://localhost:8000", "ws://localhost:8000")

    def test_unset_it_follows_the_published_port(self, tmp_path: Path) -> None:
        services = _services(tmp_path, API_PORT="8001")
        assert _console(services) == ("http://localhost:8001", "ws://localhost:8001")

    def test_an_address_of_the_operator_s_is_used_as_written(self, tmp_path: Path) -> None:
        services = _services(
            tmp_path,
            API_PORT="8001",
            NEXT_PUBLIC_API_URL="https://api.example.org",
            NEXT_PUBLIC_WS_URL="wss://api.example.org",
        )
        assert _console(services) == ("https://api.example.org", "wss://api.example.org")

    def test_the_development_console_follows_the_port_too(self, tmp_path: Path) -> None:
        env = _services(tmp_path, (SHIPPED, OVERLAY), API_PORT="8001")["frontend"]["environment"]
        assert env["NEXT_PUBLIC_API_URL"] == "http://localhost:8001"
        assert env["NEXT_PUBLIC_WS_URL"] == "ws://localhost:8001"


@needs_docker
class TestTheApiIsHandedARotation:
    def test_the_four_variables_reach_the_api_and_no_other_service(self, tmp_path: Path) -> None:
        services = _services(tmp_path, **ROTATION)
        api = services["backend-api"]["environment"]
        assert {name: api[name] for name in ROTATION} == ROTATION
        holders = {n for n, s in services.items() if set(ROTATION) & set(s.get("environment", {}))}
        assert holders == {"backend-api"}

    def test_without_a_rotation_the_api_reads_its_defaults(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from app.config import APISettings

        api = _services(tmp_path)["backend-api"]["environment"]
        for name in ROTATION:
            monkeypatch.delenv(name, raising=False)
        default = APISettings()
        for name in ROTATION:
            monkeypatch.setenv(name, api[name])
        handed = APISettings()
        for name in ROTATION:
            assert getattr(handed, name.lower()) == getattr(default, name.lower()), name


@needs_docker
@pytest.mark.parametrize(("values", "secure"), [({}, "false"), ({"COOKIE_SECURE": "true"}, "true")])
def test_the_cookie_flag_is_false_until_docker_env_sets_it(
    tmp_path: Path, values: dict[str, str], secure: str
) -> None:
    assert _services(tmp_path, **values)["backend-api"]["environment"]["COOKIE_SECURE"] == secure


@pytest.mark.parametrize(
    "name",
    ["NEXT_PUBLIC_API_URL", "NEXT_PUBLIC_WS_URL", "CORS_ORIGINS", "COOKIE_SECURE", *ROTATION],
)
def test_docker_env_example_names_each_variable(name: str) -> None:
    text = (ROOT / "docker" / ".env.example").read_text(encoding="utf-8")
    assert f"\n#{name}=" in text


def test_bootstrap_env_example_names_the_end_of_a_rotation() -> None:
    text = (ROOT / "bootstrap.env.example").read_text(encoding="utf-8")
    assert "\n# JWT_PREVIOUS_SECRET_NOT_AFTER=" in text


def test_the_console_image_says_which_addresses_it_was_built_for() -> None:
    dockerfile = (ROOT / "docker" / "Dockerfile.frontend").read_text(encoding="utf-8")
    runner = dockerfile.split(" AS runner", 1)[1]
    assert 'com.malspark.console.api-url="$NEXT_PUBLIC_API_URL"' in runner
    assert 'com.malspark.console.ws-url="$NEXT_PUBLIC_WS_URL"' in runner
    # A stage sees a build argument only after it declares it.
    for name in ("NEXT_PUBLIC_API_URL", "NEXT_PUBLIC_WS_URL"):
        assert runner.index(f"ARG {name}=") < runner.index("LABEL ")


@pytest.mark.parametrize("service", ["backend-worker", "analysis-mcp", "network-mcp"])
def test_how_long_staging_is_kept_reaches_whoever_sweeps_it(service: str) -> None:
    services = yaml.safe_load((ROOT / "docker" / SHIPPED).read_text(encoding="utf-8"))["services"]
    name = "MALSPARK_STAGING_TTL_HOURS"
    # Unset it is empty, which every reader takes for the default.
    assert services[service]["environment"][name] == f"${{{name}:-}}"
    assert f"#{name}=" in (ROOT / "docker" / ".env.example").read_text(encoding="utf-8")
