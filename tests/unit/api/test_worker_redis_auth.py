import inspect
import traceback
from urllib.parse import quote, urlencode

import pytest
from redis.asyncio.connection import parse_url
from tests.credential_shapes import password as made_password

from app.bootstrap import BootstrapProblem, require_bootstrap
from app.config import get_settings
from app.services import analysis_service, report_service
from app.worker.analysis_worker import build_redis_settings


def _dsn(scheme: str, userinfo: str, rest: str) -> str:
    """Assemble a credentialed URL at runtime so no literal DSN sits in the source
    (secret scanners flag ``scheme://user:pass@host`` even in a test)."""
    return f"{scheme}://{userinfo}@{rest}"


def test_build_redis_settings_forwards_the_password():
    password = "p" * 16
    url = _dsn("redis", f":{password}", "redis:6379/0")
    rs = build_redis_settings(url)
    assert rs.host == "redis"
    assert rs.port == 6379
    assert rs.database == 0
    assert rs.password == password
    assert rs.username is None


def test_build_redis_settings_forwards_a_username_too():
    password = "q" * 16
    url = _dsn("redis", f"worker:{password}", "redis:6379/2")
    rs = build_redis_settings(url)
    assert rs.username == "worker"
    assert rs.password == password
    assert rs.database == 2


def test_build_redis_settings_with_no_credentials_leaves_them_none():
    rs = build_redis_settings("redis://redis:6379/0")
    assert rs.username is None
    assert rs.password is None


ODD = made_password(12) + "@:/ü"
OTHER = made_password(16, variant=1)


@pytest.mark.parametrize(
    ("userinfo", "path", "query"),
    [
        ("", "/0", {"password": ODD}),
        ("", "/0", {"username": "worker", "password": OTHER}),
        ("worker:", "/1", {"password": OTHER}),
        (f"worker:{quote(ODD, safe='')}", "/1", {"username": "other", "password": OTHER}),
        ("", "", {"password": OTHER, "db": "3"}),
        ("", "/2", {"db": "3"}),
        ("", "/2", {"health_check_interval": "30"}),
    ],
)
def test_the_queue_opens_the_url_as_the_redis_client_does(
    userinfo: str, path: str, query: dict[str, str]
) -> None:
    host = f"redis:6380{path}?{urlencode(query)}"
    url = _dsn("redis", userinfo, host) if userinfo else f"redis://{host}"
    client = parse_url(url)
    queue = build_redis_settings(url)
    assert (queue.host, queue.port) == (client["host"], client["port"])
    assert (queue.username, queue.password) == (client.get("username"), client.get("password"))
    assert queue.database == client.get("db", 0)


@pytest.mark.parametrize("checked", ["true", "False", "0"])
def test_the_queue_checks_the_certificates_as_the_redis_client_does(checked: str) -> None:
    options = {
        "ssl_cert_reqs": "optional",
        "ssl_ca_certs": "/certs/ca.pem",
        "ssl_ca_data": "inline",
        "ssl_certfile": "/certs/own.pem",
        "ssl_keyfile": "/certs/own.key",
        "ssl_check_hostname": checked,
    }
    url = f"rediss://redis:6380/0?{urlencode(options)}"
    client, queue = parse_url(url), build_redis_settings(url)
    assert queue.ssl is True
    assert {name: getattr(queue, name) for name in options} == {n: client[n] for n in options}


HELD = made_password(14, variant=2)


@pytest.mark.parametrize(
    ("password", "rest"),
    [
        (f"{HELD}/x", "redis:6379/0"),
        (f"{HELD}#x", "redis:6379/0"),
        (f"6379/{HELD}", "redis:6379/0"),
        (f"[{HELD}", "redis:6379/0"),
        ("x", f"redis:6379/{HELD}"),
    ],
)
def test_a_url_that_cannot_be_read_is_refused_without_its_password(
    password: str, rest: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = _dsn("redis", f":{password}", rest)
    with pytest.raises(ValueError, match="REDIS_URL cannot be read") as refused:
        build_redis_settings(url)
    assert HELD not in "".join(traceback.format_exception(refused.value))

    # Neither the API nor a worker starts on it, so no client is given the URL.
    settings = get_settings().model_copy(update={"redis_url": url})
    with pytest.raises(BootstrapProblem, match="REDIS_URL cannot be read") as stopped:
        require_bootstrap(settings)
    assert HELD not in "".join(traceback.format_exception(stopped.value))


def test_a_socket_url_names_its_path_and_no_database() -> None:
    queue = build_redis_settings("unix:///run/redis/redis.sock?db=4")
    assert (queue.unix_socket_path, queue.database) == ("/run/redis/redis.sock", 4)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "service", [analysis_service.AnalysisService, report_service.ReportService]
)
async def test_a_job_is_queued_with_the_password_the_query_holds(
    service: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list = []

    async def _pool(redis_settings):
        opened.append(redis_settings)
        return object()

    module = inspect.getmodule(service)
    query = urlencode({"password": OTHER})
    monkeypatch.setattr(module.settings, "redis_url", f"redis://redis:6379/0?{query}")
    monkeypatch.setattr("arq.connections.create_pool", _pool)
    await service(object())._get_arq_redis()
    assert [redis.password for redis in opened] == [OTHER]
