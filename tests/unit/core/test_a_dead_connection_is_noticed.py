"""A connection that is dead is noticed in two minutes, and a slow one is never ended.

Keepalive says nothing while sent data waits to be acknowledged, and the system
goes on sending that for a quarter of an hour. ``TCP_USER_TIMEOUT`` ends it. It
ends no call that is merely slow: a peer that is there acknowledges, however long
its program takes. It does end a connection whose peer reads nothing, so it is
set for a hosted address alone.

Every socket here is on the loopback interface. A peer that acknowledges nothing
is a listener whose queue of connections it has not accepted is full: what a
client in that queue sends is dropped, and sent again.
"""

from __future__ import annotations

import asyncio
import errno
import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from malspark.core import lost_connection
from malspark.core.config import Settings
from malspark.core.lost_connection import (
    KEEPALIVE_IDLE_SECONDS,
    NOTICED_AFTER_SECONDS,
    hold_connections,
    socket_options,
)
from malspark.llm import transient

HOSTED = "https://models.example.com/v1"
USER_TIMEOUT = getattr(socket, "TCP_USER_TIMEOUT", None)
needs_user_timeout = pytest.mark.skipif(
    USER_TIMEOUT is None, reason="this system has no TCP_USER_TIMEOUT"
)


def test_a_hosted_address_is_given_up_after_the_stated_time() -> None:
    options = socket_options(HOSTED)
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in options
    assert 60 <= NOTICED_AFTER_SECONDS <= 120
    assert options == socket_options(None), "a client's own address is a hosted one"
    if USER_TIMEOUT is not None:
        assert (socket.IPPROTO_TCP, USER_TIMEOUT, NOTICED_AFTER_SECONDS * 1000) in options


@pytest.mark.parametrize(
    "address", ["http://127.0.0.1:8080/v1", "http://192.168.1.20:11434", "http://ollama:11434"]
)
def test_a_server_of_one_s_own_may_stop_reading(address: str) -> None:
    names = [name for level, name, _value in socket_options(address) if level != socket.SOL_SOCKET]
    assert USER_TIMEOUT is None or USER_TIMEOUT not in names
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in socket_options(address)


@pytest.mark.parametrize("missing", ["TCP_USER_TIMEOUT", "TCP_KEEPIDLE", "TCP_KEEPINTVL"])
def test_an_option_the_system_lacks_is_left_out(
    missing: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delattr(socket, missing, raising=False)
    monkeypatch.setattr(lost_connection.sys, "platform", "win32")
    options = socket_options(HOSTED)
    with socket.socket() as sock:
        for option in options:
            sock.setsockopt(*option)


def test_an_option_the_system_refuses_is_left_out() -> None:
    kept = lost_connection._accepted(
        [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1), (socket.IPPROTO_TCP, 9999, 1)]
    )
    assert kept == ((socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),)


# --------------------------------------------------------------------------
# What the option does, on a socket
# --------------------------------------------------------------------------


@pytest.fixture
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    """The same options, their times cut to about a second."""
    monkeypatch.setattr(lost_connection, "NOTICED_AFTER_SECONDS", 1)
    monkeypatch.setattr(lost_connection, "KEEPALIVE_IDLE_SECONDS", 1)
    monkeypatch.setattr(lost_connection, "KEEPALIVE_INTERVAL_SECONDS", 1)
    monkeypatch.setattr(lost_connection, "KEEPALIVE_PROBES", 1)


class _Unacknowledging:
    """A listener that takes no connection and acknowledges nothing its client sends."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(0)
        # A connection stays in the queue until its first data comes.
        self.listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 30)
        self.client = socket.create_connection(self.listener.getsockname())
        self.other = socket.create_connection(self.listener.getsockname())

    def unacknowledged(self) -> bool:
        info = self.client.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 28)
        return int.from_bytes(info[24:28], "little") > 0

    def close(self) -> None:
        for sock in (self.client, self.other, self.listener):
            sock.close()


@pytest.fixture
def unacknowledging() -> Iterator[_Unacknowledging]:
    if not hasattr(socket, "TCP_DEFER_ACCEPT"):
        pytest.skip("this system has no TCP_DEFER_ACCEPT to leave sent data unacknowledged with")
    peer = _Unacknowledging()
    try:
        yield peer
    finally:
        peer.close()


def _outcome(sock: socket.socket, seconds: float) -> int | None | str:
    sock.settimeout(seconds)
    try:
        return repr(sock.recv(1))
    except OSError as exc:
        return exc.errno


@needs_user_timeout
def test_sent_data_nobody_acknowledges_ends_the_connection(
    quick: None, unacknowledging: _Unacknowledging
) -> None:
    for option in socket_options(HOSTED):
        unacknowledging.client.setsockopt(*option)
    unacknowledging.client.sendall(b"a request")
    time.sleep(0.05)
    if not unacknowledging.unacknowledged():
        pytest.skip("this system acknowledged data for a connection it had not accepted")
    assert _outcome(unacknowledging.client, 8.0) == errno.ETIMEDOUT


@needs_user_timeout
def test_keepalive_alone_does_not_end_it(quick: None, unacknowledging: _Unacknowledging) -> None:
    for level, name, value in socket_options(HOSTED):
        if name != USER_TIMEOUT:
            unacknowledging.client.setsockopt(level, name, value)
    unacknowledging.client.sendall(b"a request")
    time.sleep(0.05)
    if not unacknowledging.unacknowledged():
        pytest.skip("this system acknowledged data for a connection it had not accepted")
    assert _outcome(unacknowledging.client, 2.5) is None, "only the reader's own limit ended it"


def _pair() -> tuple[socket.socket, socket.socket]:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        client = socket.create_connection(listener.getsockname())
        peer, _address = listener.accept()
    return client, peer


def test_a_peer_that_thinks_for_long_is_not_ended(quick: None) -> None:
    client, peer = _pair()
    with client, peer:
        for option in socket_options(HOSTED):
            client.setsockopt(*option)
        client.sendall(b"a request")
        # Twice the time a dead connection is given, idle the whole of it.
        assert _outcome(client, 2.2) is None
        peer.sendall(b"!")
        assert _outcome(client, 2.0) == repr(b"!")


def test_a_server_of_one_s_own_that_does_not_read_is_not_ended(quick: None) -> None:
    client, peer = _pair()
    with client, peer:
        for option in socket_options("http://127.0.0.1:8080/v1"):
            client.setsockopt(*option)
        client.setblocking(False)
        with pytest.raises(BlockingIOError):
            while True:
                client.send(b"x" * 65536)
        assert _outcome(client, 2.5) is None


# --------------------------------------------------------------------------
# Every provider's client carries them
# --------------------------------------------------------------------------


class _Answers(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802 — the handler's own name
        self.rfile.read(int(self.headers.get("content-length") or 0))
        body = b'{"error": {"message": "no", "type": "invalid_request_error"}}'
        self.send_response(400)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    held = ThreadingHTTPServer(("127.0.0.1", 0), _Answers)
    held.daemon_threads = True
    threading.Thread(target=held.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{held.server_address[1]}"
    held.shutdown()
    held.server_close()


def _model(provider: str, base: str) -> Any:
    settings = Settings()
    if provider == "openai":
        from malspark.llm.openai_provider import OpenAIProvider

        settings.llm.openai.api_key = SecretStr("k")
        settings.llm.openai.base_url = f"{base}/v1"
        settings.llm.openai.compat = "standard"
        return OpenAIProvider(settings).build_model("m", 0.0)
    if provider == "anthropic":
        from malspark.llm.anthropic_provider import AnthropicProvider

        settings.llm.anthropic.api_key = SecretStr("k")
        settings.llm.anthropic.base_url = base
        return AnthropicProvider(settings).build_model("claude-m", 0.0, max_tokens=16)
    if provider == "ollama":
        from malspark.llm.ollama_provider import OllamaProvider

        settings.llm.ollama.base_url = base
        return OllamaProvider(settings).build_model("m", 0.0)
    from malspark.llm.gemini_provider import GeminiProvider

    settings.llm.gemini.api_key = SecretStr("k")
    return GeminiProvider(settings).build_model("m", 0.0, base_url=base)


@pytest.mark.parametrize("blocking", [False, True])
@pytest.mark.parametrize("provider", ["openai", "anthropic", "ollama", "gemini"])
def test_the_socket_a_provider_is_asked_on_carries_the_options(
    provider: str, blocking: bool, server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read back from the socket itself, whichever way the client came to it."""
    monkeypatch.setattr(lost_connection, "host_locality", lambda _host: "remote")
    seen: list[dict[int, int]] = []
    connect = socket.socket.setsockopt

    def _note(sock: socket.socket, *args: Any) -> Any:
        done = connect(sock, *args)
        # The last option of every client is TCP_NODELAY or one of these.
        with_peer = False
        try:
            with_peer = sock.getpeername()[1] == int(server.rsplit(":", 1)[1])
        except OSError:
            pass
        if with_peer:
            seen.append(
                {
                    name: sock.getsockopt(level, name)
                    for level, name, _value in socket_options(HOSTED)
                    if level == socket.IPPROTO_TCP
                }
            )
        return done

    model = _model(provider, server)
    monkeypatch.setattr(socket.socket, "setsockopt", _note, raising=False)
    with pytest.raises(Exception):  # noqa: B017 — the 400, in each client's own words
        if blocking:
            model.invoke("hi")
        else:
            asyncio.run(model.ainvoke("hi"))
    assert seen, "the request reached the server on a socket of this process"
    wanted = {n: v for level, n, v in socket_options(HOSTED) if level == socket.IPPROTO_TCP}
    assert seen[-1] == wanted
    if hasattr(socket, "TCP_KEEPIDLE"):
        assert seen[-1][socket.TCP_KEEPIDLE] == KEEPALIVE_IDLE_SECONDS


class _Proxy:
    """A proxy on the loopback interface that notes what it is asked and answers ``502``."""

    def __init__(self) -> None:
        self.asked: list[bytes] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                sock, _address = self._listener.accept()
            except OSError:
                return
            with sock:
                self.asked.append(sock.recv(65536).split(b"\r\n", 1)[0])
                sock.sendall(b"HTTP/1.1 502 No\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")

    def close(self) -> None:
        self._listener.close()


@pytest.fixture
def proxy(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Proxy]:
    for name in ("HTTP_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    held = _Proxy()
    # No name is asked for: whoever does not go through the proxy fails here.
    lookup = socket.getaddrinfo

    def _loopback_alone(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host not in ("127.0.0.1", b"127.0.0.1"):
            raise socket.gaierror(socket.EAI_NONAME, "only the proxy is reached")
        return lookup(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _loopback_alone)
    monkeypatch.setattr(transient, "_wait_for", lambda _exc, _attempt: 0.0)
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{held.port}")
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{held.port}")
    try:
        yield held
    finally:
        held.close()


@pytest.fixture
def options_on_the_wire(proxy: _Proxy, monkeypatch: pytest.MonkeyPatch) -> list[dict[int, int]]:
    """What each connection to the proxy carries when its request is sent, read from its socket."""
    seen: list[dict[int, int]] = []
    setsockopt = socket.socket.setsockopt

    def _note(sock: socket.socket, *args: Any) -> Any:
        done = setsockopt(sock, *args)
        try:
            to_the_proxy = sock.getpeername()[1] == proxy.port
        except OSError:
            to_the_proxy = False
        if to_the_proxy:
            tcp = [n for level, n, _v in socket_options(HOSTED) if level == socket.IPPROTO_TCP]
            seen.append({name: sock.getsockopt(socket.IPPROTO_TCP, name) for name in tcp})
        return done

    monkeypatch.setattr(socket.socket, "setsockopt", _note, raising=False)
    return seen


@pytest.mark.parametrize("blocking", [False, True])
@pytest.mark.parametrize("provider", ["openai", "anthropic", "ollama", "gemini"])
def test_a_provider_behind_the_environment_s_proxy_is_asked_through_it(
    provider: str,
    blocking: bool,
    proxy: _Proxy,
    options_on_the_wire: list[dict[int, int]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """For the openai adapter through its library's own switch, a variable of the environment."""
    monkeypatch.setenv("LANGCHAIN_OPENAI_TCP_KEEPALIVE", "0")
    # A host of its own: a library may keep one blocking client per address.
    host = f"{provider}-{blocking}.example.com".lower()
    model = _model(provider, f"https://{host}")
    with pytest.raises(Exception):  # noqa: B017 — the proxy's 502, in each client's own words
        if blocking:
            model.invoke("hi")
        else:
            asyncio.run(model.ainvoke("hi"))
    assert proxy.asked[:1] == [f"CONNECT {host}:443 HTTP/1.1".encode()]
    wanted = {n: v for level, n, v in socket_options(HOSTED) if level == socket.IPPROTO_TCP}
    assert options_on_the_wire[-1] == wanted


@pytest.mark.parametrize("address", ["http://models.example.com", "https://models.example.com"])
def test_a_proxy_of_the_environment_is_kept(
    address: str, proxy: _Proxy, options_on_the_wire: list[dict[int, int]]
) -> None:
    with httpx.Client() as plain:
        before = dict(plain._mounts)
        assert hold_connections(plain, HOSTED) is plain
        assert hold_connections(plain, HOSTED) is plain, "held twice is held once"
        assert plain._mounts == before and before
        with pytest.raises(httpx.HTTPError):
            plain.get(address).raise_for_status()
    assert len(proxy.asked) == 1
    wanted = {n: v for level, n, v in socket_options(HOSTED) if level == socket.IPPROTO_TCP}
    assert options_on_the_wire[-1] == wanted


def test_a_client_laid_out_another_way_is_told_of_once(monkeypatch: pytest.MonkeyPatch) -> None:
    said: list[str] = []
    monkeypatch.setattr(
        lost_connection.logger, "warning", lambda text, *args: said.append(text % args)
    )

    class _Odd(httpx.BaseTransport):
        pass

    for _ in range(2):
        with httpx.Client(transport=_Odd()) as odd:
            hold_connections(odd, HOSTED)
    assert len(said) == 1
    assert "_Odd" in said[0] and "keep" in said[0]


def test_a_client_of_another_make_is_left_as_it_is() -> None:
    odd = object()
    assert hold_connections(odd, HOSTED) is odd
    assert hold_connections(None) is None
