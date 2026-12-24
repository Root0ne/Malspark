"""The object store's connections: one limit for connecting, another for sending.

urllib3 sends a request under the limit it connects with. A store that connects
at once and takes a large body slowly would then be cut off in the middle of an
upload that is going well. Here each piece of a request has the limit of a read,
so a body may take as long as the store keeps taking it, and one that stops
taking it holds its caller no longer than one that stops answering.
"""

from __future__ import annotations

from typing import Any

from urllib3 import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.connection import HTTPConnection, HTTPSConnection

# A plain socket's limit covers a whole ``sendall``, however much it is given, so
# a body is handed over in pieces and each has the limit to itself.
SEND_PIECE_BYTES = 64 * 1024


def pool_classes(send_seconds: float) -> dict[str, Any]:
    """The connection pools, by scheme, whose requests are sent under ``send_seconds``."""

    class _Sends:
        """Sends in pieces, each of them under ``send_seconds``."""

        def send(self: Any, data: Any) -> None:
            if self.sock is None:
                # Under the limit to connect, the TLS handshake included.
                self.connect()
            self.sock.settimeout(send_seconds)
            if not isinstance(data, bytes | bytearray | memoryview):
                super().send(data)  # type: ignore[misc]
                return
            whole = memoryview(data)
            for start in range(0, len(whole), SEND_PIECE_BYTES):
                super().send(whole[start : start + SEND_PIECE_BYTES])  # type: ignore[misc]

    class _Http(_Sends, HTTPConnection):
        pass

    class _Https(_Sends, HTTPSConnection):
        pass

    class _HttpPool(HTTPConnectionPool):
        ConnectionCls = _Http

    class _HttpsPool(HTTPSConnectionPool):
        ConnectionCls = _Https

    return {"http": _HttpPool, "https": _HttpsPool}
