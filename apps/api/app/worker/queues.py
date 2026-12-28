"""What the worker processes and the API agree on: the queues and how to reach Redis.

``analysis_worker`` imports ``enrich_worker`` to register its task, so anything
both need lives here rather than in either of them.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from arq.connections import RedisSettings
from arq.constants import default_queue_name
from redis.asyncio.connection import to_bool

# The queue each worker reads. The analyses stay on arq's default queue — the
# name every existing deployment's Redis already holds — and the enrichment
# gets one of its own, named after it so an operator listing keys sees the two
# side by side.
ANALYSIS_QUEUE = default_queue_name
ENRICHMENT_QUEUE = f"{default_queue_name}:enrichment"
# The console's ATT&CK cache status, check and update. Read by a small worker
# that runs inside the analysis worker's process — the one process that holds
# the cache volume — beside its single analysis slot, never in it, so a check
# is answered in seconds while an analysis runs for hours
# (``attck_worker``).
ATTCK_QUEUE = f"{default_queue_name}:attck"


# Fixed words: the parser's own quote the part it could not read, which is part
# of the password where that holds an unencoded ``/`` or ``#``.
REDIS_URL_UNREADABLE = (
    "REDIS_URL cannot be read: percent-encode the user and the password, "
    "and give the port and the database as numbers"
)

# What a ``rediss://`` URL's query may say of the certificates, as the Redis
# client names it. arq knows no other of the client's certificate options.
_TLS_OPTIONS = ("ssl_keyfile", "ssl_certfile", "ssl_cert_reqs", "ssl_ca_certs", "ssl_ca_data")


def build_redis_settings(redis_url: str) -> RedisSettings:
    """arq's RedisSettings from ``REDIS_URL``: the login, database and certificates it names.

    The job queue and every other connection of the platform open the same
    URL, so both take the same user, password and database from it: the user
    and the password of the URL's own part, percent-decoded, before those of
    its query (``?username=…&password=…``), and the query's ``db`` before the
    path. arq's own ``RedisSettings.from_dsn`` reads neither the credentials
    of a query nor an encoded one. Of the query's other options the queue takes
    the certificate ones arq knows (``ssl_check_hostname`` and
    ``_TLS_OPTIONS``) and leaves the rest, timeouts among them, at arq's own.

    Raises:
        ValueError: :data:`REDIS_URL_UNREADABLE`, where the URL cannot be read.
    """
    try:
        return _redis_settings(redis_url)
    except ValueError:
        raise ValueError(REDIS_URL_UNREADABLE) from None


def _redis_settings(redis_url: str) -> RedisSettings:
    parsed = urlparse(redis_url)
    asked = {name: unquote(values[0]) for name, values in parse_qs(parsed.query).items()}
    unix = parsed.scheme == "unix"
    path = "" if unix else parsed.path.strip("/")
    # ``rediss://`` is Redis over TLS; connecting in the clear to a TLS-only
    # endpoint fails every queue command.
    tls = parsed.scheme == "rediss"
    certificates: dict[str, Any] = {n: asked[n] for n in _TLS_OPTIONS if tls and n in asked}
    if tls and "ssl_check_hostname" in asked:
        certificates["ssl_check_hostname"] = bool(to_bool(asked["ssl_check_hostname"]))
    return RedisSettings(
        host=parsed.hostname or "localhost",
        port=parsed.port or 6379,
        unix_socket_path=unquote(parsed.path) if unix else None,
        database=int(asked.get("db") or path or 0),
        # The userinfo is percent-encoded in a URL (a password with ``@``,
        # ``:`` or ``/`` has to be), and the server takes it decoded.
        username=unquote(parsed.username or "") or asked.get("username") or None,
        password=unquote(parsed.password or "") or asked.get("password") or None,
        ssl=tls,
        **certificates,
    )
