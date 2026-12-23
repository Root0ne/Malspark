"""Redis-backed authentication throttling helpers.

Availability is tracked, not assumed. When Redis is unreachable:

- refresh-token consumption FAILS CLOSED (``False``): reuse detection is
  blind, so no refresh token is honoured until the store is back; a user
  loses at most one access-token lifetime;
- a new refresh token's id is not stored, and ``refresh_token_register`` says
  so: the caller sets no refresh cookie, and the sign-in lasts as long as its
  access token;
- the password lock FAILS OPEN (``Attempt.UNGUARDED``): failing closed would lock
  every account for the length of the outage. It never does so unsaid: each
  attempt let through uncounted is logged, and the health check and the system
  status report the store as degraded.

Every helper marks the process-wide ``observability.throttle`` state, the
connection is retried after ``RETRY_AFTER_S`` rather than abandoned, and each
transition (down, restored) logs exactly one warning.
"""

from __future__ import annotations

import time
from enum import StrEnum
from typing import Any, NamedTuple

import redis.asyncio as aioredis

from app import observability
from app.auth.address import coarse_address
from app.config import settings
from app.logging_config import get_logger
from app.runtime_config import runtime_config

logger = get_logger("auth.throttle")

_REFRESH_KEY = "auth:refresh:{user_id}:{jti}"
# Written when a refresh token is consumed, for ``refresh_reuse_grace_seconds``,
# holding a keyed hash of the client that consumed it: a second presentation
# of that jti inside the window from the same client is a retry or a race
# between tabs, refused without revoking anything; from another client it is
# a replay.
_REFRESH_GRACE_KEY = "auth:refresh:grace:{user_id}:{jti}"
# Written when a refresh token is consumed, for the rest of that token's life:
# the record that proves a later presentation is a second use. An id with no
# record at all was never stored here, or the store lost it: unknown, not reuse.
_REFRESH_CONSUMED_KEY = "auth:refresh:consumed:{user_id}:{jti}"
# Sign-ins per account and client address (``coarse_address``): a stranger who keeps
# failing locks the account for their own address, never for its owner's. The
# password confirmation of a signed-in session counts on its own, so failed sign-ins
# never lock a session out of it, and per account alone: whoever confirms holds a
# session already, and one moved from address to address gets no further attempts.
_LOGIN_ATTEMPTS_KEY = "auth:login:attempts:{address}:{email}"
_CONFIRM_ATTEMPTS_KEY = "auth:confirm:attempts:{user_id}"

RETRY_AFTER_S = 30.0

_pool: Any = None
_last_failure_at: float | None = None


async def _mark_down(exc: BaseException) -> None:
    global _pool, _last_failure_at
    old_pool, _pool = _pool, None
    if old_pool is not None:
        try:
            await old_pool.aclose()
        except Exception:  # noqa: BLE001 - already down; closing is best-effort
            pass
    _last_failure_at = time.monotonic()
    state = observability.throttle
    if state.available:
        logger.warning(
            "Auth throttle store unreachable (%s); refresh fails closed, login lock is "
            "open until Redis is back.",
            type(exc).__name__,
        )
        state.available = False
        state.degraded_since = _last_failure_at
    state.last_error = type(exc).__name__


def _mark_up() -> None:
    state = observability.throttle
    if not state.available:
        logger.warning("Auth throttle store restored.")
    state.available = True
    state.degraded_since = None
    state.last_error = None


async def _redis() -> Any | None:
    """Return the shared Redis client, or ``None`` while the store is down.

    A failed connection is retried once ``RETRY_AFTER_S`` has passed; there is
    no permanent sentinel.
    """
    global _pool
    if _pool is not None:
        return _pool
    if _last_failure_at is not None and time.monotonic() - _last_failure_at < RETRY_AFTER_S:
        return None
    try:
        client = aioredis.from_url(settings.redis_url, decode_responses=True)
        await client.ping()
    except Exception as exc:  # noqa: BLE001 - any failure means "down"
        await _mark_down(exc)
        return None
    if _pool is not None:
        # Another coroutine already reconnected while we were pinging; keep
        # its client as the one shared pool instead of racing to overwrite it.
        await client.aclose()
        return _pool
    _pool = client
    _mark_up()
    return _pool


def throttle_state() -> dict[str, object]:
    return observability.throttle.as_dict()


async def refresh_token_register(user_id: str, jti: str) -> bool:
    """Mark a refresh token's jti as active; whether the store took it.

    ``False`` means no later refresh could honour the token, so the caller must
    not hand it out.
    """
    r = await _redis()
    if r is None:
        return False
    key = _REFRESH_KEY.format(user_id=user_id, jti=jti)
    ttl = await runtime_config.get("jwt_refresh_token_expire_days") * 86400
    try:
        await r.set(key, "1", ex=ttl)
    except Exception as exc:  # noqa: BLE001
        logger.debug(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure — logs only the exception's class name, never the exception itself  # noqa: E501
            "refresh_token_register failed: %s", type(exc).__name__
        )
        await _mark_down(exc)
        return False
    return True


# Consume the active jti and keep the record of it for as long as the token had
# left to live. KEYS[1] is the active key, KEYS[2] the consumed key. Returns 1
# when the jti was active and is now consumed, else 0.
CONSUME_SCRIPT = (
    "local left = redis.call('PTTL', KEYS[1]) "
    "local deleted = redis.call('DEL', KEYS[1]) "
    "if deleted == 1 and left > 0 then "
    "redis.call('SET', KEYS[2], '1', 'PX', left) end "
    "return deleted"
)


async def refresh_token_consume(user_id: str | None, jti: str) -> bool:
    """Atomically consume a refresh token's jti.

    ``True`` only when the store confirmed the jti was active and is now gone.
    ``False`` when it was already used, never existed, or the store is
    unavailable — the caller must refuse the refresh in every one of those.
    """
    if not user_id or not jti:
        return False
    r = await _redis()
    if r is None:
        return False
    try:
        deleted = await r.eval(
            CONSUME_SCRIPT,
            2,
            _REFRESH_KEY.format(user_id=user_id, jti=jti),
            _REFRESH_CONSUMED_KEY.format(user_id=user_id, jti=jti),
        )
        return bool(int(deleted))
    except Exception as exc:  # noqa: BLE001
        logger.debug(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure — logs only the exception's class name, never the exception itself  # noqa: E501
            "refresh_token_consume failed: %s", type(exc).__name__
        )
        await _mark_down(exc)
        return False


# Consume the active jti, keep the record of it (as ``CONSUME_SCRIPT``) and open
# its grace window in one step. Separate commands left a gap in which a second
# request found the jti neither active nor in grace and was read as a replay,
# revoking every session. KEYS[1] is the active key, KEYS[2] the grace key,
# KEYS[3] the consumed key; ARGV[1] the client fingerprint, ARGV[2] the window in
# seconds (0 opens none). Returns 1 when the jti was active and is now consumed,
# else 0.
ROTATE_SCRIPT = (
    "local left = redis.call('PTTL', KEYS[1]) "
    "local deleted = redis.call('DEL', KEYS[1]) "
    "if deleted == 1 and left > 0 then "
    "redis.call('SET', KEYS[3], '1', 'PX', left) end "
    "if deleted == 1 and tonumber(ARGV[2]) > 0 then "
    "redis.call('SET', KEYS[2], ARGV[1], 'EX', tonumber(ARGV[2])) end "
    "return deleted"
)


class GraceLookup(NamedTuple):
    """What the store holds of a refused jti: ``readable`` False when the store failed.

    ``fingerprint`` is the grace record's, within the window; ``consumed`` is
    whether the store holds proof that the jti was used, in the window or after
    it. Neither: the id is unknown to the store.
    """

    readable: bool
    fingerprint: str | None
    consumed: bool = False


async def refresh_token_rotate(user_id: str | None, jti: str, fingerprint: str) -> bool:
    """Atomically consume a refresh token's jti and open its reuse grace window.

    ``True`` only when the store confirmed the jti was active and is now gone,
    as ``refresh_token_consume``; the grace record, holding ``fingerprint``
    (a keyed hash, never the address itself) for ``refresh_reuse_grace_seconds``,
    is written by the same script, so no request can fall between the two.
    """
    if not user_id or not jti:
        return False
    grace = int(await runtime_config.get("refresh_reuse_grace_seconds"))
    r = await _redis()
    if r is None:
        return False
    try:
        deleted = await r.eval(
            ROTATE_SCRIPT,
            3,
            _REFRESH_KEY.format(user_id=user_id, jti=jti),
            _REFRESH_GRACE_KEY.format(user_id=user_id, jti=jti),
            _REFRESH_CONSUMED_KEY.format(user_id=user_id, jti=jti),
            fingerprint,
            str(max(grace, 0)),
        )
        return bool(int(deleted))
    except Exception as exc:  # noqa: BLE001
        logger.debug(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure — logs only the exception's class name, never the exception itself  # noqa: E501
            "refresh_token_rotate failed: %s", type(exc).__name__
        )
        await _mark_down(exc)
        return False


async def refresh_token_grace(user_id: str | None, jti: str) -> GraceLookup:
    """Whether this jti was consumed, and by which client if within the grace window."""
    if not user_id or not jti:
        return GraceLookup(readable=True, fingerprint=None)
    r = await _redis()
    if r is None:
        return GraceLookup(readable=False, fingerprint=None)
    try:
        grace, consumed = await r.mget(
            _REFRESH_GRACE_KEY.format(user_id=user_id, jti=jti),
            _REFRESH_CONSUMED_KEY.format(user_id=user_id, jti=jti),
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure — logs only the exception's class name, never the exception itself  # noqa: E501
            "refresh_token_grace failed: %s", type(exc).__name__
        )
        await _mark_down(exc)
        return GraceLookup(readable=False, fingerprint=None)
    return GraceLookup(
        readable=True,
        fingerprint=str(grace) if grace is not None else None,
        # A grace record is written by the consumption itself.
        consumed=consumed is not None or grace is not None,
    )


class Attempt(StrEnum):
    """What the lock says of one password attempt, asked before the password is checked."""

    RESERVED = "reserved"
    LOCKED = "locked"
    # The store is down: the attempt goes on uncounted, and the log says so.
    UNGUARDED = "unguarded"


# Count an attempt before its password is checked, unless the count is already at
# the maximum. One step, so attempts sent at once cannot all pass a check none of
# them has been counted in yet. An attempt refused here neither counts nor
# prolongs the lock. KEYS[1] is the counter; ARGV[1] the maximum, ARGV[2] the
# lockout in seconds, started again by each attempt let through. Returns 1 when
# the attempt may go on, else 0.
RESERVE_SCRIPT = (
    "local held = tonumber(redis.call('GET', KEYS[1]) or '0') "
    "if held >= tonumber(ARGV[1]) then return 0 end "
    "redis.call('INCR', KEYS[1]) "
    "redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2])) "
    "return 1"
)


async def reserve_login_attempt(email: str, address: str) -> Attempt:
    """Count a sign-in for ``email`` from ``address``, or refuse it as locked."""
    return await _reserve(_login_key(email, address))


async def clear_login_attempts(email: str, address: str) -> None:
    """Forget the attempts of ``email`` from ``address``: its password was right."""
    await _clear(_login_key(email, address))


def _login_key(email: str, address: str) -> str:
    return _LOGIN_ATTEMPTS_KEY.format(address=coarse_address(address), email=email.lower())


async def reserve_confirmation(user_id: object) -> Attempt:
    """Count a signed-in user's password confirmation, or refuse it as locked."""
    return await _reserve(_CONFIRM_ATTEMPTS_KEY.format(user_id=user_id))


async def clear_confirmations(user_id: object) -> None:
    """Forget the confirmations of ``user_id``: the password was right."""
    await _clear(_CONFIRM_ATTEMPTS_KEY.format(user_id=user_id))


async def _reserve(key: str) -> Attempt:
    r = await _redis()
    if r is None:
        return _unguarded()
    try:
        reserved = await r.eval(
            RESERVE_SCRIPT,
            1,
            key,
            str(await runtime_config.get("login_max_attempts")),
            str(await runtime_config.get("login_lockout_seconds")),
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("password attempt not counted: %s", type(exc).__name__)
        await _mark_down(exc)
        return _unguarded()
    return Attempt.RESERVED if int(reserved) else Attempt.LOCKED


def _unguarded() -> Attempt:
    logger.warning("A password attempt was not counted: the login lock is off without Redis.")
    return Attempt.UNGUARDED


async def _clear(key: str) -> None:
    r = await _redis()
    if r is None:
        return
    try:
        await r.delete(key)
    except Exception as exc:  # noqa: BLE001
        logger.debug("password attempts not cleared: %s", type(exc).__name__)
        await _mark_down(exc)
