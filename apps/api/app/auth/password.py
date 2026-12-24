"""Password hashing utilities using argon2.

A hash is a tenth of a second of CPU and 64 MiB of memory by design, so a request
handler asks for one through ``check_password`` and ``new_password_hash``: they
run it in ``HASH_THREADS`` threads of their own, never on the event loop, and
sign-ins sent at once queue there instead of taking that memory all together or
the threads the API's other blocking work runs in.
"""

import asyncio
import secrets
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import (
    HashingError,
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

_ph = PasswordHasher()

HASH_THREADS = 4
_POOL = ThreadPoolExecutor(max_workers=HASH_THREADS, thread_name_prefix="password-hash")


def hash_password(password: str) -> str:
    """Hash a plain-text password using Argon2id."""
    return _ph.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain-text password against its Argon2id hash."""
    try:
        return _ph.verify(hashed_password, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError, HashingError):
        return False
    except UnicodeEncodeError:
        # A lone surrogate, which JSON can carry: no password that was set holds one.
        return False


@lru_cache(maxsize=1)
def _nobodys_hash() -> str:
    """The hash of a password nobody holds, to check where there is no account."""
    return hash_password(secrets.token_hex(32))


def _check(plain_password: str, hashed_password: str | None) -> bool:
    nobodys = _nobodys_hash()
    matches = verify_password(plain_password, hashed_password or nobodys)
    return matches and hashed_password is not None


async def check_password(plain_password: str, hashed_password: str | None) -> bool:
    """``verify_password`` off the event loop; ``None`` is an account that does not exist.

    That one is checked against a hash nobody's password has: the same work, so
    how long the answer takes does not say whether the account exists.
    """
    return await asyncio.get_running_loop().run_in_executor(
        _POOL, _check, plain_password, hashed_password
    )


async def new_password_hash(password: str) -> str:
    """``hash_password`` off the event loop."""
    return await asyncio.get_running_loop().run_in_executor(_POOL, hash_password, password)
