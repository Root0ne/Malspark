"""The samples upload limit and the login throttle read their knobs through
``runtime_config``: a UI override must win over the static setting."""

import io
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.api.v1 import samples
from app.auth import throttle


def _override(monkeypatch, module, values: dict[str, object]) -> None:
    async def _get(name: str) -> object:
        return values[name]

    monkeypatch.setattr(module.runtime_config, "get", _get)


@pytest.mark.asyncio
async def test_the_login_lock_s_settings_reach_the_counter(monkeypatch):
    r = MagicMock()
    r.eval = AsyncMock(side_effect=[1, 0])
    monkeypatch.setattr(throttle, "_redis", AsyncMock(return_value=r))
    _override(monkeypatch, throttle, {"login_lockout_seconds": 4321, "login_max_attempts": 3})

    reserve = throttle.reserve_login_attempt
    assert await reserve("Someone@Example.org", "198.51.100.1") is throttle.Attempt.RESERVED
    assert await reserve("Someone@Example.org", "198.51.100.1") is throttle.Attempt.LOCKED
    r.eval.assert_awaited_with(
        throttle.RESERVE_SCRIPT,
        1,
        "auth:login:attempts:198.51.100.1:someone@example.org",
        "3",
        "4321",
    )


def test_streaming_hashes_enforces_the_given_limit(tmp_path):
    upload = MagicMock()
    upload.file = io.BytesIO(b"x" * 100)
    with pytest.raises(HTTPException) as exc:
        samples._streaming_hashes(upload, tmp_path / "f", max_bytes=99)
    assert exc.value.status_code == 413
    upload.file = io.BytesIO(b"x" * 100)
    sha256, _sha1, _md5, size = samples._streaming_hashes(upload, tmp_path / "g", max_bytes=100)
    assert size == 100 and len(sha256) == 64
