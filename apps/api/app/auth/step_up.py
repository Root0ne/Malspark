"""Step-up: the current password, asked again before a credential-minting action.

An access token alone, stolen or left open, must not change the password or
mint an API key: both outlive the token. ``check_current_password`` asks for
the password again, and a wrong answer counts towards a lock of the login's
length and maximum, so the step-up cannot be used to guess the password. The
count is its own, one per account whatever address the session comes from:
failed sign-ins by a stranger never keep a signed-in user from confirming.
"""

from __future__ import annotations

from fastapi import HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.password import check_password
from app.auth.throttle import Attempt, clear_confirmations, reserve_confirmation
from app.database import end_read_transaction
from app.models.user import User
from app.services import audit

WRONG_CURRENT_PASSWORD = "Current password is incorrect"


async def check_current_password(
    user: User,
    current_password: str | None,
    *,
    db: AsyncSession,
    request: Request,
    action: str,
) -> None:
    """Refuse unless ``current_password`` verifies for ``user``.

    Asked before the caller writes anything: ``db``'s read ends here, so a
    connection is not held while the check waits for a thread.
    ``action`` names the audited step (``auth.credential.change``,
    ``api_key.create``); a refusal is audited as ``<action>.locked`` or
    ``<action>.rejected``.
    """
    await end_read_transaction(db)
    if await reserve_confirmation(user.id) is Attempt.LOCKED:
        await _audit(f"{action}.locked", user, request)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed password attempts. Try again later.",
        )
    if not current_password or not await check_password(current_password, user.hashed_password):
        await _audit(f"{action}.rejected", user, request)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=WRONG_CURRENT_PASSWORD)
    await clear_confirmations(user.id)


async def _audit(action: str, user: User, request: Request) -> None:
    await audit.record(
        action,
        resource_type="auth",
        resource_id=str(user.id),
        user_id=user.id,
        request=request,
    )
