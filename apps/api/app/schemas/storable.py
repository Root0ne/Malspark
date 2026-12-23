"""Text a request may carry only when the database can hold it.

PostgreSQL refuses a NUL and a lone surrogate in ``text`` and ``jsonb``
(``app.services.store_text``). What a run produced has them written out, since
the sample put them there; what a caller sent is refused with a 422 that says
so, where the insert would have failed the request after it was accepted.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import AfterValidator

from app.services.store_text import holds_refused

UNSTORABLE = "must not hold a NUL or an unpaired surrogate character"


def _storable(value: str) -> str:
    if holds_refused(value):
        raise ValueError(UNSTORABLE)
    return value


StorableText = Annotated[str, AfterValidator(_storable)]
