"""Fetch the pinned files of an image build, asking again where a download is refused.

``python3 fetch.py URL FILE [URL FILE ...]``. A release page can answer one
request with a 403 or a 5xx, or break off, and serve the next; that alone must
not fail an image. Each file has :data:`ATTEMPTS` attempts with growing pauses
between them. What arrived is not judged here: the build checks each file
against its pinned digest right after this step, and a wrong file still ends
it. Mounted for the step alone (``RUN --mount=type=bind``), so no image keeps
it.
"""

from __future__ import annotations

import http.client
import socket
import sys
import time
import urllib.request

ATTEMPTS = 5
# The pause before each further attempt, in seconds.
PAUSES = (2, 5, 15, 30)
# How long one read may stay silent, in seconds.
SILENCE = 60


def fetch(url: str, target: str) -> None:
    """``url`` saved as ``target``; the last attempt's error where every one failed."""
    # urllib would read a ``file:`` address of the build's own machine as well.
    if not url.startswith(("https://", "http://")):
        raise SystemExit(f"fetch: not an http(s) address: {url}")
    for attempt in range(1, ATTEMPTS + 1):
        try:
            # nosemgrep: dynamic-urllib-use-detected — the scheme is checked above
            urllib.request.urlretrieve(url, target)
            return
        # A refusal, a broken or silent connection, or a file cut short.
        except (OSError, http.client.HTTPException) as exc:
            if attempt == ATTEMPTS:
                raise
            pause = PAUSES[attempt - 1]
            print(
                f"fetch: {target}, attempt {attempt} of {ATTEMPTS}: {exc}; again in {pause} s",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(pause)


def main(args: list[str]) -> None:
    if not args or len(args) % 2:
        raise SystemExit("usage: fetch.py URL FILE [URL FILE ...]")
    socket.setdefaulttimeout(SILENCE)
    for url, target in zip(args[::2], args[1::2], strict=True):
        fetch(url, target)


if __name__ == "__main__":
    main(sys.argv[1:])
