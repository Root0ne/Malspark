"""What unblob does not set apart, read by unblob itself (its ``--plugins-path``).

A kind that unblob recognises and cannot unpack is not set apart, so what it
holds is found: unblob looks for nothing inside a chunk it has set apart. The
range of a Mach-O program of one architecture, a picture or a sound is searched
like the rest of the file it is in; a universal binary is still taken apart
into its programs. ELF stays as unblob has it.

unblob imports this file before its scan starts, and reads each handler's
patterns when it does. A release without one of these handlers, or with an
extractor or other patterns for it, is left as it is.
"""

from __future__ import annotations

import importlib

# Each handler, by module and class, and how the patterns that go begin
# (``""`` for every one of them).
NOT_SET_APART: dict[tuple[str, str], tuple[str, ...]] = {
    # The magics of a program of one architecture, 64- and 32-bit, in either byte order.
    ("executable.macho", "MachOHandler"): ("CFFAEDFE", "CEFAEDFE", "FEEDFACF", "FEEDFACE"),
    ("media.png", "PNGHandler"): ("",),
    ("media.jpeg", "JPEGHandler"): ("",),
    ("media.gif", "GIFHandler"): ("",),
    ("media.qoi", "QOIHandler"): ("",),
    ("media.riff", "WAVHandler"): ("",),
    ("media.riff", "WEBPHandler"): ("",),
}


def _apply() -> None:
    for (module, name), beginnings in NOT_SET_APART.items():
        try:
            handler = getattr(importlib.import_module(f"unblob.handlers.{module}"), name, None)
        except ImportError:
            continue
        if handler is None or getattr(handler, "EXTRACTOR", handler) is not None:
            continue
        handler.PATTERNS = [
            pattern
            for pattern in getattr(handler, "PATTERNS", ())
            if not "".join(str(pattern).split()).upper().startswith(beginnings)
        ]


_apply()
