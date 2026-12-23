"""One key for every spelling a case-blind pattern reads as the same text.

``re.IGNORECASE`` on text matches more than ``str.lower`` folds: ``i`` also
matches the dotless and the dotted capital i (U+0131, U+0130), ``s`` the long s
(U+017F) and ``k`` the Kelvin sign (U+212A). A table looked up by what such a
pattern matched is keyed and read by :func:`case_key`, so no match misses it.
"""

from __future__ import annotations

# Lower-cased to an ``i`` and a combining dot, but matched as a single ``i``.
_DOTTED_CAPITAL_I = "\u0130"


def case_key(text: str) -> str:
    """The key ``text`` shares with every text ``re.IGNORECASE`` matches it with.

    A lower-case ASCII text is its own key.
    """
    return text.replace(_DOTTED_CAPITAL_I, "i").lower().upper().lower()
