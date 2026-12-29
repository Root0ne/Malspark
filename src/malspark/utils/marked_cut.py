"""A text cut to a width, with the cut shown where it is shown.

A claim's evidence stored at a fixed width ended mid-sentence — "… This
suggests", "… like PowerShell di" — and a report printed it as the model's own
sentence. A text that is shortened anywhere it is shown carries the mark of the
cut, so a reader, and a model reading it back, can tell a cut from an ending.
"""

from __future__ import annotations

import re

# The mark a cut text ends with.
CUT_MARK = "…"

# A character of a script written without spaces between its words, or its punctuation.
_UNSPACED = re.compile(
    r"[\u0e00-\u0eff\u1000-\u109f\u1780-\u17ff\u3000-\u30ff\u3400-\u9fff\uff00-\uff0f]"
)


def marked_cut(text: str, width: int) -> str:
    """``text`` whole when it fits ``width``, else cut and ending in :data:`CUT_MARK`.

    The mark is inside the width, so the result is never longer than it. A
    width of zero or less keeps the text whole: no width is no cut.
    """
    value = str(text or "")
    if width <= 0 or len(value) <= width:
        return value
    return value[: max(0, width - len(CUT_MARK))].rstrip() + CUT_MARK


def cut_at_word(text: str, width: int) -> str:
    """:func:`marked_cut` that ends at a word: the word the width falls in is left out whole.

    A cut address, entry id or link reads as another one. A script written
    without spaces is cut between its characters; one word longer than the
    width leaves the mark alone.
    """
    value = str(text or "")
    if width <= 0 or len(value) <= width:
        return value
    for at in range(max(0, width - len(CUT_MARK)), 0, -1):
        if value[at - 1].isspace() or value[at].isspace():
            return value[:at].rstrip() + CUT_MARK
        if _UNSPACED.match(value[at - 1]) or _UNSPACED.match(value[at]):
            return value[:at] + CUT_MARK
    return CUT_MARK
