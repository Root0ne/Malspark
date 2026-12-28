"""How the claims and tool answers of a section share what the model's window leaves.

Each is shown within one width. A text shorter than the width is charged its own length and
leaves the rest to the longer ones (:func:`shared_width`). The claims a section is shown by
the technique they list alone take no room the tool answers would have had without them,
beyond :data:`KEPT_TOOL_TEXT`: as many of them as fit are shown (:func:`claims_fitting`).
"""

from __future__ import annotations

from collections.abc import Sequence

# The least share of the tool text a section is shown without the claims added by their
# technique that it is still shown with them. The line of each claim takes room beside its
# text, so what is shown stands a little below it.
KEPT_TOOL_TEXT = 0.95


def shared_width(sizes: Sequence[int], room: int) -> int:
    """The width within which texts of ``sizes`` fit ``room`` together, a shorter one whole
    and what it leaves shared evenly among the longer; never below an even share."""
    if room <= 0 or not sizes:
        return 0
    left = room
    for at, size in enumerate(sorted(sizes)):
        texts = len(sizes) - at
        if size * texts >= left:
            return left // texts
        left -= size
    # Every text is shown whole: the room left over belongs to none.
    return max(sizes) + left // len(sizes)


def claims_fitting(
    claims: Sequence[int], added: Sequence[int], tools: Sequence[int], room: int
) -> int:
    """How many of the ``added`` claims, the first ones, are shown beside ``claims`` and
    ``tools`` (each by its size) with the tool text no shorter than :data:`KEPT_TOOL_TEXT` of
    what an even share of ``room`` among the two would show."""
    others = [*claims, *tools]
    if not added or not tools or room <= 0:
        return len(added)

    def _tool_text(width: int) -> int:
        return sum(min(size, width) for size in tools)

    least = KEPT_TOOL_TEXT * _tool_text(room // len(others))
    low, high = 0, len(added)
    while low < high:
        middle = (low + high + 1) // 2
        if _tool_text(shared_width([*others, *added[:middle]], room)) >= least:
            low = middle
        else:
            high = middle - 1
    return low
