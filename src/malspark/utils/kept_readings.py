"""What was last read out of long texts, kept within a number of characters.

``functools.lru_cache`` counts its entries: a few long texts then hold any amount of memory for the
life of a worker, and many short ones push each other out within one report. Here the characters
are counted, those of each text and of what was read out of it.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable


class KeptReadings:
    """``read`` asked of a text, its last answers kept while they and their texts are at most
    ``characters`` long together, the least recently asked for given up first."""

    def __init__(self, read: Callable[[str], str], characters: int) -> None:
        self._read = read
        self._limit = characters
        self._kept: OrderedDict[str, str] = OrderedDict()
        self._lock = threading.Lock()
        self.characters = 0

    def __call__(self, text: str) -> str:
        with self._lock:
            held = self._kept.get(text)
            if held is not None:
                self._kept.move_to_end(text)
                return held
        read = self._read(text)
        with self._lock:
            if text not in self._kept and len(text) + len(read) <= self._limit:
                self._kept[text] = read
                self.characters += len(text) + len(read)
                while self.characters > self._limit:
                    self.characters -= sum(map(len, self._kept.popitem(last=False)))
        return read

    def forget(self) -> None:
        """Give up every answer kept."""
        with self._lock:
            self._kept.clear()
            self.characters = 0
