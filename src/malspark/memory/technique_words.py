"""The words ATT&CK's own text uses for how each technique is done, read from a file.

The vendored table (``data/attck_techniques.json``) holds a technique's name,
tactics and platforms. ``data/attck_technique_words.json`` holds beside it, for
every technique of the table, the words of the catalogue's description and
detection text, no sentence of them: the ``names`` (identifiers, programs and
command lines) and the content ``words`` that few technique families write, and
where the text gives the technique's own name a ``short`` form ("WMI"), that and the
content words of the whole text, ``beside`` one of which it counts.
``scripts/knowledge/prepare_attck_malware_fixtures.py`` writes both files from
the same bundles, so they are of one release.

The check that asks whether a claim describes its technique reads them
(``pipeline.validation``); nothing else does, and no model is shown one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from malspark.core.logger import logger

WORDS_FILE = Path(__file__).resolve().parents[3] / "data" / "attck_technique_words.json"


@dataclass(frozen=True)
class TechniqueWords:
    """One technique's row: its names and short forms as the catalogue writes them, its
    words, and those beside a short form, in small letters."""

    names: tuple[str, ...] = ()
    words: tuple[str, ...] = ()
    short: tuple[str, ...] = ()
    beside: tuple[str, ...] = ()


def _strings(value: object) -> tuple[str, ...]:
    return tuple(str(item) for item in value) if isinstance(value, list) else ()


def read_words(path: Path) -> dict[str, TechniqueWords]:
    """Every technique's words in the file at ``path``, by id; ``{}`` when it cannot be read."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("technique words: %s could not be read (%s)", path.name, exc)
        return {}
    if not isinstance(data, dict):
        logger.warning("technique words: %s is in no shape this loader reads", path.name)
        return {}
    return {
        str(tid).strip().upper(): TechniqueWords(
            *(_strings(row.get(field)) for field in ("names", "words", "short", "beside"))
        )
        for tid, row in data.items()
        if not str(tid).startswith("_") and isinstance(row, dict)
    }


@lru_cache(maxsize=1)
def load_words() -> dict[str, TechniqueWords]:
    """The shipped words, read once."""
    return read_words(WORDS_FILE)
