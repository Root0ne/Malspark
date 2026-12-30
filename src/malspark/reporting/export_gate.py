"""The one rule on what leaves the platform as a finding: it names something of the run.

A technique, an indicator or a family that names no entry of the run and no item of its
sandbox record cannot be checked by whoever receives it, so no export carries it: not the
STIX bundle, MISP, the ATT&CK Navigator layer, the indicator feed or a drafted rule. The
rule is asked where each list every export reads is built, after its entries were looked
for: the published techniques (``extractors.capability_matrix``), the rows of the IOC table
(``reporting.row_entries``) and the family an export names (:func:`exported_family`). What
it withholds stays in the report's own record with the reason, and is counted there with
everything else that was named and not published.

A list that was not recorded (``None``, a report stored before it was) says nothing either
way and withholds nothing. The sample's own digests and the verdict are never asked.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from malspark.reporting.models import stated_family
from malspark.schemas.evidence import ENTRY_ID_RE

# Why a technique its statements tie to nothing of the run is not published.
TECHNIQUE_WITHOUT_A_SOURCE = (
    "no statement naming it cites an entry of this run, or an item of its sandbox record, "
    "that shows it"
)


def names_nothing(entries: Iterable[Any] | None, items: Iterable[Any] = ()) -> bool:
    """Whether a finding is recorded to rest on no ledger entry and no sandbox item."""
    if entries is None:
        return False
    return not any(str(one).strip() for held in (entries, items) for one in held)


def family_names_nothing(report: Any) -> bool:
    """Whether the run states a family and cites none of its own entries for it.

    A cited id the evidence index does not hold is no evidence. Without an index nothing
    can be asked of the ids, and whether any was cited decides (``family_grounded``).
    """
    attribution = getattr(report, "attribution", None)
    if getattr(attribution, "family_grounded", True) is False:
        return True
    cited = getattr(attribution, "family_evidence_ids", None)
    index = getattr(report, "evidence_index", None)
    if not cited or not index:
        return False
    named = {one.lower() for text in cited for one in ENTRY_ID_RE.findall(str(text))}
    return not any(str(entry.id).lower() in named for entry in index)


def exported_family(report: Any) -> str:
    """The family an export names, or ``""``: none stated, or one that cites no entry of the run.

    The report prints a family of the second kind, with what was cited for it.
    """
    if family_names_nothing(report):
        return ""
    return stated_family(getattr(getattr(report, "attribution", None), "family", None))


class Naming:
    """Whether a text holds one of ``names`` as a word of its own.

    A label (a name, a category, a type) in any case. In ``prose`` a name that is a plain
    word with a capital is not the same word in small letters: "registry hive" names no Hive.
    """

    def __init__(self, names: Iterable[str]) -> None:
        listed = sorted({one for one in names if one}, key=len, reverse=True)
        self._named = re.compile(
            rf"(?<![^\W_])(?:{'|'.join(map(re.escape, listed))})(?![^\W_])" if listed else r"(?!)",
            re.IGNORECASE,
        )
        self._words = {one.casefold() for one in listed if one.isalpha() and one.istitle()}

    def __call__(self, text: Any, *, prose: bool = False) -> bool:
        return any(
            not (prose and found[0].islower() and found[0].casefold() in self._words)
            for found in self._named.finditer(str(text or ""))
        )


def names_the_withheld_family(report: Any, objects: Iterable[Any] = ()) -> Naming:
    """Whether a text names the family the export withholds, asked of one text at a time.

    By the family's name or an alias of it: "<family> ransomware" and a scanner's
    "Ransom.<family>" name it too. The aliases are the names of the malware ``objects`` one
    of whose names is the family's. A word for a type of malware is none, nor is one for the
    file itself or the file's own name. Never where no family is withheld.
    """
    from malspark.analysis.coverage import _SELF_WORDS
    from malspark.reporting.renderers.stix_renderer import category_type_words

    family = stated_family(getattr(getattr(report, "attribution", None), "family", None))
    if not family or not family_names_nothing(report):
        return Naming(())
    by_name = Naming([family])
    named = [(one.name, *one.aliases) for one in objects if getattr(one, "type", "") == "malware"]
    own = str(getattr(getattr(report, "identity", None), "file_name", "") or "").casefold()
    no_alias = {*_SELF_WORDS, "file", own}
    aliases = [
        alias
        for names in named
        if any(map(by_name, names))
        for alias in map(stated_family, names)
        if alias.casefold() not in no_alias
        and [alias.casefold()] != [word for word, _kind in category_type_words(alias)]
    ]
    return Naming([family, *aliases])
