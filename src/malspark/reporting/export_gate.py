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

from collections.abc import Iterable
from typing import Any

from malspark.reporting.models import stated_family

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


def family_names_nothing(attribution: Any) -> bool:
    """Whether the run states a family and cites no evidence for it (``family_grounded``)."""
    return getattr(attribution, "family_grounded", True) is False


def exported_family(attribution: Any) -> str:
    """The family an export names, or ``""``: none stated, or one with no evidence cited.

    The report prints a family of the second kind and says that no evidence is cited.
    """
    if family_names_nothing(attribution):
        return ""
    return stated_family(getattr(attribution, "family", None))
