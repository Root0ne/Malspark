"""A claim number belongs to the analyst its own words name, or to nobody.

"Claim 5 of the dynamic analyst and claim 3 of the static analyst" gives each
analyst its own claim: a name one reference uses never serves the next. Where
the words could mean two analysts, the numbers are read for neither, the run
says so, and no claim is withdrawn on them.

Every name and sentence here is made up for the test.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from malspark.pipeline.debate_facts import (
    NO_ANALYST_NAMED,
    contested_refs,
    ledger_count_facts,
    read_claim_references,
)
from malspark.pipeline.revision_merge import claims_named_in_force, merge_revision
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

TEAM = ["static", "dynamic", "network", "extra_static_deep"]
FIELD = "[analysts: DYNAMIC ANALYST, STATIC ANALYST]"
BLOCKS = "[blocking: the two cannot both hold]"


def _named(
    words: str, field: str = FIELD, team: Sequence[str] = tuple(TEAM)
) -> dict[str, list[int]]:
    read = read_claim_references([f"{field} {words} {BLOCKS}"], team)
    return {name: sorted(claims) for name, claims in read.named.items() if claims}


class TestAClaimOfAnAnalystIsThatAnalystS:
    @pytest.mark.parametrize(
        "words",
        [
            "Claim 5 of the dynamic analyst and claim 3 of the static analyst disagree",
            "Claim 5 of the dynamic analyst versus claim 3 of the static analyst",
            "Claim 5 of DYNAMIC ANALYST, claim 3 of STATIC ANALYST",
            "Claim 5 from dynamic contradicts claim 3 from static",
            "Claim 5 of the dynamic analyst's report and claim 3 of the static report differ",
            "Claim 5 of dynamic says yes; claim 3 of static says no",
            "DYNAMIC ANALYST claim 5 and claim 3 of the static analyst disagree",
            "Claim 5 of the dynamic analyst and STATIC ANALYST claim 3 disagree",
        ],
    )
    def test_each_gets_its_own(self, words: str) -> None:
        assert _named(words) == {"dynamic": [5], "static": [3]}

    def test_every_number_of_the_reference_is(self) -> None:
        assert _named("Claims 2, 5 and 7 of the dynamic analyst") == {"dynamic": [2, 5, 7]}

    def test_a_number_right_after_the_field_too(self) -> None:
        """Its place gives it to the field's analyst only where its words give it to none."""
        field = "[analysts: DYNAMIC ANALYST]"

        assert _named("Claim 3 of the static analyst holds against it", field) == {}
        assert _named("Claim 3 of dynamic imports is wrong", field) == {"dynamic": [3]}
        assert _named("Claim 3 of static imports is wrong", field) == {"dynamic": [3]}

    def test_a_revision_is_shown_the_claim_the_line_means(self) -> None:
        (ref,) = contested_refs(
            [f"{FIELD} Claim 5 of the dynamic analyst and claim 3 of the static analyst"], TEAM
        )

        assert sorted(ref.claims) == [("dynamic", 5), ("static", 3)]


class TestANameIsNeverUsedTwice:
    @pytest.mark.parametrize(
        "words",
        [
            "Claim 5 of the dynamic analyst and claim 3 disagree",
            "Claim 5 of the dynamic analyst, claim 3",
        ],
    )
    def test_the_next_reference_is_not_read_for_it(self, words: str) -> None:
        assert _named(words) == {"dynamic": [5]}


class TestSeveralNamesBindToNobody:
    @pytest.mark.parametrize(
        "words",
        [
            "Static and dynamic claims 3 and 5 disagree",
            "STATIC ANALYST and DYNAMIC ANALYST claims 3 and 5 disagree",
            "Static/dynamic claims 3 and 5 disagree",
            "Static, dynamic claims 3 and 5 disagree",
            "Static versus dynamic claims 3 and 5",
            "Claims 3 and 5 of the static and dynamic analysts disagree",
            "STATIC ANALYST claims 3 and 5 of the dynamic analyst disagree",
            "Claims 3 and 5 of the dynamic analyst claim 7",
        ],
    )
    def test_and_the_run_says_so(self, words: str) -> None:
        read = read_claim_references([f"{FIELD} {words} {BLOCKS}"], TEAM)

        assert not any(n in claims for claims in read.named.values() for n in (3, 5))
        assert ("claims 3, 5", NO_ANALYST_NAMED) in [(u.claims, u.why) for u in read.unplaced]

    def test_another_reference_s_name_is_not_one_of_them(self) -> None:
        assert _named("Claim 3 of static and dynamic claim 5 disagree") == {
            "static": [3],
            "dynamic": [5],
        }

    def test_a_comma_before_one_claim_joins_no_names(self) -> None:
        assert _named("Unlike the static analyst, dynamic claim 5 says so") == {"dynamic": [5]}

    def test_no_entry_is_read_through_such_a_name(self) -> None:
        isrs = {
            "static": _isr("static", 5),
            "dynamic": _isr("dynamic", 5),
        }
        ledger = [{"id": "ev_0015", "tool": "t", "structured": {"host_count": 4}}]
        line = f"{FIELD} Static and dynamic claims 3 and 5 say 4 hosts {BLOCKS}"

        assert ledger_count_facts([line], isrs, ledger, TEAM) == []
        assert ledger_count_facts(
            [line.replace("Static and dynamic", "Dynamic")], isrs, ledger, TEAM
        )


class TestAnAnalystSNameThatIsAlsoAWord:
    """ "network", "dynamic" and any key an operator gives an agent are words too."""

    HERE = ["static", "dynamic", "memory"]

    @pytest.mark.parametrize(
        ("team", "words"),
        [
            (TEAM, "the sandbox recorded no network, and dynamic claim 5 says it beacons"),
            (HERE, "the loader stays in memory, and dynamic claim 5 says it is written"),
        ],
    )
    def test_the_name_right_before_the_claim_owns_it(self, team: list[str], words: str) -> None:
        assert _named(words, "[analysts: DYNAMIC ANALYST]", team) == {"dynamic": [5]}

    def test_it_owns_several_claims_too_where_a_comma_parts_it_from_the_word(self) -> None:
        words = "the sandbox recorded no network, and dynamic claims 5 and 6 say it beacons"

        assert _named(words, "[analysts: DYNAMIC ANALYST]") == {"dynamic": [5, 6]}

    def test_a_list_of_names_still_joins_them(self) -> None:
        assert _named("Static, network, and dynamic claims 3 and 5 disagree") == {}

    @pytest.mark.parametrize(
        ("team", "words"),
        [
            (TEAM, "STATIC ANALYST claim 3 from dynamic analysis of the loader"),
            (HERE, "STATIC ANALYST claim 3 from memory analysis of the dump"),
        ],
    )
    def test_an_analysis_of_that_name_is_no_analyst(self, team: list[str], words: str) -> None:
        assert _named(words, team=team) == {"static": [3]}

    def test_an_analyst_s_analysis_is(self) -> None:
        assert _named("Claim 3 of dynamic's analysis and claim 5 of static's") == {
            "dynamic": [3],
            "static": [5],
        }


class TestAnEarlierRoundS:
    def test_claim_names_another_answer(self) -> None:
        read = read_claim_references(
            [f"{FIELD} Claim 3 of the static analyst's round 1 answer is gone {BLOCKS}"], TEAM
        )

        assert not any(read.named.values())
        assert read.unplaced == ()


def _isr(name: str, count: int, offset: int = 10) -> AgentISR:
    return AgentISR(
        agent_id=name,
        domain=name,
        claims=[
            ClaimEvidence(
                claim=f"The {name} finding number {n} holds.",
                evidence_ref=f"[ev_{offset + n:04d}] t",
                confidence=0.6,
            )
            for n in range(1, count + 1)
        ],
    )


class TestNoClaimIsWithdrawnOnAnother:
    @pytest.mark.parametrize(
        "words",
        [
            "Claim 5 of the dynamic analyst and claim 3 of the static analyst disagree",
            "Static and dynamic claims 3 and 5 disagree",
        ],
    )
    def test_the_uncontested_claim_stands(self, words: str) -> None:
        answers = {"dynamic": _isr("dynamic", 5), "static": _isr("static", 5, offset=20)}
        new = ClaimEvidence(
            claim="A mutex named alpha is created.", evidence_ref="[ev_0099] m", confidence=0.6
        )
        revision = AgentISR(agent_id="dynamic", domain="dynamic", claims=[new])
        named = claims_named_in_force([f"{FIELD} {words} {BLOCKS}"], TEAM, answers)

        merge = merge_revision(answers["dynamic"], revision, "", 1, named.get("dynamic"))

        assert "The dynamic finding number 3 holds." in [c.claim for c in merge.merged.claims]


def test_a_line_of_many_references_costs_its_length() -> None:
    def _read(size: int) -> Any:
        line = "claim 5 of the dynamic analyst and claim 3 of the static analyst, " * size
        return lambda: read_claim_references([f"{FIELD} {line}"], TEAM)

    assert_scales(_read, 200)
