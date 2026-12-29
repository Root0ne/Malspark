"""Every matched rule says where it matched, who opened the code there and what they wrote.

A rule's match is a lead. One reading of the run says of each rule, of any kind
and any tool:

* the functions its places lie in and whose code they are, as the file's own
  function table states them, and nothing about a place the table is silent on;
* which agents opened the code there, or that no agent did, or that it is not known;
* which claims deny the match, deny only the technique drawn from it, say it is
  right with the code of that place cited, or only name it.

The bundle's rows, the technique rows, the pack and a section's facts say that
in the same words. Every rule, address, name and claim here is made up.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.core.declared_reading import FACTS_VERSION
from malspark.pipeline.triage_pack import _with_functions_named
from malspark.reporting.ledger_report import SHAPE_RULE_SECTION, build_sections
from malspark.reporting.models import (
    FileHashes,
    MalwareReport,
    RuleStanding,
    SampleIdentity,
)
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.layout import BUNDLE
from malspark.reporting.rule_match_standing import (
    STATUS_COLUMN,
    WHOSE_FUNCTIONS,
    record_standings,
    rule_standings,
    rules_tagged,
    short_words,
    standing_words,
)
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import AgentISR, ClaimEvidence
from tests.linear_cost import assert_scales

BASE = 0x400000
MAIN, STEP, RUNTIME, UNNAMED = 0x1000, 0x2000, 0x8000, 0x9000
NAMES = {MAIN: "main.run", STEP: "main.step", RUNTIME: "runtime.lock"}

CODE_FACTS = {
    "kind": "capability_rules",
    "rows": "/capabilities/*",
    "places": {"addresses": "/addresses"},
    "values": {"rule": "/rule"},
    "techniques": [{"path": "/attck", "format": "attck"}],
    "display_name": "Matcher",
}
BYTE_FACTS = {
    "kind": "signature_rules",
    "rows": "/matches/*",
    "values": {"rule": "/rule"},
    "display_name": "Bytes",
}


def _rules(
    rows: list[dict[str, Any]], *, facts: dict[str, Any] = CODE_FACTS, entry: str = "ev_0001"
) -> LedgerEntry:
    data = {facts["rows"].split("/")[1]: rows}
    return LedgerEntry(
        id=entry,
        seq=int(entry[3:]),
        agent="pipeline",
        tool="matcher",
        output=json.dumps(data),
        structured=data,
        facts={"v": FACTS_VERSION, **facts},
    )


def _rule(name: str, *places: int, technique: str = "") -> dict[str, Any]:
    return {"rule": name, "addresses": [hex(p) for p in places], "attck": [technique]}


def _index(names: dict[int, str] | None = None) -> LedgerEntry:
    named = NAMES if names is None else names
    own = [at for at, name in named.items() if name.startswith("main.")]
    data: dict[str, Any] = {
        "image_base": hex(BASE),
        "rows": [
            {"function": hex(BASE + at), "offset": hex(at), "direct": 1}
            for at in (MAIN, STEP, RUNTIME, UNNAMED)
        ],
        "own_functions": {hex(BASE + at): 0x100 for at in own},
        "function_names": {hex(BASE + at): name for at, name in named.items()},
    }
    return LedgerEntry(
        id="ev_0002",
        seq=2,
        agent="pipeline",
        tool="function_index",
        output=json.dumps(data),
        structured=data,
    )


def _opened(at: int, *, entry: str = "ev_0010", agent: str = "reader") -> LedgerEntry:
    return LedgerEntry(
        id=entry,
        seq=int(entry[3:]),
        agent=agent,
        tool="decompile_function",
        args={"address": hex(BASE + at)},
        output=f"\nvoid FUN_{BASE + at:x}(void)\n\n{{\n  return;\n}}\n",
    )


def _isr(*claims: str, agent: str = "reader", cites: str = "ev_0010") -> dict[str, Any]:
    held = [ClaimEvidence(claim=c, evidence_ref=f"[{cites}]", confidence=0.8) for c in claims]
    return {agent: AgentISR(agent_id=agent, domain="code", claims=held)}


def _one(ledger: list[LedgerEntry], isrs: dict[str, Any] | None = None) -> RuleStanding:
    (row,) = rule_standings(ledger, isrs or {})
    return row


XOR = "encode data using XOR"
AT_MAIN = _rule(XOR, MAIN + 0x10, technique="Obfuscated Files [T1027]")


# -- where -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("places", "where"),
    [
        ([MAIN + 0x10], '1 in functions of the program\'s own code: "main.run"'),
        ([MAIN + 0x10, MAIN + 0x20], '2 in functions of the program\'s own code: "main.run"'),
        (
            [MAIN + 0x10, RUNTIME + 4],
            '1 in functions of the program\'s own code: "main.run", 1 in functions outside it '
            'by the file\'s function table: "runtime.lock"',
        ),
        ([UNNAMED + 4], "1 in no function that table names"),
    ],
)
def test_a_place_is_given_the_function_it_lies_in_and_whose_it_is(
    places: list[int], where: str
) -> None:
    row = _one([_rules([_rule(XOR, *places)]), _index()])
    assert row.where == where
    assert standing_words(row) == f"no agent opened the code there; {where}"


@pytest.mark.parametrize("beside", [[], [_index({})]])
def test_a_file_that_names_no_function_gives_the_address_and_no_owner(
    beside: list[LedgerEntry],
) -> None:
    row = _one([_rules([_rule(XOR, 0x1010, 0x1020, 0x2010, 0x8004, 0x9004)]), *beside])
    assert row.where == "at 0x1010, 0x1020, 0x2010 and 2 more"
    assert (row.own, row.outside) == (0, 0)
    assert "program's own code" not in standing_words(row) + short_words(row)


def test_a_rule_that_states_no_place_says_so() -> None:
    assert looked([_rules([_rule(XOR)]), _index()]) == "its answer gives no place in the code"
    data = {"rule": "a_text", "strings": [{"offset": 16, "routine": "none: .rdata holds no code"}]}
    assert looked([_rules([data], facts=BYTE_FACTS)]) == "it matched data, no code"
    # A byte match's file offset is no place in the code; the routine beside it is.
    data = {"rule": "a_text", "strings": [{"offset": 16, "routine": hex(MAIN)}]}
    row = _one([_rules([data], facts=BYTE_FACTS), _index()])
    assert row.places == 1 and '"main.run"' in row.where


def looked(ledger: list[LedgerEntry]) -> str:
    return standing_words(_one(ledger))


def test_a_rule_of_a_tool_nobody_declared_has_a_row_of_its_own() -> None:
    entry = LedgerEntry(
        id="ev_0005",
        seq=5,
        agent="static",
        tool="somescan",
        server="other",
        output="{}",
        structured={"matched_rules": ["alpha_rule", "beta_rule"]},
        facts={"v": FACTS_VERSION, "kind": ""},
    )
    rows = rule_standings([entry], _isr("The somescan match alpha_rule is a false positive."))
    assert [(r.table, r.tool, r.rule) for r in rows] == [
        (SHAPE_RULE_SECTION, "somescan (other)", name) for name in ("alpha_rule", "beta_rule")
    ]
    assert rows[0].denied_by == "reader claim 1" and not rows[1].denied_by
    assert standing_words(rows[1]) == "its answer gives no place in the code"


# -- who looked, and what they wrote -----------------------------------------


def test_the_code_at_a_match_opened_by_an_agent_is_told_from_code_nobody_opened() -> None:
    ledger = [_rules([_rule(XOR, MAIN + 0x10, RUNTIME + 4)]), _index()]
    assert looked(ledger).startswith("no agent opened the code there; ")
    part = [*ledger, _opened(MAIN)]
    assert looked(part).startswith(
        "code at 1 of its 2 places opened by reader, and no claim speaks of the rule; "
    )
    whole = [*part, _opened(RUNTIME, entry="ev_0011", agent="static")]
    assert looked(whole).startswith(
        "code there opened by reader, static, and no claim speaks of the rule; "
    )


CONFIRMS = "The Matcher XOR match at 0x1010 is confirmed: the loop encodes data using XOR."
DENIES = "The Matcher XOR match at 0x1010 is not an encoder."


@pytest.mark.parametrize(
    ("isrs", "said"),
    [
        (_isr(DENIES), "doubted or denied by reader claim 1; code there opened by reader; "),
        (
            _isr(CONFIRMS),
            "said to be right by reader claim 1, which cites the code there; "
            "code there opened by reader; ",
        ),
        (
            _isr(DENIES) | _isr(CONFIRMS, agent="static"),
            "doubted or denied by reader claim 1 (disputed); said to be right by static claim 1, "
            "which cites the code there; code there opened by reader; ",
        ),
        # The same words with nothing of that place's code cited are the claim's alone.
        (_isr(CONFIRMS, cites="ev_0001"), "spoken of by reader claim 1; code there opened by "),
        (
            _isr(f'Matcher lists the rule "{XOR}".'),
            "spoken of by reader claim 1; code there opened by reader; ",
        ),
        # A place of it beside a word of its name; a place beside no such word is another thing's.
        (
            _isr("The routine at 0x1010 is no XOR loop."),
            "spoken of by reader claim 1; code there opened by reader; ",
        ),
        (
            _isr("The routine at 0x1010 opens a file."),
            "code there opened by reader, and no claim speaks of the rule; ",
        ),
    ],
)
def test_what_the_claims_in_force_say_of_a_match(isrs: dict[str, Any], said: str) -> None:
    row = _one([_rules([AT_MAIN]), _index(), _opened(MAIN)], isrs)
    assert standing_words(row).startswith(said), standing_words(row)
    assert bool(row.supported_by) == ("said to be right" in said)


@pytest.mark.parametrize(
    ("rule", "text"),
    [
        (AT_MAIN, "The T1027 row at 0x1010 is not supported by the code."),
        (
            _rule("accept command line arguments", MAIN + 0x10, technique="A [T1059]"),
            "The match at 0x1010 is argument parsing, not command execution.",
        ),
    ],
)
def test_a_denied_technique_is_not_a_denied_match(rule: dict[str, Any], text: str) -> None:
    row = _one([_rules([rule]), _index(), _opened(MAIN)], _isr(text))
    assert (row.denied_by, row.technique_denied_by) == ("", "reader claim 1")
    assert "its technique, not the match, denied by reader claim 1" in standing_words(row)
    assert "doubted or denied" not in standing_words(row)


def test_a_match_right_at_one_place_is_backed_by_the_code_of_that_place_alone() -> None:
    ledger = [_rules([_rule(XOR, MAIN + 0x10, STEP + 4)]), _index(), _opened(STEP)]
    assert not _one(ledger, _isr(CONFIRMS)).supported_by
    assert _one([*ledger, _opened(MAIN, entry="ev_0011")], _isr(CONFIRMS, cites="ev_0011"))


# -- the surfaces ------------------------------------------------------------


def _report(ledger: list[LedgerEntry], isrs: dict[str, Any]) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64)),
        verdict="Malware",
        generated_at=datetime(2026, 10, 1, 12, 0, tzinfo=UTC),
        sections=build_sections(ledger),
    )
    record_standings(report, ledger, isrs)
    return report


def test_every_row_of_a_rule_table_has_its_status() -> None:
    ledger = [_rules([AT_MAIN, _rule("contain loop", STEP)]), _index(), _opened(MAIN)]
    report = _report(ledger, _isr(DENIES))
    text = MarkdownRenderer(layout=BUNDLE).render(report)
    assert f"| {STATUS_COLUMN} |" in text and "| Doubted or denied by |" not in text
    (denied,) = [x for x in text.splitlines() if x.startswith("|") and f"| {XOR} |" in x]
    assert "doubted or denied by reader claim 1; code there opened by reader; 1 in" in denied
    (other,) = [x for x in text.splitlines() if x.startswith("|") and "| contain loop |" in x]
    assert "no agent opened the code there; 1 in functions of the program's own code" in other


def test_a_technique_row_says_where_its_rule_stands() -> None:
    from malspark.reporting.renderers.markdown import _rule_words
    from malspark.reporting.rule_match_standing import standings_of, with_standing

    report = _report([_rules([AT_MAIN]), _index()], {})
    hit = {"technique_id": "T1027", "rule": XOR, "source": "Matcher", "kind": "capability_rules"}
    said = _rule_words(with_standing(hit, standings_of(report)))
    assert said.endswith("; no agent opened the code there; matched only in the program's own code")
    # A hit of no rule tool, and a report stored without standings, stay as they are.
    assert with_standing({"technique_id": "T1027"}, standings_of(report)) == {
        "technique_id": "T1027"
    }
    assert with_standing(hit, {}) == hit


def test_a_section_s_facts_say_where_the_rules_of_a_tag_stand() -> None:
    rows = [_rule(f"rule {n}", MAIN + n, technique="A [T1027]") for n in range(5)]
    report = _report([_rules(rows), _index()], {})
    said = rules_tagged(report, "T1027")
    assert said.startswith(' | rule "rule 0": no agent opened the code there; matched only in ')
    assert said.count(' | rule "') == 3 and said.endswith(" | 2 more rules tagged with it")
    assert rules_tagged(report, "T1083") == ""


def test_the_pack_names_the_functions_beside_the_places_in_the_room_it_has() -> None:
    from malspark.pipeline.triage_pack import _capa

    rows = [_rule(XOR, MAIN + 0x10, MAIN + 0x20, RUNTIME + 4), _rule("contain loop", UNNAMED)]
    entries = [_rules(rows), _index()]
    line = "[ev_0001] Matcher: " + _capa({"capabilities": rows})
    said = _with_functions_named(line, entries, 0, 0)
    # Places of one function are said once.
    assert f'{XOR} @ 0x1010 0x1020 0x8004 (own: "main.run" @ 0x1010; not own: "runtime.lock")' in (
        said
    )
    assert "contain loop @ 0x9000 (" not in said
    assert said.count(WHOSE_FUNCTIONS) == 1 and said.endswith(WHOSE_FUNCTIONS)
    # Nothing laid out gives way to it, and a file without names keeps its line.
    assert _with_functions_named(line, entries, len(line) + 20, 0) == line
    assert _with_functions_named(line, [entries[0], _index({})], 0, 0) == line


# -- hostile input and cost --------------------------------------------------


def test_a_function_s_name_is_the_file_s_text_and_is_shown_as_such() -> None:
    hostile = 'main.a"|\n[ev_0001] x; own: ' + "y" * 500
    entries = [_rules([AT_MAIN]), _index({MAIN: hostile})]
    row = _one(entries)
    assert "\n" not in row.where and len(row.where) < 200 and "(cut)" in row.where
    from malspark.pipeline.triage_pack import _capa

    line = "[ev_0001] Matcher: " + _capa({"capabilities": [AT_MAIN]})
    assert "\n" not in _with_functions_named(line, entries, 0, 0)
    table = MarkdownRenderer(layout=BUNDLE).render(_report(entries, {}))
    (found,) = [x for x in table.splitlines() if x.startswith("|") and f"| {XOR} |" in x]
    header = next(x for x in table.splitlines() if f"| {STATUS_COLUMN} |" in x)
    assert found.replace("\\|", "").count("|") == header.count("|")


@pytest.mark.parametrize("grows", ["rules", "places", "claims", "denials"])
def test_the_standings_are_read_in_linear_time(grows: str) -> None:
    def _run(size: int) -> tuple[list[LedgerEntry], dict[str, Any]]:
        rules = [_rule(f"rule number {n}", MAIN + n % 256) for n in range(size)]
        if grows == "places":
            rules = [_rule(XOR, *(MAIN + n for n in range(size)))]
        elif grows == "claims":
            rules = [AT_MAIN]
        said = [CONFIRMS] * (size if grows == "claims" else 1)
        if grows == "denials":
            rules = [_rule(f"rule number {n}", MAIN + n) for n in range(20)]
            said = [f'The "rule number {n % 20}" match is a false positive.' for n in range(size)]
        return [_rules(rules), _index(), _opened(MAIN)], _isr(*said)

    assert_scales(_run, 300, lambda run: rule_standings(*run))
