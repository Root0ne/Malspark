"""A closing denial or a value cell stands on no source that cannot settle it.

The agreement round leaves out a kept sentence of the conclusion or the limitations, or a value
cell, whose quote its checks refuse. Three sources could seem to save such a text and settle
nothing: a fact, a debate round or an open question quoted for something else, however silent the
other passages are in the sentence's own words; an analyst's claim in force, which another claim
or section 5 may say otherwise than; and a quote naming no address the sentence names, however
small the number. Each case here is one where the report says otherwise, or could, in words no
check reads for certain. Every text and id is made up.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from malspark.reporting.models import (
    ClaimInForceRow,
    EncryptionScheme,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.section_agreement import (
    DEBATE,
    DROPPED_CODE,
    FACT,
    Passage,
    Refuted,
    apply_rows,
    passages_of,
)

BODY = "The sample opens a listener on its own host [ev_0031]. It logs each request [ev_0033]."
COUNT = "ev_0052 is a label with no rows of its own, so the count was not read by anyone"


def _report(limitations: str, body: str = BODY, **scheme: str) -> MalwareReport:
    return MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64), file_type="PE32 executable"),
        verdict="Malware",
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        technical_analysis=TechnicalAnalysis(
            command_and_control=TechnicalSubsection(
                title="C2", body=body, evidence_refs=["ev_0031"]
            ),
            encryption_scheme=EncryptionScheme(**scheme) if scheme else None,
            analyst_limitations=TechnicalSubsection(title="Limitations", body=limitations),
        ),
    )


def _codes(
    report: MalwareReport, passage: str, sentence: str, *facts: Passage, quote: str = ""
) -> list[str]:
    """What the kept ``sentence`` ends in, on ``quote`` of the first source holding it."""
    shown = [*passages_of(report), *facts]
    row = {
        "passage": passage,
        "sentence": sentence,
        "decision": "keep",
        "sources": [next(p.id for p in reversed(shown) if quote in p.text)] if quote else [],
        "quote": quote,
        "reason": "" if quote else "No source states otherwise.",
    }
    _counts, found = apply_rows({"sentences": [row]}, shown, refuted=Refuted.of(None, report))
    return [v.code for v in found if v.path == "sentences.0"]


@pytest.mark.parametrize(
    ("said", "told"),
    [
        # The body or a cell of a table states what the sentence denies, in other words.
        ("The persistence mechanism was not established.", "For persistence it writes a Run key."),
        ("The contact mailbox of the operator was not recovered.", "Victims write to a@b.example."),
        ("Which host the relay timer contacts was not settled.", "After a reboot it beacons out."),
        ("The purpose of the routine at 0x140001240 was not established.", "0x140001240 decrypts."),
        ("The purpose of the routine at 0x140001240 was not set.", "sub_140001240 decrypts it."),
        ("The key length and the cipher of the archive step were not established.", ""),
        ("The scope is not established, because the cipher was not identified [ev_0051].", ""),
    ],
)
@pytest.mark.parametrize(
    ("kind", "pid", "label", "text"),
    [
        (FACT, "inv.1", "record", COUNT),
        (DEBATE, "debate.2", "round", COUNT),
        (FACT, "open.1", "open question an analyst filed", "Does the count of the label hold?"),
    ],
)
def test_a_quote_of_something_else_keeps_no_denial(
    kind: str, pid: str, label: str, text: str, said: str, told: str
) -> None:
    report = _report(said, f"{BODY} {told}".strip(), cipher="QBlock9, table-driven, 256 bits")
    source = Passage(id=pid, label=label, text=text, kind=kind, cites=frozenset({"ev_0052"}))
    assert _codes(report, "limitations", said, source, quote=text) == [DROPPED_CODE]


@pytest.mark.parametrize(
    ("said", "quote", "told", "fact"),
    [
        (
            "The routine at 0x20 of the shellcode was not read.",
            "the routine at 0x400 of the shellcode was not read",
            "In the dump the routine at 0x400 of the shellcode was not read.",
            "ev_0050 lists the code at 0x20",
        ),
        (
            "The import by ordinal 0x12 was not resolved.",
            "the import by ordinal 0x17 was not resolved",
            "Ordinal 0x12 is socket. In the table the import by ordinal 0x17 was not resolved.",
            "",
        ),
        (
            "The trap candidates (INT 0x3) were not confirmed as checks.",
            "the trap candidates were not confirmed as checks",
            "INT 0x3 at 0x73d78 stops a debugger. Elsewhere the trap candidates were not "
            "confirmed as checks.",
            "",
        ),
    ],
)
def test_a_small_number_is_an_address_the_quote_names(
    said: str, quote: str, told: str, fact: str
) -> None:
    facts = [Passage(id="code.1", label="fact", text=fact, kind=FACT)] if fact else []
    report = _report(said, f"{BODY} {told}")
    assert _codes(report, "limitations", said, *facts, quote=quote) == [DROPPED_CODE]


# The key length is a thing of the file; a remark on the check alone is asked about nowhere.
CELL = "XRelay20 (HRelay20 key step, then Relay20 keystream); key length not established"
CLAIM = (
    "The per-file cipher appears to be XRelay20, keyed through HRelay20 and applied by "
    "XORStreamOut. Its key length was not established."
)
# A source holding two words of what the cell denies, so its keep on no source is refused.
CHANCE = Passage(
    id="cli_flags.1",
    label="row",
    text="--verbose | writes the key length of a session to the log",
    kind=FACT,
    cites=frozenset({"ev_0062"}),
)


@pytest.mark.parametrize(
    ("claims", "body"),
    [
        # The claim alone: nothing tells for certain that no other text names another cipher.
        ([CLAIM], BODY),
        # A second claim, or a later wording, names another; section 5 does.
        ([CLAIM, "The per-file cipher is QBlock9."], BODY),
        ([CLAIM, "On a second reading XRelay20 is a library's, and QBlock9 keys the files."], BODY),
        ([CLAIM], f"{BODY} Each file's cipher is QBlock9 [ev_0061]."),
        # Another claim affirms what the cell denies.
        ([CLAIM, "The key length of the XRelay20 routine is 32 bytes."], BODY),
        # The claim is about another object, is one of several, or takes the value back.
        ([CLAIM.replace("per-file cipher", "cipher of the embedded configuration")], BODY),
        (
            ["A candidate for the cipher is XRelay20 or HRelay20. No key length is known."],
            BODY,
        ),
        (["The cipher XRelay20 seems ruled out by HRelay20. No key length is known."], BODY),
    ],
)
def test_a_claim_in_force_keeps_no_value_cell(claims: list[str], body: str) -> None:
    report = _report("The relay was read.", body, cipher=CELL, mode="applied by XORStreamOut")
    report.claims_in_force = [
        ClaimInForceRow(agent="reverser", claim_number=n, claim=claim, evidence_ref="[ev_0060]")
        for n, claim in enumerate(claims, 1)
    ]
    assert _codes(report, "encryption_scheme.cipher", CELL, CHANCE) == [DROPPED_CODE]
