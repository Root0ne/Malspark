"""A statement that quotes a signature's name is placed by that signature's own row first.

A signatures answer names a signature on its row and again on each of its
indicators, whose processes are roots of their own. The name in quotes names
the signature, however many of its indicators the answer had room for; what
else the statement quotes picks its rows as before.

Every value is synthetic.
"""

from __future__ import annotations

from typing import Any

from tests.large_detonation import CAPE, OWN, SHELL, document, filler, mark, pack_reads

from malspark.analysis.evidence_roots import run_roots, signature_root

KEYS = "Touches many keys"
OTHER = "Reads the version"
KEY = "HKEY_CURRENT_USER\\Software\\ExampleVendor7731\\Components"


def _roots(signatures: dict[str, list[Any]], text: str, *cited: str) -> tuple[list[str], list[str]]:
    report = document(signatures)
    held = run_roots(pack_reads(report, CAPE)).of_statement(text, cited or ("ev_0015",))
    return held


def test_the_name_alone_places_it_whatever_the_answer_lists() -> None:
    said = f'The signature "{KEYS}" was raised'
    for listed in ([], [mark(OWN, KEY)], [mark(OWN, KEY), mark(SHELL, KEY)], filler()):
        roots, reasons = _roots({KEYS: listed, OTHER: [mark(OWN, "HKCU\\x")]}, said)

        assert (roots, reasons) == ([signature_root(KEYS)], [])


def test_a_row_the_statement_quotes_too_is_placed_beside_it() -> None:
    signatures = {KEYS: [mark(OWN, KEY, "Key created"), mark(SHELL, KEY, "Key opened")]}

    roots, _reasons = _roots(signatures, f'"{KEYS}" says "Key opened"')

    assert roots == [signature_root(KEYS), "sandbox process 40"]


def test_a_name_whose_indicator_names_no_settled_process_is_placed_by_it() -> None:
    roots, reasons = _roots({KEYS: [mark(999, KEY)], OTHER: []}, f'"{KEYS}"')

    assert (roots, reasons) == ([signature_root(KEYS)], [])


def test_what_names_no_signature_is_read_as_before() -> None:
    signatures = {KEYS: [mark(OWN, KEY)], OTHER: [mark(OWN, KEY)]}

    assert _roots(signatures, '"Key created"')[0] == ["sandbox process 11"]
    roots, reasons = _roots(signatures, "a signature was raised")
    assert roots == [] and "pick out none of ev_0015's rows" in reasons[0]


def test_an_image_named_as_a_signature_names_the_signature() -> None:
    roots, _ = _roots({"child.exe": [mark(OWN, KEY)], OTHER: []}, '"child.exe"')

    assert roots == [signature_root("child.exe")]
