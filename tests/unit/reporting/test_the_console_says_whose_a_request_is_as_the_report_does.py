"""The console says who made each HTTP request as the report does, from one fixture of cases.

The report's table of observed requests names who made each one
(``stix_renderer.request_made_by``); the console holds the same rule in
``apps/web/src/components/analysis/requestMakers.ts``. The fixture of cases (a
network block, and per request whether it is the sample's and the words) is
written from the report's function, the last of them from the records the network
block is read from, and this test holds it to that function's
output; the console's test holds the console's function to the same fixture, so
the two cannot drift. Regenerate it with
``python tests/unit/reporting/test_the_console_says_whose_a_request_is_as_the_report_does.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from malspark.reporting.ledger_projection import network_from_ledger
from malspark.reporting.models import NetworkIOCs
from malspark.reporting.renderers.stix_renderer import request_made_by
from malspark.schemas.evidence import build_entry

FIXTURE = (
    Path(__file__).resolve().parents[2] / "fixtures" / "reporting" / "request_made_by_cases.json"
)

_NETWORK: dict[str, Any] = {
    "ips": [
        {"address": "192.0.2.1", "source": "sandbox", "sample_process_tree": True},
        {"address": "192.0.2.2", "source": "sandbox", "sample_process_tree": False},
        {"address": "192.0.2.3", "source": "strings", "sample_process_tree": True},
        {"address": "2001:db8::1", "source": "sandbox", "sample_process_tree": True},
    ],
    "urls": [
        {"url": "http://own.example/a", "sample_process_tree": True},
        {
            "url": "http://own.example/both",
            "sample_process_tree": True,
            "made_by": {"outside": ["other.exe (procid 4)"]},
        },
        {"url": "http://none.example/"},
        {"url": "http://192.0.2.1:8080/reached"},
        {"url": "http://[2001:db8::1]/reached"},
        {"url": "http://192.0.2.2/not-reached"},
        {"url": "http://192.0.2.3/only-in-the-strings"},
        {"url": "http://denied.example/", "sample_process_tree": False},
        {
            "url": "http://192.0.2.1/others",
            "sample_process_tree": False,
            "made_by": {
                "outside": ["one.exe (procid 4)", "procid 5"],
                "launcher": ["host.exe (procid 6)"],
                "unlisted": ["procid 7"],
                "disputed": ["two.exe (procid 8)"],
                "more": True,
            },
        },
        {"url": "http://part.example/", "unplaced": {"processes": ["one.exe (procid 4)"]}},
        {
            "url": "http://part.example/one-view",
            "unplaced": {"processes": ["procid 4", "procid 5"], "views": ["d2"], "more": True},
        },
        {
            "url": "http://part.example/views",
            "unplaced": {
                "processes": ["procid 4"],
                "views": ["d1", "d2"],
                "placed": {"outside": ["two.exe (procid 8)"], "more": True},
            },
        },
        {
            "url": "http://part.example/unnamed-view",
            "unplaced": {"processes": ["procid 4"], "views": ["", "d2"]},
        },
        {"url": "http://part.example/no-process", "unplaced": {"views": ["d2"]}},
        {"url": "http://none.example/named"},
        {"url": "http://192.0.2.1/reached-and-named"},
    ],
    "named_beside": {
        "http://none.example/named": {"processes": ["one.exe (procid 4)"]},
        "http://192.0.2.1/reached-and-named": {
            "processes": ["one.exe (procid 4)", "procid 5"],
            "more": True,
        },
    },
}


# How the platform's read of a further detonation states it.
_LAUNCHED = {"d2": {"detonation": "d2", "launched_with": "-x"}}
_OUTSIDE = {"sample_process_tree": False}
_PATH = "C:\\Windows\\one.exe"
# The processes the records of one request name, per request: ``(detonation, number, image)``.
_RECORDED: dict[str, list[tuple[str, int, str]]] = {
    "/two-spellings": [("", 4, "one.exe"), ("", 4, _PATH), ("", 4, "ONE.exe")],
    "/one-without-its-image": [("", 4, ""), ("", 4, "one.exe")],
    "/two-of-one-image": [("", 4, "one.exe"), ("", 5, "one.exe")],
    "/one-number-in-two-detonations": [("", 4, "one.exe"), ("d2", 4, "one.exe")],
    "/two-programs": [("", 4, "one.exe"), ("", 4, ""), ("", 4, "two.exe"), ("", 4, "one.exe")],
    "/four-programs": [("", 4, f"{name}.exe") for name in ("one", "two", "three", "four")],
}


def _recorded(path: str, kind: dict[str, Any]) -> dict[str, Any]:
    """The request row the network block holds for the records of ``path``."""
    from malspark.pipeline.triage_pack import PACK_SOURCE, PIPELINE

    views: dict[str, list[dict[str, Any]]] = {}
    for detonation, number, image in _RECORDED[path]:
        named = {"process": image} if image else {}
        row = {"host": "made.example", "uri": path, "platform_process": str(number)}
        views.setdefault(detonation, []).append({**row, **named, **kind})
    ledger = [
        build_entry(
            entry_id=f"ev_{at:04d}",
            seq=at,
            agent=PIPELINE,
            tool="sandbox_network",
            args={"detonation": detonation} if detonation else {},
            server=PIPELINE,
            source=PACK_SOURCE,
            output=json.dumps({**_LAUNCHED.get(detonation, {}), "http": rows}),
        )
        for at, (detonation, rows) in enumerate(views.items(), 1)
    ]
    network = network_from_ledger(ledger)
    assert network is not None
    (request,) = network.urls
    return request.model_dump(
        mode="json", include={"url", "sample_process_tree", "made_by"}, exclude_defaults=True
    )


def cases() -> dict[str, Any]:
    recorded = [
        _recorded(path, {"process_not_listed": True} if "without" in path else _OUTSIDE)
        for path in _RECORDED
    ]
    urls = [{**row, "source": "sandbox"} for row in [*_NETWORK["urls"], *recorded]]
    network = NetworkIOCs.model_validate({**_NETWORK, "urls": urls})
    report = SimpleNamespace(network=network)
    answers = [request_made_by(report, row) for row in network.urls]
    return {
        "about": (
            "Whose each observed HTTP request is, as the report's table and the console say it "
            "(stix_renderer.request_made_by); written from that function by "
            "tests/unit/reporting/"
            "test_the_console_says_whose_a_request_is_as_the_report_does.py."
        ),
        "ips": _NETWORK["ips"],
        "named_beside": _NETWORK["named_beside"],
        "cases": [
            {"request": row, "own": own, "by": by}
            for row, (own, by) in zip(urls, answers, strict=True)
        ],
    }


def test_the_fixture_holds_what_the_report_says() -> None:
    held = json.loads(FIXTURE.read_text(encoding="utf-8"))

    assert held == cases()
    assert {case["own"] for case in held["cases"]} == {True, False, None}


if __name__ == "__main__":
    FIXTURE.write_text(
        json.dumps(cases(), indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n"
    )
