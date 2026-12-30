"""Every published value of the IOC table names the ledger entries it was read in.

A value the string sweep or the network block brought is published on its own
syntax, and the table is rebuilt from the stored report, which holds no tool
output. So the entries whose answers hold the value whole are found while the
report is built, stored on it, and read by the table, the feed, MISP and the
bundle alike. What a call was given (its own arguments, a defanged spelling of
them) is the caller's text and holds nothing; a longer URL holds no shorter
one; the host of a published URL names the URL's entries.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from app.services.report_service import ioc_feed_rows
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.models import MalwareReport
from malspark.reporting.renderers.markdown import MarkdownRenderer
from malspark.reporting.renderers.stix_renderer import ExtendedSTIXRenderer, publishes
from malspark.reporting.row_entries import HELD_IN_NO_ANSWER, _held_whole
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_scales_grown


def _onion(key: bytes) -> str:
    """A hidden-service name of version 3 for a public key: the key, its checksum, the version."""
    checksum = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    return base64.b32encode(key + checksum + b"\x03").decode().lower() + ".onion"


HOST = _onion(bytes(range(32)))
URL = f"http://{HOST}/"


def _entry(entry_id: str, tool: str, answer: Any, **over: Any) -> LedgerEntry:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    held = answer if isinstance(answer, dict) else None
    return LedgerEntry(
        id=entry_id,
        agent=over.pop("agent", "static"),
        tool=tool,
        output=text,
        structured=held,
        **over,
    )


def _sweep(*values: tuple[str, str], entry_id: str = "ev_0001") -> LedgerEntry:
    """The string sweep's entry of the run's own first look at the file."""
    rows = [{"kind": kind, "value": value, "offset": 64} for kind, value in values]
    return _entry(entry_id, "iocs_from_file", {"iocs": rows, "total": len(rows)}, agent="pipeline")


def _built(*ledger: LedgerEntry, corpus: Any = None) -> MalwareReport:
    return MalwareReportBuilder(
        file_hash="a" * 64,
        file_name="sample.exe",
        sample_path=None,
        sandbox_report=None,
        reports=None,
        isr_reports=None,
        stix_output=None,
        run_summary=None,
        discussion_history=None,
        final_decision="Malware",
        overall_confidence=0.9,
        evidence_ledger=list(ledger),
        evidence_corpus=corpus,
    ).build_deterministic()


def _ids(report: MalwareReport, value: str) -> list[str]:
    (row,) = [r for r in build_consolidated_iocs(report) if r.value == value]
    assert publishes(row.published), row.published
    return row.evidence_ids


def test_a_value_of_the_file_s_strings_names_each_entry_that_holds_it() -> None:
    report = _built(
        _sweep(("url", URL)),
        _entry("ev_0002", "strings", f"0x40 ascii {URL}"),
        _entry("ev_0003", "strings", "nothing of it"),
    )

    assert _ids(report, URL) == ["ev_0001", "ev_0002"]
    assert _ids(report, HOST) == ["ev_0001", "ev_0002"]


def test_the_sample_s_own_digests_name_the_entries_that_give_them() -> None:
    digests = {"sha256": "a" * 64, "sha1": "b" * 40, "md5": "c" * 32, "imphash": "d" * 32}
    by_digest = {"path": f"/store/{digests['sha256']}"}
    report = _built(
        # The call names the file by its digest; the answer computed it.
        _entry("ev_0001", "hashes", digests, args=by_digest),
        # This one was given the digest and repeats it.
        _entry("ev_0002", "strings", {**by_digest, "strings": []}, args=by_digest),
        _entry("ev_0003", "strings", f"import hash {digests['imphash']}"),
        # A tool handed the digest itself gives it back.
        _entry(
            "ev_0004",
            "identify_file",
            {"sha256": digests["sha256"], "file_type": "PE"},
            args={"sha256": digests["sha256"].upper()},
        ),
    )
    stored = MalwareReport.model_validate(report.model_dump(mode="json"))

    named = {r.value: r.evidence_ids for r in build_consolidated_iocs(stored)}
    assert named == {
        digests["sha256"]: ["ev_0001"],
        digests["sha1"]: ["ev_0001"],
        digests["md5"]: ["ev_0001"],
        digests["imphash"]: ["ev_0001", "ev_0003"],
    }


def test_a_digest_no_answer_gives_is_the_router_s_own() -> None:
    (row,) = build_consolidated_iocs(_built(_entry("ev_0001", "strings", "nothing of it")))

    assert (row.source, row.evidence_ids, row.context) == ("identity", [], "the sample")


def test_every_surface_names_the_same_entries() -> None:
    report = _built(_sweep(("url", URL)))
    stored = MalwareReport.model_validate(report.model_dump(mode="json"))

    (fed,) = [row for row in ioc_feed_rows(stored.model_dump(mode="json")) if row["kind"] == "url"]
    assert fed["evidence_ids"] == ["ev_0001"]
    (attribute,) = [a for a in stored.misp_attributes if a["type"] == "url"]
    assert "evidence ev_0001" in attribute["comment"]
    bundle = ExtendedSTIXRenderer().render(stored, None, ledger_ids=["ev_0001"])
    (indicator,) = [o for o in bundle.objects if URL in str(getattr(o, "pattern", ""))]
    assert indicator.x_malspark_evidence_refs == ["ev_0001"]
    (printed,) = [
        line
        for line in MarkdownRenderer().render(stored).splitlines()
        if line.startswith("| URL |") and "yes:" in line
    ]
    assert "held in ev_0001" in printed


def test_what_a_call_was_given_holds_nothing() -> None:
    given = _entry(
        "ev_0002", "iocs_from_text", {"iocs": [{"value": URL}]}, args={"text": f"see {URL}"}
    )
    defanged = _entry(
        "ev_0003",
        "iocs_from_text",
        {"iocs": [{"value": URL}]},
        args={"text": f"hxxp://{HOST.replace('.', '[.]')}/"},
    )
    report = _built(_sweep(("url", URL)), given, defanged)

    assert _ids(report, URL) == ["ev_0001"]


def test_a_failed_call_a_repeat_and_a_longer_url_hold_nothing() -> None:
    report = _built(
        _sweep(("url", URL)),
        _entry("ev_0002", "strings", f"could not read {URL}", ok=False, error="failed"),
        _entry("ev_0003", "strings", URL, repeated_of="ev_0001"),
        _entry("ev_0004", "strings", f"{URL}panel/login"),
        _entry("ev_0005", "strings", f"{URL}?id=4"),
    )

    assert _ids(report, URL) == ["ev_0001"]


def test_a_url_inside_another_is_not_held_and_one_of_a_list_is() -> None:
    report = _built(
        _sweep(("url", URL)),
        _entry("ev_0002", "strings", f"GET http://proxy.example/?u={URL}"),
        _entry("ev_0003", "strings", {"rows": [f"http://proxy.example/fetch/{URL}"]}),
        _entry("ev_0004", "strings", f"http://first.example/a,{URL}"),
        _entry("ev_0005", "strings", f"http://first.example/a\n{URL}"),
        _entry("ev_0006", "strings", f"[http://first.example/a]({URL})"),
        _entry("ev_0007", "strings", f"(http://first.example/a)({URL})"),
        _entry("ev_0008", "strings", f"http://first.example/a\x00{URL}"),
    )

    held = ["ev_0001", "ev_0004", "ev_0005", "ev_0006", "ev_0007", "ev_0008"]
    assert _ids(report, URL) == held


def test_a_url_s_path_is_held_as_written_and_its_host_in_any_case() -> None:
    url = f"{URL}Gate/In.php"
    report = _built(
        _sweep(("url", url)),
        _entry("ev_0002", "strings", f"{URL}gate/in.php"),
        _entry("ev_0003", "strings", f"HTTP://{HOST.upper()}/Gate/In.php"),
        _entry("ev_0004", "strings", {"rows": [f"{URL}gate/in.php", url]}),
        # A shortened answer cannot say how the rest of it writes the path.
        _entry("ev_0005", "strings", f"{URL}gate/in.php", truncated=True),
    )

    assert _ids(report, url) == ["ev_0001", "ev_0003", "ev_0004", "ev_0005"]


def test_a_text_of_many_urls_is_read_in_linear_time() -> None:
    assert_scales_grown(
        lambda size: f"http://a.example/?u={URL}," * size,
        200,
        lambda text: _held_whole("url", [URL], text),
    )


def test_a_url_is_one_value_with_and_without_its_closing_separator() -> None:
    report = _built(
        _sweep(("url", URL)), _entry("ev_0002", "sandbox_items", f'"{URL.rstrip("/")}"')
    )

    assert _ids(report, URL) == ["ev_0001", "ev_0002"]


def test_a_value_no_answer_holds_is_not_published_and_says_so() -> None:
    report = _built(_sweep(("url", URL)))
    report.row_entries = [
        one.model_copy(update={"held_by": []}) for one in report.row_entries or []
    ]

    (row,) = [r for r in build_consolidated_iocs(report) if r.value == URL]
    assert row.evidence_ids == []
    assert not publishes(row.published)
    assert HELD_IN_NO_ANSWER in str(row.published)


def test_a_report_stored_without_the_record_reads_as_it_did() -> None:
    report = _built(_sweep(("url", URL)))
    report.row_entries = None

    assert "row_entries" not in report.model_dump(mode="json")
    (row,) = [r for r in build_consolidated_iocs(report) if r.value == URL]
    assert row.evidence_ids == []
    assert publishes(row.published)
