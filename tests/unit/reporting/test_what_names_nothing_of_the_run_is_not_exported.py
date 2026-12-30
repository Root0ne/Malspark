"""A technique, an indicator or a family that names nothing of the run leaves the platform nowhere.

Whoever receives an export can check a finding only by the entry or the sandbox item it
names. One rule (``reporting.export_gate``) is asked where the lists every export reads are
built: the published techniques, the rows of the IOC table and the family an export names.
Its entries are looked for first. What stays without any is kept in the report's own record
with the reason, and is in no bundle, layer, feed, MISP attribute or drafted rule. A list
that was not recorded withholds nothing, and the sample's own digests are never asked.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import pytest

from app.services.report_service import ioc_feed_rows
from malspark.extractors.capability_matrix import (
    CITED_BY_THE_JUDGE_NOTE,
    TAGGED_BY_A_SIGNATURE_NOTE,
    build_capability_matrix,
)
from malspark.pipeline.limit_rulings import Ruling, ruling_note
from malspark.reporting.builder import MalwareReportBuilder, build_consolidated_iocs
from malspark.reporting.detection_signatures import _rule_name_seed, build_detection_rules
from malspark.reporting.detonation_marks import entries_tagging
from malspark.reporting.export_gate import (
    TECHNIQUE_WITHOUT_A_SOURCE,
    exported_family,
    family_names_nothing,
    names_nothing,
    names_the_withheld_family,
)
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import MalwareReport
from malspark.reporting.navigator_layer import build_layer
from malspark.reporting.renderers import MarkdownRenderer
from malspark.reporting.renderers.layout import ANALYST, FULL
from malspark.reporting.renderers.stix_renderer import (
    FAMILY_WITHOUT_EVIDENCE_CODE,
    ExtendedSTIXRenderer,
    _without_what_names,
    published_url_hosts,
    publishes,
)
from malspark.reporting.row_entries import HELD_IN_NO_ANSWER, SearchedAnswers
from malspark.schemas.evidence import LedgerEntry
from malspark.schemas.isr_models import (
    AgentISR,
    Artifact,
    ClaimEvidence,
    carried_beside_marker,
)
from malspark.schemas.sandbox_report import SAMPLE_TREE_KEY
from malspark.schemas.stix_models import Bundle, Indicator, Malware, Note
from tests.linear_cost import assert_scales_grown

TECHNIQUE = "T1055"
OTHER = "T1490"
_KEY = bytes(range(32))
_CHECK = hashlib.sha3_256(b".onion checksum" + _KEY + b"\x03").digest()[:2]
# A hidden service's address, which the publish rule takes on its form alone.
URL = f"http://{base64.b32encode(_KEY + _CHECK + bytes([3])).decode().lower()}.onion/"
FAMILY = "Examplefamily"


def _entry(entry_id: str, tool: str, answer: Any, **over: Any) -> LedgerEntry:
    return LedgerEntry(
        id=entry_id,
        agent=over.pop("agent", "static"),
        tool=tool,
        output=json.dumps(answer),
        structured=answer,
        **over,
    )


def _signatures(entry_id: str, *rows: dict[str, Any], **over: Any) -> LedgerEntry:
    return _entry(entry_id, "sandbox_signatures", {"signatures": list(rows)}, **over)


def _judge(*technique_ids: str, said: str = "") -> dict[str, Any]:
    return {
        "objects": [
            {
                "type": "attack-pattern",
                "id": f"attack-pattern--0f1e2d3c-4b5a-4968-8776-65544333220{index}",
                "name": tid,
                "description": said,
                "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            }
            for index, tid in enumerate(technique_ids)
        ]
    }


def _claims(
    tid: str | None,
    ref: str,
    said: str = "the sample writes code into another process",
    **over: Any,
) -> dict[str, AgentISR]:
    claim = ClaimEvidence(
        claim=said,
        evidence_ref=ref,
        confidence=0.8,
        technique_id=tid,
        **over,
    )
    return {"static": AgentISR(agent_id="static", domain="static", claims=[claim])}


IMPORTS = _entry("ev_0001", "pe_imports", {"imports": []})


def _built(
    *ledger: LedgerEntry, stix: dict[str, Any] | None = None, isr: Any = None
) -> MalwareReport:
    return MalwareReportBuilder(
        file_hash="a" * 64,
        file_name="sample.exe",
        sample_path=None,
        sandbox_report=None,
        reports=None,
        isr_reports=isr,
        stix_output=stix,
        run_summary=None,
        discussion_history=None,
        final_decision="Malware",
        overall_confidence=0.9,
        evidence_ledger=list(ledger),
    ).build_deterministic()


def _exports(report: MalwareReport, base: Bundle | None = None) -> dict[str, str]:
    """Every export of ``report`` as text."""
    stored = report.model_dump(mode="json")
    return {
        "stix": ExtendedSTIXRenderer().render(report, base).model_dump_json(),
        "misp": json.dumps(build_misp_attributes(report, owner="job-1")),
        "layer": json.dumps(build_layer(stored)),
        "iocs": json.dumps(ioc_feed_rows(stored)),
        "rules": json.dumps(stored.get("detection_rules") or stored.get("signatures") or []),
    }


class TestATechnique:
    def test_one_no_statement_ties_to_the_run_is_in_no_export_and_keeps_its_reason(self) -> None:
        report = _built(IMPORTS, stix=_judge(TECHNIQUE))

        (cell,) = report.capability_matrix
        assert report.ttp_mappings == []
        assert cell.not_published == TECHNIQUE_WITHOUT_A_SOURCE
        for surface, text in _exports(report).items():
            assert TECHNIQUE not in text, surface

    @pytest.mark.parametrize("layout", [ANALYST, FULL])
    def test_the_report_lists_it_with_what_was_named_and_not_published(self, layout: Any) -> None:
        text = MarkdownRenderer(layout=layout).render(_built(IMPORTS, stix=_judge(TECHNIQUE)))

        assert TECHNIQUE in text
        assert "no statement naming it cites an entry of this run" in text

    def test_one_whose_statement_cites_an_entry_is_published(self) -> None:
        report = _built(IMPORTS, isr=_claims(TECHNIQUE, "[ev_0001] the import table"))

        assert [row.technique_id for row in report.ttp_mappings] == [TECHNIQUE]
        exports = _exports(report)
        assert all(TECHNIQUE in exports[surface] for surface in ("stix", "misp", "layer"))

    def test_one_a_signature_of_the_sample_tags_is_published_on_that_entry(self) -> None:
        report = _built(
            IMPORTS,
            _signatures("ev_0002", {"name": "injects", "technique_ids": [TECHNIQUE]}),
            stix=_judge(f"{TECHNIQUE}.001"),
        )

        (row,) = report.ttp_mappings
        assert row.evidence_ids == ["ev_0002"]
        assert TAGGED_BY_A_SIGNATURE_NOTE in report.capability_matrix[0].note

    def test_an_entry_that_only_looked_the_technique_up_speaks_for_nothing(self) -> None:
        looked = _entry(
            "ev_0001", "attck_lookup", {"valid": True}, args={"technique_id": TECHNIQUE}
        )
        report = _built(
            looked,
            stix=_judge(TECHNIQUE, said="Uses `T1055` as written [ev_0001]."),
        )

        assert TECHNIQUE not in {row.technique_id for row in report.ttp_mappings}

    def test_a_run_with_no_ledger_withholds_none(self) -> None:
        _cells, rows = build_capability_matrix(stix_output=_judge(TECHNIQUE), isr_reports=None)

        assert [row.technique_id for row in rows] == [TECHNIQUE]

    def test_a_signature_outside_the_sample_s_tree_and_a_repeat_speak_for_nothing(self) -> None:
        row = {"name": "injects", "technique_ids": [TECHNIQUE]}
        ledger = [
            _signatures("ev_0002", {**row, SAMPLE_TREE_KEY: False}),
            _signatures("ev_0003", {"name": "other", "technique_ids": [OTHER]}),
            _signatures("ev_0004", row),
            _signatures("ev_0005", row, repeated_of="ev_0004"),
        ]

        assert entries_tagging(TECHNIQUE, ledger) == ["ev_0004"]


WRITES = _entry("ev_0001", "example_reader", {"calls": ["WriteProcessMemory"]})


def _published(report: MalwareReport) -> dict[str, list[str]]:
    return {row.technique_id: list(row.evidence_ids) for row in report.ttp_mappings}


class TestWhereATechniqueSSourceIsLookedFor:
    """In what is cited for the technique itself, and never in the words of a statement."""

    def test_an_id_the_judge_s_description_writes_is_its_entry(self) -> None:
        report = _built(IMPORTS, stix=_judge(TECHNIQUE, said="Injects code [ev_0001]."))

        assert _published(report) == {TECHNIQUE: ["ev_0001"]}
        assert CITED_BY_THE_JUDGE_NOTE in report.capability_matrix[0].note

    @pytest.mark.parametrize(
        "said", ["Injects code [ev_0999].", "No code injection was found in [ev_0001]."]
    )
    def test_an_id_the_run_does_not_have_or_cited_for_an_absence_is_no_entry(
        self, said: str
    ) -> None:
        assert _published(_built(IMPORTS, stix=_judge(TECHNIQUE, said=said))) == {}

    @pytest.mark.parametrize(
        "said",
        [
            "Uses WriteProcessMemory to inject.",
            "Runs example.exe -install at 0x140001000.",
            "Starts example.exe, which reads second.dat.",
        ],
    )
    def test_an_entry_that_holds_a_name_of_its_statements_is_not_its_source(
        self, said: str
    ) -> None:
        names = ["WriteProcessMemory", "example.exe -install", "0x140001000", "second.dat"]
        listing = _entry("ev_0001", "example_reader", {"rows": names})
        report = _built(
            listing, stix=_judge(TECHNIQUE, said=said), isr=_claims(TECHNIQUE, "", said)
        )

        assert _published(report) == {}

    @pytest.mark.parametrize(
        "said",
        [
            f"{TECHNIQUE} is ruled out",
            f"the {TECHNIQUE} mapping is withdrawn",
            f"deletes copies rather than {TECHNIQUE}",
            f"the buffer is called in the same process, a possible {TECHNIQUE}",
        ],
    )
    def test_a_claim_under_another_technique_that_names_it_is_not_its_source(
        self, said: str
    ) -> None:
        report = _built(IMPORTS, stix=_judge(TECHNIQUE), isr=_claims(OTHER, "[ev_0001]", said))

        assert _published(report) == {OTHER: ["ev_0001"]}

    @pytest.mark.parametrize(
        ("record", "published"),
        [
            ({}, True),
            ({"limit_rulings": [ruling_note(1, Ruling(2, True, "it names both sides"))]}, True),
            ({"kept_after_absence_question": True}, False),
            ({"carried_beside": carried_beside_marker(1, 2, [])}, False),
        ],
    )
    def test_a_claim_a_retry_added_is_a_source_while_the_record_leaves_it_standing(
        self, record: dict[str, Any], published: bool
    ) -> None:
        read_by_another = _entry("ev_0001", "pe_imports", {"imports": []}, agent="dynamic")
        claims = _claims(TECHNIQUE, "[ev_0001]", added_by_retry_in_round=1, **record)

        assert bool(_published(_built(read_by_another, isr=claims))) is published

    def test_an_entry_cited_for_an_absence_is_evidence_nowhere(self) -> None:
        report = _built(
            WRITES,
            stix=_judge(TECHNIQUE, said="Would call WriteProcessMemory."),
            isr=_claims(TECHNIQUE, "[ev_0001]", "No code injection was observed"),
        )

        assert _published(report) == {}
        for surface, text in _exports(report).items():
            assert TECHNIQUE not in text, surface

    def test_an_id_two_statements_write_stands_once(self) -> None:
        report = _built(
            WRITES,
            stix=_judge(TECHNIQUE, said="Calls WriteProcessMemory [ev_0001]."),
            isr=_claims(TECHNIQUE, "[ev_0001], [ev_0001]", "it calls WriteProcessMemory [ev_0001]"),
        )

        assert _published(report) == {TECHNIQUE: ["ev_0001"]}
        (cell,) = report.capability_matrix
        assert list(cell.evidence_ids) == ["ev_0001"]


class TestAnIndicator:
    def _report(self, held: list[str] | None) -> MalwareReport:
        rows = [{"kind": "url", "value": URL, "offset": 64}]
        report = _built(_entry("ev_0001", "iocs_from_file", {"iocs": rows, "total": 1}))
        assert report.row_entries
        report.row_entries = [
            one.model_copy(update={"held_by": held}) for one in report.row_entries
        ]
        report.consolidated_iocs = build_consolidated_iocs(report)
        return report

    def test_one_no_answer_holds_is_refused_in_the_table_and_in_no_export(self) -> None:
        report = self._report([])

        (row,) = [r for r in report.consolidated_iocs if r.value == URL]
        assert not publishes(row.published)
        assert HELD_IN_NO_ANSWER in str(row.published)
        for surface, text in _exports(report).items():
            assert surface == "iocs" or URL not in text, surface
        fed = [r for r in ioc_feed_rows(report.model_dump(mode="json")) if r.get("value") == URL]
        assert not any(publishes(r.get("published")) for r in fed)

    def test_one_an_answer_holds_is_exported(self) -> None:
        report = self._report(["ev_0001"])

        exports = _exports(report)
        assert all(URL in exports[surface] for surface in ("stix", "misp", "iocs"))

    def test_one_an_unread_answer_may_hold_is_published_and_says_so(self) -> None:
        report = self._report([])
        report.answers_not_searched = [("ev_0009", "example_reader")]

        (row,) = [r for r in build_consolidated_iocs(report) if r.value == URL]
        assert publishes(row.published) and HELD_IN_NO_ANSWER in row.context

    def test_the_sample_s_own_digests_are_never_asked(self) -> None:
        report = self._report([])

        own = [r for r in report.consolidated_iocs if r.source == "identity"]
        assert own and all(publishes(r.published) for r in own)


HOST = URL.split("/")[2]
ASKED = f"http://{HOST}/a/gate.php?id=7"


def _listing(value: str, ref: str) -> dict[str, AgentISR]:
    listed = Artifact(kind="endpoints", rows=[["url", value, ref]], source="network")
    return {"network": AgentISR(agent_id="network", domain="network", artifacts=[listed])}


def _request(entry_id: str, answer: str) -> LedgerEntry:
    return LedgerEntry(id=entry_id, agent="network", tool="example_reader", output=answer)


class TestAUrlHeldInParts:
    """An HTTP reader writes the host and the path of a request apart."""

    @pytest.mark.parametrize(
        "answer",
        [
            f"POST /a/gate.php?id=7 HTTP/1.1\r\nHost: {HOST}\r\nAccept: */*\r\n\r\n",
            f"to 192.0.2.1:80/tcp: POST /a/gate.php?id=7 HTTP/1.1 | Host: {HOST}",
            json.dumps({"requests": [{"host": HOST, "uri": "/a/gate.php?id=7"}]}),
            json.dumps({"host": HOST, "requests": [{"method": "GET", "uri": "/a/gate.php?id=7"}]}),
        ],
    )
    def test_its_host_and_its_path_whole_in_one_request_hold_it(self, answer: str) -> None:
        assert SearchedAnswers.of([_request("ev_0001", answer)]).stating(ASKED, []) == ["ev_0001"]

    @pytest.mark.parametrize(
        "answer",
        [
            f"GET /a/gate.php HTTP/1.1\r\nHost: {HOST}",
            f"GET /a/gate.php?id=71 HTTP/1.1\r\nHost: {HOST}",
            f"GET /b/a/gate.php?id=7 HTTP/1.1\r\nHost: {HOST}",
            f"GET /A/gate.php?id=7 HTTP/1.1\r\nHost: {HOST}",
            f"GET /a/gate.php?id=7 HTTP/1.1\r\nHost: x{HOST}",
            f"GET / HTTP/1.1\r\nHost: {HOST}\r\n\r\n"
            "GET /a/gate.php?id=7 HTTP/1.1\r\nHost: b.example",
            json.dumps(
                [{"host": HOST, "uri": "/"}, {"host": "b.example", "uri": "/a/gate.php?id=7"}]
            ),
            json.dumps(
                [{"host": HOST, "uri": "/"}, {"host": "b.example", "uri": "/a/gate.php?id=7"}]
            )[:-1],
        ],
    )
    def test_a_part_of_it_or_another_request_s_part_does_not(self, answer: str) -> None:
        assert SearchedAnswers.of([_request("ev_0001", answer)]).stating(ASKED, []) == []

    @pytest.mark.parametrize(
        ("url", "stated", "held"),
        [
            ("http://{h}:8080/a", "GET /a HTTP/1.1\r\nHost: {h}:8080", True),
            ("http://{h}:8080/a", "GET /a HTTP/1.1\r\nHost: {h}", False),
            ("http://{h}:8080/a", "GET /a HTTP/1.1\r\nHost: {h}:80801", False),
            ("http://{h}:8080/a", "GET /a HTTP/1.1\r\nHost: {h}:9090\r\nLength: 8080", False),
            ("http://{h}/a", "GET /a HTTP/1.1\r\nHost: {h}:8080", False),
            ("http://{h}/a", "GET /a HTTP/1.1\r\nHost: {h}:80", True),
            ("http://{h}/a", "to {h}:8080/tcp: GET /a HTTP/1.1 | Host: {h}", False),
            ("http://{h}:8080/a", "to {h}:8080/tcp: GET /a HTTP/1.1 | Host: {h}", True),
            ("https://{h}/a", "GET /a HTTP/1.1\r\nHost: {h}:443", True),
            ("http://{h}:80/a", "GET /a HTTP/1.1\r\nHost: {h}", True),
            ("https://{h}:443/a", "GET /a HTTP/1.1\r\nHost: {h}", True),
            ("http://u:p@{h}:8080/a", "GET /a HTTP/1.1\r\nHost: {h}:8080", True),
            ("http://{h}:8080/a", '{{"host": "{h}:8080", "uri": "/a"}}', True),
            ("http://{h}:8080/a", '{{"host": "{h}", "port": 8080, "uri": "/a"}}', True),
            ("http://{h}:8080/a", '{{"host": "{h}", "dport": "8080", "uri": "/a"}}', True),
            ("http://{h}:8080/a", '{{"host": "{h}", "port": 80, "uri": "/a", "n": 8080}}', False),
            ("http://{h}/a", '{{"host": "{h}:8080", "uri": "/a"}}', False),
            ("http://{h}/a", '{{"host": "{h}", "port": 8080, "uri": "/a"}}', False),
            ("http://{h}/a", '{{"host": "{h}", "port": 80, "uri": "/a"}}', True),
            ("http://{h}/a", '[{{"host": "{h}", "port": 8080, "uri": "/a"}}, {{"n', False),
            ("http://{h}/a", '{{"host": "{h}", "dport": 8080, "uri": "/a"}}', False),
            ("http://{h}/a", '{{"host": "{h}", "sport": 50000, "dport": 80, "uri": "/a"}}', True),
            ("http://{h}/a", '{{"host": "{h}", "transport": 6, "uri": "/a"}}', True),
            ("http://{h}:8080/a", '{{"host": "{h}", "dport": 9, "uri": "/a", "n": 8080}}', False),
            ("http://{h}:8080/a", '{{"host": "{h}", "src_port": 8080, "uri": "/a"}}', False),
            ("http://{h}:8080/a", '{{"host": "{h}", "destPort": 8080, "uri": "/a"}}', True),
            ("http://{h}/a", '[{{"host": "{h}", "dst.port": 8080, "uri": "/a"}}, {{"n', False),
            ("http://{h}/a", "GET /a host={h} source port: 50000 destination port: 81", False),
            ("http://{h}/a", "GET /a host={h} source port: 50000", True),
            ("http://{h}/a", '{{"id.resp_p": 8080, "host": "{h}", "uri": "/a"}}', False),
            (
                "http://{h}/a",
                '{{"id.orig_p": 50000, "id.resp_p": 80, "host": "{h}", "uri": "/a"}}',
                True,
            ),
            ("gopher://{h}/a", '{{"host": "{h}", "port": 70, "uri": "/a"}}', True),
        ],
    )
    @pytest.mark.parametrize("host", ["c2.example.com", "192.0.2.7", HOST, "[2001:db8::7]"])
    def test_a_host_with_its_port_is_one_place(
        self, host: str, url: str, stated: str, held: bool
    ) -> None:
        searched = SearchedAnswers.of([_request("ev_0001", stated.format(h=host))])

        assert searched.stating(url.format(h=host), []) == (["ev_0001"] if held else [])

    @pytest.mark.parametrize(
        ("stated", "held"),
        [
            (f"GET /a HTTP/1.1\r\nHost: b.example\r\nReferer: http://{HOST}/x", False),
            (f"GET /a HTTP/1.1\r\nHost: b.example\r\nOrigin: http://{HOST}", False),
            (f"GET /a HTTP/1.1\r\nHost: {HOST}\r\nReferer: http://b.example/x", True),
            (json.dumps({"host": "b.example", "uri": "/a", "location": f"http://{HOST}/x"}), False),
            (json.dumps({"host": "b.example", "uri": "/a", "origin": f"http://{HOST}"}), False),
            (json.dumps({"uri": "/a", "h": {"Host": "b.example", "O": f"http://{HOST}"}}), False),
            (json.dumps({"ip": "192.0.2.1", "uri": "/a", "from": f"http://{HOST}/x"}), False),
            (json.dumps({"hostname": "desk", "domain": HOST, "uri": "/a"}), True),
            (json.dumps({"base": f"http://{HOST}", "paths": ["/a", "/b"]}), True),
            (json.dumps({"host": f"http://{HOST}", "path": "/a"}), True),
            (f"c2_host: http://{HOST} path: /a", True),
            (f'b.example - - [x] "GET /a HTTP/1.1" 200 5 "http://{HOST}/" "UA"', False),
            (json.dumps({"domain": "b.example", "uri": "/a", "origin": f"http://{HOST}"}), False),
            (json.dumps({"dst": "b.example", "uri": "/a", "Referer": f"http://{HOST}/"}), False),
        ],
    )
    @pytest.mark.parametrize("host", [HOST, "[2001:db8::7]"])
    def test_the_host_of_another_url_in_the_record_is_not_the_one_asked(
        self, host: str, stated: str, held: bool
    ) -> None:
        searched = SearchedAnswers.of([_request("ev_0001", stated.replace(HOST, host))])

        assert searched.stating(f"http://{host}/a", []) == (["ev_0001"] if held else [])

    @pytest.mark.parametrize("scheme, port", [("http", 80), ("https", 443)])
    @pytest.mark.parametrize("path", ["", "/", "/a"])
    def test_its_scheme_s_own_port_written_or_not_is_the_same_url(
        self, scheme: str, port: int, path: str
    ) -> None:
        bare, written = f"{scheme}://{HOST}{path}", f"{scheme}://{HOST}:{port}{path}"
        for listed, answer in ((bare, written), (written, bare), (written, written)):
            for text in (f"calls {answer} once", json.dumps({"uri": answer})):
                searched = SearchedAnswers.of([_request("ev_0001", text)])
                assert searched.holding("url", listed) == ["ev_0001"], (listed, text)
        other = SearchedAnswers.of([_request("ev_0001", f"{scheme}://{HOST}:8080{path}")])
        assert other.holding("url", bare) == other.holding("url", written) == []

    @pytest.mark.parametrize(
        ("host", "longer"),
        [
            (HOST, f"x{HOST}"),
            (HOST, f"x.{HOST}"),
            (HOST, f"{HOST}.example"),
            ("[2001:db8::7]", "[fe80:2001:db8::7]"),
            ("[2001:db8::7]", "2001:db8::7"),
        ],
    )
    def test_a_longer_host_that_holds_it_is_another(self, host: str, longer: str) -> None:
        searched = SearchedAnswers.of(
            [_request("ev_0001", f"GET /a HTTP/1.1\r\nHost: {longer}:8080")]
        )

        assert searched.stating(f"http://{host}:8080/a", []) == []

    def test_a_call_given_the_host_and_the_path_holds_nothing_whatever_its_port(self) -> None:
        entry = _request("ev_0001", f"GET /a HTTP/1.1\r\nHost: {HOST}:8080")
        entry.args = {"host": HOST, "port": 8080, "path": "/a"}

        assert SearchedAnswers.of([entry]).stating(f"http://{HOST}:8080/a", []) == []

    def test_the_entries_the_listing_cites_are_asked_first(self) -> None:
        answer = f"GET /a/gate.php?id=7 HTTP/1.1\r\nHost: {HOST}"
        searched = SearchedAnswers.of([_request("ev_0001", answer), _request("ev_0002", answer)])

        assert searched.stating(ASKED, []) == ["ev_0001", "ev_0002"]
        assert searched.stating(ASKED, ["ev_0002"]) == ["ev_0002"]
        assert searched.stating(ASKED, ["ev_0003"]) == ["ev_0001", "ev_0002"]

    def test_a_listed_one_is_published_on_the_request_it_cites(self) -> None:
        answer = f"POST /a/gate.php?id=7 HTTP/1.1\r\nHost: {HOST}\r\n\r\n"
        report = _built(_request("ev_0001", answer), isr=_listing(ASKED, "[ev_0001]"))

        (row,) = [one for one in report.consolidated_iocs if one.kind == "url"]
        assert publishes(row.published) and row.evidence_ids == ["ev_0001"]

    @pytest.mark.parametrize(
        "answer",
        ["GET /a ", "\r\n\r\n", "/a/gate.php?id=71 ", f"http://{HOST} ", "a.port-", "src port "],
    )
    def test_the_reading_is_linear_in_the_answer(self, answer: str) -> None:
        def searched(size: int) -> SearchedAnswers:
            return SearchedAnswers.of([_request("ev_0001", f"{HOST} {answer * size}")])

        assert_scales_grown(searched, 400, lambda one: one.stating(ASKED, []))

    def test_the_reading_is_linear_in_a_nested_answer(self) -> None:
        def searched(size: int) -> SearchedAnswers:
            rows = [{"host": HOST, "sent": [{"uri": "/a"}, {"uri": "/b"}]}] * size
            return SearchedAnswers.of([_request("ev_0001", json.dumps({"rows": rows}))])

        assert_scales_grown(searched, 200, lambda one: one.stating(ASKED, []))


class TestTheHostOfARefusedUrl:
    """No surface says that a URL the table refuses is published."""

    def _report(self, *, host_held: bool) -> MalwareReport:
        rows = [{"kind": "url", "value": ASKED, "offset": 64}]
        report = _built(_entry("ev_0001", "iocs_from_file", {"iocs": rows, "total": 1}))
        assert report.row_entries
        report.row_entries = [
            one.model_copy(
                update={"held_by": ["ev_0001"] if host_held and one.kind == "domain" else []}
            )
            for one in report.row_entries
        ]
        report.consolidated_iocs = build_consolidated_iocs(report)
        return report

    def test_the_host_is_asked_on_its_own_and_not_published_for_the_url(self) -> None:
        for host_held in (True, False):
            report = self._report(host_held=host_held)

            assert published_url_hosts(report) == {}
            for row in report.consolidated_iocs:
                assert ASKED not in f"{row.published} {row.context} {row.description}"
                if row.kind == "url":
                    assert not publishes(row.published)
            for surface, text in _exports(report).items():
                assert "which this run publishes" not in text, surface
            assert "which this run publishes" not in MarkdownRenderer(layout=FULL).render(report)

    def test_the_host_of_a_published_one_stands_on_it(self) -> None:
        rows = [{"kind": "url", "value": ASKED, "offset": 64}]
        report = _built(_entry("ev_0001", "iocs_from_file", {"iocs": rows, "total": 1}))

        assert published_url_hosts(report) == {HOST: (ASKED, "strings")}


class TestAFamily:
    def _report(self, entry: LedgerEntry = IMPORTS, *, grounded: bool) -> MalwareReport:
        report = _built(entry)
        report.malware_category = "loader"
        report.attribution.family = FAMILY
        report.attribution.family_source = "judge"
        report.attribution.family_grounded = grounded
        return report

    def test_one_with_no_evidence_cited_is_in_the_report_and_in_no_export(self) -> None:
        report = self._report(grounded=False)

        assert "no evidence cited" in MarkdownRenderer().render(report)
        assert exported_family(report) == ""
        assert _rule_name_seed(report) == "loader"
        for surface, text in _exports(report).items():
            assert FAMILY not in text, surface

    def test_the_reason_is_recorded_beside_the_export(self) -> None:
        renderer = ExtendedSTIXRenderer()
        renderer.render(self._report(grounded=False))

        ((code, said),) = renderer.declined
        assert code == FAMILY_WITHOUT_EVIDENCE_CODE == "stix.family_without_evidence"
        assert FAMILY in said and "no evidence of this run" in said

    def test_the_sample_s_own_object_stands_in_for_a_judge_s_object_named_for_it(self) -> None:
        judge = Malware(name=FAMILY, malware_types=["downloader"], is_family=True)
        report = self._report(grounded=False)
        text = _exports(report, Bundle(objects=[judge]))["stix"]

        assert FAMILY not in text
        (named,) = [o for o in json.loads(text)["objects"] if o["type"] == "malware"]
        assert (named["name"], named["is_family"]) == ("loader", False)
        assert named["id"] != judge.id
        assert judge.name == FAMILY

    @pytest.mark.parametrize(
        ("name", "aliases"),
        [
            (f"Ransom.{FAMILY}", []),
            (f"{FAMILY.upper()} ransomware", []),
            (f"Win32_{FAMILY}", []),
            ("a locker", ["other", f"{FAMILY.lower()}!gen"]),
        ],
    )
    def test_a_judge_s_object_that_holds_its_name_as_a_word_is_stood_in_for(
        self, name: str, aliases: list[str]
    ) -> None:
        judge = Malware(name=name, aliases=aliases, malware_types=["downloader"], is_family=True)
        text = _exports(self._report(grounded=False), Bundle(objects=[judge]))["stix"]

        assert FAMILY.lower() not in text.lower()

    def test_an_object_whose_name_only_begins_like_it_is_kept(self) -> None:
        judge = Malware(name=f"{FAMILY}x", malware_types=["downloader"], is_family=True)
        text = _exports(self._report(grounded=False), Bundle(objects=[judge]))["stix"]

        assert judge.name in text

    @pytest.mark.parametrize("category", [f"{FAMILY} ransomware", f"Ransom.{FAMILY.upper()}"])
    def test_its_name_does_not_leave_through_the_category(self, category: str) -> None:
        rows = [{"kind": "url", "value": URL, "offset": 64}]
        listing = _entry("ev_0001", "iocs_from_file", {"iocs": rows, "total": 1})
        report = self._report(listing, grounded=False)
        report.malware_category = category
        judge = Malware(name=FAMILY, malware_types=["downloader"], is_family=True)

        for base in (None, Bundle(objects=[judge])):
            text = _exports(report, base)["stix"]
            assert FAMILY.lower() not in text.lower()
            (named,) = [o for o in json.loads(text)["objects"] if o["type"] == "malware"]
            assert named["name"] == "unknown"
            assert named.get("malware_types", []) == (["ransomware"] if " " in category else [])
        assert _rule_name_seed(report) == ("ransomware" if " " in category else "unknown")
        rules = build_detection_rules(report)
        assert [one.kind for one in rules] == ["suricata"]
        assert FAMILY.lower() not in f"{rules[0].name}{rules[0].body}".lower()

    @pytest.mark.parametrize(
        ("name", "aliases"), [(FAMILY, ["OtherName", "loader"]), ("OtherName", [FAMILY])]
    )
    def test_an_alias_the_judge_gives_it_does_not_leave_through_the_category(
        self, name: str, aliases: list[str]
    ) -> None:
        report = self._report(grounded=False)
        judge = Malware(name=name, aliases=aliases, malware_types=["x"], is_family=True)

        for category, named in (("Othername loader", "unknown"), ("loader", "loader")):
            report.malware_category = category
            text = _exports(report, Bundle(objects=[judge]))["stix"]
            (made,) = [o for o in json.loads(text)["objects"] if o["type"] == "malware"]
            assert made["name"] == named and "othername" not in text.lower()
            assert _rule_name_seed(report) == "loader"

    def test_a_category_that_only_begins_like_it_is_kept(self) -> None:
        report = self._report(grounded=False)
        report.malware_category = f"{FAMILY}x loader"

        assert f"{FAMILY}x loader" in _exports(report)["stix"]

    def test_its_name_does_not_leave_through_a_text_of_the_judge_s_or_the_summary(self) -> None:
        report = self._report(grounded=False)
        report.executive_summary = f"The sample is {FAMILY}."
        kept = Malware(
            name="a loader",
            description=f"Like {FAMILY}.",
            malware_types=["dropper"],
            is_family=False,
        )
        note = Note(content=f"See {FAMILY}.", object_refs=[kept.id])
        base = Bundle(objects=[kept, note])
        renderer = ExtendedSTIXRenderer()
        text = renderer.render(report, base).model_dump_json()

        assert FAMILY not in text and "a loader" in text
        assert [code for code, _said in renderer.declined].count(FAMILY_WITHOUT_EVIDENCE_CODE) == 3
        assert kept.description == f"Like {FAMILY}."

    @pytest.mark.parametrize(
        ("family", "summary", "leaves"),
        [
            (FAMILY, "The sample encrypts files. This malware is packed.", True),
            (FAMILY, f"The sample is {FAMILY.upper()}.", False),
            ("Hive", "It writes a registry hive.", True),
            ("Hive", "It is Hive.", False),
            ("LockThing", "It is lockthing.", False),
        ],
    )
    def test_a_word_of_the_language_is_not_its_name(
        self, family: str, summary: str, leaves: bool
    ) -> None:
        report = self._report(grounded=False)
        report.attribution.family = family
        report.identity.file_name = "invoice.exe"
        report.executive_summary = summary
        names = ["sample", "Malware", "invoice.exe", "loader"]
        judge = Malware(name="sample", aliases=[family, *names], malware_types=["x"])

        assert (summary in _exports(report, Bundle(objects=[judge]))["stix"]) is leaves

    def test_a_value_that_holds_its_name_is_the_run_s_and_stays(self) -> None:
        pattern = f"[file:name = '{FAMILY}.exe']"
        judge = Indicator(name=f"{FAMILY} file", pattern=pattern)
        withheld = names_the_withheld_family(self._report(grounded=False))
        made, said = _without_what_names(judge, withheld)

        assert (made.name, made.pattern) == (None, pattern) and "name" in said

    def test_a_published_family_leaves_through_all_of_them(self) -> None:
        report = self._report(grounded=True)
        report.executive_summary = f"The sample is {FAMILY}."

        assert f"The sample is {FAMILY}." in _exports(report)["stix"]

    def test_one_that_cites_only_an_id_the_run_does_not_have_is_in_no_export(self) -> None:
        report = self._report(grounded=True)
        report.attribution.family_evidence_ids = ["ev_9999"]

        assert family_names_nothing(report) and _rule_name_seed(report) == "loader"
        for surface, text in _exports(report).items():
            assert FAMILY not in text, surface
        report.attribution.family_evidence_ids = ["ev_9999", "ev_0001"]
        assert exported_family(report) == FAMILY

    def test_one_a_report_without_an_index_names_is_exported_as_before(self) -> None:
        report = self._report(grounded=True)
        report.attribution.family_evidence_ids = ["ev_9999"]
        report.evidence_index = []

        assert exported_family(report) == FAMILY

    def test_one_with_evidence_is_exported(self) -> None:
        report = self._report(grounded=True)

        assert _rule_name_seed(report) == FAMILY
        assert FAMILY in _exports(report)["stix"]


@pytest.mark.parametrize(
    ("entries", "items", "nothing"),
    [
        (None, (), False),
        ([], (), True),
        (["  "], (), True),
        (["ev_0001"], (), False),
        ([], ["sig:3"], False),
    ],
)
def test_an_unrecorded_list_says_nothing_either_way(
    entries: list[str] | None, items: Any, nothing: bool
) -> None:
    assert names_nothing(entries, items) is nothing
