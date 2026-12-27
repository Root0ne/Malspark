"""A network kind the report has no list of is absent only where no other row states it.

A sandbox may keep no list of its own for a kind (TLS, ICMP, the hosts) and
state its content on the rows of another: a flow's protocols, its peer, the
name it was made to. Then the view names the rows it stands in, and only a
kind no row states is named absent. The rule reads the rows' own fields, for
every kind and every sandbox. Every value is made up.
"""

from __future__ import annotations

from typing import Any

import pytest

from malspark.pipeline.triage_pack import _RENDERERS
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import NETWORK_VIEW_KINDS, read_view, sandbox_network
from malspark.reporting.ledger_projection import dynamic_from_ledger
from malspark.schemas.sandbox_document import sandbox_document
from malspark.schemas.sandbox_report import reader_of
from tests.linear_cost import assert_scales_grown
from tests.unit.reporting.test_a_part_the_sandbox_did_not_give_is_named_from_the_ledger import (
    _ledger,
)


def _view(**kinds: Any) -> dict[str, Any]:
    return sandbox_network({"network": kinds})


def _flows(*protocols: Any) -> list[dict[str, Any]]:
    return [{"dport": 443, "extra": {"protocols": value}} for value in protocols]


def test_tls_the_flow_rows_state_is_not_absent() -> None:
    answer = _view(tcp=_flows(["tls", "http2"], ["http"], ["tls"]))
    assert "network.tls" not in answer["absent"]
    assert answer["stands_in"]["network.tls"] == {"tcp": 2}
    assert "tls" not in answer
    assert answer["stands_in_statement"] == (
        "The report has no list of its own for a part named in stands_in; that many rows of the "
        "lists named there state it."
    )


def test_a_kind_no_row_states_stays_absent() -> None:
    answer = _view(tcp=_flows(["tls"]))
    assert "network.icmp" in answer["absent"]
    assert "network.icmp" not in answer["stands_in"]
    assert "not known" in answer["statement"]


@pytest.mark.parametrize(
    ("absent", "held", "row"),
    [
        ("tls", "tcp", {"protocol": "TLSv1.3"}),
        ("tls", "tcp", {"app_proto": "ssl"}),
        ("tls", "tcp", {"extra": {"tls_sni": "a.example"}}),
        ("tls", "http", {"protocol": "https"}),
        ("dns", "udp", {"extra": {"protocols": ["dns"]}}),
        ("http", "tcp", {"app_proto": "http/1.1"}),
        ("tls", "tcp", {"protocol": "TLS 1.3"}),
        ("tls", "tcp", {"protocol": "tcp tls"}),
        ("tls", "tcp", {"protocol": "tls (unknown)"}),
        ("tls", "tcp", {"protocol": "TLS 1.2 (0x0303)"}),
        ("tls", "tcp", {"tls_ja3": "a0"}),
        ("icmp", "hosts", {"proto": "ICMP"}),
        ("udp", "dns", {"proto": "udp"}),
        ("tcp", "tls", {"proto": "tcp"}),
        ("hosts", "tcp", {"dst": "192.0.2.4"}),
        ("hosts", "tcp", {"dst": "192.0.2.4:443"}),
        ("hosts", "udp", {"dst_ip": "2001:db8::1"}),
        ("hosts", "udp", {"dst": "[2001:db8::1]:53"}),
        ("domains", "http", {"host": "a.example"}),
        ("domains", "tcp", {"extra": {"hostname": "a.example"}}),
        ("domains", "dns", {"request": "a.example"}),
        ("domains", "dns", {"name": "a.example"}),
        ("domains", "tls", {"sni": "a.example"}),
    ],
)
def test_every_kind_is_read_from_the_rows_that_state_it(absent: str, held: str, row: Any) -> None:
    answer = _view(**{held: [row, {"other": 1}]})
    assert answer["stands_in"][f"network.{absent}"] == {held: 1}
    assert f"network.{absent}" not in answer.get("absent", [])


@pytest.mark.parametrize(
    ("absent", "held", "row"),
    [
        ("tls", "tcp", {"dport": 443}),
        ("tls", "tcp", {"protocols": ["tlsx", "not-tls"], "tls_sni": ""}),
        ("dns", "udp", {"dport": 53}),
        ("domains", "http", {"host": "192.0.2.4", "request": "GET / HTTP/1.1"}),
        ("domains", "http", {"name": "setup.exe"}),
        ("hosts", "tcp", {"dst": ""}),
        ("hosts", "tcp", {"dst": "unknown"}),
        ("hosts", "tcp", {"dst": "a.example:443"}),
        ("tls", "tcp", {"service": "https"}),
        ("http", "tcp", {"service": "https"}),
        ("tls", "tcp", {"tls_ja3": "-"}),
        ("tls", "tcp", {"protocol": "not tls"}),
        ("tls", "tcp", {"protocol": "unknown (tls)"}),
        ("domains", "http", {"request": "index.php"}),
        ("domains", "tcp", {"query": "q=a.b"}),
        ("icmp", "tcp", "icmp"),
    ],
)
def test_a_port_or_another_word_states_nothing(absent: str, held: str, row: Any) -> None:
    answer = _view(**{held: [row]})
    assert f"network.{absent}" in answer["absent"]
    assert f"network.{absent}" not in answer.get("stands_in", {})


def test_a_list_the_report_has_is_never_said_to_stand_elsewhere() -> None:
    answer = _view(**{**{k: [] for k in NETWORK_VIEW_KINDS}, "tcp": _flows(["tls"])})
    assert answer["tls"] == []
    assert not {"absent", "stands_in", "statement"} & set(answer)


def test_the_count_is_over_every_row_whatever_the_page() -> None:
    answer = sandbox_network({"network": {"tcp": _flows(*[["tls"]] * 5)}}, 0, 2)
    assert len(answer["tcp"]) == 2 and answer["stands_in"]["network.tls"] == {"tcp": 5}


def _task_report(protocols: list[str]) -> Any:
    flow = {"proto": "tcp", "dst": "203.0.113.5:443", "procid": 2, "protocols": protocols}
    return required_reader("triage").read(
        {"sample": {"id": "s1", "sha256": "a" * 64}, "analysis": {"score": 1}},
        provider="lab-box",
        task_id="s1",
        task_reports={"behavioral1": {"processes": [], "network": {"flows": [flow]}}},
    )


def test_a_reader_that_fills_no_tls_list_is_read_by_the_same_rule() -> None:
    report = _task_report(["tls"])
    answer = read_view("sandbox_network", sandbox_document(report), reader_of(report))
    assert answer["stands_in"]["network.tls"] == {"tcp": 1}
    assert answer["absent"] == ["network.icmp"]
    plain = _task_report(["http"])
    answer = read_view("sandbox_network", sandbox_document(plain), reader_of(plain))
    assert "network.tls" in answer["absent"]


def test_the_pack_s_line_says_where_it_stands() -> None:
    line = _RENDERERS["sandbox_network"](_view(tcp=_flows(["tls"])))
    assert "network.tls stands in 1 tcp row" in line
    assert "network.tls" not in line.split("not given by the sandbox report: ")[1].split(" (")[0]


def test_the_report_does_not_name_it_as_not_provided() -> None:
    dynamic = dynamic_from_ledger(_ledger(("sandbox_network", _view(tcp=_flows(["tls"])))))
    assert dynamic is not None
    assert "tls" not in dynamic.unavailable and "icmp" in dynamic.unavailable


def test_the_reading_costs_linear_time() -> None:
    assert_scales_grown(
        lambda size: {"tcp": _flows(["tls1" + ".1" * size + "x"], *[["http"]] * size)},
        2000,
        lambda kinds: _view(**kinds),
    )
