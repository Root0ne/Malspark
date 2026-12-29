"""A behaviour or traffic rule selects on an event a run recorded, and says so where it does not.

One test for every kind of rule: an event of the sample's own processes selects a
value; another act on it, or another process's, leaves it out with the reason; a
value only a text or read code holds stays and is marked as not seen in a run;
without a recorded run the draft says that. A registry value is matched by its end
and a key with its closing separator, a name only an anonymity network resolves by
its look-up, and two samples of one family give rule names that load together.

Every value is synthetic.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
import yaml

from malspark.reporting.detection_signatures import (
    DetectionRule,
    build_detection_rules,
    drafts_not_built,
)
from malspark.reporting.indicator_records import indicator_records
from malspark.reporting.models import (
    ConsolidatedIOC,
    DynamicBehavior,
    EvidenceIndexRow,
    FileHashes,
    IndicatorRecord,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    ObservedIn,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
)
from malspark.reporting.recorded_events import (
    ANOTHER_PROCESS_S,
    ANOTHER_S_TRAFFIC,
    KEY_ONLY_LOOKED_AT,
    NAMED_ONLY,
    NO_RUN,
    NOT_SEEN,
    RunEvents,
    not_seen_words,
    registry_act,
)
from malspark.reporting.stated_host_values import ENDS_NOT_MARKED
from malspark.schemas.evidence import build_entry
from tests.linear_cost import assert_scales

CODE, RUN = "ev_0001", "ev_0002"
RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
VENDOR_KEY = "HKCU\\Software\\ExampleVendor7731"
HIDDEN = "a" * 16 + "7731abcd"


def _row(kind: str, value: str, *, source: str = "analysis", ref: str = CODE) -> ConsolidatedIOC:
    return ConsolidatedIOC(
        type=kind,
        value=value,
        kind=kind,
        source=source,
        is_network=kind in ("domain", "url", "ip"),
        published="yes: stated by the analysis",
        evidence_ids=[ref] if ref else [],
    )


def _acted(value: str, *acts: str, by: str = "10") -> IndicatorRecord:
    return IndicatorRecord(
        kind="registry_value", value=value, process_id=by, registry_acts=list(acts)
    )


def _report(
    *rows: ConsolidatedIOC,
    ran: bool = True,
    acts: tuple[IndicatorRecord, ...] = (),
    mods: tuple[RegistryMod, ...] = (),
    command: str = "",
    network: NetworkIOCs | None = None,
    sha256: str = "a" * 64,
) -> MalwareReport:
    dynamic = DynamicBehavior(
        process_tree=[
            ProcessNode(
                pid=10,
                name="sample.exe",
                sample_process_tree=True,
                children=[ProcessNode(pid=11, name="cmd.exe", command_line=command)],
            ),
            ProcessNode(pid=40, name="other.exe", sample_process_tree=False),
        ],
        indicator_records=list(acts),
        registry_mods=list(mods),
    )
    report = MalwareReport(
        identity=SampleIdentity(
            hashes=FileHashes(sha256=sha256), file_name="sample.exe", platform="windows"
        ),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="ransomware",
        dynamic=dynamic if ran else None,
        network=network or NetworkIOCs(),
        evidence_index=[
            EvidenceIndexRow(id=CODE, tool="decompile_function", agent="static", server="static"),
            *(
                [
                    EvidenceIndexRow(
                        id=RUN, tool="sandbox_signatures", agent="pipeline", source="pack"
                    )
                ]
                if ran
                else []
            ),
        ],
    )
    report.consolidated_iocs = list(rows)
    return report


def _drafts(report: MalwareReport, kind: str) -> list[DetectionRule]:
    return [rule for rule in build_detection_rules(report) if rule.kind == kind]


def _sigma(report: MalwareReport) -> tuple[dict[str, Any], DetectionRule]:
    (rule,) = _drafts(report, "sigma")
    return yaml.safe_load(rule.body), rule


class TestARegistryValue:
    def test_one_the_sample_set_is_selected_and_carries_no_mark(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, rule = _sigma(_report(_row("registry_value", value), acts=(_acted(value, "set"),)))
        assert body["detection"]["selection_registry"] == {
            "TargetObject|endswith": [
                "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\ExampleVal7731"
            ]
        }
        assert rule.seen_in_no_run == "" and NOT_SEEN not in body["description"]

    @pytest.mark.parametrize("acts", [("opened",), ("read",), ("opened", "read")])
    def test_one_only_looked_at_is_left_out_with_the_reason(self, acts: tuple[str, ...]) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        report = _report(_row("registry_value", value), acts=(_acted(value, *acts),))
        assert _drafts(report, "sigma") == []
        (why,) = [item.why for item in drafts_not_built(report, []) if item.kind == "sigma"]
        assert KEY_ONLY_LOOKED_AT in why

    def test_one_looked_at_and_set_is_selected(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        report = _report(_row("registry_value", value), acts=(_acted(value, "opened", "set"),))
        assert len(_drafts(report, "sigma")) == 1

    def test_one_another_process_set_is_left_out_with_the_reason(self) -> None:
        value, good = f"{RUN_KEY}\\ExampleVal7731", f"{RUN_KEY}\\ExampleGood7731"
        body, rule = _sigma(
            _report(
                _row("registry_value", value),
                _row("registry_value", good),
                acts=(_acted(value, "set", by="40"), _acted(good, "set")),
            )
        )
        assert "ExampleVal7731" not in str(body["detection"])
        assert f"Values left out: 1 {ANOTHER_PROCESS_S}." in body["description"]
        assert [item.why for item in rule.values_left_out] == [ANOTHER_PROCESS_S]

    @pytest.mark.parametrize(("act", "by"), [("set", "40"), ("opened", "10")])
    def test_a_record_of_what_lies_under_a_key_is_none_of_the_key(self, act: str, by: str) -> None:
        body, _rule = _sigma(
            _report(_row("registry", VENDOR_KEY), acts=(_acted(f"{VENDOR_KEY}\\Seen", act, by=by),))
        )
        assert "ExampleVendor7731" in str(body["detection"])
        assert NAMED_ONLY in body["description"] and "left out" not in body["description"]

    def test_a_value_the_sample_set_under_a_key_selects_the_key(self) -> None:
        body, rule = _sigma(
            _report(_row("registry", VENDOR_KEY), acts=(_acted(f"{VENDOR_KEY}\\Seen", "set"),))
        )
        assert rule.seen_in_no_run == "" and NAMED_ONLY not in body["description"]

    @pytest.mark.parametrize("recorded_as_32_bit", [True, False])
    def test_the_32_bit_view_of_a_key_is_the_key(self, recorded_as_32_bit: bool) -> None:
        plain = "HKLM\\Software\\ExampleVendor7731\\Seen"
        node = plain.replace("Software", "Software\\Wow6432Node")
        recorded, stated = (node, plain) if recorded_as_32_bit else (plain, node)
        report = _report(_row("registry_value", stated), acts=(_acted(recorded, "set"),))
        assert _sigma(report)[1].seen_in_no_run == ""

    def test_one_whose_end_is_not_known_is_matched_anywhere(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal"
        row = _row("registry_value", value)
        row.published = f"yes: stated by the analysis, found in {CODE} {ENDS_NOT_MARKED}"
        whole = _row("registry_value", f"{RUN_KEY}\\Example77")
        tail = "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\"
        alone, _rule = _sigma(_report(row))
        assert alone["detection"]["selection_registry"] == {
            "TargetObject|contains": [f"{tail}ExampleVal"]
        }
        both, _rule = _sigma(_report(row, whole))
        assert both["detection"] == {
            "selection_registry": {"TargetObject|endswith": [f"{tail}Example77"]},
            "selection_registry_open": {"TargetObject|contains": [f"{tail}ExampleVal"]},
            "condition": "1 of selection_*",
        }

    def test_one_only_code_states_stays_and_is_marked_in_the_rule_and_the_report(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, rule = _sigma(_report(_row("registry_value", value)))
        assert f"Selected values {NOT_SEEN}: " in body["description"]
        assert rule.standing is not None
        assert f"(its one value {NOT_SEEN})" in rule.standing

    def test_one_a_run_names_without_an_act_says_that_and_not_that_it_was_unseen(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, _rule = _sigma(_report(_row("registry_value", value, ref=RUN)))
        assert NAMED_ONLY in body["description"] and NOT_SEEN not in body["description"]

    def test_without_a_run_the_draft_says_there_was_none(self) -> None:
        value = f"{RUN_KEY}\\ExampleVal7731"
        body, rule = _sigma(_report(_row("registry_value", value), ran=False))
        assert "No run of the file was recorded" in body["description"]
        assert NOT_SEEN not in body["description"] and rule.seen_in_no_run == NO_RUN

    def test_a_value_is_matched_by_its_end_and_a_key_with_its_separator(self) -> None:
        body, _rule = _sigma(
            _report(_row("registry_value", f"{RUN_KEY}\\r"), _row("registry", VENDOR_KEY))
        )
        detection = body["detection"]
        ends = detection["selection_registry"]["TargetObject|endswith"]
        under = detection["selection_registry_key"]["TargetObject|contains"]
        assert under == ["\\Software\\ExampleVendor7731\\"]
        assert ends == [
            "\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\r",
            "\\Software\\ExampleVendor7731",
        ]
        assert detection["condition"] == "1 of selection_*"
        logged = "HKU\\S-1-5-21\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\reader"
        assert not any(logged.endswith(end) for end in ends)
        assert not any(piece in logged for piece in under)

    def test_a_recorded_query_alone_selects_nothing(self) -> None:
        report = _report(
            mods=(RegistryMod(hive="HKCU", key=VENDOR_KEY, operation="query", pids=["10"]),)
        )
        report.consolidated_iocs = [_row("registry", VENDOR_KEY, source="sandbox")]
        assert _drafts(report, "sigma") == []


@pytest.mark.parametrize(
    ("said", "act"),
    [
        ("Set value (str)", "set"),
        ("Key created", "created"),
        ("Key opened", "opened"),
        ("Key value queried", "read"),
        ("Deletes registry key", "deleted"),
        ("Failed to set value", None),
        ("File created", None),
        ("Key opened or created", None),
        ("Key opened for writing", None),
    ],
)
def test_a_sandbox_s_words_say_one_act_or_none(said: str, act: str | None) -> None:
    assert registry_act(said, None) == act


def test_the_acts_are_read_from_a_signature_s_indicators_and_stay_out_of_the_dump() -> None:
    def _said(description: str) -> dict[str, Any]:
        return {
            "signature": "autorun",
            "process": {"id": "10", "image": "sample.exe", "sample_process_tree": True},
            "description": description,
            "values": {"ioc": f'{RUN_KEY}\\ExampleVal7731 = "x"'},
        }

    indicators = [_said("Key value queried"), _said("Set value (str)"), _said("Set value (str)")]
    entry = build_entry(
        entry_id=RUN,
        seq=1,
        agent="dynamic",
        tool="sandbox_signatures",
        args={},
        server=None,
        output=json.dumps({"signatures": [{"name": "autorun"}], "indicators": indicators}),
    )
    (record,), _unread = indicator_records([entry])
    assert record.registry_acts == ["read", "set"]
    assert "registry_acts" not in record.model_dump()


class TestATask:
    @pytest.mark.parametrize(
        "command",
        [
            'schtasks /create /sc onstart /tn "ExampleTask7731" /tr C:\\x.exe',
            "cmd.exe /c schtasks.exe /Create /TN ExampleTask7731 /TR C:\\x.exe",
            "powershell Register-ScheduledTask -TaskName 'ExampleTask7731' -Action $a",
            "schtasks.exe -create -tn ExampleTask7731 -tr C:\\x.exe",
            'schtasks /create /tn "\\Folder\\ExampleTask7731" /tr C:\\x.exe',
            "cmd /c schtasks /create /tn Other7731 /tr a & schtasks /create /tn ExampleTask7731",
        ],
    )
    def test_one_a_command_of_the_run_made_has_its_event(self, command: str) -> None:
        body, rule = _sigma(_report(_row("scheduled_task", "ExampleTask7731"), command=command))
        assert body["detection"]["selection_task"]["TaskName|endswith"] == ["\\ExampleTask7731"]
        assert rule.seen_in_no_run == ""

    @pytest.mark.parametrize(
        "command",
        [
            "",
            "schtasks /delete /tn ExampleTask7731",
            "schtasks /create /tn Another7731",
            "schtasks /create /tn AnotherExampleTask7731",
            "schtasks /delete /tn ExampleTask7731 & schtasks /create /tn Another7731",
        ],
    )
    def test_one_no_command_made_is_not_seen_in_a_run(self, command: str) -> None:
        _body, rule = _sigma(_report(_row("scheduled_task", "ExampleTask7731"), command=command))
        assert NOT_SEEN in rule.seen_in_no_run


class TestTraffic:
    def _body(self, report: MalwareReport) -> str:
        (rule,) = _drafts(report, "suricata")
        assert rule.compile_error is None
        return rule.body

    def test_a_name_the_sample_asked_for_carries_no_mark(self) -> None:
        seen = NetworkDomain(fqdn="c2.example7731.net", source="sandbox", sample_process_tree=True)
        report = _report(_row("domain", "c2.example7731.net"), network=NetworkIOCs(domains=[seen]))
        assert "Not seen in a run" not in self._body(report)

    def test_a_name_only_the_file_holds_is_marked(self) -> None:
        report = _report(_row("domain", "c2.example7731.net"))
        body = self._body(report)
        assert "# Not seen in a run.\nalert dns" in body

    def test_a_name_only_another_process_asked_for_is_left_out(self) -> None:
        other = NetworkDomain(
            fqdn="c2.example7731.net", source="sandbox", sample_process_tree=False
        )
        row = _row("domain", "c2.example7731.net", ref="ev_0003")
        report = _report(row, network=NetworkIOCs(domains=[other]))
        # A sweep of the file's strings is no read of its code.
        report.evidence_index.append(
            EvidenceIndexRow(id="ev_0003", tool="iocs_from_file", agent="pipeline", source="pack")
        )
        assert _drafts(report, "suricata") == []
        (why,) = [item.why for item in drafts_not_built(report, []) if item.kind == "suricata"]
        assert ANOTHER_PROCESS_S in why

    @pytest.mark.parametrize("kind", ["domain", "url", "ip"])
    def test_one_the_file_s_code_is_cited_for_stays_and_says_whose_traffic_it_was(
        self, kind: str
    ) -> None:
        host = "203.0.113.77" if kind == "ip" else "c2.example7731.net"
        value = f"http://{host}/gate" if kind == "url" else host
        side: dict[str, Any] = {"source": "sandbox", "sample_process_tree": False}
        seen = {
            "domain": {"domains": [NetworkDomain(fqdn=host, **side)]},
            "url": {"urls": [NetworkURL(url=value, **side)]},
            "ip": {"ips": [NetworkIP(address=host, **side)]},
        }[kind]
        report = _report(_row(kind, value, ref=CODE), network=NetworkIOCs(**seen))
        (rule,) = _drafts(report, "suricata")
        assert rule.compile_error is None
        assert f"# R{ANOTHER_S_TRAFFIC[1:]}.\nalert" in rule.body
        assert "Not seen in a run" not in rule.body
        assert rule.standing is not None and f"its one value {ANOTHER_S_TRAFFIC}" in rule.standing

    def test_the_request_to_a_hidden_name_recorded_in_the_clear_keeps_its_rule(self) -> None:
        url = f"http://{HIDDEN}.onion/chat"
        seen = NetworkURL(url=url, source="sandbox", sample_process_tree=True)
        body = self._body(
            _report(
                _row("url", url),
                _row("domain", f"{HIDDEN}.onion"),
                network=NetworkIOCs(urls=[seen]),
            )
        )
        assert f'http.host; content:"{HIDDEN}.onion"' in body
        assert "no sensor reads" not in body

    def test_without_a_run_the_draft_says_so_once(self) -> None:
        report = _report(
            _row("domain", "c2.example7731.net"), _row("domain", "d2.example7731.net"), ran=False
        )
        body = self._body(report)
        assert body.count("# No run of the file was recorded.") == 1
        assert "Not seen in a run" not in body

    @pytest.mark.parametrize("scheme", ["http", "https"])
    def test_a_url_in_an_anonymity_network_is_drafted_as_the_look_up_of_its_name(
        self, scheme: str
    ) -> None:
        body = self._body(_report(_row("url", f"{scheme}://{HIDDEN}.onion/chat")))
        assert "http.host" not in body and "tls.sni" not in body
        assert f'dns.query; dotprefix; content:".{HIDDEN}.onion"' in body
        assert "The rule matches a look-up of the name" in body

    def test_a_name_and_a_url_on_it_give_one_rule(self) -> None:
        body = self._body(
            _report(_row("domain", f"{HIDDEN}.onion"), _row("url", f"http://{HIDDEN}.onion/chat"))
        )
        assert body.count("\nalert ") == 1

    def test_a_url_seen_in_a_run_is_matched_as_before(self) -> None:
        url = "http://c2.example7731.net/gate"
        seen = NetworkURL(url=url, source="sandbox", sample_process_tree=True)
        body = self._body(_report(_row("url", url), network=NetworkIOCs(urls=[seen])))
        assert 'http.host; content:"c2.example7731.net"' in body
        assert "Not seen in a run" not in body


def test_two_samples_of_one_family_give_rule_names_that_load_together() -> None:
    names = [
        rule.name
        for digest in ("a" * 64, "b" * 64)
        for rule in _drafts(
            _report(_row("path", "C:\\ProgramData\\Example7731.bin"), sha256=digest), "yara"
        )
    ]
    assert len(set(names)) == 2
    assert not any(digest * 16 in name for name in names for digest in "ab")


def test_an_element_nothing_holds_is_left_out() -> None:
    events = RunEvents(_report())
    assert events.standing("registry", "\\Software\\Example7731").left_out
    assert not events.standing("registry", "\\Software\\Example7731", refs=[CODE]).left_out


def test_reading_the_record_is_linear() -> None:
    def _built(size: int) -> MalwareReport:
        acts = tuple(_acted(f"{VENDOR_KEY}\\v{i}", "opened") for i in range(size))
        return _report(acts=acts, command="schtasks /tn " * size)

    assert_scales(
        _built, 200, lambda report: RunEvents(report).standing("registry", "\\Example\\none")
    )


@pytest.mark.parametrize("name", ["domains", "urls", "ips"])
def test_traffic_a_sandbox_recorded_is_a_record_of_a_run(name: str) -> None:
    row = {
        "domains": NetworkDomain(fqdn="c2.example7731.net", source="sandbox"),
        "urls": NetworkURL(url="http://c2.example7731.net/", source="sandbox"),
        "ips": NetworkIP(address="203.0.113.77", source="sandbox"),
    }[name]
    assert RunEvents(_report(ran=False, network=NetworkIOCs(**{name: [row]}))).ran
    held = row.model_copy(update={"source": "strings"})
    assert not RunEvents(_report(ran=False, network=NetworkIOCs(**{name: [held]}))).ran


def test_a_count_of_every_value_says_each() -> None:
    assert not_seen_words(["text"] * 3, 3, True) == f"each of its 3 values {NOT_SEEN}"
    assert not_seen_words(["text"], 1, True) == f"its one value {NOT_SEEN}"
    assert not_seen_words(["text"], 3, True) == f"1 of its 3 values {NOT_SEEN}"


def test_a_value_a_row_places_in_a_detonation_is_never_said_to_have_no_run() -> None:
    row = ConsolidatedIOC(
        type="Domain",
        kind="domain",
        value="c2.example.net",
        source="strings",
        published="yes: recorded",
        observed_in=[ObservedIn(detonation="d2")],
    )
    events = RunEvents(
        MalwareReport(
            identity=SampleIdentity(hashes=FileHashes(sha256="7" * 64)), consolidated_iocs=[row]
        )
    )

    assert events.ran
    standing = events.standing("domain", row.value, source="strings", recorded=True)
    assert (standing.left_out, standing.basis) == ("", "named")
