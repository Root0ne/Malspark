"""One value is one row, one indicator and one attribute, however it is spelled.

A registry key is the same key under each name of its hive, a URL the same in
any case of its scheme and host, a host the same with a trailing dot, a port
beside a name or an address written long, and two spellings that are two values
(a path or a password of a URL in another case) stay two. A ``==`` in a pattern is ``=``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

from malspark.pipeline.validation import UNATTRIBUTED_INDICATOR_CODE
from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.dedupe import full_hive, indicator_fingerprint, registry_record
from malspark.reporting.misp import build_misp_attributes
from malspark.reporting.models import (
    DynamicBehavior,
    FileHashes,
    JudgeIndicator,
    MalwareReport,
    NetworkIOCs,
    NetworkIP,
    NetworkURL,
    ProcessNode,
    RegistryMod,
    SampleIdentity,
)
from malspark.reporting.renderers.stix_renderer import (
    ExtendedSTIXRenderer,
    asserted_values,
    exported_indicator_values,
    indicator_pattern,
    names_one_value,
    publishes,
    sandbox_facts_for_the_judge,
)
from malspark.reporting.run_diff import RunRecord, canonical_value, diff_runs
from malspark.schemas.stix_pattern import read_comparisons
from tests.linear_cost import assert_scales, repeated

REST = "\\Software\\ExampleVendor7731"
SHORT, FULL = f"HKCU{REST}", f"HKEY_CURRENT_USER{REST}"


def _report(**over: Any) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="sample.exe"),
        verdict="Malware",
        overall_confidence=0.9,
        malware_category="loader",
        **over,
    )
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _surfaces(report: MalwareReport, needle: str) -> tuple[int, int, int]:
    needle = needle.lower()
    escaped = needle.replace("\\", "\\\\")
    patterns = [
        str(getattr(o, "pattern", "")).lower()
        for o in ExtendedSTIXRenderer().render(report).objects
    ]
    attributes = build_misp_attributes(report, report.consolidated_iocs, owner="o")
    return (
        sum(needle in row.value.lower() for row in report.consolidated_iocs),
        sum(escaped in pattern for pattern in patterns),
        sum(needle in str(attribute["value"]).lower() for attribute in attributes),
    )


@pytest.mark.parametrize("spelled", [SHORT, FULL, SHORT.upper()])
def test_a_key_under_either_name_of_its_hive_is_one_row_everywhere(spelled: str) -> None:
    report = _report(
        dynamic=DynamicBehavior(
            process_tree=[ProcessNode(pid=100, name="sample.exe")],
            registry_mods=[RegistryMod(hive="HKCU", key=FULL, operation="modify", pids=["100"])],
        ),
        judge_indicators=[JudgeIndicator(kind="registry", value=spelled)],
    )
    assert _surfaces(report, "ExampleVendor7731") == (1, 1, 1)


def test_the_exported_pattern_writes_the_hive_in_full() -> None:
    escaped = FULL.replace("\\", "\\\\")
    assert indicator_pattern("registry", SHORT) == f"[windows-registry-key:key = '{escaped}']"


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        ("http://c2.example7731.com/Gate", "HTTP://C2.Example7731.COM/Gate", True),
        ("http://c2.example7731.com/Gate", "http://c2.example7731.com/gate", False),
    ],
)
def test_a_url_is_one_by_its_origin_and_two_by_its_path(one: str, other: str, same: bool) -> None:
    assert (indicator_fingerprint("url", one) == indicator_fingerprint("url", other)) is same
    report = _report(
        network=NetworkIOCs(urls=[NetworkURL(url=u, source="sandbox") for u in (one, other)])
    )
    rows, indicators, attributes = _surfaces(report, "/gate")
    assert rows == indicators == attributes == (1 if same else 2)


@pytest.mark.parametrize(
    ("kind", "one", "other"),
    [
        ("url", "http://c2.example7731.com./x", "http://c2.example7731.com/x"),
        ("url", "http://[2001:DB8:0:0::1]:80/x", "http://[2001:db8::1]:80/x"),
        ("domain", "C2.example7731.com.", "c2.example7731.com"),
        ("domain", "c2.example7731.com:8080", "c2.example7731.com"),
        ("ip", "2001:DB8:0:0::1", "2001:db8::1"),
    ],
)
def test_a_host_is_one_however_it_is_written(kind: str, one: str, other: str) -> None:
    assert indicator_fingerprint(kind, one) == indicator_fingerprint(kind, other)


def test_the_user_part_of_a_url_is_read_as_written() -> None:
    def _url(user: str, word: str) -> str:
        return f"http://{user}:{word}@C2.example7731.com/x"

    lower, upper = "word7731", "Word7731"

    assert indicator_fingerprint("url", _url("u", lower)) != indicator_fingerprint(
        "url", _url("u", upper)
    )
    assert indicator_fingerprint("url", _url("u", lower)) == indicator_fingerprint(
        "url", _url("u", lower).replace("C2", "c2")
    )


@pytest.mark.parametrize(
    ("path", "values"),
    [
        ("url:value", ["http://c2.example7731.com/Gate", "http://c2.example7731.com/gate"]),
        ("mutex:name", ["ExampleMutex7731", "examplemutex7731"]),
    ],
)
def test_the_judge_s_two_values_in_two_cases_are_two(path: str, values: list[str]) -> None:
    objects = [{"type": "indicator", "pattern": f"[{path} = '{value}']"} for value in values]

    assert [one.value for one in exported_indicator_values({"objects": objects})] == values


def test_the_run_diff_names_each_value_under_one_key() -> None:
    from malspark.reporting.run_diff import _persistence_items

    rows = [
        {"kind": "registry_run", "target": FULL, "value_name": name, "payload": "x"}
        for name in ("Updater", "Helper")
    ]
    items = _persistence_items(cast(Any, SimpleNamespace(malware_report={"persistence": rows})))

    assert len({item.key for item in items}) == 2


def _stored(target: str, name: str, *, form: str) -> Any:
    """One autorun as a store holds it: ``bare`` kept the target alone, as a key."""
    key, _name, path = registry_record(target, name)
    bare = form == "bare"
    value = target if bare else path
    pattern = (
        f"[windows-registry-key:key = '{value}']".replace("\\", "\\\\")
        if bare
        else indicator_pattern("registry_value", path, value_name=name)
    )
    mechanism = {"kind": "registry_run", "target": target, "payload": "x.exe"}
    return RunRecord(
        report_id=form,
        job_id=form,
        malware_report={
            "persistence": [mechanism if bare else {**mechanism, "value_name": name}],
            "dynamic": {
                "registry_mods": [
                    {
                        "key": target,
                        "value_name": name,
                        "operation": "modify",
                        "new_value": "x.exe",
                    }
                ]
            },
            "consolidated_iocs": [
                {
                    "type": "Registry key" if bare else "Registry value",
                    "kind": "registry" if bare else "registry_value",
                    "value": value,
                    "source": "persistence",
                    "published": "yes: a persistence mechanism this run recorded",
                }
            ],
        },
        stix_bundle={"objects": [{"type": "indicator", "id": form, "pattern": pattern}]},
    )


@pytest.mark.parametrize("key", [FULL, f"{FULL}\\Updater"], ids=["apart", "whole"])
@pytest.mark.parametrize("forms", [("bare", "named"), ("named", "bare"), ("named", "named")])
def test_an_autorun_is_unchanged_whichever_way_its_run_stored_it(
    key: str, forms: tuple[str, str]
) -> None:
    a, b = (_stored(key, "Updater", form=form) for form in forms)
    sections = {one["key"]: one for one in diff_runs(a, b)["sections"]}
    # A pattern on the key alone is another pattern than one on its value.
    compared = ["indicators", "persistence", *(["stix"] if key.endswith("Updater") else [])]

    for name in compared:
        assert [row["status"] for row in sections[name]["rows"]] == ["unchanged"], name


def test_a_value_recorded_whole_and_one_recorded_apart_are_one_in_the_run_diff() -> None:
    a, b = (
        _stored(FULL, "Updater", form="named"),
        _stored(f"{SHORT}\\Updater", "Updater", form="named"),
    )

    for one in diff_runs(a, b)["sections"]:
        if one["key"] in ("indicators", "persistence", "stix"):
            assert [row["status"] for row in one["rows"]] == ["unchanged"]


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (FULL, f"{SHORT}\\"),
        (f"{FULL}\\A", f"{SHORT}\\\\a"),
    ],
)
def test_two_spellings_of_a_path_s_separators_are_one_in_the_run_diff(one: str, other: str) -> None:
    a, b = (_stored(path, "Updater", form="bare") for path in (one, other))
    for run in (a, b):
        run.malware_report["dynamic"] = {}

    for section in diff_runs(a, b)["sections"]:
        if section["key"] in ("indicators", "persistence", "stix"):
            assert [row["status"] for row in section["rows"]] == ["unchanged"], section["key"]


KEY_IS = "windows-registry-key:key = 'HKCU\\\\X7731'"
NAME_IS = "windows-registry-key:values[*].name = 'Updater'"


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (f"[{KEY_IS}]", f"[{KEY_IS} AND windows-registry-key:number_of_subkeys > 3]"),
        (f"[{KEY_IS}]", f"[{KEY_IS}] REPEATS 3 TIMES"),
        (f"[{KEY_IS}]", f"[{KEY_IS.replace('=', '!=')}]"),
        (f"[{KEY_IS} AND {NAME_IS}]", f"[{KEY_IS} OR {NAME_IS}]"),
        (
            f"[{KEY_IS} AND {NAME_IS}]",
            f"[{KEY_IS} AND {NAME_IS} AND windows-registry-key:number_of_subkeys > 3]",
        ),
    ],
)
def test_a_pattern_that_says_more_than_a_path_is_another_in_the_run_diff(
    one: str, other: str
) -> None:
    a, b = (
        RunRecord(
            report_id=name,
            job_id=name,
            malware_report={},
            stix_bundle={"objects": [{"type": "indicator", "id": name, "pattern": pattern}]},
        )
        for name, pattern in (("a", one), ("b", other))
    )
    (section,) = [s for s in diff_runs(a, b)["sections"] if s["key"] == "stix"]

    assert sorted(row["status"] for row in section["rows"]) == ["added", "removed"]


def test_a_stored_key_stands_for_each_value_and_for_itself_where_it_was_written() -> None:
    from malspark.reporting.run_diff import _indicator_items

    run = _stored(FULL, "Updater", form="bare")
    mods = run.malware_report["dynamic"]["registry_mods"]
    mods.append({"key": FULL, "value_name": "Helper", "operation": "modify", "new_value": "y"})
    assert len(_indicator_items(run)[0]) == 2
    mods.append({"key": FULL, "value_name": None, "operation": "create", "new_value": None})
    assert len(_indicator_items(run)[0]) == 3


def test_the_run_diff_reads_the_same_key_as_one() -> None:
    assert canonical_value("registry", SHORT) == canonical_value("registry", FULL.upper())
    assert canonical_value("registry_value", f"{SHORT}\\A") == canonical_value(
        "registry_value", f"{FULL}\\a"
    )
    assert canonical_value("mutex", "HKCU") != canonical_value("mutex", "hkcu")


class TestTheSecondSpellingOfAnOperator:
    def test_two_equals_signs_assert_a_value(self) -> None:
        pattern = "[domain-name:value == 'a7731.com']"

        assert [(v.kind, v.value) for v in asserted_values(pattern)] == [("domain", "a7731.com")]
        assert names_one_value(pattern)

    def test_the_other_unequal_sign_is_a_condition(self) -> None:
        (comparison,) = read_comparisons("[domain-name:value <> 'a7731.com']")
        assert comparison.operator == "!="


@pytest.mark.parametrize(
    ("path", "known"),
    [("C:\\Users\\payload7731.exe", False), ("C:\\Users\\payload7731", True)],
)
def test_a_file_in_the_users_folder_is_no_profile_s_name(path: str, known: bool) -> None:
    from malspark.reporting.stated_host_values import _all_known, _components, benign_catalogue

    assert _all_known(_components(path), benign_catalogue()) is known


def test_a_hive_a_case_blind_reader_matches_is_read_whatever_letter_it_holds() -> None:
    assert full_hive("HKEY_U\u017fERS\\S-1-5-18\\x") == "HKEY_USERS\\S-1-5-18\\x"
    assert full_hive("H\u212aCU\\x") == "HKEY_CURRENT_USER\\x"


def test_folding_a_hive_costs_the_key_s_length() -> None:
    assert_scales(
        lambda n: "HKCU" + "\\a" * n,
        50_000,
        lambda key: repeated(lambda: full_hive(key), 4_000)(),
    )


def test_reading_a_url_that_writes_no_scheme_costs_its_length() -> None:
    assert_scales(
        lambda n: "a" * n,
        20_000,
        lambda url: repeated(lambda: indicator_fingerprint("url", url), 100)(),
    )


@pytest.mark.parametrize(
    ("written", "read"),
    [
        ("HKU\\S-1-5-21-1-2-3-1001\\Software\\X", "HKEY_CURRENT_USER\\Software\\X"),
        ("HKEY_USERS\\S-1-5-21-1-2-3-1001", "HKEY_CURRENT_USER"),
        (
            "\\REGISTRY\\USER\\S-1-5-21-1-2-3-1001_Classes\\CLSID",
            "HKEY_CURRENT_USER\\Software\\Classes\\CLSID",
        ),
        ("HKU\\S-1-5-18\\Software\\X", "HKEY_USERS\\S-1-5-18\\Software\\X"),
        ("HKU\\.DEFAULT\\Software\\X", "HKEY_USERS\\.DEFAULT\\Software\\X"),
        ("HKLM\\S-1-5-21-1-2-3-1001\\X", "HKEY_LOCAL_MACHINE\\S-1-5-21-1-2-3-1001\\X"),
    ],
)
def test_a_signed_in_user_s_hive_is_the_current_user_s_and_a_system_account_s_is_not(
    written: str, read: str
) -> None:
    assert full_hive(written) == read


def _published(report: MalwareReport, needle: str) -> tuple[list[str], list[str], list[str]]:
    """The values that hold ``needle``: published rows, STIX patterns, MISP attributes."""
    attributes = build_misp_attributes(report, report.consolidated_iocs, owner="o")
    return (
        [
            row.value
            for row in report.consolidated_iocs
            if needle in row.value.lower() and publishes(row.published)
        ],
        [
            value.value
            for o in ExtendedSTIXRenderer().render(report).objects
            for value in asserted_values(str(getattr(o, "pattern", "") or ""))
            if needle in value.value.lower()
        ],
        [str(one["value"]) for one in attributes if needle in str(one["value"]).lower()],
    )


class TestEveryLookupAnswersForTheRowsOwnValue:
    """Two values the table keeps apart are never answered for each other, nor one for none."""

    def test_two_mutexes_in_two_cases_answer_for_their_own_maker(self) -> None:
        own, other = "ExampleMutex7731", "examplemutex7731"
        dynamic = DynamicBehavior(
            process_tree=[
                ProcessNode(pid=100, name="sample.exe"),
                ProcessNode(pid=99, name="other7731.exe"),
            ],
            file_operations=[
                {"operation": "mutex", "name": own, "pid": 100},
                {"operation": "mutex", "name": other, "pid": 99},
            ],
        )
        report = _report(
            dynamic=dynamic,
            judge_indicators=[JudgeIndicator(kind="mutex", value=one) for one in (own, other)],
        )
        fact = sandbox_facts_for_the_judge(
            None, dynamic, [], {"file_name": "sample.exe", "sha256": "a" * 64}
        )

        assert _published(report, "mutex7731") == ([own], [own], [own])
        assert fact("mutex", own) == ""
        assert "matched pid 99" in fact("mutex", other)

    def test_two_users_of_one_url_answer_for_their_own_request(self) -> None:
        own, other = (f"http://{user}@ocsp.digicert.com/a7731" for user in ("Name", "name"))
        urls = [
            NetworkURL(url=own, source="sandbox", sample_process_tree=True),
            NetworkURL(url=other, source="sandbox"),
        ]
        report = _report(network=NetworkIOCs(urls=urls))

        assert _published(report, "a7731") == ([own], [own], [own])

    def test_the_judge_s_long_form_of_an_address_keeps_the_url_on_it(self) -> None:
        recorded, judged = "http://[2a0a:7731::5]/x7731", "http://[2A0A:7731:0:0::5]/x7731"
        asked = {
            "code": UNATTRIBUTED_INDICATOR_CODE,
            "subject": "ip:2a0a:7731::5",
            "answered": "true",
        }
        report = _report(
            network=NetworkIOCs(
                urls=[NetworkURL(url=recorded, source="sandbox")],
                ips=[NetworkIP(address="2a0a:7731::5", source="sandbox")],
            ),
            judge_indicators=[JudgeIndicator(kind="url", value=judged)],
            run_summary={"validation": {"unresolved": [asked]}},
        )

        assert _published(report, "x7731") == ([recorded], [recorded], [recorded])
