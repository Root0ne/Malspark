"""The exported bundle names one sample object, gives a shared object one version, writes every
time to the millisecond, and reads back whole."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from malspark.reporting.builder import build_consolidated_iocs
from malspark.reporting.models import (
    FamilyAttribution,
    FileHashes,
    MalwareReport,
    NetworkDomain,
    NetworkIOCs,
    SampleIdentity,
    TTPMapping,
)
from malspark.reporting.renderers.stix_renderer import (
    PRODUCER_IDENTITY_ID,
    ExtendedSTIXRenderer,
    _looks_like_real_path,
)
from malspark.schemas.stix_models import (
    Bundle,
    ConfidenceAnnotatedRelationship,
    Indicator,
    Malware,
    ObservedData,
)

C2 = "c2.example7731.com"


def _report(**over: Any) -> MalwareReport:
    fields: dict[str, Any] = {
        "identity": SampleIdentity(hashes=FileHashes(sha256="a" * 64), file_name="sample.exe"),
        "verdict": "Malware",
        "overall_confidence": 0.9,
        "malware_category": "loader",
        "network": NetworkIOCs(domains=[NetworkDomain(fqdn=C2, source="sandbox")]),
    }
    report = MalwareReport(**{**fields, **over})
    report.consolidated_iocs = build_consolidated_iocs(report)
    return report


def _document(report: MalwareReport, base: Bundle | None = None) -> list[dict[str, Any]]:
    bundle = ExtendedSTIXRenderer().render(report, base_bundle=base)
    objects: list[dict[str, Any]] = json.loads(bundle.model_dump_json(exclude_none=True))["objects"]
    return objects


def _indicator(**over: Any) -> Indicator:
    return Indicator(
        name="n",
        indicator_types=["malicious-activity"],
        pattern=f"[domain-name:value = '{C2}']",
        pattern_type="stix",
        **{"valid_from": datetime(2026, 1, 2, 3, 4, 5, 678901, tzinfo=UTC), **over},
    )


class TestTheSampleSObject:
    def test_a_sample_beside_the_judge_s_family_object_is_a_variant_of_it(self) -> None:
        # The export stands the sample's own object in for one that does not say is_family.
        declined = Malware(name="Loader7731")
        named = Malware(name="Example7731", is_family=True)
        report = _report(attribution=FamilyAttribution(family="Example7731"))
        objects = _document(report, Bundle(objects=[declined, named]))
        malware = [o for o in objects if o["type"] == "malware"]
        families = [o for o in malware if o["name"] == "Example7731"]

        assert len(families) == 1
        edges = [o for o in objects if o.get("relationship_type") == "variant-of"]
        assert edges
        assert all(edge["target_ref"] == families[0]["id"] for edge in edges)
        assert all(edge["source_ref"] != edge["target_ref"] for edge in edges)


class TestTimes:
    def test_every_time_has_three_digits_of_a_second(self) -> None:
        for obj in _document(_report()):
            for name in ("created", "modified", "valid_from"):
                if name in obj:
                    assert len(obj[name]) == len("2026-01-02T03:04:05.678Z"), (obj["type"], name)

    def test_an_object_every_export_shares_has_one_version(self) -> None:
        def _shared(at: datetime) -> list[tuple[str, str, str]]:
            ttps = [TTPMapping(technique_id="T1071", technique_name="x")]
            report = _report(ttp_mappings=ttps, generated_at=at)
            return sorted(
                (o["id"], o["created"], o["modified"])
                for o in _document(report)
                if o["type"] == "attack-pattern" or o["id"] == PRODUCER_IDENTITY_ID
            )

        first = _shared(datetime(2026, 1, 1, tzinfo=UTC))
        assert first
        assert first == _shared(datetime(2026, 6, 1, tzinfo=UTC))

    @pytest.mark.parametrize(
        ("written", "recorded"),
        [(datetime(2020, 1, 1, tzinfo=UTC), True), (None, False)],
    )
    def test_a_valid_from_the_judge_wrote_is_replaced_and_recorded(
        self, written: datetime | None, recorded: bool
    ) -> None:
        report = _report()
        clock = report.generated_at.replace(microsecond=123456)
        renderer = ExtendedSTIXRenderer()
        bundle = renderer.render(
            report, base_bundle=Bundle(objects=[_indicator(valid_from=written or clock)])
        )

        (exported,) = [o for o in bundle.objects if C2 in str(getattr(o, "pattern", ""))]
        assert exported.valid_from != (written or clock)
        assert any("carries valid_from" in said for _code, said in renderer.declined) is recorded


class TestReadingItBack:
    def test_the_judge_s_confidence_and_the_detonations_survive(self) -> None:
        mark = [{"detonation": "d2", "signatures": ["a", "b"]}]
        edge = ConfidenceAnnotatedRelationship(
            relationship_type="indicates",
            source_ref="indicator--" + "1" * 8 + "-1111-4111-8111-111111111111",
            target_ref="malware--" + "2" * 8 + "-2222-4222-8222-222222222222",
            x_malspark_confidence=0.7,
            x_malspark_observed_in=mark,
        )
        seen = ObservedData(
            first_observed=datetime(2026, 1, 1, tzinfo=UTC),
            last_observed=datetime(2026, 1, 1, tzinfo=UTC),
            number_observed=1,
            object_refs=["file--" + "3" * 8 + "-3333-4333-8333-333333333333"],
            x_malspark_observed_in=mark,
        )
        written = Bundle(objects=[edge, seen]).model_dump_json(exclude_none=True)
        read = Bundle.model_validate_json(written)

        assert read.objects[0].x_malspark_confidence == 0.7
        assert [o.x_malspark_observed_in for o in read.objects] == [mark, mark]


@pytest.mark.parametrize(
    ("value", "path"),
    [
        ("c:\\users\\public\\x7731", True),
        ("D:\\Data7731\\x", True),
        ("/opt/x7731/agent", True),
        ("/TMP/x7731", True),
        ("not/a/path", False),
        ("1:2", False),
    ],
)
def test_a_location_is_a_path_in_any_case_on_any_drive(value: str, path: bool) -> None:
    assert _looks_like_real_path(value) is path
