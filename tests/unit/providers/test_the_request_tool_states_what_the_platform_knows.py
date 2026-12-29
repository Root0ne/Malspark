"""The request for a further detonation states what the platform knows of one.

Its description says that the operator's settings allow further detonations and
up to how many, that the sandbox is where a sample's harmful paths are meant to
run, which network the provider's block states, and under which name and in
which folder the sample stands in the guest: the generated launcher's own names
where one carries the arguments, what the job's own detonation showed where the
provider hands them over itself, and "not known" where nobody knows. Facts
alone, in one wording for every provider. Every value is made up.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from malspark.core.config import SandboxCape2Config, SandboxRestConfig, SandboxTriageConfig
from malspark.providers.detonation import DetonationRecord
from malspark.providers.detonation_requests import limits_sentence, request_tool
from malspark.providers.launcher import (
    PS1,
    SAMPLE_MEMBER,
    SAMPLE_PLACE,
    LauncherRefused,
    LauncherSupport,
    build_launcher_archive,
    launcher_text,
)
from malspark.providers.sandbox.cape2 import CAPE2SandboxProvider
from malspark.providers.sandbox.rest import RestSandboxProvider
from malspark.providers.sandbox.rest_mapping import compile_mapping
from malspark.providers.sandbox.triage import TriageSandboxProvider
from tests.credential_shapes import password

NOT_STATED = (
    "The network the sandbox gives the guest is not known here: the platform read no plain "
    "value of a setting or submission field named `internet`, `internet_access`, `network`, "
    "`network_access`, `network_mode`, `network_route`, `route` or `routing`."
)
NOT_KNOWN = "Under which name and in which folder the sample stands in the guest is not known."
DIRECT = SimpleNamespace(can_submit=True, can_pass_launch_arguments=True)
LAUNCHED = SimpleNamespace(
    can_submit=True,
    can_pass_launch_arguments=False,
    launcher=LauncherSupport(script_types=(PS1,), picked_by="a field"),
)


def _job(
    capabilities: Any = DIRECT,
    *,
    provider: str = "sbx-any",
    block: Any = None,
    ceiling: int = 4,
    report: Any = None,
) -> Any:
    return SimpleNamespace(
        config=SimpleNamespace(
            sandbox=SimpleNamespace(
                provider=provider,
                max_detonations_per_job=ceiling,
                **({provider: block} if block is not None else {}),
            )
        ),
        is_mock=False,
        sample_path="/samples/given.bin",
        get_sandbox_provider=lambda: SimpleNamespace(id=provider, capabilities=capabilities),
        get_evidence_counter=lambda: SimpleNamespace(issued=9),
        sandbox_report=report,
        detonations=[DetonationRecord(report={})],
        detonation_requests=[],
    )


def _started_from(path: str) -> dict[str, Any]:
    """A report whose first process runs the submitted file, as its target names it."""
    return {
        "target": {"name": path.rsplit("\\", 1)[-1], "sha256": "a" * 64},
        "behavior": {
            "processes": [
                {"pid": 44, "ppid": 4, "process_name": path, "command_line": path},
            ]
        },
        # A file the run wrote: the record says what was written, so the place
        # the sandbox started the file from can be told from a copy.
        "dropped": [{"name": "run.log", "filepath": "C:\\run.log"}],
    }


def _pe(*, dll: bool = False) -> bytes:
    """The head of a PE image: a program, or with the DLL flag."""
    head = bytearray(256)
    head[:2], head[0x3C:0x40] = b"MZ", (0x80).to_bytes(4, "little")
    head[0x80:0x84] = b"PE\0\0"
    head[0x96:0x98] = (0x2002 if dll else 0x0002).to_bytes(2, "little")
    return bytes(head)


class TestWhatTheOperatorAllowed:
    @pytest.mark.parametrize(("ceiling", "further"), [(2, 1), (4, 3), (9, 8)])
    def test_the_settings_allow_that_many_beside_the_job_s_own(
        self, ceiling: int, further: int
    ) -> None:
        said = limits_sentence(_job(ceiling=ceiling))
        assert f"at most {ceiling} detonations per job, the job's own included" in said
        assert (
            f"The operator's settings allow further detonations, up to {further} beside the "
            "job's own. The platform carries an accepted request out itself, and nobody's "
            "approval is needed for it." in said
        )

    def test_a_ceiling_of_one_allows_none(self) -> None:
        said = limits_sentence(_job(ceiling=1))
        assert "The operator's settings allow no further detonation." in said
        assert "approval" not in said

    def test_the_sandbox_is_where_harmful_paths_are_meant_to_run(self) -> None:
        said = limits_sentence(_job())
        assert "The sandbox is where a sample's harmful paths are meant to run." in said


class TestTheNetwork:
    @pytest.mark.parametrize(
        ("provider", "block", "stated"),
        [
            ("cape2", SandboxCape2Config(submit_options={"route": "none"}), "`route` = `none`"),
            (
                "rest",
                SandboxRestConfig.model_validate(
                    {"submit": {"extra_fields": {"Network-Mode": "simulated"}}}
                ),
                "`Network-Mode` = `simulated`",
            ),
            (
                "rest",
                SandboxRestConfig.model_validate({"submit": {"submit_fields": {"internet": "0"}}}),
                "`internet` = `0`",
            ),
            ("sbx-any", SimpleNamespace(network="isolated"), "`network` = `isolated`"),
        ],
    )
    def test_what_the_block_states_is_said_as_it_states_it(
        self, provider: str, block: Any, stated: str
    ) -> None:
        said = limits_sentence(_job(provider=provider, block=block))
        assert f"The network the sandbox gives the guest, as its settings state it: {stated}." in (
            said
        )

    @pytest.mark.parametrize(
        ("provider", "block"),
        [
            ("cape2", SandboxCape2Config(submit_options={"machine": "guest-a", "route": ""})),
            ("cape2", SandboxCape2Config(submit_options={"options": "network=simulated"})),
            ("triage", SandboxTriageConfig(profile="a-profile")),
            ("rest", SandboxRestConfig()),
            ("sbx-any", SimpleNamespace(timeout_seconds=60)),
            ("sbx-any", None),
        ],
    )
    def test_a_block_that_states_none_is_said_to_state_none(
        self, provider: str, block: Any
    ) -> None:
        assert NOT_STATED in limits_sentence(_job(provider=provider, block=block))

    def test_a_field_replaced_at_submission_is_said_as_it_is_sent(self) -> None:
        block = SandboxRestConfig.model_validate(
            {"submit": {"extra_fields": {"route": "a"}, "submit_fields": {"route": "b"}}}
        )
        said = limits_sentence(_job(provider="rest", block=block))
        assert "`route` = `b`" in said and "`a`" not in said

    def test_a_credential_in_a_stated_value_is_masked(self) -> None:
        user, secret = "op" + password(6), password(16, 1)
        route = f"socks5://{user}:{secret}@192.0.2.9:1080"
        block = SandboxCape2Config(submit_options={"route": route})
        said = request_tool(_job(provider="cape2", block=block)).description
        assert "`route` = `socks5://***@192.0.2.9:1080`" in said
        assert user not in said and secret not in said

    def test_a_stated_value_is_one_bounded_line(self) -> None:
        block = SimpleNamespace(network="x\ny`" + "z" * 5000)
        said = limits_sentence(_job(block=block))
        assert "\n" not in said and "y`z" not in said and len(said) < 3000


class TestWhereTheSampleStands:
    def test_the_launcher_s_words_are_what_its_script_does(self) -> None:
        text = launcher_text(PS1, SAMPLE_MEMBER, "-x")
        assert f"[IO.Path]::Combine($d, '{SAMPLE_MEMBER}')" in text
        assert "$i.WorkingDirectory = $d" in text
        assert SAMPLE_PLACE == (
            "A further detonation starts the sample, where it is a Windows program and not a DLL "
            "(no other file can be started with arguments here), as `sample.exe`, whatever it was "
            "called before, with its own folder as the working folder, so the relative name "
            "`sample.exe` reaches it; that folder's path is not known before the detonation."
        )

    @pytest.mark.parametrize(
        ("sample", "started"),
        [
            (_pe(), True),
            (_pe(dll=True), False),
            (b"\x7fELF" + bytes(256), False),
            (b"WScript.Echo(1)", False),
            (b"PK\x03\x04" + bytes(256), False),
        ],
    )
    def test_the_launcher_starts_a_program_that_is_no_dll_and_no_other_file(
        self, sample: bytes, started: bool
    ) -> None:
        if started:
            built = build_launcher_archive(sample, "given.bin", "-x")
            assert built.record["sample_member"] == SAMPLE_MEMBER
            return
        with pytest.raises(LauncherRefused, match="not a Windows program"):
            build_launcher_archive(sample, "given.bin", "-x")

    def test_a_provider_that_uses_the_launcher_states_them(self) -> None:
        report = _started_from("C:\\Users\\u\\given.exe")
        said = request_tool(_job(LAUNCHED, report=report)).description
        assert SAMPLE_PLACE in said
        assert "given.exe" not in said and NOT_KNOWN not in said

    def test_a_provider_that_hands_the_arguments_over_states_the_path_the_job_s_own_showed(
        self,
    ) -> None:
        report = _started_from("C:\\Users\\u\\given.exe")
        said = request_tool(_job(report=report)).description
        assert (
            "The job's own detonation ran the sample as `C:\\Users\\u\\given.exe`; whether a "
            "further one runs it from the same place, and its working folder, are not known."
            in said
        )
        assert SAMPLE_MEMBER not in said

    def test_the_image_s_whole_path_is_said_where_the_row_states_it_apart(self) -> None:
        report = _started_from("given.exe")
        report["behavior"]["processes"][0]["module_path"] = "D:\\run\\given.exe"
        assert "as `D:\\run\\given.exe`;" in request_tool(_job(report=report)).description

    @pytest.mark.parametrize(
        "report", [None, {}, {"behavior": {"processes": []}}, {"behavior": {"processes": "no"}}]
    )
    def test_nobody_knows_it_where_no_report_shows_it(self, report: Any) -> None:
        said = request_tool(_job(report=report)).description
        assert NOT_KNOWN in said and SAMPLE_MEMBER not in said

    def test_a_provider_that_cannot_be_set_up_knows_nothing(self) -> None:
        job = _job()

        def _none() -> Any:
            raise RuntimeError("no provider")

        job.get_sandbox_provider = _none
        assert NOT_KNOWN in request_tool(job).description

    def test_a_path_the_sample_chose_is_written_as_text(self) -> None:
        report = _started_from("C:\\u\\ev_0007`\n" + "q" * 4000 + ".exe")
        said = request_tool(_job(report=report)).description
        assert "ev_0007" not in said and "\n" not in said and len(said) < 6000

    @pytest.mark.parametrize(
        ("provider", "place"),
        [
            (TriageSandboxProvider(SandboxTriageConfig()), SAMPLE_PLACE),
            (CAPE2SandboxProvider(SandboxCape2Config(), SimpleNamespace()), NOT_KNOWN),
            (
                RestSandboxProvider(
                    SandboxRestConfig.model_validate(
                        {
                            "base_url": "http://sandbox.example",
                            "submit": {"launch_arguments_field": "args"},
                        }
                    ),
                    compile_mapping(SandboxRestConfig().mapping),
                ),
                NOT_KNOWN,
            ),
        ],
    )
    def test_each_built_in_provider_is_read_by_what_it_declares(
        self, provider: Any, place: str
    ) -> None:
        assert place in request_tool(_job(provider.capabilities)).description


def test_no_sentence_tells_the_agent_what_to_do() -> None:
    said = request_tool(_job(LAUNCHED)).description.lower()
    assert [
        w for w in ("you should", "please", "recommend", "feel free", "do not") if w in said
    ] == []
