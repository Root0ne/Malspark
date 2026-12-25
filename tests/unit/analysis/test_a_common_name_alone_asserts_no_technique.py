"""A name ordinary programs carry asserts no technique alone, and an extension ends where it ends.

The two ways a rule of the built-in corpus asks for more than one string in
the file (``several_of``) or for the string's own end (``word_end``), each by
the YARA engine and by the literal search that stands in for it.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from tests.linear_cost import assert_scales_grown

from malspark.analysis.yara_layer import SEVERAL, YaraLayer, YaraTTPRule, literal_expression
from malspark.tools import rules as tool

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(params=["engine", "fallback"])
def engine(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    if request.param == "fallback":
        monkeypatch.setattr("malspark.analysis.yara_layer._YARA_AVAILABLE", False)
        monkeypatch.setattr("malspark.analysis.yara_layer.yara", None)
    tool.reset_rule_caches()
    yield request.param
    tool.reset_rule_caches()


def _asserted(data: bytes) -> dict[str, str]:
    return {
        m.rule_id: m.technique_id
        for m in YaraLayer.from_default_rules().scan(data)
        if m.technique_id
    }


def _fired(data: bytes) -> set[str]:
    return {m.rule_id for m in YaraLayer.from_default_rules().scan(data)}


EXTENSIONS = (".crypto", ".vault", ".crypt", ".locked", ".encrypted")


class TestAnExtensionEndsWhereItEnds:
    @pytest.mark.parametrize("encoding", ["ascii", "utf-16-le"])
    @pytest.mark.parametrize("held", ["pkg.lockedInt", "sum.cryptBlocks", "a.vault2", "x.CRYPTED"])
    def test_the_start_of_a_longer_name_is_no_extension(
        self, engine: str, held: str, encoding: str
    ) -> None:
        assert _fired(b"\x01" + held.encode(encoding) + b"\x00\x00") == set()

    @pytest.mark.parametrize("encoding", ["ascii", "utf-16-le"])
    @pytest.mark.parametrize("extension", EXTENSIONS)
    @pytest.mark.parametrize("after", ["", "\0", " ", '"', ".", "_1", "-"])
    def test_an_extension_is_found_in_any_case(
        self, engine: str, extension: str, encoding: str, after: str
    ) -> None:
        for written in (extension, extension.upper(), extension.title()):
            data = b"\x01\x02" + f"name{written}{after}".encode(encoding)
            assert "encrypted_file_extensions" in _fired(data), (written, after)

    def test_what_follows_a_wide_string_need_not_be_text(self, engine: str) -> None:
        held = "name.locked".encode("utf-16-le")
        for after in (b"\xff\xff", b"A\x05", b"\x00\x00", b"\x01"):
            assert "encrypted_file_extensions" in _fired(held + after), after

    def test_only_the_places_that_end_there_are_listed(self, engine: str, tmp_path: Path) -> None:
        target = tmp_path / "s.bin"
        target.write_bytes(b"pkg.lockedInt\x00name.locked\x00")
        (row,) = tool.yara_scan(path=str(target))["matches"]
        (string,) = row["strings"]
        assert string["offset"] == 18
        assert bytes.fromhex(string["data_hex"]) == b".locked"

    def test_a_rule_whose_string_ends_in_no_word_is_refused(self) -> None:
        for bad in ({"word_end": True, "patterns": ["END!"]}, {"word_end": "yes"}):
            with pytest.raises(ValueError, match="word_end"):
                YaraTTPRule.from_dict({"id": "r", **bad})

    def test_the_search_for_an_end_stays_linear(self) -> None:
        import re

        held = re.compile(literal_expression(".locked", word_end=True), re.IGNORECASE)
        assert_scales_grown(lambda n: ".lockedx" * n, 20_000, held.search)


ONE_NAME = [
    (b"SetThreadContext", "process_memory_apis"),
    (b"VirtualAllocEx", "process_memory_apis"),
    (b"NtUnmapViewOfSection", "process_memory_apis"),
    (b"CreateRemoteThreadEx", "process_memory_apis"),
    (b"powershell.exe", "script_host_names"),
    (b"wscript.exe", "script_host_names"),
    (b"mshta.exe", "script_host_names"),
    (b"regsvr32.exe", "script_host_names"),
    (b"schtasks.exe", "script_host_names"),
    (b"bitsadmin", "script_host_names"),
    (b"VMware", "environment_names"),
    (b"Windows Defender Anti-Virus", "environment_names"),
    (b"vbaProject.bin", "scripted_runtime_markers"),
    (b"_readme.txt", "words_of_an_attack"),
    (b"RECOVERY_KEY", "words_of_an_attack"),
    (b"WDigest", "words_of_an_attack"),
    (b"Kerberos ticket", "words_of_an_attack"),
    (b"IEX(", "words_of_an_attack"),
    (b"steganography", "words_of_an_attack"),
    (b"covert channel", "words_of_an_attack"),
    (b"DNS tunnel", "words_of_an_attack"),
    (b"ICMP tunnel", "words_of_an_attack"),
    (b"domain fronting", "words_of_an_attack"),
    (b"default password", "words_of_an_attack"),
    (b"admin:admin", "words_of_an_attack"),
    (b"password123", "words_of_an_attack"),
    (b"brute force", "words_of_an_attack"),
    (b"credential stuffing", "words_of_an_attack"),
    (b"pass the hash", "words_of_an_attack"),
]


class TestOneCommonNameIsANote:
    @pytest.mark.parametrize(("held", "note"), ONE_NAME)
    def test_it_is_told_and_asserts_nothing(self, engine: str, held: bytes, note: str) -> None:
        data = b"\x00" + held + b"\x00"
        assert _asserted(data) == {}
        assert note in _fired(data)

    @pytest.mark.parametrize(
        "held",
        [
            b"compress2\x00compress1",
            b"runtime.runPeriodic",
            b"a hollow sound",
            b"Default password",
            b"brute force",
            b"third_party_readme.txt",
            b"recovery_key",
            b"DllInstall",
            b"look at \\server",
            b"sideload a package",
            b"Kerberos ticket",
            b"javascript:void(0)",
            b"SetThreadContext\x00ReadProcessMemory",
        ],
    )
    def test_an_ordinary_word_asserts_nothing(self, engine: str, held: bytes) -> None:
        assert _asserted(b"\x00" + held + b"\x00") == {}

    def test_a_context_write_beside_a_memory_write_is_no_hollowing(self, engine: str) -> None:
        """The pair of every debugger: no image is unmapped, no process created."""
        fired = _fired(b"SetThreadContext\x00WriteProcessMemory\x00")
        assert "process_hollowing" not in fired
        assert "process_memory_apis" in fired

    def test_the_notes_say_what_a_name_does_not_show(self) -> None:
        said = {r.id: r.description for r in YaraLayer.from_default_rules()._rules}
        assert "names alone are not injection" in said["process_memory_apis"]
        assert "not what the file does" in said["words_of_an_attack"]


TWO_NAMES = [
    (b"VirtualAllocEx\x00WriteProcessMemory", "process_injection_apis"),
    (b"NtWriteVirtualMemory\x00RtlCreateUserThread", "process_injection_apis"),
    (b"NtUnmapViewOfSection\x00SetThreadContext", "process_hollowing"),
    (
        b"NtUnmapViewOfSection\x00NtWriteVirtualMemory\x00NtSetContextThread",
        "process_hollowing",
    ),
    (b"RunPE\x00", "process_hollowing"),
    (b"powershell.exe -nop", "powershell_execution"),
    (b'"C:\\powershell.exe" -w hidden', "powershell_execution"),
    (b"powershell.exe\x00IEX(", "powershell_execution"),
    (b"cmd /c start x", "cmd_execution"),
    (b"wscript.exe\x00JScript", "js_execution"),
    (b"VMware\x00VirtualBox", "sandbox_evasion"),
    (b"SbieDll.dll", "sandbox_evasion"),
    (b"\x00.MPRESS1\x00", "software_packing"),
    (b"bitsadmin /transfer job", "tool_transfer"),
    (b"bitsadmin.exe /transfer job", "tool_transfer"),
    (b"mshta.exe javascript:close()", "mshta_abuse"),
    (b'mshta.exe "http://host/a"', "mshta_abuse"),
    (b"regsvr32.exe\x00scrobj.dll", "regsvr32_abuse"),
    (b"schtasks /create /tn x", "scheduled_task"),
    (b'"C:\\schtasks.exe" /create /tn x', "scheduled_task"),
    (b"default password\x00admin:admin", "valid_accounts"),
]


class TestTheArtefactOrTwoNamesAssert:
    @pytest.mark.parametrize(("held", "rule"), TWO_NAMES)
    def test_the_rule_carries_its_technique(self, engine: str, held: bytes, rule: str) -> None:
        assert _asserted(held + b"\x00").get(rule)

    def test_injection_asks_for_what_the_api_catalogue_asks_for(self) -> None:
        """The same number of names of the same set, but for one name of hollowing.

        ``SetThreadContext`` with ``WriteProcessMemory`` is what a debugger
        has: it writes a breakpoint and a register. The catalogue reads those
        two from an import table; a string scan reads them in any text of the
        file, so its rule leaves the memory write out and takes the native
        name of the context write.
        """
        instead = {"process_hollowing": ({"WriteProcessMemory"}, {"NtSetContextThread"})}
        catalogue = json.loads((ROOT / "data/api_attck_map_v1.json").read_text(encoding="utf-8"))
        rules = {r.id: r for r in YaraLayer.from_default_rules()._rules}
        for technique, rule in (
            ("T1055", "process_injection_apis"),
            ("T1055.012", "process_hollowing"),
        ):
            (entry,) = [t for t in catalogue["techniques"] if t["technique_id"] == technique]
            # A name that begins with another of the set is found with it.
            names = {
                name
                for name in entry["apis"]
                if not any(name != other and name.startswith(other) for other in entry["apis"])
            }
            left_out, taken = instead.get(rule, (set(), set()))
            assert left_out <= names and not taken & names
            assert set(rules[rule].several_of) == names - left_out | taken
            assert entry["min_apis"] == SEVERAL

    def test_no_two_names_of_a_set_are_found_in_one(self) -> None:
        for rule in YaraLayer.from_default_rules()._rules:
            for name in rule.several_of:
                others = [o for o in rule.several_of if o != name]
                assert not any(o.lower() in name.lower() for o in others), (rule.id, name)

    @pytest.mark.parametrize(
        "names", [["Same", "Same"], ["Same", "same"], ["Alpha", "AlphaEx"], ["xBETA", "b", "Beta"]]
    )
    def test_a_set_in_which_one_name_holds_another_is_refused(
        self, engine: str, names: list[str], tmp_path: Path
    ) -> None:
        with pytest.raises(ValueError, match="several_of"):
            YaraTTPRule.from_dict({"id": "r", "several_of": names})
        # The file's other rules are kept, as beside any malformed rule.
        held = [{"id": "bad", "several_of": names}, {"id": "good", "several_of": ["One", "Two"]}]
        rules = tmp_path / "rules.yaml"
        rules.write_text(json.dumps({"rules": held}), encoding="utf-8")
        layer = YaraLayer.from_yaml(rules)
        assert [m.rule_id for m in layer.scan(b"AlphaEx same xbeta one two")] == ["good"]


def test_a_string_that_did_not_count_is_not_listed(engine: str, tmp_path: Path) -> None:
    target = tmp_path / "s.bin"
    target.write_bytes(b"RunPE\x00SetThreadContext\x00")
    rows = {row["rule"]: row for row in tool.yara_scan(path=str(target))["matches"]}
    held = [bytes.fromhex(s["data_hex"]) for s in rows["process_hollowing"]["strings"]]
    assert held == [b"RunPE"]
    (match,) = [
        m
        for m in YaraLayer.from_default_rules().scan(target.read_bytes())
        if m.rule_id == "process_hollowing"
    ]
    assert match.matched_patterns == ["RunPE"]
