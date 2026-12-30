"""A drafted YARA rule counts what its file holds, and the texts of the program's own functions.

Only a string the scan found counts toward the rule's number, one that stands
inside another once. The texts only the program's own functions refer to are a
group of their own; a text that holds what belongs to one run or one victim is
left out and counted, and never named.
"""

from __future__ import annotations

import json
import random
import re
from pathlib import Path
from typing import Any

import pytest

from malspark.pipeline.events import forget_secret_values, remember_secret_values
from malspark.reporting import detection_signatures as drafts
from malspark.reporting import own_texts as reader
from malspark.reporting.detection_signatures import OwnSample, precision_line
from malspark.reporting.models import (
    ConsolidatedIOC,
    DetectionRule,
    FileHashes,
    MalwareReport,
    SampleIdentity,
    SignatureInfo,
)
from malspark.reporting.own_texts import own_rows, own_texts, usable_texts
from malspark.schemas.evidence import LedgerEntry
from malspark.tools.index_answer import kept_within
from tests.linear_cost import assert_scales

KIND = {"v": 1, "kind": "function_index", "reader": "function_table"}
OWN, LIBRARY = 0x401000, 0x409000
TEXTS = [
    "Greywren begins the second sweep of every drive",
    "Greywren wrote its letter to %d folders",
    "no shadow copy was left on this machine",
    "cannot stop the service called %s",
    "the wallpaper could not be replaced",
    "a second copy is running already",
    "every share of the network was asked",
    "the clock of this machine is wrong",
    'line one\r\n\tand "line" two \\ end',
    "Fl\u00fcgel \u2664 Zeichen der Greywren",
]


def _entry(own: list[str], library: list[str] = (), *, named: bool = True) -> LedgerEntry:  # type: ignore[assignment]
    def row(address: int, texts: list[str]) -> dict[str, Any]:
        cells = [{"text": t, "at": hex(address + 0x100000 + n)} for n, t in enumerate(texts)]
        return {"function": hex(address), "direct": len(texts), "plain_strings": cells}

    data: dict[str, Any] = {
        "image_base": "0x400000",
        "rows": [row(OWN, own), row(LIBRARY, list(library))],
    }
    if named:
        data |= {"own_functions": {hex(OWN): 64}, "named_by": "the file's own function table"}
    return LedgerEntry.model_validate(
        {
            "id": "ev_0007",
            "agent": "pipeline",
            "stage": "triage_pack",
            "tool": "code_index",
            "facts": KIND,
            "ok": True,
            "structured": data,
            "output": json.dumps(data),
        }
    )


def _report(*published: tuple[str, str], entries: list[Any] | None = None) -> MalwareReport:
    report = MalwareReport(
        identity=SampleIdentity(hashes=FileHashes(sha256="c" * 64)),
        verdict="Malware",
        malware_category="loader",
    )
    report.consolidated_iocs = [
        ConsolidatedIOC(type=kind, kind=kind, value=value, source="judge", published="yes: a test")
        for kind, value in published
    ]
    if entries is not None:
        report.own_texts = own_texts(entries)
    return report


def _drafted(tmp_path: Path, report: MalwareReport, *held: bytes) -> DetectionRule:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"MZ\0\0" + b"\0\0".join(held) + b"\0\0")
    rule = drafts._build_yara(report, OwnSample(str(path), 60))
    assert rule is not None and rule.compile_error is None
    return rule


needs_engine = pytest.mark.skipif(not drafts._YARA_AVAILABLE, reason="yara-python is not installed")


@needs_engine
class TestOnlyWhatTheFileHoldsCounts:
    URL = "http://gate9.example.org/a/b"

    def test_a_value_the_file_lacks_is_no_string_and_is_counted(self, tmp_path: Path) -> None:
        held = ["alpha.example.org", "beta.example.net", "gamma.example.com"]
        lacking = [f"far{n}.example.org" for n in range(6)]
        report = _report(*(("domain", one) for one in [*lacking, *held]))
        rule = _drafted(tmp_path, report, *(one.encode() for one in held))

        assert "2 of them" in rule.body and rule.matched_by == ["strings"]
        assert not any(f'"{one}"' in rule.body for one in lacking)
        assert "// Published values left out: 6 found nowhere in the sample's bytes." in rule.body
        assert [item.value for item in rule.values_left_out] == lacking

    def test_a_string_inside_another_counts_once(self, tmp_path: Path) -> None:
        report = _report(("domain", "gate9.example.org"), ("url", self.URL), ("mutex", "Mtx-Q7-Z"))
        rule = _drafted(tmp_path, report, self.URL.encode(), b"Mtx-Q7-Z")

        assert [s.offset is not None for s in rule.sample_strings or []] == [True, True]
        assert '= "gate9.example.org"' not in rule.body and self.URL in rule.body
        assert "1 standing inside another string of this draft." in rule.body

    def test_a_draft_of_strings_the_file_holds_is_scanned_once(self, tmp_path: Path) -> None:
        opened: list[int] = []
        path = tmp_path / "sample.bin"
        path.write_bytes(b"MZ alpha.example.org beta.example.net")
        report = _report(("domain", "alpha.example.org"), ("domain", "beta.example.net"))
        rule = drafts._build_yara(report, OwnSample(str(path), 60, lambda: opened.append(1)))

        assert rule is not None and "left out" not in rule.body and opened == [1]


@needs_engine
class TestTheTextsOfTheProgramsOwnFunctions:
    def test_they_are_a_group_with_a_count_of_its_own(self, tmp_path: Path) -> None:
        import yara

        report = _report(("domain", "alpha.example.org"), entries=[_entry(TEXTS)])
        wide = TEXTS[2]
        held = [t.encode("utf-16-le") if t is wide else t.encode() for t in TEXTS]
        rule = _drafted(tmp_path, report, b"alpha.example.org", *held)

        assert "((any of ($s*)) or (3 of ($t*)))" in rule.body
        assert rule.matched_by == ["strings"]
        assert f'"{wide}" wide  //' in rule.body and f'"{TEXTS[0]}" ascii  //' in rule.body
        assert '"line one\\x0d\\x0a\\x09and \\"line\\" two \\\\ end" ascii  //' in rule.body
        assert TEXTS[9].encode().hex(" ").upper() in rule.body
        assert "a text of the program's own function 0x401000; ev_0007" in rule.body
        assert "10 of 10 texts of the program's own functions found" in precision_line(rule)
        # Another file of the program, with another digest and no published value.
        compiled = yara.compile(source=rule.body)
        assert compiled.match(data=b"\0".join(held[:3]))
        assert not compiled.match(data=b"\0".join(held[:2]))

    def test_the_longest_twenty_are_drafted(self, tmp_path: Path) -> None:
        texts = [f"Greywren {'x' * n} speaks of stage number {n}" for n in range(30)]
        rule = _drafted(tmp_path, _report(entries=[_entry(texts)]), *(t.encode() for t in texts))

        assert len(re.findall(r"^ +\$t\d+ = ", rule.body, re.M)) == 20
        assert "(6 of ($t*))" in rule.body and "number 29" in rule.body
        assert "number 9" not in rule.body

    @pytest.mark.parametrize(
        "entries",
        [
            [_entry(TEXTS, named=False)],
            [_entry(TEXTS[:8])],
            [_entry(TEXTS, TEXTS[:3])],
            [],
        ],
        ids=["no function table", "too few", "a library names them too", "no index"],
    )
    def test_without_enough_of_them_the_draft_says_nothing_of_them(
        self, tmp_path: Path, entries: list[Any]
    ) -> None:
        rule = _drafted(tmp_path, _report(entries=entries), *(t.encode() for t in TEXTS))

        assert "$t" not in rule.body and "own function" not in rule.body
        assert rule.matched_by == []

    def test_one_the_file_does_not_hold_is_not_drafted(self, tmp_path: Path) -> None:
        rule = _drafted(
            tmp_path, _report(entries=[_entry(TEXTS)]), *(t.encode() for t in TEXTS[1:])
        )
        assert TEXTS[0] not in rule.body and "(3 of ($t*))" in rule.body
        assert len(rule.sample_strings or []) == 9

    def test_without_a_scan_there_is_no_such_group(self) -> None:
        rule = drafts._build_yara(_report(entries=[_entry(TEXTS)]))
        assert rule is not None and "$t" not in rule.body

    def test_where_the_second_scan_has_no_time_the_first_stands(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        answers = iter([0.0, 100.0])
        monkeypatch.setattr(drafts.time, "monotonic", lambda: next(answers))
        report = _report(("domain", "far.example.org"), entries=[_entry(TEXTS)])
        rule = _drafted(tmp_path, report, *(t.encode() for t in TEXTS))

        assert rule.matched_by == ["strings"] and rule.sample_not_checked is None
        assert len(rule.sample_strings or []) == 10
        assert "The scan of this draft gave no answer" in rule.body


class TestWhatBelongsToOneRunIsLeftOut:
    def _left_out(self, text: str, report: MalwareReport | None = None, **more: Any) -> list[str]:
        held = report or _report()
        held.own_texts = own_texts([_entry([text])], **more)
        usable, counted = usable_texts(held)
        assert len(usable) + sum(counted.values()) == 1, text
        assert not any(text in why for why in counted)
        return list(counted)

    @pytest.mark.parametrize(
        "text",
        [
            "write to helper@mail-of-greywren.net today",
            "open http://greywren-letters.net/pay in a browser",
            "copied to \\\\FILESRV-04\\public of the network",
            "your number is " + "0a1b" * 10,
            "reach us at " + "abcd2345" * 7 + ".onion only",
        ],
    )
    def test_an_address_or_a_long_identifier(self, text: str) -> None:
        assert self._left_out(text)[0] in (reader.HOLDS_AN_ADDRESS, reader.HOLDS_A_CREDENTIAL)

    @pytest.mark.parametrize(
        "text",
        [
            "nas7.fernhollow.lan holds the copies",
            "ask ns1.Alder-Brook.internal first",
            "the first host is db.site4.fernhollow.corp",
            "write to @greywren_desk about it",
            "@greywren_desk",
            "your case has the number 7Q3K-01ZX-88PM",
            "case 0f3a22b1-77c0-4d21-9e1b-aa01bb02cc03 is yours",
        ],
    )
    def test_a_private_host_a_handle_or_a_grouped_identifier(self, text: str) -> None:
        assert self._left_out(text) == [reader.HOLDS_AN_ADDRESS]

    @pytest.mark.parametrize(
        "text",
        [
            "FERNHOLLOW\\backup.operator",
            "sign in as ALDER-7\\svc_copy first",
            "D:\\Users\\kim.lee\\work\\greywren.pdb",
            "/home/kimlee/work/greywren/main.go",
            "open C:/Users/kimlee/Desktop first",
            "/mnt/c/Users/kimlee/work",
            "net use as user fernhollow\\kim.lee now",
            "FERNHOLLOW\\kim:" + "pw7",
            "read D:\\data then log in as FERNHOLLOW\\kim first",
            "net use \\\\%s\\IPC$ /user:FERNHOLLOW\\admin",
            "greywren.exe \\\\10x -u FERNHOLLOW\\admin -p x",
            "schtasks /create /s \\\\srv /ru FERNHOLLOW\\admin /tn a",
            "C:\\x.exe -u FERNHOLLOW\\admin",
            "C:\\x.exe --as FERNHOLLOW\\admin",
            "D:\\Tools User: fernhollow\\kim",
            "runas /user:FERNHOLLOW\\kim cmd",
            "runas /u:FERNHOLLOW\\kim cmd",
            "net use \\\\srv\\IPC$ /u:FERNHOLLOW\\kim",
            "greywren.exe -user:FERNHOLLOW\\kim",
            "schtasks /create /tn a /ru:FERNHOLLOW\\kim",
        ],
    )
    def test_an_account_or_a_user_s_folder(self, text: str) -> None:
        assert self._left_out(text) == [reader.NAMES_AN_ACCOUNT]

    @pytest.mark.parametrize(
        "text",
        [
            "operator:" + "Spring" + "2031!",
            "--passphrase " + "orchidfield",
            "tool /secret:" + "orchidfield",
            "Password: " + "orch1dfield",
            "Server=db7;Uid=reader;" + "Pwd=" + "orchidfield;",
            "pwd: " + "orch1dfield",
            "tool --pwd " + "orchidfield",
            '{"db_pwd" : "' + 'orch1dfield"}',
            "the password is " + "orch1dfield",
            "net use with password " + "Orch1dfield!",
            "passwd => " + "orch1dfield",
            "48210" + "77315:" + "Abde_" * 7,
            "sent by 48210" + "77315:" + "Ab3c_" * 7 + " alone",
            "id " + "QRST" + "7KLM" * 4 + " of the store",
            "/" + "q0Zr8Lk/" * 5 + "Ab4=",
            "and " + "aB3d_-Xy9Q" * 5 + " opens it",
        ],
    )
    def test_a_credential_behind_its_name_or_in_base64(self, text: str) -> None:
        assert self._left_out(text) == [reader.HOLDS_A_CREDENTIAL]

    @pytest.mark.parametrize(
        "text",
        [
            "Usage: %s --password PASS [--path DIR1,DIR2]",
            "--password <word> is needed to begin",
            "invalid password: too short to be used",
            "@echo off and wait for the end",
            "Software\\ExampleVendor7731",
            "C:\\Program Files\\Example",
            "%ProgramFiles%\\Example App\\Helper",
            "C:\\PROGRAM FILES\\EXAMPLE APP\\HELPER",
            "HKLM\\Software\\Example Vendor\\App",
            "Mozilla\\Firefox",
            "Control Panel\\Desktop",
            "\\Example Browser\\User Data\\Default",
            "--password string   access password",
            "--key file with the key",
            "the -pw option is only for this protocol",
            "/password:required for user",
            "PWD=/srv/greywren is not set",
            "GREYWREN2_MSG_SWEEP_BEGIN_REQUEST",
            "NT AUTHORITY\\SYSTEM may read it",
            "tools\\greywren.exe",
            "C:\\Users\\Public\\greywren.txt",
            "C:\\Users\\%s\\Desktop\\greywren",
            "GET /users/list of the server",
            "{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
            "the program is at version 1.2.3-beta",
            "vssadmin delete shadows /all /quiet",
            "it took 12:30:45 to read [@listfile]",
        ],
    )
    def test_what_only_looks_alike_stays(self, text: str) -> None:
        assert self._left_out(text) == []

    def test_a_credential_by_its_form_its_shape_and_as_a_configured_one(self) -> None:
        value = "Zq7" + "kLm9" * 7
        assert self._left_out(f"connect with {value} first") == [reader.HOLDS_A_CREDENTIAL]
        assert self._left_out("start with password=" + "Tr0ub" + "4dor") == [
            reader.HOLDS_A_CREDENTIAL
        ]
        remember_secret_values(["plain" + "-looking-one"], scope="job")
        try:
            assert self._left_out("the plain" + "-looking-one opens it") == [
                reader.HOLDS_A_CREDENTIAL
            ]
        finally:
            forget_secret_values()
        assert self._left_out("Set-ExamplePreference -DisableRealtimeMonitoring now") == []

    @pytest.mark.parametrize(
        ("launch", "text", "out"),
        [
            ("--word Orchid77", "opened by Orchid77 alone", True),
            ("--word=Orchid77 --fast", "opened by orchid77 alone", True),
            ("/w:Orchid77", "opened by Orchid77 alone", True),
            ("-pOrchid77", "opened by Orchid77 alone", True),
            ("--fast --word Orchid77", "the switch --fast cannot be used here", False),
            ("--word red", "the hundred folders were read", False),
            ("--word red", "the red folders were read", True),
        ],
    )
    def test_an_argument_the_run_launched_with(self, launch: str, text: str, out: bool) -> None:
        expected = [reader.HOLDS_A_LAUNCH_ARGUMENT] if out else []
        assert self._left_out(text, launches=[launch]) == expected

    def test_a_name_the_record_or_the_certificate_gives(self) -> None:
        signed = _report()
        signed.identity.signing = SignatureInfo(
            is_signed=True, signer_subject="CN=Fernhollow Tools Ltd, C=GB"
        )
        assert self._left_out("made for Fernhollow Tools Ltd only", signed) == [reader.HOLDS_A_NAME]
        named = _report(("victim_company", "Alderbrook"))
        assert self._left_out("Welcome, staff of Alderbrook", named) == [reader.HOLDS_A_NAME]
        assert self._left_out("Welcome, staff of nowhere", named) == []

    def test_a_place_every_host_has_and_a_text_that_says_nothing(self) -> None:
        run = "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
        assert self._left_out(run) == [reader.ON_EVERY_HOST]
        said = [
            "%s %08x %d %[1]v {0}",
            "--------------------",
            "CreateFileW",
            "short",
            "a\0bcdefgh",
        ]
        assert own_texts([_entry(said)]) is None

    def test_a_piece_of_a_librarys_text_is_none_of_the_programs(self) -> None:
        library = ["runtime: the heap was not large enough"]
        assert own_texts([_entry(["the heap was not large"], library)]) is None


class TestAnIndexTheBudgetCut:
    LIBRARY = [f"the runtime could not start thread number {n}" for n in range(200)]

    def _cut(self) -> LedgerEntry:
        whole = _entry([*TEXTS, self.LIBRARY[3]], self.LIBRARY).structured
        assert isinstance(whole, dict)
        kept = kept_within(whole, len(json.dumps(whole)) // 2)
        assert kept is not None and len(kept["rows"]) == 1
        entry = _entry([])
        return entry.model_copy(update={"structured": kept, "output": json.dumps(kept)})

    def test_gives_no_text_and_holds_no_value_whole(self) -> None:
        assert own_texts([_entry([*TEXTS, self.LIBRARY[3]], self.LIBRARY)]) is not None
        assert own_texts([self._cut()]) is None
        assert not own_rows([self._cut()]).texts

    @needs_engine
    def test_drafts_as_a_file_of_unknown_functions(self, tmp_path: Path) -> None:
        rule = _drafted(tmp_path, _report(entries=[self._cut()]), *(t.encode() for t in TEXTS))
        assert "$t" not in rule.body and "own function" not in rule.body


def test_a_text_inside_a_library_s_is_found_as_a_plain_search_finds_it() -> None:
    chosen = random.Random(7)
    library = ["".join(chosen.choices("ab", k=60)) for _ in range(40)]
    heads = ["".join(chosen.choices("ab", k=chosen.randint(8, 14))) for _ in range(600)]
    expected = {head for head in heads if any(head in text for text in library)}
    assert 0 < len(expected) < len(set(heads))
    assert reader._held_in_others(heads, library) == expected


def test_texts_that_are_all_refused_cost_what_the_index_is_long() -> None:
    def entries(size: int) -> list[LedgerEntry]:
        own = [f"Greywren speaks of matter {n:06d} at" for n in range(size)]
        return [_entry(own, [f"the library: {text} length" for text in own])]

    assert own_texts(entries(50)) is None
    assert_scales(entries, 2_000, own_texts)


def test_the_guards_cost_what_a_text_is_long() -> None:
    def texts(size: int) -> list[str]:
        parts = (
            "ab-",
            "a.",
            "A1B2-",
            "x\\",
            "/home/",
            "@a ",
            "--key ",
            "k: ",
            "a:b",
            "\t",
            "pass ",
            "pwd=",
            "A\\b ",
            "AB12",
            "SAM\\a, ",
            " a",
            "user ",
        )
        return [part * size for part in parts]

    def _read(held: list[str]) -> None:
        for text in held:
            reader._states_a_credential(text)
            reader._holds_encoded_bytes(text)
            reader._names_an_account(text)
            reader._holds_a_handle(text)
            reader._names_a_private_host(text)
            reader._SHAPED_TOKEN_RE.search(text)
            reader._GROUPS_RE.findall(text)

    assert_scales(texts, 10_000, _read)


def test_the_reading_costs_what_the_index_is_long() -> None:
    def entries(size: int) -> list[LedgerEntry]:
        own = [f"Greywren speaks of matter {n} at length" for n in range(size)]
        return [_entry(own, [f"the library speaks of matter {n}" for n in range(size)])]

    assert_scales(entries, 2_000, own_texts)
