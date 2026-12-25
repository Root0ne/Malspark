"""The evidence of several runs is published as one folder, whole and checked.

``scripts.benchmark.publish_series`` writes the published copies of every run a
plan names, the documents the runs were scored by, an index and the digests,
then reads all of it again. What is checked here: nothing one run says of
another stays in, a document is copied as it is, a run without a result keeps
its row, and a folder that still holds something internal is refused.
"""

from __future__ import annotations

import hashlib
import json
import os
import tarfile
from collections.abc import Callable
from html import escape
from pathlib import Path, PurePosixPath
from time import process_time
from typing import Any
from urllib.parse import quote

import pytest
from scripts.benchmark import publish_series
from scripts.benchmark.publish_evidence import JSON_FILES, TEXT_FILES, write_copies
from scripts.benchmark.publish_series import COLUMNS, main

from tests.credential_shapes import lowercase_body, password

JOBS = ("11111111-2222-4333-8444-555555555555", "66666666-7777-4888-8999-aaaaaaaaaaaa")


def _run(folder: Path, job: str, says: str = "", **more: Any) -> Path:
    """A run folder with every file the docs link, and the records given by name."""
    folder.mkdir(parents=True)
    for name in TEXT_FILES:
        (folder / name).write_text(f"job {job} {says}\n", encoding="utf-8")
    for name in JSON_FILES:
        (folder / name).write_text(json.dumps({"job": job, "says": says}), encoding="utf-8")
    records = {"job": {"id": job, "duration_seconds": 61.5, "started_at": "2026-01-02T03:04:05Z"}}
    for name, record in (records | more).items():
        (folder / f"{name.replace('_', '-')}.json").write_text(json.dumps(record), encoding="utf-8")
    return folder


def _plan(folder: Path, **parts: Any) -> Path:
    path = folder / "plan.json"
    path.write_text(json.dumps(parts), encoding="utf-8")
    return path


@pytest.fixture
def two_runs(tmp_path: Path) -> list[dict[str, str]]:
    """Two runs; the second quotes the first's job id and its command server."""
    listed = {"items": [{"kind": "domain", "value": "odd.zz", "published": True}, {"kind": "ip"}]}
    _run(
        tmp_path / "a",
        JOBS[0],
        "asked odd.zz",
        iocs=listed,
        mitre={"techniques": [{"technique_id": "T1055"}]},
        report={"verdict": "Malware", "overall_confidence": 0.9},
        usage={"calls": 12, "spend": {"spent_usd": 1.25}},
    )
    _run(tmp_path / "b", JOBS[1], f"as job {JOBS[0]} did, from odd.zz")
    return [{"name": "file/1", "folder": "a"}, {"name": "file/2", "folder": "b"}]


def test_what_one_run_quotes_of_another_is_replaced(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 0
    assert (out / "runs/file/2/report.md").read_text(encoding="utf-8") == (
        "job <job> as job <job> did, from odd[.]zz\n"
    )


def test_a_run_s_further_records_are_published_where_it_has_them(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    """The run summary goes through its own entry point: its model names stay."""
    model = {"environment": {"agents": {"judge": {"requests": [{"model": "local9.example.com"}]}}}}
    (tmp_path / "a/run-summary.json").write_text(json.dumps(model), encoding="utf-8")
    (tmp_path / "a/worker.log").write_text("kept here", encoding="utf-8")
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 0
    assert json.loads((out / "runs/file/1/run-summary.json").read_text(encoding="utf-8")) == model
    assert not (out / "runs/file/1/worker.log").exists()
    assert not (out / "runs/file/2/run-summary.json").exists()


def test_every_run_has_a_row_and_a_run_without_a_result_its_reason(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    out = tmp_path / "out"
    stopped = {"name": "file/3", "reason": "stopped at the cost limit", "cost_usd": 20.5}
    plan = _plan(tmp_path, about={"build": "abc"}, runs=two_runs, without_result=[stopped])
    assert main([str(plan), "--out", str(out)]) == 0
    index = json.loads((out / "runs.json").read_text(encoding="utf-8"))
    first, _, third = index["runs"]
    assert index["about"] == {"build": "abc"}
    assert first == dict.fromkeys(COLUMNS) | {
        "run": "file/1",
        "verdict": "Malware",
        "confidence": 0.9,
        "published_indicators": 1,
        "published_techniques": 1,
        "cost_usd": 1.25,
        "model_calls": 12,
        "seconds": 61.5,
        "started": "2026-01-02T03:04:05Z",
    }
    assert third == dict.fromkeys(COLUMNS) | {
        "run": "file/3",
        "cost_usd": 20.5,
        "no_result_because": "stopped at the cost limit",
    }
    table = (out / "runs.csv").read_text(encoding="utf-8").splitlines()
    assert table[0] == ",".join(COLUMNS)
    assert len(table) == 4


def test_a_document_is_copied_as_it_is_and_what_it_names_is_listed(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    keys = tmp_path / "keys"
    keys.mkdir()
    key = b"K1 the sample asks odd.zz\r\nK2 it reads /Users/*/notes\r\n"
    (keys / "key.md").write_bytes(key)
    out = tmp_path / "out"
    plan = _plan(tmp_path, runs=two_runs, documents=[{"name": "keys", "path": "keys"}])
    assert main([str(plan), "--out", str(out)]) == 0
    assert (out / "keys/key.md").read_bytes() == key
    said = capsys.readouterr().out
    assert "keys/key.md: indicator: odd.zz" in said
    assert "keys/key.md: local path: /Users/*/notes" in said


def test_a_word_not_to_repeat_is_taken_out_of_every_run_and_refused_in_a_document(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    note = "Dear ExampleClinic, write to pay-exampleclinic"
    (tmp_path / "a/report.md").write_text(note, encoding="utf-8")
    (tmp_path / "key.md").write_text(note, encoding="utf-8")
    parts: dict[str, Any] = {"runs": two_runs, "redact": ["exampleclinic"]}
    assert main([str(_plan(tmp_path, **parts)), "--out", str(tmp_path / "x")]) == 0
    assert (tmp_path / "x/runs/file/1/report.md").read_text(encoding="utf-8") == (
        "Dear <redacted>, write to pay-<redacted>"
    )
    parts["documents"] = [{"name": "key.md", "path": "key.md"}]
    assert main([str(_plan(tmp_path, **parts)), "--out", str(tmp_path / "y")]) == 1
    said = capsys.readouterr().out
    assert "NOT FIT TO PUBLISH: key.md: word: (not shown)" in said
    assert "exampleclinic" not in said.lower()


def test_a_word_not_to_repeat_in_a_file_s_name_is_refused(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes/note-to-ExampleClinic.md").write_text("read me", encoding="utf-8")
    plan = _plan(
        tmp_path,
        runs=two_runs,
        documents=[{"name": "notes", "path": "notes"}],
        redact=["exampleclinic"],
    )
    assert main([str(plan), "--out", str(tmp_path / "out")]) == 1
    said = capsys.readouterr().out
    assert "NOT FIT TO PUBLISH: notes/note-to-<redacted>.md: word in the file's name" in said
    assert "exampleclinic" not in said.lower()


def test_a_document_that_ends_in_json_and_is_none_is_read_as_text(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "rows.json").write_text('{"asks": "odd.zz"}\n{"asks": "none"}\n', encoding="utf-8")
    plan = _plan(tmp_path, runs=two_runs, documents=[{"name": "rows.json", "path": "rows.json"}])
    assert main([str(plan), "--out", str(tmp_path / "out")]) == 0
    assert "rows.json: indicator: odd.zz" in capsys.readouterr().out


def test_an_indicator_list_with_no_row_counts_none(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    (tmp_path / "b/iocs.json").write_text('{"items": []}', encoding="utf-8")
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 0
    index = json.loads((out / "runs.json").read_text(encoding="utf-8"))
    assert index["runs"][1]["published_indicators"] == 0


@pytest.mark.parametrize(
    ("holds", "rule"),
    [
        (f"see job {JOBS[1]}", JOBS[1]),
        ("api_key=" + lowercase_body(24), "credential: (not shown)"),
        (f"-I{Path.home()}/x", str(Path.home())),
    ],
)
def test_a_folder_that_still_holds_something_internal_is_refused(
    tmp_path: Path,
    two_runs: list[dict[str, str]],
    capsys: pytest.CaptureFixture[str],
    holds: str,
    rule: str,
) -> None:
    (tmp_path / "rules.md").write_text(holds, encoding="utf-8")
    plan = _plan(tmp_path, runs=two_runs, documents=[{"name": "rules.md", "path": "rules.md"}])
    archive = tmp_path / "all.tar.xz"
    assert main([str(plan), "--out", str(tmp_path / "out"), "--archive", str(archive)]) == 1
    said = capsys.readouterr().out
    assert f"NOT FIT TO PUBLISH: rules.md: {rule}" in said or (
        f"NOT FIT TO PUBLISH: rules.md: written as it is: {rule}" in said
    )
    assert lowercase_body(24) not in said
    assert not archive.exists()


def test_the_digests_cover_every_file_and_the_archive_is_the_same_twice(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    plan = str(_plan(tmp_path, runs=two_runs))
    packed = []
    for at in ("x", "y"):
        out, archive = tmp_path / at / "series", tmp_path / f"{at}.tar.xz"
        assert main([plan, "--out", str(out), "--archive", str(archive)]) == 0
        packed.append(archive.read_bytes())
    assert packed[0] == packed[1]
    lines = (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    named = {name: digest for digest, name in (line.split("  ", 1) for line in lines)}
    files = {p.relative_to(out).as_posix(): p for p in out.rglob("*") if p.is_file()}
    assert set(named) == set(files) - {"SHA256SUMS"}
    for name, digest in named.items():
        assert hashlib.sha256(files[name].read_bytes()).hexdigest() == digest
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
    assert {member.name for member in members} == {f"series/{name}" for name in files}
    for member in members:
        assert (member.uid, member.gid, member.uname, member.gname) == (0, 0, "", "")
        assert (member.mtime, member.mode) == (0, 0o644)


@pytest.mark.parametrize(
    "change",
    [
        {"runs": []},
        {"runs": [{"name": "../out", "folder": "a"}]},
        {"runs": [{"name": "file/1", "folder": "nowhere"}]},
        {"runs": [{"name": "file/1", "folder": "a"}, {"name": "file/1", "folder": "b"}]},
        {"without_result": [{"name": "file/1", "reason": "stopped"}]},
        {"without_result": [{"name": "file/3"}]},
        {"documents": [{"name": "/etc/key.md", "path": "plan.json"}]},
        {"documents": [{"name": "runs/key.md", "path": "plan.json"}]},
        {"documents": [{"name": "a.md", "path": "plan.json"}, {"name": "a.md/b", "path": "a"}]},
        {"without_result": [{"name": "file/3", "reason": "stopped", "cost": 1}]},
        {"runs": ["a"]},
        {"runs": {"name": "file/1", "folder": "a"}},
        {"dokuments": []},
        {"runs": [{"name": "file/1", "folder": "a"}, {"name": "file/2", "folder": "a/../a"}]},
        {"runs": [{"name": "f", "folder": "a"}, {"name": "f/report.md", "folder": "b"}]},
        {"binary": ["none.gz"]},
        {"redact": [1]},
        {"documents": [{"name": "key.md", "path": "plan.json", "about_the_sample": "no"}]},
    ],
    ids=[
        "no run",
        "a way out",
        "no folder",
        "twice",
        "both",
        "no reason",
        "absolute",
        "own",
        "one under another",
        "no such column",
        "no row",
        "no list",
        "unknown",
        "one folder twice",
        "one under another's file",
        "no such binary",
        "no word",
        "neither true nor false",
    ],
)
def test_a_plan_that_cannot_be_used_writes_nothing(
    tmp_path: Path, two_runs: list[dict[str, str]], change: dict[str, Any]
) -> None:
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, **({"runs": two_runs} | change))), "--out", str(out)]) == 2
    assert not out.exists()


def test_a_run_that_lacks_a_file_or_a_folder_in_use_is_refused(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    plan = str(_plan(tmp_path, runs=two_runs))
    assert main([plan, "--out", str(tmp_path)]) == 2
    assert main([plan, "--out", plan]) == 2
    inside = tmp_path / "out/all.tar.xz"
    assert main([plan, "--out", str(tmp_path / "out"), "--archive", str(inside)]) == 2
    (tmp_path / "b/evidence.json").unlink()
    assert main([plan, "--out", str(tmp_path / "out")]) == 2
    assert "lacks evidence.json" in capsys.readouterr().out
    assert not (tmp_path / "out").exists()
    assert not (tmp_path / "out.partial").exists()


@pytest.mark.parametrize(
    ("file", "holds"),
    [
        ("stix-bundle.json", b"{"),
        ("report.md", b"\xff\xfe"),
        ("iocs.json", b'{"items": null}'),
        ("iocs.json", b'{"items": ["a"]}'),
        ("job.json", b"[]"),
        ("usage.json", b'{"spend": [1]}'),
        ("mitre.json", b'{"techniques": 1}'),
        pytest.param("events.json", b"[" * 200_000, id="events.json-nested too deep"),
    ],
)
def test_a_record_that_cannot_be_read_is_refused_before_anything_is_written(
    tmp_path: Path,
    two_runs: list[dict[str, str]],
    capsys: pytest.CaptureFixture[str],
    file: str,
    holds: bytes,
) -> None:
    (tmp_path / "a" / file).write_bytes(holds)
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(tmp_path / "out")]) == 2
    assert "nothing published: file/1: " in capsys.readouterr().out
    assert not (tmp_path / "out.partial").exists()


def test_a_place_that_cannot_be_used_is_refused(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    (tmp_path / "keys").mkdir()
    plan = str(_plan(tmp_path, runs=two_runs, documents=[{"name": "keys", "path": "keys"}]))
    for inside in ("keys/out", "a/out"):
        assert main([plan, "--out", str(tmp_path / inside)]) == 2
        assert not (tmp_path / inside).exists()
    out = str(tmp_path / "out")
    assert main([plan, "--out", out, "--archive", str(tmp_path / "none/all.tar.xz")]) == 2
    (tmp_path / "out.partial").mkdir()
    (tmp_path / "out.partial/left.md").write_text("from before", encoding="utf-8")
    assert main([plan, "--out", out]) == 2
    assert not (tmp_path / "out").exists()


def test_a_copy_that_still_holds_what_a_rule_replaces_is_refused(
    tmp_path: Path,
    two_runs: list[dict[str, str]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What was written stays under its working name, without digests."""

    def leaves_a_host(run: Path, out: Path, *rest: Any) -> None:
        write_copies(run, out, *rest)
        (out / "report.md").write_text("asked evil.example.com", encoding="utf-8")

    monkeypatch.setattr(publish_series, "write_copies", leaves_a_host)
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 1
    said = capsys.readouterr().out
    assert "NOT FIT TO PUBLISH: runs/file/1/report.md: host: evil.example.com" in said
    assert "out.partial" in said
    assert not out.exists()
    assert (tmp_path / "out.partial/runs.json").exists()
    assert not (tmp_path / "out.partial/SHA256SUMS").exists()


@pytest.mark.parametrize(
    "host",
    [
        "evil&#46;example&#x2e;com",
        "evil&amp;#46;example&amp;#46;com",
        "odd&#46;zz",
        "a_b&#46;example&#46;com",
        "evil\\u002eexample\\u002ecom",
        "evil\\\\u002eexample\\\\u002ecom",
        "evil%2eexample%2Ecom",
        "evil%252eexample%252ecom",
        "198%2E51%2E100%2E7",
        "evil\\x2eexample\\x2ecom",
        "evil\\056example\\056com",
        "evil%u002eexample%u002ecom",
    ],
)
def test_a_live_host_in_disguise_in_a_copy_is_refused(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str], host: str
) -> None:
    (tmp_path / "a/report.html").write_text(f"<p>{host}, x_y.name</p>", encoding="utf-8")
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(tmp_path / "out")]) == 1
    said = capsys.readouterr().out
    assert "runs/file/1/report.html: disguised host: " in said
    assert "x_y.name" not in said


def test_a_credential_in_disguise_in_a_copy_is_refused_and_not_shown(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    secret = lowercase_body(24)
    (tmp_path / "a/report.md").write_text(f"x api%5Fkey={secret} y", encoding="utf-8")
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(tmp_path / "out")]) == 1
    said = capsys.readouterr().out
    assert "runs/file/1/report.md: disguised credential: (not shown)" in said
    assert secret not in said


def _public(folder: Path, runs: list[dict[str, str]], **files: str) -> tuple[int, Path]:
    """The exit code and the copy's folder, with ``files`` in the first run by name."""
    for name, text in files.items():
        stem, ending = name.rsplit("_", 1)
        (folder / f"a/{stem.replace('_', '-')}.{ending}").write_text(text, encoding="utf-8")
    out = folder / f"out-{len(list(folder.glob('out-*')))}"
    code = main([str(_plan(folder, runs=runs)), "--out", str(out)])
    return code, (out if code == 0 else out.with_name(f"{out.name}.partial")) / "runs/file/1"


# Code of a decompiler that puts an address together: a name, and the text after the value.
CODE = 'strcat(buf, "api_key="); strcat(buf, key); strcat(buf, "&id="); p(b, "password=", k, "&");'
YARA = r"""
rule a { strings:
  $a = /http:\/\/.{4,40}\/gate/
  $b = /https:\/\/[a-z0-9.-]+\/gate/ nocase
  $c = "api_key=" ascii wide
  $d = "&id=" ascii
  $e = /access_token=[a-z0-9]{32}/
condition: any of them }
"""
SURICATA = (
    r'alert http any any -> any any (msg:"x"; content:"api_key="; http_uri; content:"&id=";'
    r' pcre:"/http:\/\/.*\.php/"; pcre:"/client_secret=/U"; sid:1;)'
)
SIGMA = """
detection:
  selection:
    CommandLine|contains: ['--api-key ', 'x api_key=', '&id=']
    Url|re: 'http:\\/\\/.*\\/gate\\.php'
  condition: selection
"""


def test_the_rules_and_the_code_of_a_run_are_published_as_they_are(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    nested = json.dumps({"code": CODE})
    texts = (CODE, nested, json.dumps({"out": nested}), nested.replace('\\"', "\\u0022"))
    texts += (
        json.dumps({"out": texts[3]}),
        "access_token=\\u0000\\u0000\\u0000",
        YARA,
        SURICATA,
        SIGMA,
    )
    written = {
        "report_md": "\n".join((*texts, r'b"api_key=\x00\x00\x00\x00"', "")),
        "evidence_json": json.dumps({"items": [{"structured": text} for text in texts]}),
        "usage_json": json.dumps({"calls": 1, "note": nested}),
        "signatures_yara_yar": YARA,
        "signatures_suricata_rules": SURICATA,
        "signatures_sigma_yml": SIGMA,
    }
    code, copy = _public(tmp_path, two_runs, **written)
    assert code == 0
    for name in ("report.md", "evidence.json", "usage.json"):
        assert (copy / name).read_text("utf-8") == written[name.replace(".", "_")]
    assert (copy / "signatures-yara.yar").read_text("utf-8") == YARA
    assert (copy / "signatures-suricata.rules").read_text("utf-8") == SURICATA
    assert (copy / "signatures-sigma.yml").read_text("utf-8") == SIGMA


# Each way to write a character out that ``undone`` knows.
WRITTEN: dict[str, Callable[[str], str]] = {
    "x": lambda c: f"\\x{ord(c):02x}",
    "u": lambda c: f"\\u{ord(c):04x}",
    "u twice": lambda c: f"\\\\u{ord(c):04X}",
    "U": lambda c: f"\\U{ord(c):08x}",
    "octal": lambda c: f"\\{ord(c):03o}",
    "percent": lambda c: f"%{ord(c):02X}",
    "percent twice": lambda c: f"%25{ord(c):02x}",
    "percent u": lambda c: f"%u{ord(c):04x}",
    "entity": lambda c: f"&#{ord(c)};",
    "entity by hex": lambda c: f"&#x{ord(c):x};",
    "entity twice": lambda c: f"&amp;#{ord(c)};",
}
SECRET = lowercase_body(24)


@pytest.mark.parametrize("way", WRITTEN)
def test_what_is_written_out_is_replaced_or_refused_and_its_look_alike_stays(
    tmp_path: Path, two_runs: list[dict[str, str]], monkeypatch: pytest.MonkeyPatch, way: str
) -> None:
    monkeypatch.setattr(Path, "home", lambda: PurePosixPath("/home/someone"))

    def write(text: str) -> str:
        return "".join(c if c.isalnum() else WRITTEN[way](c) for c in text)

    for real in (
        *("https://evil.pl/x", "http://me@evil.sh?id=1", "evil.example.com", "a_b.example.com"),
        *("198.51.100.7", "http://[2001:db8::7]/x", "/home/someone/abc.exe"),
        *(f'api_key="{SECRET}"', f"access_token='{SECRET}'", f"Authorization: Bearer {SECRET}"),
        *(f"ftp://u:{SECRET}@h/x", f'"api_key": "{SECRET}"'),
    ):
        for held in (write(real), json.dumps({"o": f'print("{write(real)}")'})):
            code, copy = _public(tmp_path, two_runs, report_md=held)
            assert code == 1 or "<redacted>" in (copy / "report.md").read_text("utf-8"), held
    fakes = (
        *("https://.*", "http://[a-z]+", "http://.{4,40}/gate", "http://%s/x", "std::string"),
        *("Trojan.Win64.Agent", "rundll32.exe", "12:34:56", "1.2.3", "/usr/bin/id", "local_18"),
        *("api_key=", "client_secret=param_1", "api_key: ***", CODE),
    )
    held = "\n".join(write(fake) for fake in fakes)
    code, copy = _public(tmp_path, two_runs, report_md=held)
    assert (code, (copy / "report.md").read_text("utf-8")) == (0, held)


def test_a_text_written_out_over_and_over_is_read_soon_or_refused(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    """The text may come from the sample: no chain in it may keep the reader busy."""
    began = process_time()
    chains = ("%" + "25" * 60_000, "&" + "amp;" * 60_000, "\\u005c" + "u005c" * 40_000)
    for chain, code in zip(chains, (0, 0, 1), strict=True):
        (tmp_path / "a/report.md").write_text(chain, encoding="utf-8")
        plan, out = _plan(tmp_path, runs=two_runs), tmp_path / f"out-{len(chain)}"
        assert main([str(plan), "--out", str(out)]) == code
    assert "disguised text, written out more than" in capsys.readouterr().out
    assert process_time() - began < 20


def test_a_digest_that_holds_an_id_of_the_sandbox_is_no_id(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    summary = json.dumps({"detonations": [{"task_id": "a1b2c3d"}]})
    (tmp_path / "a/run-summary.json").write_text(summary, encoding="utf-8")
    note = tmp_path / "note.md"
    documents = [{"name": "note.md", "path": str(note)}]
    for text, code in (("9a1b2c3d4", 0), ("as in a1b2c3d", 1)):
        note.write_text(text, encoding="utf-8")
        plan = _plan(tmp_path, runs=two_runs, documents=documents)
        assert main([str(plan), "--out", str(tmp_path / f"out-{code}")]) == code
    assert "note.md: written as it is: a1b2c3d" in capsys.readouterr().out


def test_an_encoded_address_whose_host_is_defanged_passes(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    says = "http%3A%2F%2Fevil.example.com%2Fx, C:\\new\\table"
    (tmp_path / "a/report.md").write_text(says, encoding="utf-8")
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 0
    assert (out / "runs/file/1/report.md").read_text(encoding="utf-8") == (
        "http%3A%2F%2Fevil[.]example[.]com%2Fx, C:\\new\\table"
    )


def test_an_id_the_sandbox_gave_one_run_stands_in_no_copy(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    task = "260102-ab12cd34ef"
    summary = json.dumps({"environment": {"detonations": [{"detonation": "d1", "task_id": task}]}})
    (tmp_path / "a/run-summary.json").write_text(summary, encoding="utf-8")
    (tmp_path / "b/report.md").write_text(f"as in\\n{task}", encoding="utf-8")
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 0
    assert (out / "runs/file/2/report.md").read_text(encoding="utf-8") == "as in\\n<detonation>"
    assert task not in "".join(
        path.read_text(encoding="utf-8") for path in out.rglob("*") if path.is_file()
    )


def test_a_name_with_an_underscore_is_defanged_in_a_copy(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    (tmp_path / "a/report.json").write_text('{"file": "a_b.bin.DATA"}', encoding="utf-8")
    (tmp_path / "a/report.md").write_text("a_b.bin.DATA", encoding="utf-8")
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 0
    assert (out / "runs/file/1/report.md").read_text(encoding="utf-8") == "a_b[.]bin[.]DATA"


def test_the_run_s_summary_is_read_for_every_credential(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    summary = json.dumps({"password": password(8)})
    (tmp_path / "a/run-summary.json").write_text(summary, encoding="utf-8")
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(out)]) == 0
    copy = json.loads((out / "runs/file/1/run-summary.json").read_text(encoding="utf-8"))
    assert copy == {"password": "<redacted>"}


def test_a_json_document_is_read_as_text_too(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    """A name that stands twice leaves only its last value when the document is parsed."""
    digest = {"fingerprint": {"parts": {"settings": {"google_api_key": "ab" * 32}}}}
    secret = json.dumps(password(8))
    documents = [{"name": "c.json", "path": "c.json"}]
    plan = str(_plan(tmp_path, runs=two_runs, documents=documents))
    (tmp_path / "c.json").write_text(json.dumps(digest), encoding="utf-8")
    assert main([plan, "--out", str(tmp_path / "x")]) == 0
    twice = f'{{"password": {secret}, "password": "***"}}'
    (tmp_path / "c.json").write_text(twice, encoding="utf-8")
    capsys.readouterr()
    assert main([plan, "--out", str(tmp_path / "y")]) == 1
    said = capsys.readouterr().out
    assert "NOT FIT TO PUBLISH: c.json: credential: (not shown)" in said
    assert password(8) not in said


# A value with a character that JSON, HTML and an address each write in another way.
KNOWN = f'{password(6)}"/ü&{password(5)}'


@pytest.mark.parametrize(
    "written",
    [
        KNOWN,
        json.dumps(KNOWN),
        json.dumps(KNOWN, ensure_ascii=False),
        json.dumps(json.dumps(KNOWN)),
        quote(KNOWN),
        quote(KNOWN, safe="").lower(),
        escape(KNOWN),
    ],
    ids=["as it is", "json", "json, not ascii", "json twice", "percent", "percent, lower", "html"],
)
@pytest.mark.parametrize("where", ["copy", "about the sample", "binary", "name"])
def test_a_known_secret_refuses_the_folder_and_is_never_shown(
    tmp_path: Path,
    two_runs: list[dict[str, str]],
    capfd: pytest.CaptureFixture[str],
    written: str,
    where: str,
) -> None:
    (tmp_path / "notes").mkdir()
    file, shown = "notes/x.md", "notes/x.md"
    if where == "name":
        file = f"notes/{written.replace('/', '%2F')}.md"
        if os.name == "nt" or not (tmp_path / file).parent.exists():
            pytest.skip("no such file name there")
        shown = "notes/<redacted>"
    holds = b"" if where == "name" else written.encode() + b"\xff" * (where == "binary")
    if where == "copy":
        (tmp_path / "a/report.md").write_text(f"see {written}", encoding="utf-8")
        shown = "runs/file/1/report.md"
        holds = b""
    (tmp_path / file).write_bytes(holds)
    documents = [{"name": "notes", "path": "notes", "about_the_sample": where != "copy"}]
    binary = [file] if where == "binary" else []
    secrets = tmp_path / "secrets"
    secrets.write_text(f"{lowercase_body(20)}\n{KNOWN}\n", encoding="utf-8")
    plan = str(_plan(tmp_path, runs=two_runs, documents=documents, binary=binary))
    out = tmp_path / "out"
    assert main([plan, "--out", str(out), "--secrets", str(secrets)]) == 1
    said = "".join(capfd.readouterr())
    assert f"NOT FIT TO PUBLISH: {shown}: known secret" in said
    assert "line 2 of the list" in said
    assert "line 1 of the list" not in said
    assert not out.exists()
    for form in (KNOWN, written, password(6)):
        assert form not in said


def test_a_known_secret_that_stands_nowhere_refuses_nothing(
    tmp_path: Path, two_runs: list[dict[str, str]], capfd: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "secrets").write_text(KNOWN, encoding="utf-8")
    plan = str(_plan(tmp_path, runs=two_runs))
    out = tmp_path / "out"
    assert main([plan, "--out", str(out), "--secrets", str(tmp_path / "secrets")]) == 0
    assert password(6) not in "".join(capfd.readouterr())
    assert not any(password(6).encode() in p.read_bytes() for p in out.rglob("*") if p.is_file())


@pytest.mark.parametrize(
    ("holds", "says"),
    [
        (b"", "holds no value"),
        (b"long enough\n\nlong enough\n", "line 2: "),
        (b"long enough\n12345 \n", "line 2: "),
        (b"long enough\n\xff\xfe secret\n", "line 2: "),
        (b"long enough\rlong enough\r", "line 1: "),
    ],
    ids=["empty", "blank", "short", "no text", "other line ends"],
)
def test_a_list_of_secrets_that_cannot_be_used_writes_nothing(
    tmp_path: Path,
    two_runs: list[dict[str, str]],
    capfd: pytest.CaptureFixture[str],
    holds: bytes,
    says: str,
) -> None:
    (tmp_path / "secrets").write_bytes(holds)
    plan = str(_plan(tmp_path, runs=two_runs))
    out = tmp_path / "out"
    assert main([plan, "--out", str(out), "--secrets", str(tmp_path / "secrets")]) == 2
    said = "".join(capfd.readouterr())
    assert says in said
    assert "long enough" not in said and "12345" not in said
    assert not out.exists() and not (tmp_path / "out.partial").exists()
    assert main([plan, "--out", str(out), "--secrets", str(tmp_path / KNOWN[:6])]) == 2
    assert KNOWN[:6] not in "".join(capfd.readouterr())


def test_a_known_secret_in_another_message_is_not_shown(
    tmp_path: Path, two_runs: list[dict[str, str]], capfd: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "secrets").write_text(password(), encoding="utf-8")
    documents = [{"name": password(), "path": "none"}]
    plan = str(_plan(tmp_path, runs=two_runs, documents=documents))
    given = ["--out", str(tmp_path / "out"), "--secrets", str(tmp_path / "secrets")]
    assert main([plan, *given]) == 2
    said = "".join(capfd.readouterr())
    assert "nothing published: " in said
    assert password() not in said


@pytest.mark.parametrize(
    ("start", "end"),
    [(b"", b"\r\n"), (b"\xef\xbb\xbf", b"\r\n"), (b"\xef\xbb\xbf", b"")],
    ids=["line ends", "byte order mark", "mark and no line end"],
)
def test_a_list_of_secrets_another_editor_wrote_is_read(
    tmp_path: Path,
    two_runs: list[dict[str, str]],
    capfd: pytest.CaptureFixture[str],
    start: bytes,
    end: bytes,
) -> None:
    (tmp_path / "a/report.md").write_text(f"see {password()}", encoding="utf-8")
    (tmp_path / "secrets").write_bytes(start + password().encode() + end)
    plan = str(_plan(tmp_path, runs=two_runs))
    given = ["--out", str(tmp_path / "out"), "--secrets", str(tmp_path / "secrets")]
    assert main([plan, *given]) == 1
    assert "report.md: known secret: line 1 of the list" in capfd.readouterr().out


@pytest.mark.skipif(not Path("/dev/fd").exists(), reason="no pipe has a path there")
def test_the_known_secrets_may_come_from_a_pipe(
    tmp_path: Path, two_runs: list[dict[str, str]], capfd: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "a/report.md").write_text(f"see {password()}", encoding="utf-8")
    plan = str(_plan(tmp_path, runs=two_runs))
    read, write = os.pipe()
    try:
        os.write(write, password().encode() + b"\n")
        os.close(write)
        given = ["--out", str(tmp_path / "out"), "--secrets", f"/dev/fd/{read}"]
        assert main([plan, *given]) == 1
    finally:
        os.close(read)
    assert "report.md: known secret: line 1 of the list" in capfd.readouterr().out


def test_a_secret_in_a_json_field_leaves_a_copy_and_refuses_the_rest(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    held = {"password": password(8)}
    (tmp_path / "a/events.json").write_text(json.dumps([held]), encoding="utf-8")
    (tmp_path / "c.json").write_text(json.dumps(held), encoding="utf-8")
    assert main([str(_plan(tmp_path, runs=two_runs)), "--out", str(tmp_path / "x")]) == 0
    copy = json.loads((tmp_path / "x/runs/file/1/events.json").read_text(encoding="utf-8"))
    assert copy == [{"password": "<redacted>"}]
    document = {"documents": [{"name": "c.json", "path": "c.json"}]}
    for at, part, file in (("y", document, "c.json"), ("z", {"about": held}, "runs.json")):
        plan = str(_plan(tmp_path, **({"runs": two_runs} | part)))
        assert main([plan, "--out", str(tmp_path / at)]) == 1
        said = capsys.readouterr().out
        assert f"NOT FIT TO PUBLISH: {file}: credential: (not shown)" in said
        assert password(8) not in said


@pytest.mark.parametrize("path", ["keys", "keys/key.md"])
def test_a_document_about_the_sample_may_state_the_password_the_sample_asks_for(
    tmp_path: Path, two_runs: list[dict[str, str]], path: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nothing else may stand there: a key of whoever ran the platform still refuses the folder."""
    key = tmp_path / "keys/key.md"
    key.parent.mkdir()
    asks = f"It starts only with --password {password()}"
    key.write_text(asks, encoding="utf-8")
    document: dict[str, Any] = {"name": path, "path": path}

    def publish(out: str, **more: Any) -> int:
        plan = _plan(tmp_path, runs=two_runs, documents=[document | more])
        return main([str(plan), "--out", str(tmp_path / out)])

    assert publish("strict") == 1
    assert "NOT FIT TO PUBLISH: keys/key.md: credential: (not shown)" in capsys.readouterr().out
    assert publish("said", about_the_sample=True) == 0
    assert "read as a report: keys/key.md" in capsys.readouterr().out
    assert (tmp_path / "said/keys/key.md").read_text(encoding="utf-8") == asks
    key.write_text(f"{asks}\napi_key={lowercase_body(24)}", encoding="utf-8")
    assert publish("mixed", about_the_sample=True) == 1


def test_the_other_documents_of_a_plan_are_read_for_every_credential(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("key.md", "notes.md"):
        (tmp_path / name).write_text(f"--password {password()}", encoding="utf-8")
    documents: list[dict[str, Any]] = [
        {"name": "key.md", "path": "key.md", "about_the_sample": True},
        {"name": "notes.md", "path": "notes.md"},
    ]
    plan = _plan(tmp_path, runs=two_runs, documents=documents)
    assert main([str(plan), "--out", str(tmp_path / "out")]) == 1
    refused = [line for line in capsys.readouterr().out.splitlines() if line.startswith("NOT FIT")]
    assert refused == ["NOT FIT TO PUBLISH: notes.md: credential: (not shown)"]


@pytest.mark.parametrize("holds", ["a password".encode("utf-16"), b"a\x00b", b"\x1f\x8b\x08"])
def test_a_document_that_is_no_text_is_refused_or_named_as_not_read(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str], holds: bytes
) -> None:
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes/x.bin").write_bytes(holds)
    parts: dict[str, Any] = {"runs": two_runs, "documents": [{"name": "n", "path": "notes"}]}
    out = tmp_path / "out"
    assert main([str(_plan(tmp_path, **parts)), "--out", str(out)]) == 2
    assert "x.bin: not UTF-8 text" in capsys.readouterr().out
    parts["binary"] = ["n/x.bin"]
    assert main([str(_plan(tmp_path, **parts)), "--out", str(out)]) == 0
    assert "not read, named as binary: n/x.bin" in capsys.readouterr().out
    parts["documents"][0]["about_the_sample"] = True
    assert main([str(_plan(tmp_path, **parts)), "--out", str(tmp_path / "marked")]) == 0
    assert "read as a report" not in capsys.readouterr().out
    assert (out / "n/x.bin").read_bytes() == holds
    assert json.loads((out / "runs.json").read_text(encoding="utf-8"))["not_read"] == ["n/x.bin"]


def test_a_binary_document_with_a_server_id_is_refused(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    (tmp_path / "x.bin").write_bytes(b"\xff" + JOBS[0].encode())
    documents = [{"name": "x.bin", "path": "x.bin"}]
    plan = _plan(tmp_path, runs=two_runs, documents=documents, binary=["x.bin"])
    assert main([str(plan), "--out", str(tmp_path / "out")]) == 1


def test_a_server_id_in_a_file_s_name_is_refused(
    tmp_path: Path, two_runs: list[dict[str, str]], capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "notes").mkdir()
    (tmp_path / f"notes/{JOBS[0]}.md").write_text("read me", encoding="utf-8")
    plan = _plan(tmp_path, runs=two_runs, documents=[{"name": "notes", "path": "notes"}])
    assert main([str(plan), "--out", str(tmp_path / "out")]) == 1
    said = capsys.readouterr().out
    assert "NOT FIT TO PUBLISH: notes/<job>.md: server id in the file's name" in said


@pytest.mark.skipif(os.name == "nt", reason="a link needs a right of its own there")
@pytest.mark.parametrize("to", ["plan.json", "nowhere", "a"])
def test_a_link_in_a_document_folder_is_refused(
    tmp_path: Path, two_runs: list[dict[str, str]], to: str
) -> None:
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes/x.md").symlink_to(tmp_path / to)
    plan = _plan(tmp_path, runs=two_runs, documents=[{"name": "notes", "path": "notes"}])
    assert main([str(plan), "--out", str(tmp_path / "out")]) == 2
    assert not (tmp_path / "out.partial").exists()


@pytest.mark.skipif(os.name == "nt", reason="no execute bit there")
def test_a_script_can_still_be_run_from_the_folder_and_the_archive(
    tmp_path: Path, two_runs: list[dict[str, str]]
) -> None:
    for name, mode in (("go.sh", 0o775), ("read.md", 0o666)):
        (tmp_path / name).write_text("x", encoding="utf-8")
        (tmp_path / name).chmod(mode)
    documents = [{"name": name, "path": name} for name in ("go.sh", "read.md")]
    out, archive = tmp_path / "out", tmp_path / "all.tar.xz"
    plan = str(_plan(tmp_path, runs=two_runs, documents=documents))
    assert main([plan, "--out", str(out), "--archive", str(archive)]) == 0
    assert (out / "go.sh").stat().st_mode & 0o777 == 0o755
    with tarfile.open(archive) as tar:
        assert tar.getmember("out/go.sh").mode == 0o755
        assert tar.getmember("out/read.md").mode == 0o644
