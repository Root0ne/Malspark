"""The evidence of a set of benchmark runs, as one folder a release carries.

``publish_evidence`` writes the copies of one scored run that the docs link. A
study over several runs owes its reader the record of every run it counts, what
the runs were scored by, and which run had which result. This step writes that
folder from a plan, a JSON file whose relative paths start at its own folder:

    {"about": {"build": "<commit>", "model": "<name>"},
     "runs": [{"name": "first-file/1", "folder": "<run folder>"}],
     "without_result": [{"name": "first-file/2", "reason": "stopped at the cost limit"}],
     "documents": [{"name": "rules.md", "path": "<file or folder>"},
                   {"name": "keys/first-file.md", "path": "<file>", "about_the_sample": true}],
     "binary": ["<the published name of a document that is not text>"],
     "redact": ["<a word not to repeat, such as a victim a ransom note names>"]}

It writes:

- ``runs/<name>/``: the run's published copies. The files ``publish_evidence``
  publishes must be there; :data:`MORE_FILES` are published where the run has
  them. Every rule of ``publish_evidence`` applies, with the server ids and the
  network indicators of all runs of the plan, so what one run quotes of another
  is replaced too;
- each document at the name the plan gives it: the answer keys, rules and
  scripts, byte for byte, so a digest stated elsewhere still holds. Of a folder
  every file, but hidden ones and ``__pycache__``; a link in it is refused. A
  document is UTF-8 text, or the plan names it under ``binary``. One that is
  ``about_the_sample``, as an answer key is, may state a password the sample
  asks for: it is read for the credentials a run's report is read for, and any
  other password in it passes too, unless ``--secrets`` names it;
- ``runs.json`` and ``runs.csv``: one row per run, the result read from the run's
  own record, and a run without a result with the reason the plan gives.
  ``about`` is what the plan states of the runs; whether it is true is not
  checked. ``not_read`` names the binary documents, whose content is not read;
- ``SHA256SUMS``: the digest of every other file of the folder.

Everything is written to ``DIR.partial`` and every file is read again
(:func:`left_over`). In a run's copy nothing may be left that a rule of
``publish_evidence`` would still replace, nor a live host, a credential or the home folder
written with an HTML entity, an escape or percent encoding, nor a text written out more than
:data:`DEEPEST` times over, and no file at all may hold a server id, a word of
``redact``, a credential (in its name neither) or the home folder of whoever publishes:
each is named with its file, and the command exits 1. A credential is found in the forms
``publish_evidence`` lists. Only a folder that passed gets its ``SHA256SUMS`` and the
name ``DIR``; a refused one stays as ``DIR.partial``, to be looked at and deleted. A
live indicator of the runs, a path or a run tag in a document is listed and refuses
nothing: it may be what the document is about, and a document is not changed. A plan or
a run's record that cannot be used exits 2 before anything is written.

    python -m scripts.benchmark.publish_series PLAN --out DIR [--archive FILE.tar.xz]
        [--secrets FILE]

``--secrets`` names a list of values that must stand nowhere, one a line, each of
six characters or more. It is read once, so it can be a pipe (``<(command)``) and
need not be a file. A value is looked for in every file, a binary document and a
file's name included, as it is, JSON-escaped, percent-encoded, HTML-escaped and
defanged. A message names the file and the line of the list, never the value.
``--archive`` packs a folder that passed, without the owners and dates of this
machine: the same folder gives the same archive.
"""

from __future__ import annotations

import argparse
import codecs
import csv
import hashlib
import html
import json
import re
import shutil
import tarfile
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, unquote_plus

from scripts.benchmark.publish_evidence import (
    JSON_FILES,
    NOT_SHOWN,
    RUN_SUMMARY,
    TEXT_FILES,
    Sanitiser,
    is_plain_host,
    run_indicators,
    server_ids,
    undone,
    write_copies,
)
from scripts.replay.stored import FILES as REPLAYED

# What a run folder may hold beside the files the docs link: what else the run
# exports, what it cost, and every file a replay of the run reads.
MORE_FILES = (
    "signatures-yara.yar",
    "signatures-sigma.yml",
    "signatures-suricata.rules",
    "iocs.json",
    "usage.json",
    *(name for name in REPLAYED if name not in JSON_FILES),
)
# The rules that write an address so that it opens nothing.
_OF_AN_ADDRESS = frozenset({"url", "indicator", "host", "ipv4", "ipv6"})
# The rules whose match in a document refuses the folder, and those only listed.
REFUSED_IN_DOCUMENTS = frozenset({"server id", "word", "credential", "setting"})
LISTED_IN_DOCUMENTS = frozenset({"indicator", "local path", "run name", "former name"})

# Every file of a run that may be published.
PUBLISHED = (*TEXT_FILES, *JSON_FILES, *MORE_FILES)
# The fewest characters of a known secret; a shorter one stands in any text by chance.
SHORTEST_SECRET = 6
# How many times over a text may be written out; one that goes deeper is refused.
DEEPEST = 12
_JSON_ESCAPE = re.compile(r"((?:\\u[0-9a-fA-F]{4})+)|\\([\"\\/bfnrt])")

COLUMNS = (
    "run",
    "verdict",
    "confidence",
    "published_indicators",
    "published_techniques",
    "cost_usd",
    "model_calls",
    "seconds",
    "started",
    "no_result_because",
)
# What the step writes itself, where no document may stand.
OWN = frozenset({"runs", "runs.json", "runs.csv", "SHA256SUMS"})
_PART = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_NAME = re.compile(rf"{_PART}(?:/{_PART})*")


class PlanError(ValueError):
    """The plan cannot be used; nothing was written."""


def read_plan(path: Path) -> dict[str, Any]:
    """The plan with each name checked and each path resolved and found."""
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise PlanError(f"{path}: {exc}") from exc
    known = {"about", "runs", "without_result", "documents", "binary", "redact"}
    if not isinstance(plan, dict) or not plan.get("runs") or set(plan) - known:
        raise PlanError(f"{path}: a plan has runs, and beside them only {', '.join(sorted(known))}")
    for key in ("runs", "without_result", "documents"):
        rows = plan.get(key, [])
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise PlanError(f"{path}: {key} is a list of objects")
    for key in ("redact", "binary"):
        words = plan.get(key, [])
        if not isinstance(words, list) or not all(isinstance(word, str) for word in words):
            raise PlanError(f"{path}: {key} is a list of words")
    runs = {_name(row): _found(path, row, "folder") for row in plan["runs"]}
    documents = {_name(row): _found(path, row, "path") for row in plan.get("documents", [])}
    without = {_name(row): dict(row) for row in plan.get("without_result", [])}
    given = [*plan["runs"], *plan.get("without_result", [])]
    if len(runs | without) < len(given) or len(documents) < len(plan.get("documents", [])):
        raise PlanError(f"{path}: a name stands twice")
    for name in documents:
        if name.split("/")[0] in OWN:
            raise PlanError(f"{name}: the step writes this itself")
        above = [parent.as_posix() for parent in PurePosixPath(name).parents]
        if documents.keys() & set(above):
            raise PlanError(f"{name}: stands inside another document of the plan")
    for name, row in without.items():
        if not str(row.get("reason") or "").strip():
            raise PlanError(f"{name}: no result and no reason")
        if unknown := set(row) - {"name", "reason", *COLUMNS}:
            raise PlanError(f"{name}: no such column: {', '.join(sorted(unknown))}")
    for name, folder in runs.items():
        for parent in PurePosixPath(name, "x").parents:
            if parent.parent.as_posix() in runs and parent.name in PUBLISHED:
                raise PlanError(f"{name}: stands where a file of another run does")
        if other := [n for n, f in runs.items() if n < name and f == folder]:
            raise PlanError(f"{name}: the same folder as {other[0]}")
        _check_run(name, folder)
    files = {
        f"{name}/{inner}" if inner else name: file
        for name, given in documents.items()
        for inner, file in _document_files(name, given)
    }
    of_the_sample = {
        _name(row) for row in plan.get("documents", []) if _flag(row, "about_the_sample")
    }
    binary = plan.get("binary", [])
    if unknown := set(binary) - files.keys():
        raise PlanError(f"binary: no such document: {', '.join(sorted(unknown))}")
    for name, file in files.items():
        if name not in binary and _text_of(file) is None:
            raise PlanError(f"document {file.name}: not UTF-8 text, and not named under binary")
    return {
        "about": plan.get("about", {}),
        "runs": runs,
        "without_result": without,
        "folders": list(documents.values()),
        "documents": files,
        "about_the_sample": sorted(
            name
            for name in files
            if name not in binary
            and of_the_sample & {name, *(p.as_posix() for p in PurePosixPath(name).parents)}
        ),
        "binary": sorted(binary),
        "redact": [word for word in plan.get("redact", []) if word.strip()],
    }


def read_secrets(path: Path) -> list[str]:
    """The values of the list at ``path``, read once; no error repeats one.

    A byte order mark at its start is none of the first value. A control character
    in a value is refused: it is a line end this reader does not take for one.
    """
    try:
        lines = path.read_bytes().removeprefix(codecs.BOM_UTF8).split(b"\n")
    except OSError as exc:
        raise PlanError(f"--secrets: cannot be read: {type(exc).__name__}") from None
    if not lines[-1].strip():
        lines.pop()
    if not lines:
        raise PlanError("--secrets: the list holds no value")
    secrets = []
    for number, line in enumerate(lines, 1):
        value = line.decode("utf-8", errors="replace").strip()
        if len(value) < SHORTEST_SECRET or "\ufffd" in value or not value.isprintable():
            raise PlanError(
                f"--secrets: line {number}: blank, shorter than {SHORTEST_SECRET} characters,"
                " with a control character or not UTF-8 text"
            )
        secrets.append(value)
    return secrets


def _name(row: Mapping[str, Any]) -> str:
    """A name that stays inside the folder: plain parts joined by ``/``."""
    name = str(row.get("name") or "")
    if not _NAME.fullmatch(name):
        raise PlanError(f"not a name to publish under: {name!r}")
    return name


def _flag(row: Mapping[str, Any], key: str) -> bool:
    if not isinstance(given := row.get(key, False), bool):
        raise PlanError(f"{row.get('name')}: {key} is true or false")
    return given


def _found(plan: Path, row: Mapping[str, Any], key: str) -> Path:
    given = str(row.get(key) or "")
    path = (plan.parent / given).resolve()
    if not given or not path.exists():
        raise PlanError(f"{row.get('name')}: no such {key}: {given!r}")
    return path


def _check_run(name: str, folder: Path) -> None:
    """Refuses a run that lacks a file, or whose records the step could not read later."""
    missing = [file for file in TEXT_FILES + JSON_FILES if not (folder / file).is_file()]
    if missing:
        raise PlanError(f"{name}: {folder} lacks {', '.join(missing)}")
    for file in PUBLISHED:
        path = folder / file
        try:
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                if file.endswith(".json"):
                    json.loads(text)
        except (OSError, ValueError, RecursionError) as exc:
            raise PlanError(f"{name}: {path}: cannot be read: {type(exc).__name__}") from exc
    try:
        server_ids(folder)
        run_indicators(folder)
        result_row(name, folder)
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise PlanError(f"{name}: {folder}: a record has not the form of a run's: {exc}") from exc


def _document_files(name: str, given: Path) -> Iterator[tuple[str, Path]]:
    """The files of a document with their names below it; ``""`` for a single file."""
    if given.is_file():
        yield "", given
        return
    for path in sorted(given.rglob("*")):
        inside = path.relative_to(given)
        if any(part.startswith(".") or part == "__pycache__" for part in inside.parts):
            continue
        if path.is_symlink():
            raise PlanError(f"document {name}: holds a link: {path.name}")
        if path.is_file():
            yield inside.as_posix(), path


def _text_of(path: Path) -> str | None:
    """The text of a file, ``None`` where it is not UTF-8 or holds a NUL."""
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return None
    except OSError as exc:
        raise PlanError(f"{path.name}: cannot be read: {type(exc).__name__}") from exc
    return None if "\0" in text else text


def check_place(plan: Mapping[str, Any], out: Path, archive: Path | None) -> Path:
    """The folder to write to before ``out`` has passed; refuses a place that cannot be used."""
    partial = out.with_name(f"{out.name}.partial")
    for folder in (out, partial):
        if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
            raise PlanError(f"{folder} is not a new or empty folder")
    for source in (*plan["runs"].values(), *plan["folders"]):
        if out.is_relative_to(source):
            raise PlanError(f"{out} would stand inside {source}, which is published")
    if archive and archive.is_relative_to(out):
        raise PlanError(f"{archive} would stand inside the folder it packs")
    if archive and (archive.is_dir() or not archive.parent.is_dir()):
        raise PlanError(f"{archive}: no such folder, or a folder itself")
    return partial


def result_row(name: str, run: Path) -> dict[str, Any]:
    """What the run's own record says came of it."""

    def held(file: str) -> dict[str, Any]:
        path = run / file
        data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        return data if isinstance(data, dict) else {}

    report, usage, job, iocs = map(held, ("report.json", "usage.json", "job.json", "iocs.json"))
    items = iocs.get("items")
    return dict.fromkeys(COLUMNS) | {
        "run": name,
        "verdict": report.get("verdict"),
        "confidence": report.get("overall_confidence"),
        "published_indicators": None
        if items is None
        else sum(item.get("published") is True for item in items),
        "published_techniques": len(held("mitre.json").get("techniques") or []),
        "cost_usd": (usage.get("spend") or {}).get("spent_usd"),
        "model_calls": usage.get("calls"),
        "seconds": job.get("duration_seconds"),
        "started": job.get("started_at"),
    }


def publish_series(plan: Mapping[str, Any], out: Path) -> Sanitiser:
    """Writes the folder but its digests; returns the sanitiser with what it replaced."""
    ids: dict[str, str] = {}
    indicators: frozenset[str] = frozenset()
    for run in plan["runs"].values():
        ids |= server_ids(run)
        indicators |= run_indicators(run)
    sanitiser = Sanitiser(ids, indicators, plan["redact"])
    rows: list[dict[str, Any]] = []
    for name, run in plan["runs"].items():
        more = [file for file in MORE_FILES if (run / file).is_file()]
        write_copies(run, out / "runs" / name, sanitiser, (*TEXT_FILES, *JSON_FILES, *more))
        rows.append(result_row(name, run))
    for name, row in plan["without_result"].items():
        stated = {key: value for key, value in row.items() if key in COLUMNS}
        rows.append(
            dict.fromkeys(COLUMNS) | stated | {"run": name, "no_result_because": row["reason"]}
        )
    for name, path in plan["documents"].items():
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        target.chmod(_mode(path.stat().st_mode))
    rows.sort(key=lambda row: str(row["run"]))
    index: dict[str, Any] = {"about": plan["about"], "runs": rows}
    if plan["binary"]:
        index["not_read"] = plan["binary"]
    text = json.dumps(index, indent=1, ensure_ascii=False)
    (out / "runs.json").write_text(text + "\n", encoding="utf-8")
    with (out / "runs.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return sanitiser


def finish(partial: Path, out: Path) -> None:
    """Writes the digests of a folder that passed and gives it its name."""
    sums = "".join(f"{_digest(path)}  {name}\n" for name, path in _files(partial))
    (partial / "SHA256SUMS").write_text(sums, encoding="utf-8")
    if out.exists():
        out.rmdir()
    partial.rename(out)


def _mode(mode: int) -> int:
    """The mode a file is published with: only whether its owner may run it is kept."""
    return 0o755 if mode & 0o100 else 0o644


def _files(folder: Path) -> Iterator[tuple[str, Path]]:
    """Every file below ``folder`` with its name from there, in the order of the names."""
    files = {path.relative_to(folder).as_posix(): path for path in folder.rglob("*")}
    yield from ((name, files[name]) for name in sorted(files) if files[name].is_file())


def _digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _bytes_of(match: re.Match[str]) -> str:
    """The UTF-8 bytes a JSON escape stands for, each as one character."""
    if short := match.group(2):
        return str(json.loads(f'"\\{short}"'))
    units = bytes.fromhex(match.group(1).replace("\\u", ""))
    return units.decode("utf-16-be", "replace").encode().decode("latin-1")


# What undoes one way of writing a value, in text that holds each byte as one character.
_DECODERS: tuple[Callable[[str], str], ...] = (
    lambda text: _JSON_ESCAPE.sub(_bytes_of, text),
    lambda text: unquote(text, "latin-1"),
    lambda text: unquote_plus(text, "latin-1"),
    html.unescape,
    lambda text: text.replace("[.]", ".").replace("[:]", ":").replace("hxxp", "http"),
)


def known_secrets(raw: bytes, secrets: Sequence[str]) -> list[int]:
    """The lines of the list whose value stands in ``raw``, however it is written there.

    Each way of writing is undone alone, then each after the other, twice.
    """
    if not secrets:
        return []
    values = [value.encode().decode("latin-1") for value in secrets]
    found: set[int] = set()

    def read(text: str) -> str:
        found.update(line for line, value in enumerate(values, 1) if value in text)
        return text

    text = read(raw.decode("latin-1"))
    for decode in _DECODERS:
        read(decode(text))
    for decode in _DECODERS * 2:
        text = read(decode(text))
    return sorted(found)


def _without(text: str, secrets: Sequence[str]) -> str:
    """``text`` for the screen: no known secret, and nothing that holds one in another form."""
    for value in sorted(secrets, key=len, reverse=True):
        text = text.replace(value, "<redacted>")
    return "(holds a known secret, not shown)" if known_secrets(text.encode(), secrets) else text


def left_over(
    out: Path,
    wrote: Sanitiser,
    binary: Collection[str] = (),
    of_the_sample: Collection[str] = (),
    secrets: Sequence[str] = (),
) -> tuple[list[str], list[str]]:
    """What makes the folder unfit to publish, and what is only listed.

    Each line is ``<file>: <rule>: <value>``. The server ids and the home folder
    are looked for in the file as it is; everything else is what the rules of
    ``wrote`` would still replace. A credential and a word of the plan's
    ``redact`` are not repeated, in a file's name neither. Of a document of
    ``binary`` only the name is read, and its bytes for the ids, the words and the
    ``secrets``. A document of ``of_the_sample`` is read for the credentials of a
    run's report. A JSON document is read by value and, for what refuses it, as text.
    """
    refused: list[str] = []
    listed: list[str] = []
    home = str(Path.home())
    for name, path in _files(out):
        in_name = wrote.fresh()
        shown = in_name.text(name)
        found = {rule for rule, _ in in_name.counts} & REFUSED_IN_DOCUMENTS
        refused += [f"{shown}: {rule} in the file's name" for rule in sorted(found)]
        shown = shown if found else name
        if lines := known_secrets(name.encode("utf-8", "surrogateescape"), secrets):
            shown = "/".join(
                "<redacted>"
                if known_secrets(part.encode("utf-8", "surrogateescape"), secrets)
                else part
                for part in shown.split("/")
            )
            refused += [
                f"{shown}: known secret in the file's name: line {line} of the list"
                for line in lines
            ]
        refused += [
            f"{shown}: known secret: line {line} of the list"
            for line in known_secrets(path.read_bytes(), secrets)
        ]
        text = _text_of(path)
        if text is None and name not in binary:
            refused.append(f"{shown}: not UTF-8 text")
        raw = path.read_bytes().decode("latin-1") if text is None else text
        for value in (*wrote.ids_in(raw), *([home] if len(home) > 3 and home in raw else [])):
            refused.append(f"{shown}: written as it is: {value}")
        if text is None:
            if wrote.words and wrote.words.search(raw):
                refused.append(f"{shown}: word: (not shown)")
            continue
        copy = name.startswith("runs/")
        file = PurePosixPath(name).name
        again = wrote.fresh()
        if copy or name in of_the_sample:
            again = again.for_file(file if copy else TEXT_FILES[0])
        try:
            data = json.loads(text) if name.endswith(".json") else None
        except (ValueError, RecursionError):  # a document may be JSON in lines, or none
            data = None
        if data is None:
            again.text(text, html=name.endswith(".html"))
        elif copy and file == RUN_SUMMARY:
            again.run_summary(data)
        else:
            again.json(data)
            if not copy:
                again.counts.update(_refused_as_text(text, again))
        for rule, value in sorted(again.counts):
            line = f"{shown}: {rule}: {'(not shown)' if rule in NOT_SHOWN else value}"
            if copy or rule in REFUSED_IN_DOCUMENTS:
                refused.append(line)
            elif rule in LISTED_IN_DOCUMENTS:
                listed.append(line)
        if copy:
            refused += [
                f"{shown}: disguised {what}" for what in _disguised(data or text, again, home)
            ]
    return refused, listed


def _refused_as_text(text: str, read: Sanitiser) -> Counter[tuple[str, str]]:
    """What refuses a JSON document read as text by the rules of ``read``, which has read it
    by value: a name that stands twice in an object leaves only its last value there."""
    for digest in read.digests:
        text = text.replace(digest, "")
    again = read.fresh()
    again.text(text)
    return Counter({k: n for k, n in again.counts.items() if k[0] in REFUSED_IN_DOCUMENTS})


def _strings(value: Any) -> Iterator[str]:
    """Every string of a JSON value, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from _strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _strings(inner)


def _disguised(held: Any, read: Sanitiser, home: str) -> list[str]:
    """The live hosts, the credentials and the ``home`` folder a text holds behind an HTML
    entity, an escape or percent encoding, by the rules of ``read``; of a credential not the
    value."""
    found: set[str] = set()
    for text in _strings(held):
        plain, flat = _flat(text)
        if not flat:
            found.add(f"text, written out more than {DEEPEST} times over")
        if plain != text:
            if len(home) > 3 and home in plain:
                found.add("home folder")
            again = read.fresh()
            again.text(plain)
            found.update(f"host: {value}" for rule, value in again.counts if _is_live(rule, value))
            # Which quote ends a string says whether a value follows a name.
            nested, _ = _flat(text, nested=True)
            if read.holds_a_credential(nested):
                found.add("credential: (not shown)")
    return sorted(found)


def _flat(text: str, nested: bool = False) -> tuple[str, bool]:
    """``text`` undone until nothing changes, at most :data:`DEEPEST` times, and whether
    nothing is left to undo."""
    plain, once, times = "", text, 0
    while once != plain and times <= DEEPEST:
        plain, once, times = once, undone(once, nested), times + 1
    return plain, once == plain


def _is_live(rule: str, value: str) -> bool:
    """Whether what a rule would replace opens an address: a URL opens none whose host is
    defanged or a pattern."""
    return rule in _OF_AN_ADDRESS and (rule != "url" or is_plain_host(value.partition("//")[2]))


def pack(folder: Path, archive: Path) -> str:
    """Packs ``folder`` into ``archive`` and returns the archive's digest."""

    def plain(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime, info.mode = 0, _mode(info.mode)
        return info

    with tarfile.open(archive, "w:xz") as tar:
        for name, path in _files(folder):
            tar.add(path, arcname=f"{folder.resolve().name}/{name}", filter=plain)
    return _digest(archive)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("plan", type=Path, help="the plan, a JSON file")
    parser.add_argument("--out", type=Path, required=True, help="a new or empty folder")
    parser.add_argument("--archive", type=Path, help="also pack the folder into this .tar.xz")
    parser.add_argument("--secrets", type=Path, help="values that must stand nowhere, one a line")
    args = parser.parse_args(argv)
    out = args.out.resolve()
    archive = args.archive.resolve() if args.archive else None
    secrets: list[str] = []

    def say(line: str) -> None:
        print(_without(line, secrets))

    try:
        secrets += read_secrets(args.secrets) if args.secrets else []
        plan = read_plan(args.plan)
        partial = check_place(plan, out, archive)
    except (PlanError, OSError) as exc:
        say(f"nothing published: {exc}")
        return 2
    try:
        sanitiser = publish_series(plan, partial)
        refused, listed = left_over(
            partial, sanitiser, plan["binary"], plan["about_the_sample"], secrets
        )
        if not refused:
            finish(partial, out)
    except (OSError, ValueError, RecursionError) as exc:
        say(f"nothing published, {partial} is half written: {type(exc).__name__}: {exc}")
        return 2
    replaced: Counter[str] = Counter()
    for (rule, _), count in sanitiser.counts.items():
        replaced[rule] += count
    say("replaced: " + ", ".join(f"{rule} {count}" for rule, count in sorted(replaced.items())))
    for heading, lines in (
        ("not read, named as binary", plan["binary"]),
        ("read as a report", plan["about_the_sample"]),
        ("in a document as it is", listed),
        ("NOT FIT TO PUBLISH", refused),
    ):
        for line in lines:
            say(f"{heading}: {line}")
    if refused:
        say(f"nothing published; what was refused is in {partial}")
        return 1
    say(f"{len(plan['runs'])} runs, {len(plan['without_result'])} without a result: {args.out}")
    if archive:
        try:
            say(f"{pack(out, archive)}  {archive.name}")
        except OSError as exc:
            say(f"no archive: {exc}")
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
