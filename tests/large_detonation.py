"""A detonation whose signatures state more indicators than one answer has room for.

Two forms of the same record: a document that states its marks on the signature
rows, and one that lists the signatures again per task. Every value is synthetic.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from malspark.agents.evidence_recorder import result_text
from malspark.core.declared_reading import facts_record
from malspark.providers.detonation import DetonationRecord
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox_tools import read_view, sandbox_items, sandbox_report_section
from malspark.schemas.evidence import LedgerEntry, build_entry
from malspark.schemas.sandbox_document import sandbox_document

LIVE = Path(__file__).resolve().parent / "fixtures" / "sandbox" / "triage_live"
SAMPLE = "sample.exe"
SHA256 = "a" * 64
CAPE = ("cape", "cape2")
TRIAGE = ("triage", "triage", "tasks")
OWN, SHELL = 11, 40
# The id the live record itself gives the process that stands for ``OWN`` in :func:`per_task`.
OWN_IN_TASK = json.loads((LIVE / "behavioral1.json").read_text(encoding="utf-8"))["processes"][-1][
    "procid"
]
# More rows than ``SIGNATURE_ANSWER_CHARS`` has room for.
MANY = 400


def mark(pid: int | None, value: str, description: str = "Key created", **more: Any) -> Any:
    held = {"ioc": value, "description": description, **more}
    return held if pid is None else {"pid": pid, **held}


def filler(count: int = MANY, pid: int = OWN) -> list[dict[str, Any]]:
    return [
        mark(pid, f"HKEY_CURRENT_USER\\Software\\Filler\\Entry{n:04d}", "Key opened")
        for n in range(count)
    ]


def document(
    signatures: dict[str, list[Any]],
    tags: dict[str, list[str]] | None = None,
    lines: dict[int, str] | None = None,
) -> Any:
    """A document whose signature rows hold their marks, over one tree and one other process.

    ``lines`` gives a process another command line than its usual one.
    """
    processes = [
        (10, 1, SAMPLE, f"C:\\x\\{SAMPLE}"),
        (OWN, 10, "child.exe", "child.exe -a"),
        (SHELL, 2, "shell.exe", "shell.exe"),
    ]
    payload = {
        "info": {"id": 7},
        "target": {"category": "file", "file": {"name": SAMPLE, "sha256": SHA256}},
        "behavior": {
            "processes": [
                {
                    "process_id": pid,
                    "parent_id": parent,
                    "process_name": name,
                    "command_line": (lines or {}).get(pid, line),
                }
                for pid, parent, name, line in processes
            ]
        },
        "signatures": [
            {
                "name": name,
                "severity": 2,
                "description": "d",
                "ttps": (tags or {}).get(name, []),
                "data": marks,
            }
            for name, marks in signatures.items()
        ],
    }
    return sandbox_document(required_reader("cape2").read(payload, provider="cape"))


def per_task(signatures: dict[str, list[Any]]) -> Any:
    """The live record read by its own reader, its task's rows holding ``signatures``.

    ``OWN`` is a process of the sample's tree in it, ``SHELL`` one outside.
    """
    task = json.loads((LIVE / "behavioral1.json").read_text(encoding="utf-8"))
    ids = {OWN: OWN_IN_TASK, SHELL: SHELL}
    other = copy.deepcopy(task["processes"][0])
    other.update(procid=SHELL, procid_parent=2, pid=4040, ppid=4, image="C:\\x\\shell.exe")
    other.update(cmd="shell.exe", orig=False)
    task["processes"].append(other)
    rows = []
    for name, marks in signatures.items():
        listed = [{**{k: v for k, v in one.items() if k != "pid"}} for one in marks]
        for one, stated in zip(marks, listed, strict=True):
            if "pid" in one:
                stated["procid"] = ids.get(one["pid"], one["pid"])
        rows.append({"name": name, "score": 5, "indicators": listed})
    task["signatures"] = rows
    overview = json.loads((LIVE / "overview.json").read_text(encoding="utf-8"))
    overview["signatures"] = [{"name": name, "score": 5} for name in signatures]
    return sandbox_document(
        required_reader("triage").read(
            overview, provider="triage", task_id="s1", task_reports={"behavioral1": task}
        )
    )


def entry(number: int, tool: str, answer: Any, *, agent: str = "pipeline") -> LedgerEntry:
    source = "pack" if agent == "pipeline" else "sandbox"
    made = build_entry(
        entry_id=f"ev_{number:04d}",
        seq=number,
        agent=agent,
        tool=tool,
        args={},
        server=None,
        output=result_text(answer),
    )
    return made.model_copy(update={"source": source, "facts": facts_record("sandbox", tool)})


def pack_reads(report: Any, normalised_by: Any, stated: Any = None) -> list[LedgerEntry]:
    """The pack's reads of a detonation's processes and signatures."""
    return [
        entry(n, tool, {**(stated or {}), **read_view(tool, report, normalised_by)})
        for n, tool in ((14, "sandbox_processes"), (15, "sandbox_signatures"))
    ]


def raw_reads(
    report: Any, contains: str, start: int = 33, section: str = "channels"
) -> list[LedgerEntry]:
    """An analyst's reads of a part of the report as the sandbox wrote it."""
    return [
        entry(start, "sandbox_items", sandbox_items(report, section, None, contains), agent="d"),
        entry(
            start + 1,
            "sandbox_report_section",
            sandbox_report_section(report, section),
            agent="d",
        ),
    ]


def further(report: Any, normalised_by: Any, arguments: str = "-go") -> DetonationRecord:
    return DetonationRecord(
        ordinal=2, origin="agent", arguments=arguments, report=report, normalised_by=normalised_by
    )
