"""A run whose sandbox extracted something by itself, for the tests of every reader of it.

Every value is synthetic. The hidden service address is computed, so its own
checksum holds: the publish rule asks that of one.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from malspark.analysis.extracted_items import TOOL, read_extracted
from malspark.reporting.builder import MalwareReportBuilder
from malspark.reporting.models import MalwareReport, RansomNote, TechnicalAnalysis
from malspark.schemas.evidence import LedgerEntry


def onion(seed: str) -> str:
    """A version 3 hidden service name whose checksum holds."""
    key = hashlib.sha256(seed.encode()).digest()
    check = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    return base64.b32encode(key + check + b"\x03").decode().lower() + ".onion"


CHAT = f"http://{onion('chat')}"
LEAK = f"http://{onion('leak')}"
WALLET_SHOP = "https://coins.example7731.com/start"
NOTE = (
    "Your files were taken and encrypted by the synthetic team.\n\n"
    f"Talk to us here:\n{CHAT}\n\n"
    f"Buy coins at {WALLET_SHOP} and keep them on your own wallet.\n"
    + "Nothing is lost while you follow every line of this text.\n" * 80
    + f"\nThe data is published at\n{LEAK}\n"
)
NOTE_PLACE = "C:\\Users\\Public\\RESTORE.example.txt"
NOTE_ITEM: dict[str, Any] = {
    "path": NOTE_PLACE,
    "ransom_note": {"family": "synthlock", "note": NOTE, "urls": [CHAT, LEAK]},
}


def entry(entry_id: str, items: Any, detonation: str = "") -> LedgerEntry:
    """The step's ledger entry for one detonation's ``extracted``."""
    read = read_extracted({"extracted": items}, detonation=detonation)
    assert read is not None
    seq = int(entry_id.removeprefix("ev_"))
    return LedgerEntry(
        id=entry_id,
        tool=TOOL,
        agent="pipeline",
        output=json.dumps(read),
        structured=read,
        seq=seq,
        facts={"v": 1, "kind": TOOL},
    )


def report_of(
    *ledger: LedgerEntry, verdict: str = "Malware", note: RansomNote | None = None
) -> MalwareReport:
    """The report built from ``ledger``, with what the report model wrote of the note."""
    report = MalwareReportBuilder(
        file_hash="a" * 64,
        file_name="sample.exe",
        sample_path=None,
        sandbox_report={},
        reports={},
        isr_reports={},
        stix_output={"objects": []},
        run_summary={},
        discussion_history=[],
        final_decision=verdict,
        overall_confidence=0.9,
        sample_file_type="PE",
        sample_platform="windows",
        evidence_ledger=list(ledger),
    ).build_deterministic()
    if note is not None:
        report.technical_analysis = TechnicalAnalysis(ransom_note=note)
    return report
