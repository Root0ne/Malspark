"""Build the question what a stored run's verdict rests on, count and price it, send nothing.

    python scripts/replay/verdict_grounds.py <run dir> [<run dir> ...] [--model NAME]
        [--window TOKENS] [--reply TOKENS] [--write DIR]

The question is the run's own (``reporting.verdict_grounds``), built from the stored
answers of the analysts, the negotiation log, the triage pack of the stored ledger and the
stored verdict. The run state and the evidence summary are not stored as the judge read them,
so the question here is shorter than the run's by those.

``usd expected`` is one request with an answer of a judge's usual length. ``usd at most`` is the
question and the one question back, each at the densest text, with every prompt token at its
dearest price and an answer as long as ``--reply`` allows. A look into an entry
(``read_evidence``) is a request more and in neither; a run's spend ceiling bounds them all.

``--write`` keeps the question as text, a file a run; it holds the sample's text. The stored run
is only read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
# What a judge's answer runs to with its reasoning, the mean over stored runs' judge calls.
ANSWER_TOKENS = 5_500
# The model's window and the longest answer of a judge call, where none is named.
WINDOW_TOKENS, REPLY_TOKENS = 1_000_000, 128_000


def question_of(run: Path, window: int, reply: int) -> tuple[str, bool, str]:
    """The question over the stored run, whether it shows a part, and the verdict asked about."""
    from scripts.replay.agreement_round import _ledger_inputs
    from scripts.replay.checked_techniques import _bundle, _isr_reports
    from scripts.replay.statement_round import CHARS_PER_TOKEN
    from scripts.replay.stored import read_run

    from malspark.agents.judge_agent import decided_from
    from malspark.llm.context_window import derive_tool_output_chars
    from malspark.pipeline.triage_pack import pack_block_and_index_chars, pack_entries
    from malspark.reporting.verdict_grounds import can_be_asked
    from malspark.schemas.stix_models import Bundle

    stored = read_run(run)
    raw = _bundle(run)
    report = stored.report or {}
    verdict = str(report.get("verdict") or stored.byjob.get("verdict") or "")
    if raw is None or not can_be_asked(verdict):
        raise SystemExit(f"{run}: no stored verdict of the judge")
    ledger, _entries, _items = _ledger_inputs(run)
    room = derive_tool_output_chars(window_tokens=window, reply_tokens=reply)
    log = stored.byjob.get("negotiation_log")
    history = log if isinstance(log, list) else (log or {}).get("discussion_history") or []
    shown = decided_from(
        Bundle.model_validate(raw),
        verdict,
        reports=stored.agent_reports,
        isr_reports=_isr_reports(run)[0],
        history=history,
        sample=report.get("identity"),
        facts_block=pack_block_and_index_chars(pack_entries(ledger), room)[0],
        reads=True,
    )
    text, part, _facts = shown.text(max(0, int((window - reply) * CHARS_PER_TOKEN) - shown.fixed()))
    return text, part, verdict


def priced(question: str, model: str, reply: int) -> dict[str, Any]:
    """The size of ``question`` and what it costs, at the platform's price table."""
    from scripts.replay.statement_round import CHARS_PER_TOKEN, CHARS_PER_TOKEN_DENSEST

    from malspark.core.spend import table_prices
    from malspark.reporting.verdict_grounds import _ROOM_FOR_A_SECOND, GROUNDS_SYSTEM

    chars = len(GROUNDS_SYSTEM) + len(question)
    tokens = int(chars / CHARS_PER_TOKEN)
    densest = int(chars / CHARS_PER_TOKEN_DENSEST)
    out: dict[str, Any] = {
        "characters": chars,
        "input_tokens": tokens,
        "input_tokens at the densest": densest,
        "output_tokens assumed": ANSWER_TOKENS,
    }
    price = table_prices().get(model)
    if price is None:
        return {**out, "usd": f"no price is known for {model}"}

    def cost(sent: int, answered: int) -> float:
        usage = {"input_tokens": sent, "output_tokens": answered}
        return float(price.for_admission(sent).cost(usage))

    again = densest + int(_ROOM_FOR_A_SECOND / CHARS_PER_TOKEN_DENSEST)
    out["usd expected"] = round(cost(tokens, ANSWER_TOKENS), 4)
    out["usd at most"] = round(cost(densest, reply) + cost(again, reply), 4)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("runs", nargs="+", type=Path, metavar="RUN")
    parser.add_argument("--model", default="claude-haiku-5-5")
    parser.add_argument("--window", type=int, default=WINDOW_TOKENS)
    parser.add_argument("--reply", type=int, default=REPLY_TOKENS)
    parser.add_argument("--write", type=Path, metavar="DIR")
    args = parser.parse_args(argv)
    for run in args.runs:
        name = "-".join(run.resolve().parts[-2:])
        question, part, verdict = question_of(run, args.window, args.reply)
        row = {"run": name, "verdict": verdict, "a part is shown": part}
        print(json.dumps({**row, **priced(question, args.model, args.reply)}, ensure_ascii=False))
        if args.write is not None:
            args.write.mkdir(parents=True, exist_ok=True)
            (args.write / f"{name}.txt").write_text(question, encoding="utf-8")
    print("nothing was sent")
    return 0


if __name__ == "__main__":
    for _path in (str(_ROOT), str(_ROOT / "src")):
        sys.path.insert(0, _path)
    raise SystemExit(main())
