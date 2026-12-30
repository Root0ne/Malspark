"""Run the statement check over a stored run's report and ledger, on a real model or a script.

    python scripts/replay/statement_round.py <run dir> [<run dir> ...]           count and price
    python scripts/replay/statement_round.py <run dir> --scripted hold|out       no model
    STATEMENT_ROUND_API_KEY=... python scripts/replay/statement_round.py <run dir> \
        --provider NAME --model NAME --limit-usd N --out DIR --go                paid

``--mode question`` is the default; ``reading`` reads every statement first and costs far more.

The round is the report stage's own (``reporting.statement_round``), given the stored report,
the stored ledger and the claims in force. The stored report is the one after the agreement
question, so a clause that question put into a sentence is read with it.

Without ``--go`` nothing is sent: the requests of the first pass are built, counted and priced
at the platform's price table. ``--scripted`` answers every question itself: ``hold`` finds
every statement carried and has the writer name the row shown that shares the most words with it,
``out`` finds none carried and has the writer name none.

``--go`` sends the requests under a price limit for all runs named together
(``core.spend.SpendMeter``). The key is read from the environment and never written.
Each request is held at the most it can cost, with the 40,000 tokens of output a request of the
round is sized for, and is sent with that limit. A run its limit or a fault stopped goes on with
the same command and the same ``--out``: a request ``answers.jsonl`` holds the answer of, by its
model and its own text, is not sent again, and the limit is for what is still to be sent.
``--stand-in URL`` sends to a server on 127.0.0.1 in the provider's place, with a made-up key
and no ``--go``: a test of the wire.

``--out`` gets, a directory a run: ``answers.jsonl``, every request with its raw answer and usage
as they come in and the money this start spent by then; ``changes.json``, every statement that got
an entry or stays without one, with its text and the reason; ``summary.json``; and the report and
the bundle before and after. They hold the sample's text. The stored run is only read.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import os
import re
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
KEY_VARIABLE = "STATEMENT_ROUND_API_KEY"
# What one statement's answer runs to with its reasoning, for the price of a plan: assumed.
ANSWER_TOKENS = 300
# The characters of a token of a run's record, measured over stored runs, and at the densest.
CHARS_PER_TOKEN, CHARS_PER_TOKEN_DENSEST = 2.0, 1.3

# An entry of a request with its rows, and what is none of them: the platform's own lines.
_ENTRY = re.compile(
    r"^ENTRY ([^\s,:]+)[^\n]*\n((?:(?!ENTRY |CLAIM|THE UNITS)[^\n]*\n)*)", re.MULTILINE
)
_NO_ROW = ("counted by the platform", "searched by the platform", "head: ")


class Scripted:
    """The reporter without a model: every request kept, every statement answered alike.

    ``hold``: carried by the first row shown of an entry it names or was named for it, else no
    finding; its writer names the row shown that shares the most words with it, and nothing of it
    is missing. ``out``: not carried, by its own first words; its writer names no row.
    """

    def __init__(self, script: str) -> None:
        self.script = script
        self.degradations: list[str] = []
        self.asked: list[tuple[str, int, int]] = []

    async def ask(self, turns: list[Any], *, call: str, what: str) -> Any:
        from langchain_core.messages import AIMessage

        text = turns[-1].content
        rows = {
            entry: [row for row in held.splitlines() if row and not row.startswith(_NO_ROW)]
            for entry, held in _ENTRY.findall(text)
        }
        units = re.split(r"^UNIT (u\d+)$", text, flags=re.MULTILINE)[1:]
        answers = [self._said(*unit, rows) for unit in zip(units[::2], units[1::2], strict=True)]
        self.asked.append((call, sum(len(turn.content) for turn in turns), len(answers)))
        return AIMessage(content=json.dumps({"answers": answers}))

    def _said(self, unit: str, lines: str, rows: dict[str, list[str]]) -> dict[str, Any]:
        found = re.search(r"^SENTENCE: (.*)$", lines, re.MULTILINE)
        sentence = found.group(1) if found else ""
        if self.script == "out":
            words = " ".join(sentence.split()[:6])
            out = {"id": unit, "answer": "not_in_entry", "words": words, "rows": []}
            return out | {"missing": words}
        words_of = set(re.findall(r"\w{3,}", sentence.lower()))
        near = max(
            ((entry, row) for entry, held in rows.items() for row in held),
            key=lambda one: len(words_of & set(re.findall(r"\w{3,}", one[1].lower()))),
            default=None,
        )
        given = [{"entry": near[0], "row": f"{near[1][:190]}..."}] if near else []
        own = re.search(r"^Named for it: (.*)\.$", lines, re.MULTILINE)
        named = own is not None
        own = own or re.search(r"^cites: (.*?)(?:; its paragraph|$)", lines, re.MULTILINE)
        ids = re.findall(r"[\w-]+", own.group(1)) if own else []
        entry = next((one for one in ids if rows.get(one)), "")
        said = {"entry": entry, "row": f"{rows[entry][0][:190]}..."} if entry else {}
        if named:
            return {"id": unit, "rows": [said] if said else [], "missing": ""}
        return {"id": unit, "answer": "holds" if entry else "no_finding", "rows": given, **said}


def stored_inputs(run: Path) -> tuple[Any, Any, Any, list[Any], bool]:
    """The report, its entries, its sandbox items, the claims in force and whether the
    narrative round wrote, as the stored run has them."""
    from scripts.replay.agreement_round import _ledger_inputs
    from scripts.replay.stored import read_run

    from malspark.reporting.models import ClaimInForceRow, MalwareReport

    stored = read_run(run)
    if stored.report is None:
        raise SystemExit(f"{run}: no stored report")
    report = MalwareReport.model_validate(stored.report)
    _ledger, entries, items = _ledger_inputs(run)
    claims = list(report.claims_in_force)
    if not claims:
        claims = [
            ClaimInForceRow(
                agent=str(found.get("agent_id") or found.get("agent") or ""),
                claim_number=number,
                claim=str(claim.get("claim") or ""),
                evidence_ref=str(claim.get("evidence_ref") or ""),
            )
            for found in stored.agent_findings
            for number, claim in enumerate(found.get("claims") or [], 1)
            if isinstance(claim, dict)
        ]
    return report, entries, items, claims, bool(report.key_findings or report.executive_summary)


def model_reporter(args: argparse.Namespace, ledger: Any) -> Any:
    """The report model of ``args``, asked as the report stage asks it."""
    from malspark.core.container import REPORTER_AGENT_KEY, report_stage_budget
    from malspark.core.model_assignments import assignment_chain_for
    from malspark.core.settings_overrides import build_settings
    from malspark.llm.registry import LLMProviderRegistry
    from malspark.reporting.narrative_agent import NarrativeAgent
    from malspark.reporting.statement_questions import _OUTPUT_TOKENS

    config = build_settings({"llm.provider": args.provider})
    config.llm.judge_max_tokens = _OUTPUT_TOKENS
    settings = getattr(config.llm, args.provider)
    settings.judge_model = args.model
    settings.api_key = "stand-in" if args.stand_in else os.environ.pop(KEY_VARIABLE)
    more = {"base_url": args.stand_in} if args.stand_in else {}
    if args.effort:
        more["effort"] = args.effort
    assignment = assignment_chain_for(config, REPORTER_AGENT_KEY, role="judge")[0]
    budget = report_stage_budget(config, assignment, probe=False)
    llm = LLMProviderRegistry(config).build_model(role="judge", max_tokens=budget.tokens, **more)
    return NarrativeAgent(
        llm,
        token_ledger=ledger,
        model_label=args.model,
        output_cap=budget.tokens,
        budget_note=budget.sentence(),
        window_tokens=budget.window.tokens,
    )


def _answered(path: Path) -> dict[str, Any]:
    """The answers ``path`` keeps, each by its request; a line cut short by a stop is none."""
    out: dict[str, Any] = {}
    # Not by ``splitlines``: a text of a record may hold a separator that is no end of a row.
    for line in path.read_text(encoding="utf-8").split("\n") if path.exists() else ():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if "answer" in row:
            out[_request(row)] = row["answer"]
    return out


def _request(row: dict[str, Any]) -> str:
    return json.dumps([row.get(key) for key in ("model", "call", "turns")])


def keep_answers(reporter: Any, path: Path, spent: Callable[[], float], model: str) -> list[str]:
    """Write every request of ``reporter`` to ``model`` with its raw answer to ``path`` as it comes
    in, and what the runs have ``spent`` by then. One ``path`` holds the answer of is not sent
    again; the calls of these are listed in what is returned."""
    from langchain_core.messages import AIMessage

    ask, before = reporter.ask, _answered(path)
    again: list[str] = []
    if path.exists() and (held := path.read_bytes()) and not held.endswith(b"\n"):
        path.write_bytes(held + b"\n")

    async def _kept(turns: list[Any], *, call: str, what: str) -> Any:
        row: dict[str, Any] = {"model": model, "call": call}
        row["turns"] = [str(turn.content) for turn in turns]
        if (answer := before.get(_request(row))) is not None:
            again.append(call)
            return AIMessage(content=answer)
        begun = time.monotonic()
        try:
            reply = await ask(turns, call=call, what=what)
            row |= {"answer": reply.content, "usage": getattr(reply, "usage_metadata", None)}
            return reply
        except BaseException as exc:
            row["error"] = type(exc).__name__
            raise
        finally:
            row["seconds"] = round(time.monotonic() - begun, 1)
            row["usd spent so far"] = round(spent(), 6)
            with path.open("a", encoding="utf-8") as kept:
                kept.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")

    reporter.ask = _kept
    return again


def check(run: Path, reporter: Any, mode: str, at_once: int | None) -> tuple[Any, Any, Any]:
    """The stored report, the report after the round, and the round."""
    from malspark.reporting.statement_round import check_statements

    stored, entries, items, claims, written = stored_inputs(run)
    report = copy.deepcopy(stored)
    done = asyncio.run(
        check_statements(
            reporter,
            report,
            mode=mode,  # type: ignore[arg-type]
            narrative_written=written,
            claims=claims,
            citable_ids=list(entries.entries),
            items=items,
            evidence_texts=entries,
            at_once=at_once,
        )
    )
    return stored, report, done


def with_rows(report: Any, done: Any) -> Any:
    """``report`` with the round's rows on its run summary, as the report node leaves it."""
    summary = copy.deepcopy(report.run_summary or {})
    validation = summary.setdefault("validation", {})
    validation["unresolved"] = [*(validation.get("unresolved") or []), *done.tally.unresolved]
    summary["statement_check"] = done.summary
    report.run_summary = summary
    report.degradation_reasons.extend(done.degradations)
    return report


def plan(asked: list[tuple[str, int, int]], model: str) -> dict[str, Any]:
    """What the requests ``asked`` come to: tokens, and US dollars at the platform's prices."""
    from malspark.core.spend import table_prices

    price = table_prices().get(model)
    tokens = [int(chars / CHARS_PER_TOKEN) for _call, chars, _units in asked]
    units = sum(count for _call, _chars, count in asked)
    out: dict[str, Any] = {
        "requests": len(asked),
        "statements": units,
        "input_tokens": sum(tokens),
        "largest_request": max(tokens, default=0),
        "largest_at_the_densest": int(
            max((chars for _call, chars, _units in asked), default=0) / CHARS_PER_TOKEN_DENSEST
        ),
        "output_tokens_assumed": units * ANSWER_TOKENS,
    }
    if price is not None:
        spent = 0.0
        for (_call, _chars, count), sent in zip(asked, tokens, strict=True):
            usage = {"input_tokens": sent, "output_tokens": count * ANSWER_TOKENS}
            spent += price.for_prompt(sent).cost(usage)
        out["usd"] = round(spent, 4)
    return out


def write_out(out: Path, stored: Any, report: Any, done: Any) -> None:
    from malspark.reporting.renderers.bundle import render_products

    out.mkdir(parents=True, exist_ok=True)
    kept = {"changes.json": done.tally.unresolved, "summary.json": done.summary}
    for name, value in kept.items():
        text = json.dumps(value, ensure_ascii=False, indent=1)
        (out / name).write_text(text, encoding="utf-8")
    for when, one in (("before", stored), ("after", with_rows(report, done))):
        products = render_products(one)
        (out / f"report-{when}.md").write_text(products.report_markdown, encoding="utf-8")
        (out / f"bundle-{when}.md").write_text(products.bundle_markdown, encoding="utf-8")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("runs", nargs="+", type=Path, metavar="RUN")
    parser.add_argument("--mode", choices=("question", "reading"), default="question")
    parser.add_argument("--scripted", choices=("hold", "out"))
    parser.add_argument("--provider", choices=("anthropic", "openai"), default="anthropic")
    parser.add_argument("--model", default="claude-haiku-5-5")
    parser.add_argument("--effort", default="")
    parser.add_argument("--at-once", type=int, default=4)
    parser.add_argument("--limit-usd", type=float)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--stand-in", default="", metavar="URL")
    parser.add_argument("--go", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.stand_in and not args.stand_in.startswith("http://127.0.0.1:"):
        parser.error("--stand-in is a server on 127.0.0.1")
    if args.go and args.stand_in:
        parser.error("--go sends to the provider, --stand-in to a server on 127.0.0.1")
    asks = args.go or bool(args.stand_in)
    if asks and (args.limit_usd is None or args.out is None):
        parser.error("a run on a model needs --limit-usd and --out")
    if args.go and not os.environ.get(KEY_VARIABLE):
        parser.error(f"{KEY_VARIABLE} is not set")
    from malspark.core.spend import SpendMeter
    from malspark.core.token_ledger import TokenLedger
    from malspark.pipeline.events import remember_secret_values
    from malspark.reporting.statements import statements_of

    # As in the worker, a row keeps its words, only a configured value masked.
    remember_secret_values([])
    meter = SpendMeter(args.limit_usd) if asks else None
    reporter = model_reporter(args, TokenLedger(spend=meter)) if asks else None
    asking = reporter.ask if reporter is not None else None
    for run in args.runs:
        name = "-".join(run.resolve().parts[-2:])
        begun = time.process_time()
        used: Any = reporter
        again: list[str] = []
        if reporter is None or meter is None:
            used = Scripted(args.scripted or "hold")
        else:
            reporter.ask = asking
            (args.out / name).mkdir(parents=True, exist_ok=True)
            kept, model = args.out / name / "answers.jsonl", f"{args.model} {args.effort}".strip()
            again = keep_answers(reporter, kept, meter.spent, model)
        stored, report, done = check(run, used, args.mode, args.at_once)
        row: dict[str, Any] = {"run": name, "mode": args.mode, **done.summary}
        if meter is None:
            row["plan"] = plan(used.asked, args.model)
            every = [one for one in statements_of(stored) if one.states]
            row["by section"] = dict(Counter(one.place.partition(".")[0] for one in every))
            row["by kind"] = dict(Counter(one.kind for one in every))
            row["report unchanged"] = report == stored
        else:
            row["usd spent so far"] = round(meter.spent(), 4)
            row["answers kept before"] = len(again)
        row["cpu seconds"] = round(time.process_time() - begun, 1)
        if done.degradations:
            row["not done"] = done.degradations
        print(json.dumps(row, ensure_ascii=False))
        if args.out is not None:
            write_out(args.out / name, stored, report, done)
    if not asks:
        print("nothing was sent")
    return 0


if __name__ == "__main__":
    for _path in (str(_ROOT), str(_ROOT / "src")):
        sys.path.insert(0, _path)
    raise SystemExit(main())
