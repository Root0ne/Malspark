"""A hostile report costs time and memory linear in its size, on every walk the readers make.

Each shape here is ten times larger in the second run than in the first, and
the second run may cost at most ten times the first (with the same margin
every other linear-time test of the platform allows). Each timing is the shared
measure of ``tests.linear_cost``: the two sizes timed in turn with the
collector off, the best of each read, so a sweep or a busy machine that lands
in one run is not what is measured. No walk recurses, so depth costs no stack.
"""

from __future__ import annotations

import gc
import tracemalloc
from collections.abc import Callable
from typing import Any

import pytest

from malspark.core.config import RestMappingConfig
from malspark.providers.sandbox.readers import required_reader
from malspark.providers.sandbox.rest_mapping import node_count, unnamed_blocks
from malspark.schemas.sandbox_document import DNS_REQUEST_KEY, SAME_REQUEST_KEY, sandbox_document
from malspark.schemas.sandbox_report import (
    cape_report_to_sandbox_report,
    stored_place,
    triage_overview_to_sandbox_report,
)
from tests.linear_cost import assert_scales


def _linear(make: Callable[[int], Any], run: Callable[[Any], Any], small: int) -> None:
    # Ten times the input in under fifteen times the time, and 50 ms of
    # allowance for a small run that is mostly fixed cost.
    assert_scales(make, small, run, factor=10, limit=15, floor=0.05 / 15)


def _deep(depth: int, leaf: Any = 1) -> Any:
    """``depth`` objects nested one in the next, built without recursion."""
    node: Any = leaf
    for _ in range(depth):
        node = {"x": node}
    return node


def _mapped(payload: dict[str, Any], mapping: RestMappingConfig) -> dict[str, Any]:
    report = required_reader("generic").read(payload, provider="rest", mapping=mapping)
    return sandbox_document(report)


class TestTheTriageReader:
    def test_one_long_parent_chain(self) -> None:
        def make(n: int) -> tuple[dict[str, Any], dict[str, Any]]:
            processes = [
                {"procid": i + 1, "procid_parent": i, "image": f"p{i}.exe", "orig": i == 0}
                for i in range(n)
            ]
            flows = [{"proto": "tcp", "dst": "192.0.2.1:443", "procid": n} for _ in range(10)]
            return {"sample": {"target": "s.exe"}}, {
                "processes": processes,
                "network": {"flows": flows},
            }

        def run(subject: tuple[dict[str, Any], dict[str, Any]]) -> Any:
            overview, task = subject
            return triage_overview_to_sandbox_report(
                overview, provider="triage", source_format="triage", task_reports={"t": task}
            )

        _linear(make, run, 3_000)

    def test_many_tasks_each_extracting_many_rows(self) -> None:
        def make(n: int) -> dict[str, dict[str, Any]]:
            rows = [{"config": {"c2": [f"192.0.2.{i % 250}:443"]}} for i in range(n)]
            return {f"t{i}": {"extracted": rows, "signatures": rows} for i in range(10)}

        def run(tasks: dict[str, dict[str, Any]]) -> Any:
            # A row is read in a fraction of a microsecond: each side reads 25
            # times. The large side stays at 20,000 rows a task, a few
            # megabytes: with a small processor cache shared, a row costs about
            # 0.55 us up to 50,000 and 0.7 to 2 us from 100,000, and a macOS
            # runner read 100,000 against 10,000 at 21 times, either of which a
            # ratio would read as the reader's growth.
            for _ in range(25):
                read = triage_overview_to_sandbox_report(
                    {"extracted": []}, provider="triage", source_format="triage", task_reports=tasks
                )
            return read

        _linear(make, run, 2_000)


class TestTheDocument:
    def test_many_tiny_items_and_wide_sections(self) -> None:
        def make(n: int) -> dict[str, Any]:
            return {
                **{f"b{i}": i for i in range(n)},
                "behavior": {
                    "processes": [{"pid": i} for i in range(n)],
                    **{f"e{i}": [i] for i in range(n)},
                },
                "CAPE": {"payloads": [{} for _ in range(n)]},
            }

        def run(raw: dict[str, Any]) -> Any:
            return sandbox_document(
                cape_report_to_sandbox_report(raw, provider="x", source_format="cape2")
            )

        _linear(make, run, 5_000)

    def test_deep_nesting_costs_no_stack(self) -> None:
        raw = {"behavior": {"processes": [], "enhanced": _deep(200_000)}, "CAPE": _deep(200_000)}
        document = sandbox_document(
            cape_report_to_sandbox_report(raw, provider="x", source_format="cape2")
        )
        assert document["extracted"] is raw["CAPE"]
        assert stored_place(raw, "extracted") is raw["CAPE"]

    def test_a_long_string_is_carried_not_read(self) -> None:
        def make(n: int) -> dict[str, Any]:
            return {"blob": "A" * (n * 1_000), "behavior": {"processes": []}}

        def run(raw: dict[str, Any]) -> Any:
            # The string is carried, so a read costs the same at any size and
            # takes microseconds: each side reads 800 times to be measurable.
            for _ in range(800):
                document = sandbox_document(
                    cape_report_to_sandbox_report(raw, provider="x", source_format="cape2")
                )
            return document

        raw = make(1_000)
        assert run(raw)["blob"] is raw["blob"], "the string is carried, not copied"
        # Carried, ten times the string costs what the string costs: a bound of
        # twice that leaves room for noise, and a read of the string costs ten.
        assert_scales(make, 1_000, run, factor=10, limit=2)


class TestAHostileMappedReport:
    def test_a_huge_unnamed_block(self) -> None:
        def make(n: int) -> dict[str, Any]:
            return {
                "run": {"procs": []},
                "huge": [{"k": i} for i in range(n)],
                "bare": list(range(n)),
            }

        mapping = RestMappingConfig(processes="$.run.procs[*]")
        # The block is carried by reference, so finding it costs the same at
        # any size; the timed read is the whole report the block rides in.
        payload = make(1_000)
        assert unnamed_blocks(mapping, payload)["report.huge"] is payload["huge"]
        _linear(make, lambda payload: _mapped(payload, mapping), 50_000)
        document = _mapped(payload, mapping)
        assert len(document["channels"]["report.huge"]) == 1_000

    @staticmethod
    def _every_node(n: int) -> dict[str, Any]:
        return {"blob": [{"a": i, "b": [i, i]} for i in range(n)]}

    EVERY_NODE = RestMappingConfig(target_sha256="", places={"memory": "$..*"})

    def test_a_path_that_matches_every_node_costs_linear_time(self) -> None:
        _linear(self._every_node, lambda payload: _mapped(payload, self.EVERY_NODE), 2_400)

    @pytest.mark.slow
    def test_a_path_that_matches_millions_of_nodes_holds_memory_in_step(self) -> None:
        mapping = self.EVERY_NODE
        payload = self._every_node(250_000)  # over a million values
        tracemalloc.start()
        try:
            document = _mapped(payload, mapping)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        # Never more rows than the report holds values, and memory in step.
        assert len(document["memory"]) <= node_count(payload)
        assert peak < 400 * node_count(payload)

    def test_a_path_that_repeats_nodes_is_cut_at_the_report_s_size(self) -> None:
        payload = {"chain": _deep(300)}
        mapping = RestMappingConfig(target_sha256="", places={"memory": "$..*..*"})
        document = _mapped(payload, mapping)
        assert len(document.get("memory", [])) <= node_count(payload)

    def test_deep_nesting_is_counted_without_recursion(self) -> None:
        payload = {"deep": _deep(300_000)}
        assert node_count(payload) == 300_002
        mapping = RestMappingConfig(target_sha256="", places={"memory": "$..x"})
        # A path the library cannot walk this deep is that place's error, not the run's.
        document = _mapped(payload, mapping)
        assert "report.deep" not in document.get("channels", {})


def _reach_by_walking_each_chain(parent: dict[Any, Any], roots: set[Any]) -> set[Any]:
    """The lineage answer read the plain way, one whole chain per process."""
    tree: set[Any] = set()
    for procid in parent:
        seen: set[Any] = set()
        current = procid
        while current and current not in seen:
            if current in roots:
                tree.add(procid)
                break
            seen.add(current)
            current = parent.get(current)
    return tree


def test_the_settled_lineage_answers_as_the_plain_walk_does() -> None:
    import random

    from malspark.schemas.sandbox_report import _reach

    rng = random.Random(7)
    for _ in range(500):
        size = rng.randint(1, 30)
        ids = list(range(size + 1))
        parent = {i: rng.choice([*ids, None, size + 5]) for i in range(1, size + 1)}
        roots = set(rng.sample(ids, rng.randint(0, min(4, len(ids)))))
        assert _reach(parent, roots) == _reach_by_walking_each_chain(parent, roots)


def _questions_and_keys(n: int) -> dict[str, Any]:
    """A Triage task body: one request with ``n`` questions and ``n`` keys of its own."""
    request: dict[str, Any] = {f"k{i}": i for i in range(n)}
    request["domain_req"] = {
        "questions": [{"name": f"q{i}.example", "type": "A"} for i in range(n)]
    }
    return {"network": {"requests": [request]}}


def _held(build: Callable[[], Any]) -> tuple[int, Any]:
    """The bytes ``build`` keeps allocated: measured after a collection on each side.

    A collection empties the interpreter's free lists, so the work a build did
    and released (the tuples of a traversal, at most a fixed number of them
    kept for reuse) is not counted as held; what its result keeps is.
    """
    gc.collect()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        built = build()
        gc.collect()
        after = tracemalloc.get_traced_memory()[0]
    finally:
        tracemalloc.stop()
    return after - before, built


class TestEachRequestSFieldsAreHeldOnce:
    def test_many_questions_times_many_keys_costs_linear_time(self) -> None:
        def run(task: dict[str, Any]) -> Any:
            # A question or a key is read in under a microsecond: each side
            # reads 128 times. The large body stays at 2,500 of each: with a
            # small processor cache shared, a question's cost starts to rise
            # between 5,000 and 10,000 and doubles by 40,000, which a ratio
            # would read as growth.
            for _ in range(128):
                read = triage_overview_to_sandbox_report(
                    {}, provider="triage", source_format="triage", task_reports={"t": task}
                )
            return read

        _linear(_questions_and_keys, run, 250)

    def test_and_memory_in_step_with_the_body(self) -> None:
        import json

        body = json.dumps(_questions_and_keys(1_500))
        parsed_bytes, task = _held(lambda: json.loads(body))
        held, report = _held(
            lambda: triage_overview_to_sandbox_report(
                {}, provider="triage", source_format="triage", task_reports={"t": task}
            )
        )
        assert len(sandbox_document(report)["network"]["dns"]) == 1_500
        assert held <= 2 * parsed_bytes, (held, parsed_bytes)


class TestABlockIsHeldOnceByReference:
    """A long scalar list costs at most twice the parsed payload, on each path that keeps it."""

    N = 200_000

    def _check(self, payload: dict[str, Any], read: Callable[[dict[str, Any]], Any]) -> None:
        import json

        body = json.dumps(payload)
        parsed_bytes, parsed = _held(lambda: json.loads(body))
        held, document = _held(lambda: read(parsed))
        assert held <= 2 * parsed_bytes, (held, parsed_bytes)
        assert len(json.dumps(document)) <= 2 * len(body) + 4_096

    def test_an_unnamed_block(self) -> None:
        mapping = RestMappingConfig(processes="$.run.procs[*]")
        self._check(
            {"run": {"procs": []}, "blk": list(range(self.N))},
            lambda payload: _mapped(payload, mapping),
        )

    def test_a_mapped_place(self) -> None:
        mapping = RestMappingConfig(target_sha256="", places={"memory": "$.x[*]"})
        self._check({"x": list(range(self.N // 2))}, lambda payload: _mapped(payload, mapping))

    def test_a_kept_task_block(self) -> None:
        self._check(
            {"foo": list(range(self.N))},
            lambda task: sandbox_document(
                triage_overview_to_sandbox_report(
                    {}, provider="triage", source_format="triage", task_reports={"t": task}
                )
            ),
        )


class TestTheDocumentWritesOutLinearly:
    """Writing the document out is linear in the body: a request's fields are written once."""

    def test_many_questions_times_many_keys(self) -> None:
        import json

        task = _questions_and_keys(3_000)
        body = json.dumps(task)
        document = sandbox_document(
            triage_overview_to_sandbox_report(
                {}, provider="triage", source_format="triage", task_reports={"t": task}
            )
        )
        assert len(json.dumps(document)) <= 3 * len(body)

    def test_many_answers_times_many_questions(self) -> None:
        import json

        n = 3_000
        request = {
            "domain_req": {"questions": [{"name": f"q{i}.example", "type": "A"} for i in range(n)]},
            "domain_resp": {"answers": [{"value": f"192.0.2.{i % 250}"} for i in range(n)]},
        }
        task = {"network": {"requests": [request]}}
        body = json.dumps(task)
        report = triage_overview_to_sandbox_report(
            {}, provider="triage", source_format="triage", task_reports={"t": task}
        )
        document = sandbox_document(report)
        assert len(json.dumps(document)) <= 3 * len(body)
        # The first question's row carries the answers; each later one names it.
        first, second = document["network"]["dns"][:2]
        assert len(first["answers"]) == n
        assert "answers" not in second
        assert second[SAME_REQUEST_KEY] == first[DNS_REQUEST_KEY]


class TestManyQuestionsTimesManyAnswers:
    """The network block and the analyst's input stay linear for 3,000 questions x 3,000 answers."""

    N = 3_000

    @staticmethod
    def _task(named: bool, n: int) -> dict[str, Any]:
        questions = [{"name": f"q{i}.relay-h8.net", "type": "A"} for i in range(n)]
        answers = [
            {
                **({"name": f"q{i}.relay-h8.net", "type": "A"} if named else {}),
                "value": f"45.{i // 250 % 250}.{i % 250}.1",
            }
            for i in range(n)
        ]
        request = {"domain_req": {"questions": questions}, "domain_resp": {"answers": answers}}
        return {"network": {"requests": [request]}}

    def _check(self, named: bool) -> None:
        import json

        from malspark.parsers.network_parser import NetworkParser
        from malspark.reporting.ledger_projection import network_from_sandbox_report

        def document_of(task: dict[str, Any]) -> dict[str, Any]:
            return sandbox_document(
                triage_overview_to_sandbox_report(
                    {}, provider="triage", source_format="triage", task_reports={"t": task}
                )
            )

        def held_of(n: int) -> tuple[int, int, str, dict[str, Any], Any]:
            body = json.dumps(self._task(named, n))
            parsed_bytes, parsed = _held(lambda: json.loads(body))
            document = document_of(parsed)
            held, network = _held(lambda: network_from_sandbox_report(document, None))
            assert network is not None
            assert len(network.domains) == n
            return held, parsed_bytes, body, document, network

        # The first call of a process also loads the modules and tables the reader uses,
        # which its result does not hold: a small report pays for them before the measure.
        held_of(3)
        half = held_of(self.N // 2)[0]
        held, parsed_bytes, body, document, network = held_of(self.N)
        # Twice the rows hold twice as much; every answer kept for every question would hold
        # four times as much. What one row costs is the interpreter's (3.9 times the parsed
        # row on one build, 4.2 on another), so its bound is a wide one.
        assert held <= 2.5 * half, (held, half)
        assert held <= 6 * parsed_bytes, (held, parsed_bytes)
        # Each name's row has a fixed set of fields beside its addresses.
        assert len(json.dumps(network.model_dump(mode="json"))) <= 6 * len(body)
        analyst_input = NetworkParser().parse(document["network"])
        assert len(analyst_input) <= 4 * len(body)

    def test_named_answers(self) -> None:
        self._check(named=True)

    def test_unnamed_answers(self) -> None:
        self._check(named=False)


class TestEveryKindLosesItsLinkKeysLinearly:
    """Removing the link keys from every network kind's rows is one pass per kind."""

    @staticmethod
    def _rows(n: int) -> dict[str, Any]:
        def rows(kind: str) -> list[dict[str, Any]]:
            return [{"domain": f"{kind}{i}.relay-l1.net", SAME_REQUEST_KEY: 0} for i in range(n)]

        kinds = ("dns", "http", "tcp", "udp", "hosts", "domains", "tls", "icmp")
        return {"info": {"id": 1}, "network": {kind: rows(kind) for kind in kinds}}

    def test_a_kept_source(self) -> None:
        _linear(
            self._rows,
            lambda payload: sandbox_document(
                cape_report_to_sandbox_report(payload, provider="upload", source_format="cape2")
            ),
            2_000,
        )

    def test_a_report_laid_out_from_fields(self) -> None:
        from malspark.schemas.sandbox_report import SandboxNetwork, SandboxReport

        def report(n: int) -> SandboxReport:
            network = self._rows(n)["network"]
            return SandboxReport(
                provider="upload",
                source_format="acme",
                network=SandboxNetwork(**network),
            )

        _linear(report, sandbox_document, 3_000)
