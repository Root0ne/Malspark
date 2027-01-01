"""The CI shards together run every test file once, and the workflows run every shard.

``scripts/ci/shard_map.py`` splits the suite for the parallel test jobs. The
CI job "Test shard map" compares collected node ids; these tests hold the map
itself: a test file added anywhere lands in exactly one shard, and each
workflow's matrix lists every shard the script defines.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from defusedxml import ElementTree

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "ci" / "shard_map.py"


def _module():
    spec = importlib.util.spec_from_file_location("shard_map", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


shard_map = _module()


def _loads(suite_name: str) -> list[float]:
    """Each shard's seconds, by the weights and the estimates for what has none."""
    suite = shard_map.SUITES[suite_name]
    files = shard_map.suite_files(ROOT, suite.roots)
    seconds = suite.weights | shard_map.estimates(files, suite.weights)
    placed = shard_map.assign(files, suite.shards, suite.weights)
    return [sum(seconds[path] for path in paths) for paths in placed]


def _tree(root: Path, *names: str) -> None:
    for name in names:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("")


@pytest.mark.parametrize("suite_name", sorted(shard_map.SUITES))
def test_every_test_file_in_the_tree_is_in_exactly_one_shard(suite_name: str) -> None:
    suite = shard_map.SUITES[suite_name]
    shards = [shard_map.shard_paths(suite, n) for n in range(1, suite.shards + 1)]
    assert all(shards)
    for root in suite.roots:
        assert shard_map.suite_files(ROOT, (root,)), root
    every = [path for paths in shards for path in paths]
    assert sorted(every) == shard_map.suite_files(ROOT, suite.roots)


def test_a_directory_or_file_added_later_lands_in_a_shard(tmp_path: Path) -> None:
    tests = [
        "tests/new_suite/test_c.py",
        "tests/test_top.py",
        "tests/unit/agents/deeper/x_test.py",
        "tests/unit/agents/test_a.py",
        "tests/unit/brand_new/test_b.py",
        "tests/unit/test_loose.py",
    ]
    _tree(
        tmp_path,
        *tests,
        "tests/unit/brand_new/helpers.py",
        "tests/unit/brand_new/__pycache__/test_b.py",
    )
    suite = shard_map.Suite(roots=("tests",), shards=3, weights={})
    every = [p for n in (1, 2, 3) for p in shard_map.shard_paths(suite, n, tmp_path)]
    assert sorted(every) == tests


def test_a_pattern_names_the_files_directly_in_its_directory(tmp_path: Path) -> None:
    _tree(tmp_path, "tests/unit/test_loose.py", "tests/unit/conftest.py", "tests/unit/a/test_a.py")
    assert shard_map.suite_files(tmp_path, ("tests/unit/test_*.py",)) == [
        "tests/unit/test_loose.py"
    ]


def test_the_longest_file_is_placed_first_and_the_next_where_least_is_held() -> None:
    weights = {"t/a.py": 5.0, "t/b.py": 9.0, "t/c.py": 3.0, "t/d.py": 3.0}
    placed = [["t/b.py"], ["t/a.py", "t/c.py", "t/d.py"]]
    assert shard_map.assign(list(weights), 2, weights) == placed
    assert shard_map.assign(list(reversed(weights)), 2, weights) == placed


def test_a_file_without_a_weight_gets_the_mean_of_its_directory() -> None:
    weights = {"t/a/x.py": 2.0, "t/a/y.py": 4.0, "t/b/x.py": 12.0}
    files = [*weights, "t/a/new.py", "t/c/new.py"]
    assert shard_map.estimates(files, weights) == {"t/a/new.py": 3.0, "t/c/new.py": 6.0}
    assert shard_map.estimates(["t/new.py"], {}) == {"t/new.py": 1.0}


@pytest.mark.parametrize("suite_name", sorted(shard_map.SUITES))
def test_a_change_of_the_tree_moves_no_measured_file(suite_name: str) -> None:
    suite = shard_map.SUITES[suite_name]
    files = shard_map.suite_files(ROOT, suite.roots)
    gone = max(suite.weights, key=lambda path: suite.weights[path])
    changed = [path for path in files if path != gone] + ["tests/unit/tools/test_added.py"]
    kept = set(suite.weights) - {gone}
    before = shard_map.assign(files, suite.shards, suite.weights)
    after = shard_map.assign(changed, suite.shards, suite.weights)
    for old, new in zip(before, after, strict=True):
        assert kept.intersection(old) == kept.intersection(new)


def test_a_shard_outside_the_suite_is_refused() -> None:
    suite = shard_map.SUITES["linux"]
    with pytest.raises(SystemExit):
        shard_map.shard_paths(suite, suite.shards + 1)
    with pytest.raises(SystemExit):
        shard_map.shard_paths(suite, 0)


def _jobs(workflow: str) -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text())["jobs"]


def _shard_step(job: dict) -> str:
    (run,) = [step["run"] for step in job["steps"] if "--shard" in step.get("run", "")]
    return run


# How a shard's step writes its paths, refuses none and hands them to pytest.
BASH = {
    "written": '"$SHARD" > "$RUNNER_TEMP/shard-paths"',
    "empty": 'test -s "$RUNNER_TEMP/shard-paths"',
    "read": '"@$RUNNER_TEMP/shard-paths"',
}
POWERSHELL = {
    "written": "$env:SHARD > $paths",
    "empty": "if (-not (Get-Item $paths).Length) { throw",
    "read": '"@$paths" -m "not posix"',
}


@pytest.mark.parametrize(
    ("workflow", "job", "suite_name"),
    [
        ("ci.yml", "test-shard", "linux"),
        ("macos.yml", "test-macos-shard", "macos"),
        ("platforms.yml", "windows-tests", "windows"),
    ],
)
def test_each_workflow_runs_every_shard_of_its_suite(
    workflow: str, job: str, suite_name: str
) -> None:
    shard_job = _jobs(workflow)[job]
    shards = shard_map.SUITES[suite_name].shards
    assert shard_job["strategy"]["matrix"] == {"shard": list(range(1, shards + 1))}
    assert shard_job["name"].endswith(f"/{shards})")
    run = _shard_step(shard_job)
    shell = POWERSHELL if suite_name == "windows" else BASH
    assert f"--suite {suite_name} --shard {shell['written']}" in run
    assert shell["empty"] in run
    # Every test the shard's paths hold runs: no selection narrows them but the
    # mark of the tests that cannot run on Windows.
    assert f"uv run pytest {shell['read']} -q --tb=short" in run
    assert " -k " not in run and run.count(" -m ") == shell["read"].count(" -m ")


@pytest.mark.parametrize(
    ("workflow", "job", "suite_name"),
    [
        ("ci.yml", "test-shard", "linux"),
        ("macos.yml", "test-macos-shard", "macos"),
        ("platforms.yml", "windows-tests", "windows"),
    ],
)
def test_a_slow_runner_finishes_the_longest_shard_in_time(
    workflow: str, job: str, suite_name: str
) -> None:
    assert _jobs(workflow)[job]["timeout-minutes"] * 60 >= 1.5 * max(_loads(suite_name))


def test_the_linux_shards_run_after_the_quality_gate_on_the_named_python() -> None:
    jobs = _jobs("ci.yml")
    shard_job = jobs["test-shard"]
    assert shard_job["needs"] == "quality"
    assert shard_job["name"].startswith("Tests (3.13, shard ")
    (setup,) = [s for s in shard_job["steps"] if "setup-python" in s.get("uses", "")]
    assert setup["with"]["python-version"] == "3.13"
    assert jobs["test"]["name"] == "Test Suite (Python 3.13)"


def test_the_macos_shards_keep_the_hang_report_and_the_library_path() -> None:
    run = _shard_step(_jobs("macos.yml")["test-macos-shard"])
    assert "-o faulthandler_timeout=600" in run
    assert 'DYLD_FALLBACK_LIBRARY_PATH="$(brew --prefix)/lib"' in run


@pytest.mark.parametrize(
    ("workflow", "job", "name", "needs"),
    [
        ("ci.yml", "test", "Test Suite (Python 3.13)", ["test-shard", "test-shard-map"]),
        (
            "macos.yml",
            "test-macos",
            "Test Suite (macOS arm64)",
            ["test-macos-shard", "test-macos-shard-map"],
        ),
    ],
)
def test_the_suite_check_passes_only_when_every_shard_and_the_map_passed(
    workflow: str, job: str, name: str, needs: list[str]
) -> None:
    check = _jobs(workflow)[job]
    assert check["name"] == name
    assert check["needs"] == needs
    assert check["if"] == "always()"
    (step,) = check["steps"]
    assert step["env"] == {
        "SHARDS": f"${{{{ needs.{needs[0]}.result }}}}",
        "SHARD_MAP": f"${{{{ needs.{needs[1]}.result }}}}",
    }
    assert step["run"] == (
        'echo "shards: $SHARDS, shard map: $SHARD_MAP"\n'
        'test "$SHARDS" = success\n'
        'test "$SHARD_MAP" = success\n'
    )


def test_the_weights_are_read_from_a_junit_report_of_the_tree(tmp_path: Path) -> None:
    files = {
        "tests/unit/test_loose.py": (
            "class lowercase_cases:\n    def test_a(self):\n        pass\n\n"
            "def test_b():\n    pass\n"
        ),
        "tests/unit/agents/test_deep.py": (
            "class TestUpper:\n    class TestInner:\n        def test_c(self):\n            pass\n"
        ),
        "tests/api/test_api.py": "def test_d():\n    pass\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    report = tmp_path / "junit.xml"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-o",
            "junit_family=xunit2",
            "-o",
            "python_classes=Test* lowercase*",
            f"--junitxml={report}",
            "tests",
        ],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    classnames = {c.get("classname") for c in ElementTree.parse(report).iter("testcase")}
    assert "tests.unit.test_loose.lowercase_cases" in classnames
    assert "tests.unit.agents.test_deep.TestUpper.TestInner" in classnames
    weights = shard_map.weigh([report], tmp_path)
    assert sorted(weights) == sorted(files)


def test_the_weights_of_several_runs_are_their_mean(tmp_path: Path) -> None:
    _tree(tmp_path, "tests/a/test_a.py", "tests/b/test_b.py")
    case = '<testcase classname="tests.{0}.test_{0}" name="t" time="{1}"/>'
    reports = {
        "one-1": case.format("a", 2) + case.format("a", 1),
        "one-2": case.format("b", 30),
        "two-1": case.format("a", 5) + case.format("b", 20),
    }
    for name, cases in reports.items():
        (tmp_path / name).write_text(f"<testsuite>{cases}</testsuite>")
    weights = shard_map.weigh([tmp_path / name for name in reports], tmp_path)
    assert weights == {"tests/a/test_a.py": 4.0, "tests/b/test_b.py": 25.0}


def test_the_weights_are_read_as_they_were_written(tmp_path: Path) -> None:
    written = {"tests/b/test_b.py": 2.04, "tests/a/test_a.py": 0.0, "tests/a/test_c.py": 7.0}
    shard_map.write_weights(tmp_path / "w.json", written)
    assert shard_map.read_weights(tmp_path / "w.json") == {
        "tests/a/test_a.py": shard_map.LEAST,
        "tests/a/test_c.py": 7.0,
        "tests/b/test_b.py": 2.0,
    }


def test_paths_longer_than_a_command_line_are_collected(tmp_path: Path) -> None:
    # Windows starts no process with a command line over 32,767 characters.
    names = [f"tests/test_{'long_' * 12}{n}.py" for n in range(450)]
    _tree(tmp_path, *names)
    for name in names[::200]:
        (tmp_path / name).write_text("def test_a():\n    pass\n")
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    assert len(" ".join(names)) > 32_767
    assert shard_map.collect(names, tmp_path) == [f"{name}::test_a" for name in names[::200]]


@pytest.mark.parametrize(
    ("shard_two", "code", "said"),
    [
        (["tests/b/test_b.py::t"], 0, ""),
        ([], 1, "in no shard: tests/b/test_b.py::t"),
        (["tests/b/test_b.py::t", "tests/a/test_a.py::t"], 1, "run twice"),
    ],
)
def test_the_map_check_fails_a_test_missing_or_run_twice(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    shard_two: list[str],
    code: int,
    said: str,
) -> None:
    collected = {
        ("tests",): ["tests/a/test_a.py::t", "tests/b/test_b.py::t"],
        ("tests/a/test_a.py",): ["tests/a/test_a.py::t"],
        ("tests/b/test_b.py",): shard_two,
    }
    monkeypatch.setattr(shard_map, "collect", lambda paths, root: collected[tuple(paths)])
    monkeypatch.setattr(
        shard_map,
        "shard_paths",
        lambda suite, n, root: [("tests/a/test_a.py", "tests/b/test_b.py")[n - 1]],
    )
    assert shard_map.check(shard_map.Suite(roots=("tests",), shards=2, weights={})) == code
    assert said in capsys.readouterr().out
