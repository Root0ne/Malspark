"""The upgrade script proves every volume copy before it says an old volume can go.

A stand-in ``docker`` keeps each volume as a directory with its labels and runs
the script's own container commands on them, so what is copied and compared is
real. A copy that fails, is interrupted or does not match is removed again, a
target the run did not create is never written into or removed, and the advice
to remove the old volumes appears only where every copy is proven.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from malspark.core.previous_name import PREVIOUS_NAME

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "upgrade" / "rename-volumes-and-env.sh"
ADVICE = "docker volume rm "
PG, REDIS = "malspark_pgdata", "malspark_redis_data"

pytestmark = [
    pytest.mark.posix,
    pytest.mark.skipif(
        sys.platform != "linux", reason="the script's container commands are a Linux container's"
    ),
]

# FAKE_FAIL names what goes wrong: pull, ps, create-<pattern>, copy, short or hang.
FAKE_DOCKER = r"""
import fnmatch, json, os, shutil, subprocess, sys, time
from pathlib import Path

state, fail, args = Path(os.environ["FAKE_STATE"]), os.environ.get("FAKE_FAIL", ""), sys.argv[1:]
volumes = state / "volumes"
with (state / "log").open("a") as log:
    log.write(" ".join(args).split("\n")[0] + "\n")


def labels_of(name):
    path = volumes / name / "labels.json"
    if not path.is_file():
        sys.exit(1)
    return json.loads(path.read_text())


verb = args[:2]
if verb == ["volume", "ls"]:
    print("\n".join(sorted(p.name for p in volumes.iterdir())))
elif verb == ["volume", "inspect"]:
    labels = labels_of(args[-1])
    if "--format" in args:
        print(labels.get(args[args.index("--format") + 1].split('"')[1], ""))
elif verb == ["volume", "create"]:
    if fail.startswith("create-") and fnmatch.fnmatch(args[-1], fail[len("create-") :]):
        sys.exit(1)
    if not (volumes / args[-1]).exists():
        given = [args[i + 1] for i, arg in enumerate(args) if arg == "--label"]
        (volumes / args[-1] / "data").mkdir(parents=True)
        labels = dict(label.split("=", 1) for label in given)
        (volumes / args[-1] / "labels.json").write_text(json.dumps(labels))
elif verb == ["volume", "rm"]:
    labels_of(args[-1])
    shutil.rmtree(volumes / args[-1])
elif verb == ["image", "inspect"]:
    sys.exit(0 if (state / "image").exists() else 1)
elif args[0] == "pull":
    if fail == "pull":
        sys.exit("no route to the registry")
    (state / "image").touch()
elif args[0] == "ps":
    if fail == "ps":
        sys.exit("the daemon does not answer")
    if any(arg == "volume=" + os.environ.get("FAKE_BUSY", "-") for arg in args):
        print("c0ffee")
elif args[0] == "run":
    if not (state / "image").exists():
        sys.exit("the image is not here")
    command = args[-1]
    if args[-3:-1] != ["sh", "-c"]:
        sys.exit(1)
    copying = "cp -a" in command
    for mount in (args[i + 1] for i, arg in enumerate(args) if arg == "-v"):
        name, inside = mount.split(":")[:2]
        command = command.replace(f"cd {inside}", f"cd {volumes / name / 'data'}")
        command = command.replace(f" {inside}/", f" {volumes / name / 'data'}/")
        target = volumes / name / "data"
    if copying and fail in ("copy", "hang"):
        (target / "part").write_text("half")
        (state / "copying").touch()
        if fail == "hang":
            time.sleep(60)
        sys.exit("no space left on device")
    done = subprocess.run(["sh", "-c", command]).returncode
    if copying and fail == "short":
        (target / "PG_VERSION").write_text("")
    sys.exit(done)
"""


class Host:
    """A docker host with the previous name's volumes, and the script run on it."""

    def __init__(self, tmp_path: Path) -> None:
        self.state = tmp_path / "state"
        (self.state / "volumes").mkdir(parents=True)
        self.env_file = tmp_path / "env"
        self.env_file.write_text("A=1\n", encoding="utf-8")
        docker = tmp_path / "bin" / "docker"
        docker.parent.mkdir()
        docker.write_text(f"#!{sys.executable}\n{FAKE_DOCKER}", encoding="utf-8")
        docker.chmod(0o755)
        self.path = f"{docker.parent}:{os.environ['PATH']}"
        self.volume(f"{PREVIOUS_NAME}_pgdata", {"PG_VERSION": "16\n", "base/1/2 3": "rows"})
        self.volume(f"{PREVIOUS_NAME}_redis_data", {"dump.rdb": "keys"})

    def volume(self, name: str, files: dict[str, str]) -> None:
        for path, text in files.items():
            target = self.state / "volumes" / name / "data" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        (self.state / "volumes" / name / "data").mkdir(parents=True, exist_ok=True)
        (self.state / "volumes" / name / "labels.json").write_text("{}", encoding="utf-8")

    def files(self, name: str) -> dict[str, str] | None:
        data = self.state / "volumes" / name / "data"
        if not data.is_dir():
            return None
        found = (p for p in data.rglob("*") if p.is_file())
        return {p.relative_to(data).as_posix(): p.read_text(encoding="utf-8") for p in found}

    def argv(self, *args: str) -> list[str]:
        return ["bash", str(SCRIPT), "--env-file", str(self.env_file), *args]

    def environ(self, fail: str = "", busy: str = "-") -> dict[str, str]:
        return {
            "PATH": self.path,
            "FAKE_STATE": str(self.state),
            "FAKE_FAIL": fail,
            "FAKE_BUSY": busy,
        }

    def run(self, *args: str, fail: str = "", busy: str = "-") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            self.argv(*args),
            capture_output=True,
            text=True,
            env=self.environ(fail, busy),
            timeout=60,
        )

    def log(self) -> list[str]:
        return (self.state / "log").read_text(encoding="utf-8").splitlines()


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


def test_a_complete_copy_is_proven_and_only_then_the_old_volumes_can_go(host: Host) -> None:
    done = host.run("--apply")
    assert done.returncode == 0, done.stderr
    assert host.files(PG) == host.files(f"{PREVIOUS_NAME}_pgdata") != {}
    assert "the same on both sides" in done.stdout
    assert f"{ADVICE}{PREVIOUS_NAME}_pgdata {PREVIOUS_NAME}_redis_data" in done.stdout
    log = host.log()
    first_create = next(i for i, line in enumerate(log) if line.startswith("volume create"))
    assert next(i for i, line in enumerate(log) if line.startswith("pull")) < first_create


def test_an_image_that_cannot_be_fetched_leaves_no_volume(host: Host) -> None:
    done = host.run("--apply", fail="pull")
    assert done.returncode != 0
    assert host.files(PG) is None and ADVICE not in done.stdout


@pytest.mark.parametrize("fail", ["copy", "short"])
def test_a_copy_that_fails_or_does_not_match_is_removed_again(host: Host, fail: str) -> None:
    done = host.run("--apply", fail=fail)
    assert done.returncode != 0
    assert host.files(PG) is None, "the volume this run created is gone"
    assert f"removed {PG}" in done.stderr and ADVICE not in done.stdout
    assert host.files(f"{PREVIOUS_NAME}_pgdata"), "the source is untouched"

    again = host.run("--apply")
    assert again.returncode == 0, again.stderr
    assert host.files(PG) == host.files(f"{PREVIOUS_NAME}_pgdata")


def test_a_copy_that_could_not_be_recorded_as_complete_is_removed_too(host: Host) -> None:
    done = host.run("--apply", fail="create-*_copy-proven_*")
    assert done.returncode != 0 and "could not be recorded" in done.stderr
    assert host.files(PG) is None and ADVICE not in done.stdout


# By name: the file is imported where a skip of all its tests is all that is left
# to do, and Windows has no SIGHUP.
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGHUP"])
def test_an_interrupted_copy_is_removed_again(host: Host, name: str) -> None:
    sent = signal.Signals[name]
    process = subprocess.Popen(
        host.argv("--apply"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=host.environ("hang"),
    )
    deadline = time.monotonic() + 30
    while not (host.state / "copying").exists():
        assert time.monotonic() < deadline and process.poll() is None
        time.sleep(0.05)
    process.send_signal(sent)
    out, err = process.communicate(timeout=30)
    assert process.returncode == 128 + sent, err
    assert host.files(PG) is None and ADVICE not in out


def test_a_partial_target_without_a_record_stops_the_run_untouched(host: Host) -> None:
    host.volume(PG, {"PG_VERSION": "16\n"})
    done = host.run("--apply")
    assert done.returncode != 0
    assert host.files(PG) == {"PG_VERSION": "16\n"}
    assert f"--keep-target {PG}" in done.stderr
    assert f"Keep {PREVIOUS_NAME}_pgdata" in done.stderr
    assert not any(line.startswith("volume rm") for line in host.log())
    assert ADVICE not in done.stdout


def test_a_target_without_a_record_that_matches_its_source_is_a_complete_copy(host: Host) -> None:
    host.run("--apply")
    for path in (host.state / "volumes").glob("*_copy-proven_*"):
        subprocess.run(["rm", "-r", str(path)], check=True)
    done = host.run("--apply")
    assert done.returncode == 0, done.stderr
    assert "holds the same entries and content" in done.stdout and ADVICE in done.stdout


def test_a_recorded_copy_the_new_stack_has_written_to_stays_proven(host: Host) -> None:
    host.run("--apply")
    (host.state / "volumes" / PG / "data" / "new-row").write_text("later", encoding="utf-8")
    done = host.run("--apply")
    assert done.returncode == 0, done.stderr
    assert "recorded the copy as complete" in done.stdout
    assert (host.files(PG) or {})["new-row"] == "later"


def test_a_record_of_an_earlier_volume_does_not_prove_the_one_there_now(host: Host) -> None:
    host.run("--apply")
    # Written with no label, as a volume removed and created again would be.
    host.volume(PG, {"PG_VERSION": "17\n"})
    done = host.run("--apply")
    assert done.returncode != 0 and (host.files(PG) or {})["PG_VERSION"] == "17\n"


def test_a_target_the_operator_keeps_lets_the_rest_go_on_without_the_advice(host: Host) -> None:
    host.volume(PG, {"mine": "1"})
    done = host.run("--apply", "--keep-target", PG)
    assert done.returncode == 0, done.stderr
    assert host.files(PG) == {"mine": "1"}
    assert host.files(REDIS) == {"dump.rdb": "keys"}
    assert ADVICE not in done.stdout and "Do not remove them" in done.stdout


def test_a_source_in_use_is_not_copied_and_withholds_the_advice(host: Host) -> None:
    done = host.run("--apply", busy=f"{PREVIOUS_NAME}_pgdata")
    assert host.files(PG) is None and host.files(REDIS) == {"dump.rdb": "keys"}
    assert ADVICE not in done.stdout and "Do not remove them" in done.stdout


def test_a_source_written_after_the_copy_stops_the_run_and_changes_nothing(host: Host) -> None:
    old = f"{PREVIOUS_NAME}_pgdata"
    host.run("--apply")
    (host.state / "volumes" / old / "data" / "later").write_text("row", encoding="utf-8")
    before = (host.files(old), host.files(PG))
    done = host.run("--apply")
    assert done.returncode != 0
    assert (host.files(old), host.files(PG)) == before
    assert f"{old} changed after an earlier run copied it" in done.stderr
    assert f"--keep-target {PG}" in done.stderr and f"{ADVICE}{PG}\n" in done.stderr
    assert ADVICE not in done.stdout and f"{ADVICE}{old}" not in done.stderr
    assert not any(line.startswith("volume rm") for line in host.log())

    kept = host.run("--apply", "--keep-target", PG)
    assert kept.returncode == 0, kept.stderr
    assert ADVICE not in kept.stdout and "Do not remove them" in kept.stdout
    subprocess.run(["rm", "-r", str(host.state / "volumes" / PG)], check=True)
    again = host.run("--apply")
    assert again.returncode == 0, again.stderr
    assert host.files(PG) == before[0] and ADVICE in again.stdout


def test_a_source_in_use_on_a_later_run_withholds_the_advice(host: Host) -> None:
    host.run("--apply")
    done = host.run("--apply", busy=f"{PREVIOUS_NAME}_pgdata")
    assert f"a running container uses {PREVIOUS_NAME}_pgdata" in done.stdout
    assert ADVICE not in done.stdout and "Do not remove them" in done.stdout


def test_a_use_that_cannot_be_read_stops_the_run(host: Host) -> None:
    done = host.run("--apply", fail="ps")
    assert done.returncode != 0 and "docker ps failed" in done.stderr
    assert host.files(PG) is None and ADVICE not in done.stdout


def test_the_plan_creates_nothing_and_gives_no_advice(host: Host) -> None:
    host.volume(PG, {"part": "1"})
    done = host.run()
    assert done.returncode == 0, done.stderr
    assert f"check {PREVIOUS_NAME}_pgdata -> {PG}" in done.stdout
    assert ADVICE not in done.stdout
    assert not any(line.startswith(("volume create", "volume rm", "pull")) for line in host.log())
