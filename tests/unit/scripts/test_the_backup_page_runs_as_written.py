"""The commands of the Backups page run in order, fed to one shell, and stop at a cut dump.

Every ``bash`` block of the page goes through ``bash -s`` as one script. A
stand-in ``docker`` reads its input to the end where the real one attaches it
(``compose exec`` and ``compose run``), so a command that takes the shell's own
input swallows the rest of the page here as it does for a reader.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[3] / "apps/docs/content/docs/backups.mdx"
# The directory the page's restore names.
BACKUP = "malspark-backup-20261106-101500"
DUMP = "CREATE TABLE t ();\n--\n-- PostgreSQL database dump complete\n--\n\n"
ROLES = "CREATE ROLE app;\n--\n-- PostgreSQL database cluster dump complete\n--\n\n"

pytestmark = pytest.mark.posix

FAKE = r"""
import os, sys, tarfile
from pathlib import Path

name, args = Path(sys.argv[0]).name, sys.argv[1:]
line = " ".join([name, *args]).replace("\n", " ")
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(line + "\n")
if name == "git":
    print("c0ffee")
elif name == "docker" and {"exec", "run"} & set(args):
    sent = sys.stdin.buffer.read()
    if "pg_dump " in line:
        print(os.environ["FAKE_DUMP"], end="")
    elif "pg_dumpall " in line:
        print(os.environ["FAKE_ROLES"], end="")
    elif "-cf" in args:
        with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as tar:
            tar.addfile(tarfile.TarInfo("bucket"))
    elif b"count(*)" in sent:
        print("0" if b"status IN" in sent else "samples|1")
elif name == "docker" and "ps" in args and "-q" in args:
    print(os.environ.get("FAKE_RUNNING", ""))
elif name == "docker" and "logs" in args:
    print(os.environ.get("FAKE_LOGGED", ""))
"""


class Reader:
    """Someone at the repository root with a backup, who feeds the page to a shell."""

    def __init__(self, tmp_path: Path) -> None:
        self.home, self.root, bin_dir = (tmp_path / name for name in ("home", "root", "bin"))
        self.backup = self.home / BACKUP
        for path in (self.backup, self.root / "docker", bin_dir):
            path.mkdir(parents=True)
        for name in ("docker", "git", "make"):
            (bin_dir / name).write_text(f"#!{sys.executable}\n{FAKE}", encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        for name, text in {
            "release": "c0ffee\n",
            "docker.env": "A=1\n",
            "malspark.sql": DUMP,
            "roles.sql": ROLES,
            "counts": "samples|1\n",
        }.items():
            (self.backup / name).write_text(text, encoding="utf-8")
        (self.root / "docker" / ".env").write_text("A=0\n", encoding="utf-8")
        subprocess.run(
            ["tar", "-cf", self.backup / "minio_data.tar", "-C", self.root, "docker"], check=True
        )
        self.path = f"{bin_dir}:{os.environ['PATH']}"

    def feed(self, section: str, **environ: str) -> tuple[str, str]:
        """The page's blocks from the heading ``section`` on; what they print and what they run."""
        text = PAGE.read_text(encoding="utf-8").partition(f"\n## {section}\n")[2]
        blocks = re.findall(r"^```bash\n(.*?)^```$", text, re.MULTILINE | re.DOTALL)
        assert blocks
        log = self.root / "log"
        log.write_text("", encoding="utf-8")
        done = subprocess.run(
            ["bash", "-s"],
            input="".join(blocks),
            capture_output=True,
            text=True,
            cwd=self.root,
            timeout=60,
            env={
                "PATH": self.path,
                "HOME": str(self.home),
                "FAKE_LOG": str(log),
                "FAKE_DUMP": DUMP,
                "FAKE_ROLES": ROLES,
                **environ,
            },
        )
        return done.stdout, log.read_text(encoding="utf-8")


@pytest.fixture
def reader(tmp_path: Path) -> Reader:
    return Reader(tmp_path)


def test_every_command_of_the_page_is_reached(reader: Reader) -> None:
    said, ran = reader.feed("Backing up", FAKE_RUNNING="c0ffee", FAKE_LOGGED="started")
    steps = [
        "git rev-parse HEAD",
        "stop backend-api",
        "stop backend-worker enrichment-worker",
        "pg_dump ",
        "pg_dumpall ",
        "stop minio",
        "tar minio -C /data -cf",
        "make docker-up",
        "git checkout c0ffee",
        "make external",
        "make docker-build",
        "up -d --wait postgres",
        "dropdb ",
        "-d postgres",
        "--single-transaction",
        "rm -rf",
        "tar minio -C /data -xf",
        "make docker-up",
        "ps -a migrate",
        "logs --since 15m backend-api",
        "logs --since 15m backend-worker",
    ]
    at = 0
    for step in steps:
        assert step in ran[at:], f"{step!r} was not reached"
        at = ran.index(step, at) + len(step)
    for line in ("dumps complete", "dump loaded", "objects restored", "counts match"):
        assert line in said.splitlines()
    (made,) = (path for path in reader.home.iterdir() if path.name != BACKUP)
    assert not list(made.glob("*.part"))
    assert (made / "malspark.sql").read_text(encoding="utf-8") == DUMP


@pytest.mark.parametrize("cut", ["malspark.sql", "roles.sql"])
def test_a_restore_from_a_cut_dump_deletes_nothing(reader: Reader, cut: str) -> None:
    path = reader.backup / cut
    path.write_text(path.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
    said, ran = reader.feed("Restoring")
    assert "up -d --wait postgres" in ran, "the page got as far as the step before"
    assert "dropdb" not in ran and "dumps complete" not in said
    assert "psql -q" not in ran and "rm -rf" not in ran and " -xf " not in ran


@pytest.mark.parametrize(
    ("running", "logged", "answer"),
    [
        ("c0ffee", "started", "backend-api: no decryption failure logged"),
        ("", "started", "backend-api: not running or nothing logged, so not checked"),
        ("c0ffee", "", "backend-api: not running or nothing logged, so not checked"),
        ("c0ffee", "override for x cannot be decrypted", "override for x cannot be decrypted"),
    ],
)
def test_the_check_says_what_it_looked_at(
    reader: Reader, running: str, logged: str, answer: str
) -> None:
    said, _ = reader.feed("Restoring", FAKE_RUNNING=running, FAKE_LOGGED=logged)
    assert answer in said.splitlines()
    assert ("no decryption failure logged" in said) == answer.endswith("logged")
