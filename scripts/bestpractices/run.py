"""Write `.bestpractices.json` from the answers page, or check the file against it.

    uv run python scripts/bestpractices/run.py            # write the file
    uv run python scripts/bestpractices/run.py --check    # write nothing; exit 1 on a difference

`docs/bestpractices-answers.md` holds the answers to the passing criteria of the
OpenSSF Best Practices badge. The badge's site reads `.bestpractices.json` from
the repository and proposes what it holds in the form. An answer only the owner
can give is written as `?`, which the site ignores.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
PAGE = "docs/bestpractices-answers.md"
FILE = ".bestpractices.json"
# The answers the page may give, as the site spells them.
STATUSES = {"Met": "Met", "Unmet": "Unmet", "N/A": "N/A", "Owner's answer": "?"}
_HEAD = re.compile(r"### `(?P<id>\w+)`(?: \((?:should|suggested)\))? — (?P<status>.+)")


def answers(page: str) -> dict[str, str]:
    """The page's answers in the site's field names, each with its reason and evidence."""
    fields: dict[str, str] = {}
    for section in re.split(r"(?m)^(?=### )", page)[1:]:
        # A `## ` heading starts the next group, not a part of this answer.
        head, _, body = re.split(r"(?m)^## ", section)[0].partition("\n")
        read = _HEAD.fullmatch(head)
        if read is None or read["status"] not in STATUSES:
            raise ValueError(f"{PAGE}: not an answer's heading: {head}")
        if f"{read['id']}_status" in fields:
            raise ValueError(f"{PAGE}: {read['id']} is answered twice")
        fields[f"{read['id']}_status"] = STATUSES[read["status"]]
        fields[f"{read['id']}_justification"] = " ".join(body.split())
    return fields


def render(page: str) -> str:
    return json.dumps(answers(page), ensure_ascii=False, indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scripts/bestpractices/run.py",
        description="Write .bestpractices.json from the answers page, or check it.",
    )
    parser.add_argument(
        "--check", action="store_true", help="write nothing; exit 1 when it differs"
    )
    args = parser.parse_args(argv)
    text = render((_ROOT / PAGE).read_text(encoding="utf-8"))
    path = _ROOT / FILE
    if args.check:
        if path.is_file() and path.read_text(encoding="utf-8") == text:
            return 0
        print(f"{FILE} is not what {PAGE} gives: run scripts/bestpractices/run.py")
        return 1
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
