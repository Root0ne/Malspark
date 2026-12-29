from typing import Any

from malspark.parsers.base_parser import BaseParser
from malspark.parsers.network_parser import list_block, unread_block, unread_section
from malspark.parsers.registry import register_parser
from malspark.schemas.sandbox_document import PLACES, dns_row_name, place, place_path
from malspark.schemas.sandbox_report import section_id

# The parts of the form that are not what the detonation observed: the target,
# what the platform or the reader records about the run, and the capture's file.
_NOT_BEHAVIOUR = frozenset(
    {
        "target",
        "screenshots",
        "cti",
        "unavailable",
        "synthetic",
        "recorded_fixture",
        "channels",
        "run_limit",
        "network.pcap_local_path",
    }
)
# Every part that holds what the detonation observed, in the form's order.
BEHAVIOUR_PARTS: tuple[str, ...] = tuple(name for name in PLACES if name not in _NOT_BEHAVIOUR)
# The parts this summary's tables are written from.
_TABLED_PARTS = frozenset(
    {
        "generic_events",
        "apistats",
        "network.dns",
        "network.http",
        "network.tcp",
        "network.hosts",
        "network.domains",
    }
)


# The tabled parts whose rows may be a bare text.
_TEXT_ROWS = frozenset({"network.hosts", "network.domains"})


def _unavailable_parts(report: dict[str, Any]) -> list[str]:
    """The parts the report's ``unavailable`` list names, by their own name or a kind's."""
    named = place(report, "unavailable")
    held = {section_id(name) for name in named} if isinstance(named, list) else set()
    return [
        name
        for name in BEHAVIOUR_PARTS
        if held & {section_id(name), section_id(name.rsplit(".", 1)[-1])}
    ]


# What an empty table says where the report names its part unavailable from its sandbox,
# where the calls it counts are of other kinds than the table lists, and where the part, or
# some of it, stands in a form this parser does not read.
NOT_KNOWN = "Not known: the report names this part unavailable from its sandbox."
NO_LISTED_CALL = "None of the calls the report counts is of the kinds this table lists."
NOT_READ = "Not known: the report's counts are not all read, see below."


def _none_said(unavailable: list[str], *parts: str) -> str:
    """:data:`NOT_KNOWN` where one of ``parts`` is unavailable, else ``""`` for the usual word."""
    return NOT_KNOWN if any(part in unavailable for part in parts) else ""


def _unread_statistics(apistats: Any) -> str:
    """What of the API statistics the table does not hold, as one line; ``""`` for none.

    They are an object of one object per process; an empty part or entry of
    any form holds nothing to read.
    """
    name = place_path("apistats")
    if not apistats:
        return ""
    if not isinstance(apistats, dict):
        return f"- {name}: not read, a {type(apistats).__name__} where an object is expected"
    odd = sum(bool(stats) and not isinstance(stats, dict) for stats in apistats.values())
    if not odd:
        return ""
    return f"- {name}: {odd} of {len(apistats)} entries not read, in no form known here"


def _count(value: Any) -> int:
    """How many entries a part holds: its length, or one for any other value it holds."""
    if value is None:
        return 0
    if isinstance(value, list | dict | tuple | set | str):
        return len(value)
    return 1


@register_parser("dynamic")
class DynamicParser(BaseParser):
    """The neutral sandbox report's document, refined to its behaviour summary."""

    def parse(self, raw_data: Any) -> str:
        """Sifts through the report's parts (``schemas.sandbox_document``) for threat indicators."""
        if not isinstance(raw_data, dict):
            return "Invalid sandbox data format."

        def rows_of(name: str) -> list[dict[str, Any]]:
            return [row for row in list_block(place(raw_data, name)) if isinstance(row, dict)]

        apistats = place(raw_data, "apistats", {})

        # A sandbox that reported success and traced nothing has said
        # something, and the table of zero rows does not say it. The parser
        # states the fact; what it means — evasion, a platform mismatch, an
        # empty file — is the analyst's reading, and naming a technique here
        # would be this formatter deciding it. Nothing traced means every
        # behaviour part empty: processes, files, keys and drops included.
        held = {name: _count(place(raw_data, name)) for name in BEHAVIOUR_PARTS}
        held = {name: n for name, n in held.items() if n}
        unavailable = _unavailable_parts(raw_data)
        if not held and unavailable:
            looked = [place_path(n) for n in BEHAVIOUR_PARTS if n not in unavailable]
            return (
                "### Sandbox Behavioral Summary\n\n"
                "**NO EVENT IN THE PARTS THE REPORT PROVIDES.**\n\n"
                "The sandbox report parsed successfully. It names these behaviour parts "
                "unavailable from its sandbox, so whether there was any is not known and is "
                f"not none: {', '.join(place_path(n) for n in unavailable)}. The others "
                f"({', '.join(looked)}) are empty.\n"
            )
        if not held:
            return (
                "### Sandbox Behavioral Summary\n\n"
                "**SANDBOX COMPLETED WITH ZERO OBSERVED EVENTS.**\n\n"
                "The sandbox report parsed successfully and every behaviour part "
                f"({', '.join(place_path(name) for name in BEHAVIOUR_PARTS)}) "
                "is empty. That is an observation about the detonation, not "
                "missing input: the run completed and traced nothing.\n"
            )
        untabled = [
            f"- {place_path(name)}: {n}" for name, n in held.items() if name not in _TABLED_PARTS
        ]

        # 1. Behavioral Signatures (Injection, Persistence, Evasion, etc.)
        threat_rows: list[list[str]] = []
        for event in rows_of("generic_events"):
            category = event.get("category", "N/A")
            desc = event.get("description", "N/A")
            threat_rows.append([category, desc])

        threat_table = self._format_as_table(
            headers=["Category", "Observation"],
            rows=threat_rows,
            none=_none_said(unavailable, "generic_events"),
        )

        # 2. Key API Statistics (Aggregation)
        api_rows: list[list[str]] = []
        for pid, stats in apistats.items() if isinstance(apistats, dict) else ():
            if not isinstance(stats, dict):
                continue
            for api, count in stats.items():
                if self._is_notable_api(api):
                    api_rows.append([str(pid), api, str(count)])

        unread = _unread_statistics(apistats)
        if apistats:
            no_call = NOT_READ if unread else NO_LISTED_CALL
        else:
            no_call = _none_said(unavailable, "apistats", "calls")
        api_table = self._format_as_table(
            headers=["PID", "Sensitive API", "Call Count"], rows=api_rows, none=no_call
        )

        # 3. Network Indicators (C2 / Exfiltration)
        net_rows: list[list[str]] = []
        # Every row: the analyst reads the whole observed network, not its
        # first ten of each kind.
        for dns in rows_of("network.dns"):
            req = dns_row_name(dns) or "N/A"
            net_rows.append(["DNS", str(req), "—"])
        for http in rows_of("network.http"):
            host = http.get("host", "N/A")
            uri = http.get("uri", "/")
            net_rows.append(["HTTP", f"{host}{uri}", str(http.get("status", "?"))])
        for tcp in rows_of("network.tcp"):
            dst = tcp.get("dst", "N/A")
            dport = tcp.get("dport", "?")
            net_rows.append(["TCP", f"{dst}:{dport}", "—"])
        for host in list_block(place(raw_data, "network.hosts")):
            net_rows.append(["HOST", str(host), "—"])
        for domain in list_block(place(raw_data, "network.domains")):
            net_rows.append(["DOMAIN", str(domain), "—"])

        net_table = self._format_as_table(
            headers=["Type", "Indicator", "Status"],
            rows=net_rows,
            none=_none_said(unavailable, *(p for p in _TABLED_PARTS if p.startswith("network."))),
        )

        return (
            "### Sandbox Behavioral Summary\n\n"
            "#### Detected High-Value Behaviors:\n"
            f"{threat_table}\n\n"
            "#### Re-grouped API Metrics (Noise Filtered):\n"
            f"{api_table}\n\n"
            "#### Network Indicators (C2 / Exfiltration):\n"
            f"{net_table}"
            + (
                "\n\n#### Also in the report (not summarised above), entries per part:\n"
                + "\n".join(untabled)
                if untabled
                else ""
            )
            + unread_section(
                unread
                if name == "apistats"
                else unread_block(place_path(name), place(raw_data, name), texts=name in _TEXT_ROWS)
                for name in sorted(_TABLED_PARTS)
            )
        )

    def _is_notable_api(self, api_name: str) -> bool:
        """Filters out noise and keeps sensitive WinAPI calls."""
        sensitive_keywords = [
            "RegSetValue",
            "NtSetValueKey",
            "ZwSetValueKey",
            "CreateRemoteThread",
            "WriteProcessMemory",
            "HttpSendRequest",
            "CryptAcquire",
            "CreateProcess",
            "ShellExecute",
        ]
        return any(kw in api_name for kw in sensitive_keywords)
