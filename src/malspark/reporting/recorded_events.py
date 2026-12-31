"""Whether a run recorded the event an element of a drafted rule matches.

A behaviour or traffic rule fires on an event: a file written, a registry value
set or key made, a task made, a process started, a name asked, a connection
made. What the run's records say of the element decides what becomes of it, one
test for every kind of rule (:meth:`RunEvents.standing`):

* an event of the sample's own processes selects it;
* a record of another act only (a key opened, a file renamed), or of another
  process only, leaves it out, with the reason;
* a name or an address of the network the file's own code is cited for is kept
  where only another process's traffic to it was recorded, and said to be so:
  the system's resolver asks for the names a program wants;
* a value a record of the run or of another tool names, or is cited for, with no
  such event read there, is kept and said to be so (:class:`RunRecords`), as is
  a key they name only as what a path lies under;
* any other value an entry or a source is named for is kept and said to be one
  no event was read of; where no sandbox event was read at all the draft says that;
* a value with neither is left out, with the reason.

Each of these words says what was read here, never what the run did not do: a
record in a form nobody knows may hold the event. The rows read are the report's
own, whichever sandbox wrote them; whether a name stands in a record at all is
asked of the sandbox's answers and whole reports, and of other tools' answers,
too. A file is judged by ``file_acts``, which holds the reasons of its own.
Linear in the records for one element.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Collection, Iterable, Iterator, Mapping
from functools import cached_property
from typing import Any, Literal, NamedTuple
from urllib.parse import urlsplit

from malspark.reporting.file_acts import (
    FileRecord,
    file_record,
    left_out_of_file_events,
    recorded_file_event,
    written_by_another,
)

RegistryAct = Literal["set", "created", "deleted", "opened", "read"]
# What a log of registry events records of a key or a value: every act but looking at it.
_LOGGED_ACTS = frozenset({"set", "created", "deleted"})
_WORD_RE = re.compile(r"[a-z]+")
_REGISTRY_WORDS = frozenset({"key", "value", "registry", "subkey"})
_NOT_DONE = frozenset({"not", "no", "never", "failed", "fails", "denied", "attempt", "attempts",
                       "attempted", "tries", "tried", "without", "cannot"})  # fmt: skip
_SAID_ACTS: tuple[tuple[RegistryAct, frozenset[str]], ...] = (
    ("deleted", frozenset({"delete", "deleted", "deletes", "remove", "removed", "removes"})),
    ("set", frozenset({"set", "sets", "write", "writes", "writing", "written", "wrote", "modified",
                       "modifies", "changed", "changes"})),
    ("created", frozenset({"create", "created", "creates", "add", "added", "adds"})),
    ("opened", frozenset({"open", "opened", "opens"})),
    ("read", frozenset({"queried", "query", "queries", "enumerated", "enumerates", "read",
                        "reads"})),
)  # fmt: skip

# Why an element is in no rule, as a draft counts it. These and the words below say what was
# read, which holds whatever a record in an unknown form states besides.
KEY_ONLY_LOOKED_AT = (
    "read from the run's records only as opened or read, acts of other processes aside"
)
ANOTHER_PROCESS_S = (
    "read from the run's records only of a process outside the sample's process tree"
)
NOTHING_HOLDS_IT = "stated without an evidence entry or a source"
# What a draft says beside an element it keeps without an event of a run. Short: a Suricata
# draft writes one above each rule, inside its size.
NO_EVENT_READ = "with no matching sandbox event read"
NAMED_ONLY = "in or cited from tool output, no matching event read"
ANOTHER_S_TRAFFIC = "read only as another process's, and cited from the file's own code"
NO_RUN = "no sandbox event was read"

Basis = Literal["event", "named", "text", "another"]
WITHOUT_EVENT: dict[Basis, str] = {
    "text": NO_EVENT_READ,
    "named": NAMED_ONLY,
    "another": ANOTHER_S_TRAFFIC,
}


class Standing(NamedTuple):
    """What the record makes of one element: why it is left out, else what it rests on."""

    left_out: str = ""
    basis: Basis = "event"


def registry_act(*said: Any) -> RegistryAct | None:
    """What a sandbox's words say was done with a registry key or value, or ``None``.

    Read as ``file_acts.file_act`` reads a file's: whole words beside the value,
    which speak of the registry and of one act that was done.
    """
    words: set[str] = set()
    for text in said:
        if isinstance(text, str):
            words.update(_WORD_RE.findall(text.lower()))
    if not words & _REGISTRY_WORDS or words & _NOT_DONE:
        return None
    acts = [act for act, names in _SAID_ACTS if words & names]
    return acts[0] if len(acts) == 1 else None


# A call that makes a scheduled task, in a command line: the task tool's, a script's
# cmdlet, or the task service's own method, whose first argument is the name.
_MAKES_A_TASK_RE = re.compile(
    r"\b(?:(?P<tool>schtasks)(?:\.exe)?|(?P<cmdlet>register-scheduledtask))\b"
    r"|\bregistertask(?:definition)?\s*\(\s*\\?[\"'](?P<name>[^\"'\\]*(?:\\{1,2}[^\"'\\]+)*)",
    re.IGNORECASE,
)
# One word of such a call: a quoted text, one in brackets, a mark that ends the call, or a
# run of other characters. A quote straight behind a word closes the text the call stands in.
_CALL_WORD_RE = re.compile(
    r"""[^\S\n]*(?:(?P<end>[&|\n]|;|$)|(?P<text>(?:[^\s"'&|;]+[:=])?(?:"(?:[^"\\]|\\.)*"|'[^']*'))"""
    r"""|(?P<group>\([^()]*\))|(?P<word>[^\s"'&|;]+)(?P<closed>["'])?|(?P<open>["']))"""
)
_NAME_IN_XML_RE = re.compile(r"<uri>\s*([^<]+?)\s*</uri>", re.IGNORECASE)
# The cmdlet's switches that take no word after them.
_CMDLET_ALONE = frozenset({"-force", "-asjob", "-verbose", "-confirm", "-whatif"})
# A script's text handed over encoded: base64 of UTF-16.
_ENCODED_RE = re.compile(r"(?<!\S)[-/]e[a-z]*\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})", re.IGNORECASE)
# Where the system keeps the file of a task, on a folded path, and the task's name behind it.
_TASK_FILE_RE = re.compile(
    r"\\(?:(?:system32|syswow64|sysnative)\\tasks\\(.+)|windows\\tasks\\(.+)\.job)$"
)
# Where the task store's registry keys name a task, and the values it writes under one.
_TASK_STORE = "\\schedule\\taskcache\\tree\\"
_TASK_STORE_VALUES = ("\\id", "\\index", "\\sd")


def _folded(text: Any) -> str:
    return str(text or "").strip().replace("/", "\\").lower()


def _with_decoded(command: str) -> str:
    """A command line, with the script it hands over encoded behind it."""
    found = _ENCODED_RE.search(command)
    if found is None:
        return command
    held = found.group(1).rstrip("=")
    try:
        script = base64.b64decode(held + "=" * (-len(held) % 4)).decode("utf-16-le")
    except ValueError:
        return command
    return f"{command}\n{script}"


def _call_words(text: str, at: int) -> tuple[list[str], int]:
    """The words of the call that goes on at ``at`` and where it ends, quotes taken off."""
    words: list[str] = []
    while (found := _CALL_WORD_RE.match(text, at)) is not None:
        at = found.end()
        if found["end"] is not None or found["open"]:
            break
        if found["text"]:
            opening, held = re.split(r"[\"']", found["text"], maxsplit=1)
            words.append(opening + held[:-1])
        else:
            words.append(found["group"] or found["word"])
        if found["closed"]:
            break
    return words, at


def _options(words: list[str]) -> list[str]:
    """The task tool's words folded, an option written one way."""
    return [word.replace("/", "-", 1).lower() for word in words]


def _behind(words: list[str], option: str) -> str:
    """The word the task tool's words give behind ``option`` (``-tn``), or ``""``."""
    for word, folded, behind in zip(words, _options(words), [*words[1:], ""], strict=False):
        if folded in (option, f"{option}:"):
            return behind
        if folded.startswith(f"{option}:"):
            return word[len(option) + 1 :]
    return ""


def _named_by_the_tool(words: list[str]) -> str:
    """The name the task tool's words give the task they create, or ``""``."""
    return _behind(words, "-tn") if "-create" in _options(words) else ""


def _named_by_the_cmdlet(words: list[str]) -> str:
    """The name the cmdlet's words give: behind its parameter, else the first word of none."""
    first, at = "", 0
    while at < len(words):
        word = words[at]
        at += 1
        if not word.startswith("-"):
            first = first or word
            continue
        name, mark, held = word.partition(":")
        if name.lower() in _CMDLET_ALONE:
            continue
        if not held and at < len(words):
            held, at = words[at], at + 1
        if name.lower().startswith("-taskn"):
            return held
    return "" if first.startswith(("$", "@", "(")) else first


def _tasks_made(command: str) -> list[str]:
    """The names, folded, of the scheduled tasks a command line makes, one a call."""
    made: list[str] = []
    at = 0
    while (call := _MAKES_A_TASK_RE.search(command, at)) is not None:
        at = call.end()
        if call["name"] is not None:
            made.append(call["name"])
            continue
        words, at = _call_words(command, at)
        made.append((_named_by_the_tool if call["tool"] else _named_by_the_cmdlet)(words))
    if any(made):
        made.extend(_NAME_IN_XML_RE.findall(command))
    names = (re.sub(r"\\{2,}", r"\\", _folded(one)).strip("\\ ") for one in made)
    return [name for name in names if name]


# The task tool and the shells that run a command line they are handed, by the program's own
# name, and what the task tool can be asked to do.
_TASK_TOOL = frozenset({"schtasks", "schtasks.exe"})
_COMMAND_SHELL = frozenset({"cmd", "cmd.exe", "%comspec%"})
_POWERSHELL = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
# The words of the command shell that run the command written behind them.
_HANDS_ON = frozenset({"start", "call", "if"})
_TASK_VERBS = frozenset({"-create", "-change", "-query", "-delete", "-run", "-end", "-showsid"})
# What may stand before a command's program: a bracket, the mark that calls or silences it,
# and a quote of a line that was itself handed over in quotes.
_BEFORE_A_COMMAND_RE = re.compile(r'[\s@({&|;]*(?:\\")?')
# A quoted text whole; and the next word of a command, as written: PowerShell's ends at a
# semicolon too.
_QUOTED_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\'\n]*\'', re.DOTALL)
_WORDS = r"""[^\S\n]*((?:"(?:[^"\\]|\\.)*(?:"|\\?$)|'[^'\n]*'|\\"|[^\s"&|%s])+)?"""
_LINE_WORD_RE = re.compile(_WORDS % "", re.DOTALL)
_SCRIPT_WORD_RE = re.compile(_WORDS % ";", re.DOTALL)
# The options of ``start`` that take the word behind them.
_START_TAKES_A_WORD = frozenset({"/d", "/node", "/affinity"})


class _CommandLine:
    """A command line read once from its start: each command's program and words, where the
    program is a shell the command it is handed."""

    def __init__(self, text: str) -> None:
        self.text, self.at, self.end = text, 0, len(text)
        self.words = _LINE_WORD_RE
        # Where to go on once the line a shell was handed in quotes is read.
        self.behind: list[tuple[int, int]] = []

    def _next(self) -> tuple[str, int]:
        """The next word of this command as written, and where it starts; ``""`` at its end."""
        found = self.words.match(self.text, self.at, self.end)
        if found is None or found[1] is None:
            return "", self.at
        self.at = found.end()
        return found[1], found.start(1)

    def _rest(self) -> list[str]:
        """The words left of this command, quotes taken off."""
        words: list[str] = []
        while word := self._next()[0]:
            words.append(re.sub(r'\\?"', "", word).strip("'"))
        return words

    def _handed(self, program: str) -> int | None:
        """Where the command a shell runs begins; ``None`` where it is handed none."""
        if program == "call":
            return self.at
        word, start = self._next()
        if program == "if":
            while word.lower() in ("/i", "not"):
                word, start = self._next()
            if word.lower() in ("exist", "defined", "errorlevel"):
                self._next()  # What the condition asks of.
            elif "==" not in word.strip("="):
                return None
            return self.at
        if program == "start":
            titled = False
            while word.startswith("/") or (word.startswith('"') and not titled):
                if word.startswith('"'):
                    titled = True
                elif word.lower() in _START_TAKES_A_WORD:
                    self._next()
                word, start = self._next()
            return start if word else None
        if program in _COMMAND_SHELL:
            while word.startswith("/"):
                if word[1:2].lower() in ("c", "k"):
                    return start + 2
                word, start = self._next()
            return None
        self.words = _SCRIPT_WORD_RE
        while word.startswith(("-", "/")):
            name = word[1:].lower()
            if name and "command".startswith(name):
                return self.at
            if name in ("f", "e", "ec") or name.startswith(("fi", "en")):
                return None
            word, start = self._next()
            if not name.startswith("no") and name not in ("sta", "mta"):
                # The option's own word, unless it was left out.
                if not word.startswith(("-", "/")):
                    word, start = self._next()
        return start if word else None

    def _open(self, at: int) -> None:
        """Go on inside a handed line, and after its quotes where they close around it."""
        while self.text[at : at + 1].isspace():
            at += 1
        self.at = at
        found = _QUOTED_RE.match(self.text, at, self.end)
        if found is None:
            self.at += self.text[at : at + 1] == '"'
            return
        held = found[0][1:-1]
        if held and not re.search(r"\s", held):
            return  # The program alone, quoted.
        self.at += 1
        after = self.text[found.end() : found.end() + 1]
        if held and (not after or after.isspace() or after in "&|;)}"):
            self.behind.append((found.end(), self.end))
            self.end = found.end() - 1

    def commands(self) -> Iterator[tuple[str, list[str]]]:
        """Each command run: its program's own name, folded, and its words."""
        while True:
            if self.at >= self.end:
                if not self.behind:
                    return
                self.at, self.end = self.behind.pop()
                self._rest()
                continue
            before = _BEFORE_A_COMMAND_RE.match(self.text, self.at, self.end)
            self.at = before.end() if before is not None else self.at
            word, _ = self._next()
            if not word:
                self.at += 1  # A mark no word begins with.
                continue
            program = re.split(r"[\\/]", re.sub(r'\\?"', "", word).strip("'"))[-1].lower()
            if program in _HANDS_ON or program in _COMMAND_SHELL or program in _POWERSHELL:
                handed = self._handed(program)
                if handed is not None:
                    self._open(handed)
                    continue
            yield program, self._rest()


def arranges_a_task(command: Any) -> bool | None:
    """Whether a command line creates a named scheduled task, or gives one what to run.

    Read as arguments: the task tool is a command's program, on its own or in the line a shell
    is handed (``cmd /c``, ``powershell -c``, ``start``, ``if exist``). ``False`` where each
    place the line names the tool is a command that asks for, runs, ends, deletes or switches
    off a task; ``None`` where one is not read so, or changes a task in another way (switches
    it on), which arranges nothing the record shows and is not shown to arrange nothing.
    Linear in the line.
    """
    line = _with_decoded(str(command or ""))
    unread = line.lower().count("schtasks")
    for program, words in _CommandLine(line).commands():
        if program not in _TASK_TOOL:
            continue
        said = _options(words)
        verb = next((word for word in said if word in _TASK_VERBS), "")
        if "-?" not in said and _behind(words, "-tn"):
            if verb == "-create" or (verb == "-change" and _behind(words, "-tr")):
                return True
        if verb == "-change" and ("-disable" not in said or "-enable" in said):
            continue
        if not words or "-?" in said or verb not in ("", "-create"):
            unread -= 1
    return None if unread else False


# What a command line says where it may create, register or switch on a service or a task: a
# cmdlet or method that does, a tool that does nothing else, the time tool with a time, and the
# places a system keeps them in as files.
_ARRANGES_RE = re.compile(
    r"(?<![\w-])(?:new-service|(?:new|register|set|enable)-scheduled(?:task|job)"
    r"|registertask(?:definition)?|crontab|update-rc\.d|rc-update|chkconfig"
    r"|installutil(?:\.exe)?\s+\S+|at(?:\.exe)?\s+(?:\\\\\S+\s+|-f\s+\S+\s+)?(?:\d{1,2}:\d\d|\d{4}|now|noon|midnight|teatime))"
    r"(?![\w-])"
    r"|/etc/(?:cron|init\.d|systemd)|/launch(?:agents|daemons)/"
)
# A key whose values the system starts, in a command line without its quotes, and the word that
# stands for it below. What only reads it or takes a value out arranges nothing.
_RUN_KEY_RE = re.compile(
    r"\\currentversion\\+(?:run|runonce|runonceex|runservices|runservicesonce)(?![\w-])"
)
_RUN_KEY = "\\run"
_READS_A_KEY = (
    "query delete export save compare get-itemproperty get-itempropertyvalue get-item"
    " get-childitem test-path remove-itemproperty remove-item clear-itemproperty gp gpv gi gci rp"
    " regread regdelete getvalue deletevalue"
)
_WRITES_A_KEY = (
    "add copy import restore set-itemproperty new-itemproperty set-item new-item copy-item"
    " copy-itemproperty sp regwrite setvalue createsubkey"
)
_A_START = "auto automatic automaticdelayedstart boot system binpath binarypathname"
_CONTROL_SET = "currentcontrolset controlset001 controlset002 controlset003"
# The programs that do so only with a word of theirs, the task tool's own options where a line
# leaves its program out, and the registry's place of a service: each set of the first part holds
# one word of the line. Not so where the line has a word of the second part, which only asks or
# switches off, and none of the third.
_ARRANGES_WITH = tuple(
    (
        tuple(frozenset(words.split()) for words in needs),
        frozenset(off.split()),
        frozenset(on.split()),
    )
    for needs, off, on in (
        (("sc sc.exe", "create"), "", ""),
        (("sc sc.exe", "config"), "disabled", _A_START),
        (("set", "service"), "disabled status", _A_START),
        (("create", "tn"), "", ""),
        (("wmic wmic.exe", "service job", "create"), "", ""),
        (("win32_service win32_scheduledjob", "create"), "", ""),
        (("wmic wmic.exe win32_service", "change changestartmode"), "disabled", _A_START),
        (("services", _CONTROL_SET, "imagepath servicedll"), "query get", "add set new"),
        (("services", _CONTROL_SET, "start"), "query get 4 0x4 00000004", "0 1 2 0x0 0x1 0x2"),
        ((_RUN_KEY,), _READS_A_KEY, _WRITES_A_KEY),
        (("systemctl", "enable reenable link preset unmask"), "", ""),
        (("launchctl", "load bootstrap submit enable"), "", ""),
    )
)
# What a shell takes off a word before it runs it.
_TAKEN_OFF = str.maketrans("", "", "\"'^`")


def may_arrange(command: Any) -> bool:
    """Whether a command line may arrange a service, a task or a value of a Run key to run, by
    any program of the system; no claim that it does.

    Read more widely than :func:`arranges_a_task`: a line that names such a program with the
    words that do so, wherever they stand in it, one that names a Run key and is not read as
    only reading it or taking a value out, and one that names the task tool and is not read as
    arranging nothing. Linear in the line, whose commands are parted only where that tool's
    name stands.
    """
    written = _with_decoded(str(command or "")).lower()
    line = written.translate(_TAKEN_OFF)
    named = line.count("schtasks")
    if named and (named > written.count("schtasks") or arranges_a_task(command) is not False):
        return True
    if _ARRANGES_RE.search(line):
        return True
    words = set(re.findall(r"[\w.]+", line))
    if _RUN_KEY_RE.search(line):
        words |= {_RUN_KEY, *re.findall(r"\w+-\w+", line)}
    return any(
        all(words & one for one in needs) and (not words & off or bool(words & on))
        for needs, off, on in _ARRANGES_WITH
    )


def _registry_path(text: str) -> str:
    """A folded path without the node Windows keeps a 32-bit program's software under
    (as ``stated_host_values`` reads a key of the catalogue)."""
    return re.sub(r"^\\software\\wow6432node(?=\\)", r"\\software", text)


def _walk(nodes: Iterable[Any]) -> Iterator[tuple[Any, str]]:
    """Every process of a listing, whatever its depth, with the task of its root."""
    stack = [(node, str(getattr(node, "task", "") or "")) for node in nodes]
    while stack:
        node, task = stack.pop()
        yield node, task
        stack.extend((child, task) for child in getattr(node, "children", None) or ())


# What a further detonation's answer says of the platform's own doing: how it was asked for
# and launched, and the files its launcher unpacked. None of it is a record of the run.
_PLATFORM_S_KEYS = frozenset(
    {"requested_by", "launch_by_task", "launched_with", "names_the_platform_gave",
     "platform_files", "submitted_file_sha256", "normalised_by"}
)  # fmt: skip
# A number of a control set, and the node of the 32-bit view: one key's other spellings.
_KEY_SPELLINGS_RE = re.compile(r"\\wow6432node(?=\\)|(?<=\\)controlset\d{3}(?=\\)")


def _searched(text: str) -> str:
    """``text`` as names are looked up in it: on one line, folded, one separator a step."""
    folded = re.sub(r"\\{2,}", r"\\", " ".join(_folded(text).split()))
    return _KEY_SPELLINGS_RE.sub(
        lambda found: "" if found.group().startswith("\\") else "currentcontrolset", folded
    )


def _rows_of(value: Any) -> Iterator[str]:
    """The texts of a record, each innermost row's on one line.

    A row is a mapping: what a call's list of named arguments states is the row's
    own, and every other mapping in it is a row of its own. Each key is a text too,
    given once: a sandbox may list its rows by the name they are of.
    """
    stack = [value]
    keys: dict[str, None] = {}
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            yield node
        elif isinstance(node, list | tuple):
            stack.extend(node)
        elif isinstance(node, Mapping):
            said: list[str] = []
            for name, held in node.items():
                if name in _PLATFORM_S_KEYS:
                    continue
                keys[str(name)] = None
                for one in held if isinstance(held, list | tuple) else (held,):
                    if isinstance(one, str):
                        said.append(one)
                    elif isinstance(one, Mapping) and isinstance(one.get("value"), str):
                        said.append(one["value"])
                    elif isinstance(one, Mapping | list | tuple):
                        stack.append(one)
            if said:
                yield " ".join(said)
    yield from keys


def _of_another_tool(entry: Any) -> bool:
    """Whether a tool that is no reader of the platform's and no listing of the file's code or
    strings gave ``entry``: one that declares no kind, or one of a kind that watches the sample."""
    from malspark.core.platform_sources import RESERVED_SOURCES
    from malspark.core.undeclared_tools import entry_facts, entry_is_strings_source, reads_xrefs
    from malspark.reporting.tool_kinds import (
        OBSERVES,
        UNDECLARED,
        code_family_kind,
        from_an_operator_source,
        second_source_standing,
        source_of,
        tool_of,
    )

    source = source_of(entry)
    if str(getattr(entry, "source", None) or "") in RESERVED_SOURCES:
        return False
    standing = second_source_standing(entry, tool_of(entry))
    if standing == UNDECLARED and not (
        from_an_operator_source(entry) or (source is None and entry.server)
    ):
        return False  # the platform's own, a reader of the run's earlier entries among them
    return (
        standing in (OBSERVES, UNDECLARED)
        and not entry_is_strings_source(entry)
        and not reads_xrefs(entry_facts(entry), tool_of(entry))
        and not code_family_kind(entry)
    )


_WORDS_RE = re.compile(r"[\w-]+")


class RunRecords:
    """The sandbox's answers and whole reports of a run and the answers of tools nothing says
    read the file alone, asked whether they hold a name.

    Kept for the drafts built in the same process, by reference; the text is put
    together when a value no event is recorded of is first asked for. A report's
    parts on the file itself, the job and the platform are not read
    (``sandbox_document.is_a_run_block``).
    """

    def __init__(self, entries: Iterable[Any] = (), reports: Iterable[Any] = ()) -> None:
        from malspark.analysis.detonation_reads import later_detonation_name, own_detonation_read
        from malspark.schemas.sandbox_document import is_a_run_block

        self._parts: list[Any] = []
        # Whether one of them is the platform's read of a run, or a run's whole report.
        self.of_a_run = False
        for entry in entries:
            if not entry.ok:
                continue
            data = getattr(entry, "structured", None)
            if own_detonation_read(entry) or later_detonation_name(entry):
                # An answer that gives one section names it, one on the file itself too.
                if isinstance(data, Mapping) and is_a_run_block(
                    str(data.get("section") or "").partition(".")[0]
                ):
                    self._parts.append(data)
                    self.of_a_run = True
            elif _of_another_tool(entry):
                self._parts.append(data if data is not None else entry.output.splitlines())
                self._parts.append(entry.embedded_text.splitlines())
        for detonation in reports:
            held = getattr(detonation, "report", None)
            if isinstance(held, Mapping):
                self._parts.append({k: v for k, v in held.items() if is_a_run_block(str(k))})
                self.of_a_run = True

    def __deepcopy__(self, _memo: Any) -> RunRecords:
        return self

    @cached_property
    def _read(self) -> tuple[str, frozenset[str]]:
        """The records' rows, a line each, and every word that stands in one."""
        rows: list[str] = []
        words: set[str] = set()
        for row in _rows_of(self._parts):
            rows.append(_searched(row))
            words.update(_WORDS_RE.findall(rows[-1]))
        return "\n".join(rows), frozenset(words)

    def states(self, path: str) -> bool:
        """Whether one record holds ``path`` whole, or its place and its name apart."""
        whole = _searched(path)
        place, _, name = whole.rpartition("\\")
        return self.holds(whole, place, name)

    def holds(self, whole: str, place: str, name: str, *, open_ended: bool = False) -> bool:
        """:func:`_holds` of the records. A name that stands in a text whole has each of its
        words there whole, so the text is searched for the few that have; the rest cost one
        reading of the records for all of them."""
        text, words = self._read
        # Where the end is not known, the last word may go on.
        wanted = _WORDS_RE.findall(f"{place} {name}" if place and name else whole)
        if not words.issuperset(wanted[:-1] if open_ended else wanted):
            return False
        return _holds(text, whole, place, name, open_ended=open_ended)


def _stands_whole(text: str, name: str, *, open_ended: bool = False) -> bool:
    """Whether ``name`` stands in ``text`` with no letter, digit or hyphen against it, nor an
    ending behind it; with ``open_ended`` its end is not asked."""
    at = text.find(name) if name else -1
    while at >= 0:
        end = at + len(name)
        before, behind = text[at - 1 : at], text[end : end + 2]
        opens = not (before.isalnum() or before in ("_", "-"))
        goes_on = behind[:1].isalnum() or behind[:1] in ("_", "-")
        goes_on = bool(behind) and (goes_on or (behind[0] == "." and behind[1:].isalnum()))
        if opens and (open_ended or not goes_on):
            return True
        at = text.find(name, at + 1)
    return False


def _holds(text: str, whole: str, place: str, name: str, *, open_ended: bool = False) -> bool:
    """Whether ``text`` holds ``whole``, or one line of it ``place`` and ``name`` apart, each
    whole: as a record states a key and a value's name, or a host and a path."""
    if _stands_whole(text, whole, open_ended=open_ended):
        return True
    at = text.find(place) if place and name else -1
    while at >= 0:
        end = text.find("\n", at)
        end = len(text) if end < 0 else end
        row = text[text.rfind("\n", 0, at) + 1 : end]
        rest = row.replace(place, " ")
        if _stands_whole(row, place) and _stands_whole(rest, name, open_ended=open_ended):
            return True
        at = text.find(place, end)
    return False


class _RegistryRow(NamedTuple):
    """A recorded path without its hive, whether a log records the act, whether the act made
    it, and whether every process named for it is a listed one outside the sample's tree."""

    path: str
    logged: bool
    made: bool
    other: bool


class RunEvents:
    """What the run's records say happened, read once for every element of the drafts."""

    def __init__(self, report: Any) -> None:
        from malspark.reporting.ledger_projection import FIRST_DETONATION
        from malspark.reporting.renderers.stix_renderer import (
            is_another_process_s,
            one_reading,
            process_is_outside,
        )

        dynamic = getattr(report, "dynamic", None)
        self._report = report
        self.files: FileRecord = file_record(report)
        self._entries = {e.id: e for e in getattr(report, "evidence_index", None) or ()}
        trees = {
            FIRST_DETONATION: getattr(dynamic, "process_tree", None) or [],
            **(getattr(dynamic, "detonation_trees", None) or {}),
        }
        # Each of these with whether only a process outside the sample's tree did it.
        with one_reading(report):  # whose each record is, is asked of one process listing
            nodes = [
                (node, process_is_outside(report, node.pid, task, name))
                for name, tree in trees.items()
                for node, task in _walk(tree)
            ]
            self._registry = list(self._registry_acts(dynamic))
            self._data = [
                (_folded(row.new_value), is_another_process_s(report, row))
                for row in getattr(dynamic, "registry_mods", None) or ()
                if row.new_value and row.operation in ("create", "modify")
            ]
        # Every started process, by its image and by the command it was started with.
        self._images = [
            (_folded(text), other)
            for node, other in nodes
            for text in (node.name, *_first_word(node.command_line))
        ]
        self._commands = [
            (_folded(node.command_line), other) for node, other in nodes if node.command_line
        ]
        self._tasks = [
            ("\\" + name, other)
            for node, other in nodes
            for name in _tasks_made(_with_decoded(node.command_line))
        ]
        self._network = getattr(report, "network", None)
        self._records: RunRecords | None = getattr(report, "run_records", None)
        self._own_rows: str | None = None
        # Whether any record of a run of the file was read into the report.
        self.ran = bool(
            nodes
            or (self._records is not None and self._records.of_a_run)
            or self._registry
            or getattr(dynamic, "file_operations", None)
            or getattr(dynamic, "listed_writes", None)
            or getattr(dynamic, "notable_apis", None)
            or getattr(dynamic, "sandbox_signatures", None)
            or getattr(dynamic, "indicator_records", None)
            or any(self._reads_a_run(entry) for entry in self._entries.values())
            or any(
                row.observed_in or row.source == "sandbox"
                for row in getattr(report, "consolidated_iocs", None) or ()
            )
            or any(
                row.source == "sandbox"
                for name in ("domains", "ips", "urls")
                for row in getattr(self._network, name, None) or ()
            )
        )

    def _registry_acts(self, dynamic: Any) -> Iterator[_RegistryRow]:
        from malspark.reporting.dedupe import registry_record
        from malspark.reporting.detection_signatures import hiveless_key
        from malspark.reporting.renderers.stix_renderer import is_another_process_s

        def _row(path: str, act: str, record: Any) -> _RegistryRow:
            other = is_another_process_s(self._report, record)
            held = "\\" + _folded(hiveless_key(path, value_suffix=False))
            made = act in ("set", "created", "create", "modify")
            return _RegistryRow(_registry_path(held), made or act in _LOGGED_ACTS, made, other)

        for row in getattr(dynamic, "registry_mods", None) or ():
            path = registry_record(row.key, row.value_name)[2]
            yield _row(path, "deleted" if row.operation == "delete" else row.operation, row)
        for mech in getattr(self._report, "persistence", None) or ():
            # A value the sandbox's calls wrote, which the mechanism was read from.
            if mech.kind == "registry_run" and mech.pids:
                yield _row(registry_record(mech.target, mech.value_name)[2], "set", mech)
        for record in getattr(dynamic, "indicator_records", None) or ():
            for act in record.registry_acts:
                yield _row(record.value, act, record)

    def _reads_a_run(self, entry: Any) -> bool:
        from malspark.analysis.detonation_reads import own_detonation_read

        return bool(entry.observed_in or own_detonation_read(entry))

    def _code_is_cited(self, refs: Iterable[str]) -> bool:
        """Whether an entry behind a value shows the file's code, or lists what it refers to."""
        from malspark.analysis.program_map import INDEX_KIND
        from malspark.core.undeclared_tools import entry_lists_any_code
        from malspark.reporting.tool_kinds import kind_of

        behind = [self._entries[ref] for ref in refs if ref in self._entries]
        return any(
            entry.ok
            and not self._reads_a_run(entry)
            and (kind_of(entry) == INDEX_KIND or entry_lists_any_code(entry))
            for entry in behind
        )

    def _held(self, refs: Iterable[str], source: str, recorded: bool) -> Standing:
        """What a value no event was read of rests on: the entries behind it, else its source.

        A value with neither is held by nothing. The table publishes some values
        on their own syntax or for the URL they are the host of, with no entry
        of their own: their source says where they were read. ``recorded`` is
        whether the value's row names a detonation it was observed in.
        """
        refs = list(refs)
        behind = [self._entries[ref] for ref in refs if ref in self._entries]
        if (
            recorded
            or any(self._reads_a_run(entry) for entry in behind)
            or (not behind and source in ("sandbox", "extracted"))
        ):
            return Standing(basis="named")
        return Standing(basis="text") if refs or source else Standing(NOTHING_HOLDS_IT)

    def standing(
        self,
        kind: str,
        element: str,
        *,
        value: str = "",
        refs: Iterable[str] = (),
        source: str = "",
        recorded: bool = False,
        open_ended: bool = False,
    ) -> Standing:
        """What the record makes of ``element``, as a rule over ``kind`` matches it.

        ``value`` is the whole value the element was cut from; ``refs``,
        ``source`` and ``recorded`` are its row's, which say where a value of no
        event stands. ``open_ended`` says the run does not know where the value ends:
        a rule over a registry path then matches it anywhere, and so is it asked for.
        """
        wanted = _folded(element)
        if kind in ("path", "folder", "ads", "named_pipe"):
            if kind == "path":
                why = left_out_of_file_events(self._report, self.files, value, element)
                if why:
                    return Standing(why)
                if written_by_another(self.files, value, element):
                    return Standing(ANOTHER_PROCESS_S)
            seen = recorded_file_event(
                self.files, value or element, element, inside=kind == "folder"
            )
        elif kind in ("registry", "registry_value"):
            on_it = self._registry_seen(_registry_path(wanted), open_ended)
            if on_it in (KEY_ONLY_LOOKED_AT, ANOTHER_PROCESS_S):
                return Standing(on_it)
            seen, recorded = on_it == "event", recorded or on_it == "named"
        elif kind == "scheduled_task":
            # As the rule matches it: a task of that name in any folder.
            name = "\\" + wanted.strip("\\")
            by = [other for task, other in self._tasks if task.endswith(name)]
            seen = not all(by) or self._task_is_kept(name)
            if by and not seen:
                return Standing(ANOTHER_PROCESS_S)
        elif kind in ("image", "command", "data"):
            held, whole = {
                "image": (self._images, False),
                "command": (self._commands, True),
                "data": (self._data, True),
            }[kind]
            by = [
                other
                for text, other in held
                if (wanted in text if whole else ("\\" + text).endswith(wanted))
            ]
            seen = not all(by)
            if by and not seen:
                return Standing(ANOTHER_PROCESS_S)
        else:
            whose, refs = self._traffic(kind, element), list(refs)
            if whose is False:
                if kind != "user_agent" and self._code_is_cited(refs):
                    return Standing(basis="another")
                return Standing(ANOTHER_PROCESS_S)
            seen = bool(whose)
        if seen:
            return Standing()
        return self._held(refs, source, recorded or self._named(kind, element, open_ended))

    def names(self, kind: str, value: str) -> bool:
        """Whether any record of a run, or another tool's, holds ``value`` whole."""
        return self._named(kind, value, open_ended=False)

    def _task_is_kept(self, name: str) -> bool:
        """Whether a record states the task's own file or its key in the task store, which no
        process outside the sample's tree is said to have made: the scheduler's service makes
        both for whoever asks, so one it is named for says nothing of who did."""
        made = (one for one, act in self.files.acts if act in ("created", "written"))
        for one in (*made, *self.files.listed):
            found = _TASK_FILE_RE.search(one.text)
            if found and ("\\" + (found.group(1) or found.group(2))).endswith(name):
                return True
        for row in self._registry:
            _store, inside, task = row.path.partition(_TASK_STORE)
            if row.made and not row.other and inside:
                kept = "\\" + task
                if kept.endswith((name, *(name + value for value in _TASK_STORE_VALUES))):
                    return True
        return False

    def _named(self, kind: str, element: str, open_ended: bool) -> bool:
        """Whether any record of the run, or another tool's, holds the element's name whole,
        whatever it states."""
        whole = _searched(element).strip("\\ :\"'") if kind != "user_agent" else _searched(element)
        place, _, name = whole.rpartition("\\")
        if kind == "url":
            place = _searched(_host(element))
            name = whole.partition(place)[2].strip("\\") if place else ""
        if self._own_rows is None:
            self._own_rows = "\n".join(_searched(row) for row in self._said())
        if _holds(self._own_rows, whole, place, name, open_ended=open_ended):
            return True
        return self._records is not None and self._records.holds(
            whole, place, name, open_ended=open_ended
        )

    def _said(self) -> Iterator[str]:
        """The texts of the report's own rows of a run, a row's together."""
        dynamic, network = getattr(self._report, "dynamic", None), self._network
        for tree in (
            getattr(dynamic, "process_tree", None) or [],
            *(getattr(dynamic, "detonation_trees", None) or {}).values(),
        ):
            for node, _task in _walk(tree):
                yield f"{node.name} {_with_decoded(node.command_line)}"
        for row in getattr(dynamic, "registry_mods", None) or ():
            yield f"{row.key} {row.value_name or ''} {row.new_value or ''}"
        for record in getattr(dynamic, "indicator_records", None) or ():
            yield record.value
        for signature in getattr(dynamic, "sandbox_signatures", None) or ():
            yield from (signature.description, *signature.marks)
        for name in ("file_operations", "listed_writes", "notable_apis"):
            yield from _rows_of(getattr(dynamic, name, None) or [])
        for name, fields in (("domains", ("fqdn",)), ("ips", ("address",)),
                             ("urls", ("url", "user_agent"))):  # fmt: skip
            for row in getattr(network, name, None) or ():
                if row.source == "sandbox":
                    yield " ".join(str(getattr(row, field) or "") for field in fields)

    def _registry_seen(self, wanted: str, open_ended: bool = False) -> str:
        """``event`` where a log would record the path of the sample; else why nothing but a
        look or another process did; ``named`` where a record names only what lies under it,
        which says nothing done with the path itself; ``""`` without a record. One looked at
        that a command of the sample names too is ``named``: the command may have set it."""
        under = wanted.rstrip("\\") + "\\"
        on_it: list[bool] = []
        beneath = False
        for path, logged, _made, other in self._registry:
            itself = wanted in path if open_ended else path.endswith(wanted)
            if not itself and under not in path:
                continue
            if logged and not other:
                return "event"
            if itself:
                on_it.append(other)
            beneath = beneath or not itself
        if on_it and all(on_it):
            return ANOTHER_PROCESS_S
        if on_it:
            whole = _searched(wanted).strip("\\")
            place, _, name = whole.rpartition("\\")
            said = "\n".join(_searched(command) for command, other in self._commands if not other)
            told = _holds(said, whole, place, name, open_ended=open_ended)
            return "named" if told else KEY_ONLY_LOOKED_AT
        return "named" if beneath else ""

    def request_in_the_clear(self, url: str) -> bool:
        """Whether a sandbox recorded the HTTP request to ``url`` itself, as a gateway or an
        HTTP proxy gets it: a sensor on that way reads the host and the path."""
        clear = url.strip().lower().startswith("http://")
        return clear and self._traffic("url", url) is not None

    def _traffic(self, kind: str, element: str) -> bool | None:
        """Whether a run recorded the traffic a rule over ``element`` matches.

        ``False`` where every record of it is of another process, ``None``
        without one.
        """
        network = self._network
        sides: list[bool | None] = []

        def _rows(name: str, of: Any) -> None:
            for row in getattr(network, name, None) or ():
                if row.source == "sandbox" and of(row):
                    sides.append(row.sample_process_tree)

        text = element.strip().lower()
        if kind == "domain":
            _rows("domains", lambda row: _under(row.fqdn, text))
            _rows("urls", lambda row: _under(_host(row.url), text))
        elif kind == "ip":
            _rows("ips", lambda row: row.address.strip().lower() == text)
            _rows("urls", lambda row: _host(row.url) == text)
        elif kind == "host":
            _rows("urls", lambda row: _host(row.url) == text)
            _rows("domains", lambda row: row.fqdn.strip(". ").lower() == text)
        elif kind == "url":
            _rows("urls", lambda row: row.url.strip().lower() == text)
        elif kind == "user_agent":
            _rows("urls", lambda row: str(row.user_agent or "").strip().lower() == text)
        if not sides:
            return None
        return any(side is not False for side in sides)


def _first_word(command: str) -> list[str]:
    """The program a command line starts, quoted or not."""
    found = re.match(r'\s*(?:"([^"]+)"|(\S+))', command or "")
    return [found.group(1) or found.group(2)] if found else []


def _host(url: str) -> str:
    try:
        return (urlsplit(str(url)).hostname or "").lower()
    except ValueError:
        return ""


def _under(name: str, wanted: str) -> bool:
    held = str(name or "").strip(". ").lower()
    return held == wanted.strip(".") or held.endswith("." + wanted.strip("."))


def without_event_words(without_event: Collection[Basis], values: int, ran: bool) -> str:
    """What the report says of a draft's values no event of a run was read of, or ``""``."""
    if not without_event:
        return ""
    parts = [] if ran else [NO_RUN]
    for basis, words in WITHOUT_EVENT.items():
        if basis == "text" and not ran:
            continue
        count = sum(1 for one in without_event if one == basis)
        if count:
            whole = "its one value" if values == 1 else f"{count} of its {values} values"
            if count == values > 1:
                whole = f"each of its {values} values"
            parts.append(f"{whole} {words}")
    return "; ".join(parts)
