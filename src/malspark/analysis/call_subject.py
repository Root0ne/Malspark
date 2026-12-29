"""Whether a call certainly read the sample, so that what is said of the sample is true beside it.

A server may hold other files than the sample: a carved payload, a dropped file, a
second build. Which one a call read shows only in what the calls were given. So a
call is certain only where every value it gives is understood and none names another
file. Understood is

* a name of the sample: its path or file name on a server, its digest;
* an address, or a label that holds one;
* a number under a name for a count, a size or a page, and a switch;
* a setting: a type, a format, an architecture; and what the call is to do
  (``action``), read as a tool's name is;
* a name in the program: a function, a symbol, a section; a bare ``name`` only where
  the tool's own name says that it is of one;
* a text looked for, under a name whose every word is known;
* a library the sample imports.

Any other value (a port, a tab, a scope, a word under a name nobody knows) may say
which file is meant: that one call is not certain, and what its source holds stays as
it was. So does a word under a name that need not mean a file (``target``, ``input``),
and a command or a script in which nothing speaks of a program. A source no longer
certainly holds the sample once a call of it named another file, ran a command that
opens, selects or closes one, closed a program, moved it to another base, or took one
up (opened, selected, switched to the next) without naming the sample; and does again
once a call that takes one up names the sample, or its server states that it holds it.

Read by the words of names and the form of values alone, the same for every server.
Linear in the arguments, of which one call's first :data:`_MOST_VALUES` values are read.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from functools import cached_property, lru_cache
from typing import Any, NamedTuple

from malspark.analysis.evidence_roots import (
    _OPEN,
    _PATH_ARGS,
    _PIPELINE,
    _PROGRAM_KEYS,
    _PROGRAM_STATEMENT,
    _basename,
    _kind,
    _structured,
    _tool,
    _unquoted,
    _usable,
)
from malspark.analysis.sandbox_sections import is_item_id
from malspark.core.declared_reading import kind_free_facts, reads_as
from malspark.core.program_reading import _singular
from malspark.core.undeclared_tools import undeclared_code_kind

__all__ = ["CallSubject", "argument_words", "surely_of_the_sample"]

# The words of a name, each in the singular. First those that name a file, and the
# other things a server may hold beside the sample: numbered ones, under whose names no
# value is an address, and the rest, which only a tool's name says it takes up.
_FILES = frozenset(
    {
        *("program", "binary", "bin", "sample", "executable", "exe", "image", "dump", "file"),
        *("filename", "filepath", "path", "target", "carved", "artifact", "idb", "payload"),
        *("blob", "uri", "url", "source", "input", "hash", "checksum", "digest", "md5", "sha"),
        *("sha1", "sha256", "sha512"),
    }
)
# Of these the ones a thing in a program or a value to work on may stand under as well.
_LOOSE = frozenset(
    {
        *("target", "source", "input", "hash", "checksum", "digest", "md5", "sha", "sha1"),
        *("sha256", "sha512"),
    }
)
_NUMBERED = frozenset(
    {"process", "pid", "session", "database", "db", "item", "instance", "detonation"}
)
_IDS = frozenset({"id", "uid", "uuid", "guid", "handle"})
_HOLDERS = (
    _FILES
    | _NUMBERED
    | {"module", "project", "workspace", "context", "snapshot", "view", "tab", "window"}
    | {"document", "container", "component", "layer", "stage"}
)
# A place in a program, by an address or a function's name; a point, by an address alone; and
# the ends of a range, by any number.
_PLACES = frozenset({"address", "addr", "ea", "va", "rva", "offset", "base", "baddr"})
_BASES = frozenset({"base", "baddr"})
_POINTS = frozenset(
    {
        *("location", "where", "place", "to", "from", "at", "start", "end", "begin", "stop"),
        *("first", "last", "ref", "reference", "pointer", "ptr", "position"),
    }
)
_ENDS = frozenset(
    {"to", "from", "at", "start", "end", "begin", "stop", "first", "last", "position"}
)
_COUNTS = frozenset(
    {
        *("count", "cnt", "limit", "max", "maximum", "min", "minimum", "length", "len", "size"),
        *("timeout", "page", "level", "depth", "n", "num", "top", "line", "byte", "second"),
        *("sec", "ms", "step", "width", "threshold", "batch", "chunk", "delay", "interval"),
        *("skip", "before", "after", "retry"),
    }
)
_SETTINGS = frozenset(
    {
        *("type", "kind", "format", "mode", "arch", "architecture", "cpu", "bit", "language"),
        *("lang", "encoding", "charset", "endian", "endianness", "syntax", "direction", "order"),
        *("sort", "style", "cursor", "backend", "engine", "decompiler", "scheme", "platform"),
        *("disassembler", "detail", "verbosity", "algorithm", "il", "include"),
    }
)
# What a call is to do, said by a value that reads like a tool's name.
_DOINGS = frozenset({"op", "operation", "action", "act", "verb", "task", "subcommand", "tool"})
# A call in a call (``{"name": "open_program", "arguments": {...}}``): what it calls, and
# the word its arguments stand under.
_CALLED_BY = frozenset({"tool", "name", "method", "function"})
_GIVEN_TO = frozenset({"argument", "arg", "param", "parameter", "kwarg", "input"})
# What a program is made of, named or listed.
_THINGS = frozenset(
    {
        *("function", "func", "fn", "symbol", "label", "routine", "method", "class", "api"),
        *("export", "mnem"),
        *("section", "segment", "variable", "var", "struct", "structure", "enum", "field"),
        *("member", "operand", "opcode", "mnemonic", "instruction", "insn", "block", "xref"),
        *("prototype", "signature", "namespace", "caller", "callee", "import"),
    }
)
# What an emulated run is given: any value.
_EMULATED = frozenset({"register", "reg", "memory", "mem", "stack"})
# What is looked for, or written, or said of the call.
_SOUGHT = frozenset(
    {
        *("search", "query", "q", "pattern", "filter", "find", "contain", "needle", "regex"),
        *("regexp", "term", "keyword", "substring", "literal", "text", "string", "match"),
        *("criteria", "criterion", "like", "prefix", "suffix", "mask", "hex", "byte", "value"),
        *("comment", "description", "reason", "question", "prompt", "explanation"),
        *("note", "purpose", "thought"),
    }
)
_NAMES = frozenset({"name", "identifier", "ident"})
_LIBRARIES = frozenset({"dll", "library", "lib", "module"})
_COMMANDS = frozenset({"command", "cmd", "script", "code", "python", "js", "lua"})
_EXPRESSIONS = frozenset({"expression", "expr"})
# A file a call writes or takes beside the program, and what a digest is no file under.
_ASIDE = frozenset(
    {
        *("output", "out", "save", "destination", "dest", "rule", "ruleset", "folder", "dir"),
        *("key", "iv", "nonce", "salt", "seed", "password"),
    }
)
# The words that only join or qualify others, and those that hold other names.
_LINKS = frozenset(
    {
        *("for", "by", "of", "or", "and", "is", "the", "new", "old", "full", "exact", "partial"),
        *("case", "sensitive", "insensitive", "ignore", "per", "with", "as"),
    }
)
_CONTAINERS = frozenset(
    {
        *("param", "parameter", "arg", "argument", "kwarg", "option", "setting", "config"),
        *("request", "region", "range", "entry", "list", "row", "call"),
    }
)
# A property of a file, no file: its type, a place or a thing in it.
_ABOUT = _PLACES | _COUNTS | _SETTINGS | _THINGS | _ASIDE
_KNOWN = frozenset().union(
    *(_PLACES, _POINTS, _COUNTS, _SETTINGS, _THINGS, _EMULATED, _SOUGHT, _NAMES, _LINKS),
    *(_CONTAINERS, _COMMANDS, _EXPRESSIONS),
)
# Every word an argument's name is read by.
_READ_BY_NAME = _KNOWN | _HOLDERS | _IDS | _LIBRARIES | _ASIDE | _DOINGS

# The verbs of a tool's name: that take up what it names, whatever it is; that make or
# change one; that move on; that let one go; and that only read.
_TURNING = frozenset(
    {
        *("open", "reopen", "load", "reload", "switch", "swap", "attach", "connect", "select"),
        *("use", "activate", "focus", "choose", "pick", "enter", "mount", "checkout", "goto"),
        *("cycle", "toggle", "next", "previous", "prev", "import", "upload"),
    }
)
_MAKING = frozenset({"set", "make", "change", "start", "create", "new", "restore", "add"})
_MOVING = frozenset({"next", "previous", "prev"})
_LEAVING = frozenset(
    {
        *("close", "detach", "disconnect", "unload", "unmount", "exit", "quit", "terminate"),
        *("kill", "reset", "restart", "shutdown", "delete", "remove", "clear", "end", "stop"),
    }
)
_READING = frozenset(
    {
        *("list", "get", "show", "is", "has", "check", "read", "describe", "count", "find"),
        *("search", "print", "query", "fetch", "view", "display", "lookup", "look", "info"),
        *("export", "save", "analyze", "analyse"),
    }
)
# That run what they are given, so a value nobody understands may open a file: alone, or
# beside a word for what is carried out (``run_command``, but not ``run_analysis``).
_RUNNING = frozenset({"run", "exec", "execute", "eval", "evaluate", "invoke", "call", "interpret"})
_CARRIED_OUT = (
    _COMMANDS | _EXPRESSIONS | _DOINGS | {"method", "macro", "plugin", "query", "statement"}
)
# What a tool that lets go speaks of where it does not say: whatever is open.
_WHAT_IS_OPEN = frozenset({"all", "current", "active", "this", "last"})
# That move a program to other addresses.
_SHIFTING = frozenset({"rebase", "relocate"})
_OPENING_KINDS = frozenset(
    {"open_sample", "select_sample", "file_import", "project_load", "project_navigation"}
)
_CLOSING_KIND = "sample_close"

_NO_VALUES = frozenset({"", "null", "none", "true", "false"})
# A number, with its unit; one of more digits may be the start of a digest.
_NUMBER = re.compile(
    r"[+-]?(?:0x[0-9a-f]{1,16}|\d{1,11}(?:\.\d{1,17})?)[ ]?(?:[mun]?s|sec|min|h|[kmg]i?b?|b|%)?",
    re.IGNORECASE,
)
_DIGEST_NAMED = r"(?:(?:sha-?\d{1,3}|md5)[ ]?[:=][ ]?)?"
_DIGEST = re.compile(
    _DIGEST_NAMED + r"([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{56}|[0-9a-f]{64}|[0-9a-f]{96}"
    r"|[0-9a-f]{128})",
    re.IGNORECASE,
)
# An item written as its kind and number (``dropped:3``), as none of the run's own.
_NUMBERED_ITEM = re.compile(r"[a-z][a-z_]*:(?:0|[1-9]\d{0,5})", re.IGNORECASE)
_ROOTED = re.compile(
    r"/[^/\s]|~/|\.{1,2}[\\/]|[a-z]:[\\/]|\\\\[^\\]|[a-z][a-z0-9+.-]*://", re.IGNORECASE
)
_RELATIVE = re.compile(r"[\w .~@()+-]+(?:[\\/][\w .~@()+-]+)+")
_FILE_NAME = re.compile(
    r"[^\\/:*?\"<>|\n]*[^\\/:*?\"<>|\n.]\.(?:exe|dll|sys|ocx|drv|cpl|scr|com|bin|dat|dmp|dump|mem|raw"
    r"|elf|so|o|ko|dylib|app|apk|dex|jar|class|msi|cab|zip|7z|rar|gz|tar|iso|img|docx?|docm|xlsx?"
    r"|xlsm|pptx?|pdf|rtf|jse?|vb[se]|psm?1|bat|cmd|hta|wsf|lnk|pyc?|sh|html?|idb|i64|gpr|gzf|bndb"
    r"|rzdb|pdb|pcap|pcapng|tmp|efi|wasm|swf|eml|msg|txt|json|xml)",
    re.IGNORECASE,
)
_ANY_FILE_NAME = re.compile(r"[\w .~@()+-]*[\w)~-]\.[a-z][a-z0-9]{0,4}", re.IGNORECASE)
_LONGEST_NAME = 1_024
# An address, or a label that holds one, as disassemblers write it.
_PLACE_VALUE = re.compile(
    r"0x([0-9a-f]{1,16})|([0-9a-f]{4,16})h"
    r"|\.?\w+:(?:0x)?([0-9a-f]{8,16})"
    r"|(?:sym\.|obj\.|thunk_)?(?:fun|fcn|func|sub|loc|lab|dat|data|unk|off|byte|word|dword|qword"
    r"|xmmword|str|ptr|switchd|cased)[_.](?:0x)?([0-9a-f]{4,16})"
    r"|(?:ptr|s|u|str)_\w*?_([0-9a-f]{6,16})",
    re.IGNORECASE,
)
_WHOLE = re.compile(r"0x[0-9a-f]{1,16}|0|[1-9]\d{0,18}", re.IGNORECASE)
_LARGEST_RADIX = 64
_BARE_DIGITS = re.compile(r"[0-9a-f]{4,16}", re.IGNORECASE)
# The digits from which on an address says itself that it is one, under any name.
_FAR_DIGITS = 5
_BETWEEN = re.compile(r"[\s,;]+|\.\.+|-(?=0x)")
_WORD = re.compile(r"\w[\w -]*")
# ``module!function``, as a debugger names one.
_OF_A_MODULE = re.compile(r"([^!]+)!(?=[A-Za-z_?@])")
# A name in a program: no address of a host, no path.
_NAMED_PLACE = re.compile(r"[A-Za-z_.$?@][\w.$?@:<>~*()\[\] /-]*")
# How a server names its own copy of the sample: with an id of its own after the digest.
_OWN_COPY = re.compile(r"(?:\.[0-9a-f-]{4,36})?(?:\.[a-z0-9]{1,8})?")
# A command's parts, the words of one, and what is no more than arithmetic.
_COMMAND_END = re.compile(r"[;\n]|&&|\|{1,2}")
_COMMAND_WORD = re.compile(r"[a-z]/\w+|[\w?*~:.!%$-]+", re.IGNORECASE)
_COMMAND_SEARCH = re.compile(r"/[a-z]{0,3}", re.IGNORECASE)
_COMMANDS_THAT_READ = frozenset(
    {*("disassemble", "disasm", "disas", "decompile", "hexdump", "info", "print", "show"), "list"}
)
# A command's word for opening, cut short as command languages do (``o``, ``oo``, ``oba``).
_OPEN_CUT_SHORT = re.compile(r"o[a-z]{0,2}(?:[^a-z].*)?", re.IGNORECASE)
_SUM = re.compile(r"(?:0x[0-9a-f]+|\d+)(?:\s*[-+*/%&|^]\s*(?:0x[0-9a-f]+|\d+))+", re.IGNORECASE)
# What a script calls by name, and the names of everyday methods that say nothing of a program.
_CALLED = re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*\(")
_EVERYDAY = frozenset(
    {
        *("next", "enter", "use", "pick", "choose", "import", "select", "goto", "close", "end"),
        *("stop", "clear", "remove", "delete", "reset", "exit", "quit", "previous", "prev"),
    }
)
_TOKEN_END = re.compile(r"[\s,()\[\]{}+*=]+")
# ``o--``, ``o-3``, ``o-*``: a command that lets something go.
_TAKES_AWAY = re.compile(r".*-(?:[\d*-].*)?")
_SWITCH = re.compile(r"--?[a-z][\w-]*", re.IGNORECASE)
_ARITHMETIC = re.compile(r"[\s0-9a-fx()+*/%&|^~<>.-]+", re.IGNORECASE)
# How many values of one call are read; a call that gives more is not certain.
_MOST_VALUES = 2_000
_DEEPEST_TEXT = 8

# What one value says of the file its call reads.
OWN, OTHER, CLEAR, UNCLEAR = "own", "other", "clear", "unclear"


def _words(name: str) -> list[str]:
    """The words of a name in order, lower case (``filePath``, ``file.path``, ``file_path``)."""
    split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name[:_LONGEST_NAME]).lower()
    return [word for word in re.split(r"[^a-z0-9]+", split) if word]


def _one(word: str) -> str:
    """A word in the singular; one of two letters (``ms``, ``as``) is no plural."""
    return _singular(word) if len(word) > 2 else word


@lru_cache(maxsize=4_096)
def argument_words(name: str) -> tuple[str, ...]:
    """The words of an argument's name in order, lower case, each in the singular."""
    return tuple(map(_one, _words(name)))


class _Value(NamedTuple):
    """One value of a call: the words of its name, and those of the names it stands under."""

    words: tuple[str, ...]
    above: frozenset[str]
    value: Any


def _values(args: Any, schema: Mapping[str, str]) -> Iterator[_Value]:
    """Each value of a call's arguments, nested ones as well, but none that says nothing.

    A text that is a JSON object or list is read as one. ``schema`` gives a known word for an
    argument's name of which no word is known.
    """
    stack: list[tuple[tuple[str, ...], frozenset[str], Any, int]] = [((), frozenset(), args, 0)]
    while stack:
        words, above, value, depth = stack.pop()
        if (
            isinstance(value, str)
            and value.lstrip()[:1] in ("{", "[")
            and depth < _DEEPEST_TEXT
            and not (_COMMANDS | _SOUGHT).intersection(words)
        ):
            try:
                value = json.loads(value)
            except (ValueError, RecursionError):
                pass
        if isinstance(value, Mapping):
            under = above.union(words)
            named = {key: argument_words(str(key)) for key in value}
            calls = any(
                isinstance(value[key], Mapping) and not _GIVEN_TO.isdisjoint(said)
                for key, said in named.items()
            )
            for key, held in value.items():
                said = named[key]
                if not depth and str(key) in schema and _READ_BY_NAME.isdisjoint(said):
                    said = (schema[str(key)],)
                elif calls and said and _CALLED_BY.issuperset(said):
                    said = ("tool",)
                stack.append((said, under, held, depth + 1))
        elif isinstance(value, list | tuple | set | frozenset):
            stack.extend((words, above, held, depth + 1) for held in value)
        elif value is not None and not isinstance(value, bool):
            yield _Value(words, above, value)


def _done(word: str) -> str:
    """The word for a value that a call carries out, where its own says it is looked for."""
    return "command" if word in _SOUGHT or word == "method" else word


class _Turn(NamedTuple):
    """What a tool's name says it does with the program its server holds."""

    # Takes one up; ``None`` where its verb does and it does not say of what.
    takes: bool | None
    # Closes one, or moves it to another base.
    leaves: bool
    runs: bool
    # The words after the verb, and whether there is one.
    of: frozenset[str]
    says: bool


@lru_cache(maxsize=1_024)
def _turn(tool: str) -> _Turn:
    words = _words(tool)
    verbs = _READING | _TURNING | _MAKING | _LEAVING | _RUNNING
    verb = next((word for word in words if word in verbs), "")
    rest = list(words)
    if verb:
        rest.remove(verb)
    of = frozenset(map(_one, rest))
    held = not of.isdisjoint(_HOLDERS)
    takes: bool | None = False
    if held and not _MOVING.isdisjoint(words):
        takes = True
    elif verb in _TURNING:
        inside = _THINGS | _PLACES | _COUNTS | _SETTINGS | _SOUGHT | _EMULATED
        takes = True if held else None if of.isdisjoint(inside) else False
    elif verb in _MAKING:
        # ``set_active``: whatever is made the open one.
        takes = True if held else None if of and of <= _WHAT_IS_OPEN else False
    leaves = verb in _LEAVING and (held or of <= _WHAT_IS_OPEN)
    leaves = leaves or not _SHIFTING.isdisjoint(words) or (verb in _MAKING and "base" in of)
    runs = verb in _RUNNING and (not of or not of.isdisjoint(_CARRIED_OUT))
    # ``r2_cmd``, ``send_command``: what a tool for commands is given is carried out.
    runs = runs or (verb not in _READING and not of.isdisjoint(_COMMANDS - {"code"}))
    return _Turn(takes, leaves, runs, of, bool(verb))


def _turn_of(entry: Any) -> _Turn:
    """What a call's tool does with the program, by the kind it declares, else by its name."""
    turn, kind = _turn(_tool(entry)), _kind(entry)
    if kind in _OPENING_KINDS or reads_as(entry, _OPEN):
        turn = turn._replace(takes=True)
    return turn._replace(leaves=True) if kind == _CLOSING_KIND else turn


class _Said(NamedTuple):
    """What a call's arguments say together: whether one gives a place in the program, one
    names the sample, one another file, and whether every one is understood."""

    placed: bool = False
    own: bool = False
    other: bool = False
    clear: bool = True


class CallSubject:
    """Which calls of a run are certainly about the sample; see the module.

    ``names`` are more names the sample goes by, ``is_a_place`` whether an address is one
    the sample's own index knows, and ``read`` what was read of earlier calls: a caller that
    asks again and again hands the same one in. ``schemas`` gives for an entry, by ``id()``,
    what its tool's schema says of arguments whose names say nothing: a known word by name
    (``{"what": "query"}``).
    """

    def __init__(
        self,
        entries: Iterable[Any],
        names: Collection[str] = (),
        is_a_place: Callable[[int], bool] = lambda address: False,
        read: dict[Any, _Said] | None = None,
        schemas: Mapping[int, Mapping[str, str]] | None = None,
    ) -> None:
        entries = list(entries)
        self._pack = [e for e in entries if str(getattr(e, "agent", "") or "") == _PIPELINE]
        self._is_a_place = is_a_place
        self._read = read if read is not None else {}
        self._schemas = schemas or {}
        paths = {path for entry in self._pack if (path := _path_named(entry))}
        self._names = paths | {name for name in names if name}
        self._file_names = {_basename(name) for name in self._names} - {""}
        self._digests = self._own_digests(paths)
        # The order the calls were made in: ``seq``, then the start time, then the ledger's own.
        made = sorted(
            enumerate(entries),
            key=lambda pair: (
                int(getattr(pair[1], "seq", 0) or 0),
                float(getattr(pair[1], "started_at", 0.0) or 0.0),
                pair[0],
            ),
        )
        self._certain = self._certainty(entry for _index, entry in made)

    def __call__(self, entry: Any) -> bool:
        """Whether ``entry``, one of those given, is certainly about the sample."""
        return self._certain.get(id(entry), False)

    # -- the sample's own names ----------------------------------------------------------------

    def _own_digests(self, paths: Collection[str]) -> set[str]:
        """The digests the pack read; without them, the ones its paths are named by."""
        found = set()
        for entry in self._pack:
            data = _structured(entry)
            if _kind(entry) != "identity" or not _usable(entry) or not isinstance(data, Mapping):
                continue
            if _path_named(entry) in paths:
                read = (str(data.get(key) or "") for key in ("md5", "sha1", "sha256"))
                found |= {digest.strip().lower() for digest in read if digest.strip()}
        stems = {name.partition(".")[0].lower() for name in map(_basename, paths)}
        return found or {stem for stem in stems if _DIGEST.fullmatch(stem)}

    @cached_property
    def _libraries(self) -> frozenset[str]:
        """The libraries the pack read in the sample's import table, with and without extension."""
        from malspark.reporting.ledger_projection import whole_import_reads

        reads = whole_import_reads(self._pack)
        modules = {module.lower() for _id, rows in reads for module, _function in rows if module}
        return frozenset(modules | {module.rsplit(".", 1)[0] for module in modules})

    def _is_the_sample(self, value: str) -> bool:
        """Whether ``value`` names the sample: by its path, its file name or its digest.

        A file name in a folder nobody named is another file's, unless it holds the sample's
        digest. A name with that digest is the sample's only with an extension the sample goes
        by, or none, and at most an id between them (``<sha256>.<id>.exe``): an unpacked or
        carved file is often named after its parent.
        """
        said = value.strip()
        digest = _DIGEST.fullmatch(said)
        if digest is not None:
            return digest.group(1).lower() in self._digests
        if said in self._names or said in self._file_names:
            return True
        name = _basename(said).lower()
        stem, dot, _rest = name.partition(".")
        endings = {n.lower().rpartition(".")[2] for n in self._file_names if "." in n}
        if stem in self._digests:
            behind = name[len(stem) :]
            last = behind.rpartition(".")[2]
            return _OWN_COPY.fullmatch(behind) is not None and (
                last in endings or not dot or (behind.count(".") == 1 and "-" in last)
            )
        # A server may hold the program without its extension.
        return not dot and said.lower() in {n.lower().partition(".")[0] for n in self._file_names}

    # -- the calls ------------------------------------------------------------------------------

    def _certainty(self, made: Iterable[Any]) -> dict[int, bool]:
        """Whether each call of ``made``, in their order, is certainly about the sample.

        An answer served again is its holder's.
        """
        certain: dict[int, bool] = {}
        holds: dict[str, bool] = {}
        by_id: dict[str, bool] = {}
        for entry in made:
            source = str(getattr(entry, "source", None) or getattr(entry, "server", None) or "")
            entry_id = str(getattr(entry, "id", "") or "")
            repeated = str(getattr(entry, "repeated_of", None) or "")
            key = (entry_id, _tool(entry), source, getattr(entry, "started_at", None))
            said = self._read.get(key) if entry_id else None
            if said is None:
                said = self._said(entry)
                if entry_id:
                    self._read[key] = said
            turn = _turn_of(entry)
            # A verb that says nothing of what it takes up: a place in the program says it.
            takes = turn.takes
            if takes is None:
                takes = said.own or not (said.placed and said.clear)
            stated = None if said.own or said.other else self._stated(entry)
            if said.other or turn.leaves or stated is False or (takes and not said.own):
                holds[source] = False
            elif (takes or stated) and said.clear and _usable(entry):
                holds[source] = True
            sure = said.clear and not said.other and (said.own or holds.get(source, True))
            certain[id(entry)] = by_id.get(repeated, sure) if repeated else sure
            by_id.setdefault(entry_id, sure)
        return certain

    def _stated(self, entry: Any) -> bool | None:
        """Whether an answer states that its server holds the sample, ``None`` for no statement."""
        if not reads_as(entry, _PROGRAM_STATEMENT) or not _usable(entry):
            return None
        data = _structured(entry)
        for key in _PROGRAM_KEYS:
            value = data.get(key) if isinstance(data, Mapping) else None
            if isinstance(value, str) and value.strip():
                return self._is_the_sample(_unquoted(value))
        return None

    def _said(self, entry: Any) -> _Said:
        """What the values a call gives say of the file it reads."""
        turn = _turn_of(entry)
        changes = not _MAKING.isdisjoint(_words(_tool(entry)))
        listed = bool(undeclared_code_kind(_tool(entry)))
        declared = getattr(kind_free_facts(entry), "arguments", None) or {}
        # The platform's own argument for a file of the run, which holds for one call.
        once = argument_words(str(declared.get("carved") or "carved_path"))
        found = set()
        placed = told = False
        schema = self._schemas.get(id(entry), {})
        for count, given in enumerate(_values(getattr(entry, "args", None) or {}, schema)):
            if count >= _MOST_VALUES:
                found.add(UNCLEAR)
                break
            try:
                said = _unquoted(given.value) if isinstance(given.value, str) else str(given.value)
            except ValueError:  # a number of more digits than Python writes
                found.add(UNCLEAR)
                continue
            if said.strip().lower() in _NO_VALUES:
                continue
            if turn.runs and given.words and "query" not in turn.of:
                # What it is given is no text looked for, but one that is carried out.
                given = given._replace(words=tuple(_done(word) for word in given.words))
            elif given.words == ("method",) and not (
                turn.says or listed or turn.of & _READ_BY_NAME
            ):
                # The name of a tool that says nothing of itself: what the call is to do.
                given = given._replace(words=("tool",))
            of = self._of(given, said.strip(), turn.of, turn.takes is not False, listed)
            if changes and "value" in given.words and _written_as_one(said.strip()):
                of = OTHER
            # A command in which nothing speaks of a program says what the call does, too.
            told = told or (of == CLEAR and not _DOINGS.isdisjoint(given.words))
            told = told or (of != OTHER and not _COMMANDS.isdisjoint(given.words))
            placed = placed or (of == CLEAR and self._a_place(given.words, said.strip()))
            found.add(UNCLEAR if of == OTHER and given.words == once else of)
        # What nobody understands may open a file where it is carried out, unless what the call
        # is to do says otherwise.
        opens = turn.runs and UNCLEAR in found and not told
        return _Said(placed, OWN in found, opens or OTHER in found, found <= {OWN, CLEAR})

    def _a_place(self, words: tuple[str, ...], said: str) -> bool:
        """Whether a value understood gives a place in the program: ``to=2`` gives none."""
        if not (_PLACES | _THINGS | _NAMES).isdisjoint(words):
            return True
        if _WHOLE.fullmatch(said) and self._is_a_place(int(said, 0)):
            return True
        return min(_digits_of_places(said), default=0) >= _FAR_DIGITS

    def _of(self, given: _Value, said: str, tool: frozenset[str], takes: bool, listed: bool) -> str:
        """What one value says: :data:`OWN`, :data:`OTHER`, :data:`CLEAR` or :data:`UNCLEAR`.

        ``tool`` are the words of the tool's name after its verb, ``takes`` whether it may take
        up a program, and ``listed`` whether it lists code, which is a function's.
        """
        words = frozenset(given.words)
        # A list's name (``items``) says nothing of what stands in it.
        above = given.above - {"item"}
        every = words | above
        held = bool(every & (_FILES | _NUMBERED)) or (bool(words) and words <= _IDS)
        named = held and not words & _ABOUT
        # A word that can only mean a file, or a thing a server numbers.
        sure = bool(every & (_FILES | _NUMBERED) - _LOOSE) or words <= _IDS
        # ``symbol_file``: a file beside the program, where ``file_type`` is a property of one.
        beside = held and not named and given.words[-1:] and given.words[-1] in _FILES
        inside = bool(words & (_PLACES | _THINGS))
        a_thing = inside
        if words & _NAMES and words <= _NAMES | _LINKS:
            # A bare name is of what the name above it, else the tool's name, speaks of.
            decides = _HOLDERS | _THINGS | _SETTINGS
            near = above if above & decides else tool
            a_thing = bool(near & (_THINGS | _SETTINGS)) or (listed and near is tool)
            if near & _HOLDERS:
                named, a_thing = not a_thing, False
                sure = sure or bool(near & _HOLDERS - _LOOSE)
        understood = CLEAR if above <= _KNOWN else UNCLEAR
        if every & _EMULATED and not named and not _ROOTED.match(said):
            return understood
        if words & _DOINGS and words <= _DOINGS | _NAMES | _LINKS:
            turn = _turn(said) if len(said) <= _LONGEST_NAME else None
            if turn is None or turn.takes is not False or turn.leaves:
                return OTHER
            return understood if _WORD.fullmatch(said) else UNCLEAR
        if words & _SOUGHT and not named and not takes:
            return CLEAR if every <= _KNOWN else UNCLEAR
        if beside:
            return UNCLEAR
        if words & _SETTINGS and not named and not _written_as_one(said):
            return understood
        written = isinstance(given.value, str) and _reads_as_a_file(
            said, inside, bool(words & (_NAMES | _POINTS))
        )
        module = _OF_A_MODULE.match(said)
        if module and not (named or takes or words & (_COMMANDS | _EXPRESSIONS)):
            return understood if self._is_the_sample(module.group(1)) else UNCLEAR
        if (named or takes or written) and self._is_the_sample(said):
            return OWN
        if words & _BASES:
            # Another base than the index's places lie at moves each address of the answer.
            at = int(said, 0) if _WHOLE.fullmatch(said) else -1
            if takes:
                return understood if not at % 0x10000 and self._is_a_place(at) else OTHER
            radix = words == {"base"} and 0 <= at <= _LARGEST_RADIX
            return understood if radix or self._is_a_place(at) else UNCLEAR
        if not words & _IDS and not every & _NUMBERED:
            lengths = _digits_of_places(said)
            if lengths:
                far = min(lengths) >= _FAR_DIGITS or words & (_KNOWN - _SETTINGS)
                return understood if far else UNCLEAR
            if _BARE_DIGITS.fullmatch(said) and not words & (_PLACES | _COUNTS | _POINTS):
                # Digits alone may be the start of a digest: an address where the index knows it.
                if self._is_a_place(int(said, 16)):
                    return understood
                if "target" in words:
                    return UNCLEAR
        if words & _LIBRARIES and not words & _FILES:
            return understood if said.lower() in self._libraries else UNCLEAR
        if named:
            return OTHER if sure or takes or _written_as_one(said) else UNCLEAR
        if words & _COMMANDS:
            of = _command_says(said)
            return understood if of == CLEAR else of
        if words & _EXPRESSIONS:
            return understood if _ARITHMETIC.fullmatch(said) else UNCLEAR
        if words & _ASIDE:
            return UNCLEAR
        if written:
            # A file's name alone under a word nobody knows (``candidates``) may be looked for.
            whole = bool(_DIGEST.fullmatch(said) or _ROOTED.match(said))
            return OTHER if takes or whole or words & _KNOWN else UNCLEAR
        number = not isinstance(given.value, str) or _NUMBER.fullmatch(said) is not None
        space, _colon, digits = said.rpartition(":")
        if "." in space[1:] and _BARE_DIGITS.fullmatch(digits.lower().removeprefix("0x")):
            # An address in what is named like a file (``payload.dll:00401000``), no section.
            return UNCLEAR
        if words & _PLACES:
            place = number or (not takes and _NAMED_PLACE.fullmatch(said) is not None)
            return understood if place or _BARE_DIGITS.fullmatch(said) else UNCLEAR
        if a_thing or (number and words & (_COUNTS | _ENDS)):
            return understood
        return UNCLEAR


def _path_named(entry: Any) -> str:
    args = getattr(entry, "args", None) or {}
    for key in _PATH_ARGS:
        if isinstance(args.get(key), str) and args[key].strip():
            return _unquoted(args[key])
    return ""


def _digits_of_places(value: str) -> list[int]:
    """How many digits each address of ``value`` has, leading zeros apart; none where any part of
    it is no address."""
    found = []
    for part in _BETWEEN.split(value):
        match = _PLACE_VALUE.fullmatch(part)
        if match is None:
            return []
        found.append(len((match.group(match.lastindex or 0) or "").lstrip("0")))
    return found


def _written_as_one(value: str) -> bool:
    """Whether a value is certainly written as a digest, a path or a file's name."""
    if len(value) > _LONGEST_NAME:
        return False
    if _DIGEST.fullmatch(value) or _ROOTED.match(value):
        return True
    return _FILE_NAME.fullmatch(_basename(value)) is not None


def _reads_as_a_file(value: str, inside: bool, placed: bool) -> bool:
    """Whether a value is written as a digest, a path, a file's name or a sandbox item.

    ``inside`` is whether its name says a thing in a program, which may hold a dot or a slash
    (``os/exec.(*Cmd).Run``), and ``placed`` whether it says a name or a point, which may
    hold a file's too.
    """
    if len(value) > _LONGEST_NAME:
        return False
    if _DIGEST.fullmatch(value) or _ROOTED.match(value):
        return True
    if is_item_id(value) or _NUMBERED_ITEM.fullmatch(value):
        return True
    if inside:
        return False
    if _FILE_NAME.fullmatch(_basename(value)):
        return True
    return not placed and bool(_RELATIVE.fullmatch(value) or _ANY_FILE_NAME.fullmatch(value))


def _command_says(command: str) -> str:
    """What a command or a script says of the program its server holds.

    :data:`OTHER` where one of its parts opens, selects or closes one or names a file,
    :data:`CLEAR` where every part certainly does none of it, else :data:`UNCLEAR`.
    """
    if _SUM.fullmatch(command):
        return CLEAR
    called = set(_CALLED.findall(command))
    if command.startswith("|") or any(map(_turns_a_program, called)):
        return OTHER
    said = {_part_says(part, bool(called)) for part in _COMMAND_END.split(command)}
    return next((of for of in (OTHER, UNCLEAR) if of in said), CLEAR)


def _turns_a_program(called: str) -> bool:
    """Whether what a script calls opens, selects or closes a program, by its name."""
    if len(called) > _LONGEST_NAME:
        return False
    turn = _turn(called)
    return (turn.takes is not False or turn.leaves) and not _EVERYDAY.issuperset(_words(called))


def _part_says(part: str, script: bool) -> str:
    """What one part of a command says (:func:`_command_says`).

    Certain is a word that says nothing of a program, then addresses, names behind an ``@``,
    switches, and numbers only beside an address: a number alone may be a file's.
    """
    before, at, behind = part.partition("@")
    words = [word for one in _TOKEN_END.split(before) if (word := one.strip("'\""))]
    places = [word for one in _TOKEN_END.split(behind) if (word := one.strip("'\""))]
    if words and _COMMAND_SEARCH.fullmatch(words[0]):
        words = []
    if any(map(_written_as_one, [*words, *places])):
        return OTHER
    if any("baddr" in _words(word) for word in words if len(word) <= _LONGEST_NAME):
        return OTHER
    if not words:
        return CLEAR
    first, rest = words[0], words[1:]
    if len(first) > _LONGEST_NAME:
        return UNCLEAR
    if not script:
        turn = _turn(first)
        if turn.takes is not False or turn.leaves or _OPEN_CUT_SHORT.fullmatch(first):
            return OTHER
        if first[0] in ".!":  # another script's commands, or a shell's
            return OTHER
        if any(word.lower() in _TURNING - _EVERYDAY | {"select"} for word in rest):
            return OTHER
    if not _COMMAND_WORD.fullmatch(first):
        return UNCLEAR
    reads = first.lower() in _COMMANDS_THAT_READ
    placed = reads or bool(at)
    for word in rest:
        if _PLACE_VALUE.fullmatch(word) or _SWITCH.fullmatch(word):
            continue
        if not (reads and _NAMED_PLACE.fullmatch(word) or placed and _NUMBER.fullmatch(word)):
            return UNCLEAR
    return UNCLEAR if script or _TAKES_AWAY.fullmatch(first) else CLEAR


def surely_of_the_sample(
    entries: Sequence[Any],
    names: Collection[str] = (),
    is_a_place: Callable[[int], bool] = lambda address: False,
    read: dict[Any, _Said] | None = None,
    schemas: Mapping[int, Mapping[str, str]] | None = None,
) -> Callable[[Any], bool]:
    """Whether each of ``entries`` is certainly about the sample (:class:`CallSubject`).

    For a sentence that would be false of another file. What places a row or a root asks
    :func:`malspark.analysis.evidence_roots.files_read`, which takes a call that names no path as
    the program its server holds. Ask it only of the entries it was built from.
    """
    return CallSubject(entries, names, is_a_place, read, schemas)
