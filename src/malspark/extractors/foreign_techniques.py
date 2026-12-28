"""A technique whose every acting process is outside the sample's process tree.

A sandbox records the whole guest, so a run can hold a technique only the
operating system's own processes did. Such a technique is *foreign*: at least
one sandbox process stands behind it, each of them is a listed process outside
the sample's tree (``ProcessTrees.place``), and no code or static source of the
run supports it (``validation.technique_sources``). The judge is asked about it
with that fact (``capability_matrix.judge_questions``) and it is published only
where the judge keeps it.

Nothing is guessed: a process the listing does not settle or does not list is
not outside, and neither is any process of a task whose listing names no
process of the sample. A signature's own row states the side of every process
its indicators name, read from the whole report; an answer lists of those
indicators only what its room holds, so where it leaves some of a tagged
signature's out and lists no acting process of it, the row's statement is what
places its processes. That statement alone is no reading of a technique beside
a signature that states no side and has indicators left out: one of them may
name a process that is not settled.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

from malspark.analysis.evidence_roots import (
    INDICATOR_UNSETTLED,
    ITEM_UNSETTLED,
    PROCESS_ROOT,
    READING_ARTEFACT,
    READING_CODE,
    READING_RULE,
    is_run_root,
    signature_root,
)

IN_THE_TREE = "in the sample's process tree"
OUTSIDE_THE_TREE = "outside the sample's process tree"

# How many processes, and how many entries, the fact names before it counts the rest.
_SHOWN = 3
# How many processes a roots line of several roots names before it counts the rest.
_ROOTS_SHOWN = 8

# Said of what could be read, never of the whole run: a source that gives no
# process, or no place in the file, is not read, and code cited under another id
# is not this one's.
FOREIGN_FACT = (
    "every sandbox process {read} is outside the sample's process tree "
    "({processes}; its entries: {entries}) and no static or code entry could be read as "
    "supporting it under this id{acts}"
)
# Which rows placed the processes: the ones the statements pick out, or the tagged ones.
READ_FROM_STATEMENTS = "that could be read as acting behind it from the analysts' statements"
READ_FROM_TAGS = "that could be read as acting in the rows tagged with it"
# The fact where the statements placed them and a tagged row names one of the tree.
TAGGED_IN_THE_TREE_FACT = (
    "the analysts' statements that name it point only to processes outside the sample's process "
    "tree ({processes}; its entries: {entries}), and no static or code entry could be read as "
    "supporting it under this id{acts}; but {rows} tagged with it in {own_entries} {names} {own}, "
    "in the sample's process tree"
)
# The rows it speaks of, one or several; and where an entry it names lists a
# row of the signature while only another entry tags that with the technique.
TAGGED_ROWS = ("a row", "rows")
ROWS_OF_THE_TAGGED = ("a row of a signature", "rows of signatures")
# Added where a process of the tree acted on one of those outside it, by any
# signature of the same detonation; and what the acts past the limit are counted as.
ACTED_ON_BY_THE_TREE = (
    "; a row of {signature} in {entry} names {by}, in the sample's process tree, as acting on {on}"
)
MORE_ACTS = "; and {more} more such {acts}"
MORE_PERHAPS = "; and {more} more {acts} on a process that may be one of those"
# A signature's processes where its own row states their side and no answer lists
# one: all of them outside the tree, or one of them in it.
PROCESSES_OF = "{which} process of {signature}{detonation}"
# Its acting processes, where its row states that one of the tree was only acted on.
ACTING_ON_THE_TREE = "{acting}, one of which acted on a process in the sample's process tree"
# Added to an act on a process outside the tree that no answer names behind the
# technique, where a signature's own row alone places its processes.
PERHAPS_ONE = ", which may be one of those processes"
# What the question adds to the fact: what a keep needs, and what no answer does.
FOREIGN_ASK = (
    "{fact}. Keep or map it only if an entry of this run ties the act to the sample (a row that "
    "names a process of the sample's tree as doing it, a process the sample started or injected, a "
    "service or task it installed), and name that entry and that row. This one is not published "
    "if you leave it out of the answer."
)

_PROCESS_LABEL = re.compile(
    re.escape(PROCESS_ROOT).replace(re.escape("{pid}"), r"(\d+)(?: in task (.+))?")
)
_ITEM_UNSETTLED_OPENING = ITEM_UNSETTLED.split("{item}")[0]


# A signature's rows: the detonation (``""`` for the first) and the root its name gives.
_Signature = tuple[str, str]


@dataclass(frozen=True, order=True)
class _Actor:
    """A process as a record names it: the detonation (``""`` for the first), its id, its task."""

    detonation: str
    pid: str
    task: str = ""


class SampleProcesses:
    """The processes a run's sandbox listings hold, each with its image and its side."""

    def __init__(self, ledger: Sequence[Any] | None, file_name: str = "", sha256: str = "") -> None:
        from malspark.reporting.ledger_projection import dynamic_from_ledger
        from malspark.schemas.sandbox_report import sample_process_trees

        # A repeat holds a note, not an answer.
        answered = [e for e in ledger or () if not getattr(e, "repeated_of", None)]
        dynamic = dynamic_from_ledger(answered)
        listings: dict[str, list[Any]] = {}
        if dynamic is not None:
            listings = {"": list(dynamic.process_tree), **dynamic.detonation_trees}
        self._trees = {
            name: sample_process_trees(list(nodes), file_name, sha256)
            for name, nodes in listings.items()
        }
        self._images: dict[tuple[str, str, str], str] = {}
        for name, nodes in listings.items():
            stack = [(node, str(node.task or "")) for node in nodes]
            while stack:
                node, task = stack.pop()
                self._images.setdefault((name, task, str(node.pid)), str(node.name or ""))
                stack.extend((child, task) for child in node.children)

    def listed(self, actor: _Actor) -> _Actor:
        """``actor`` as its listing names it, its task included."""
        trees = self._trees.get(actor.detonation)
        key = trees.identities.resolve(actor.pid, actor.task or None) if trees else None
        return actor if key is None else _Actor(actor.detonation, key.id, key.task)

    def side(self, actor: _Actor) -> str:
        """:data:`IN_THE_TREE`, :data:`OUTSIDE_THE_TREE`, or ``""`` where neither is settled."""
        from malspark.schemas.sandbox_report import WRITER_IN_TREE

        trees = self._trees.get(actor.detonation)
        if trees is None:
            return ""
        task = actor.task or None
        if trees.is_foreign(actor.pid, task):
            return OUTSIDE_THE_TREE
        return IN_THE_TREE if trees.place(actor.pid, task) == WRITER_IN_TREE else ""

    def image(self, actor: _Actor) -> str:
        """The process's image as its listing names it, cleaned and bounded, or ``""``."""
        from malspark.pipeline.events import safe_finding_value
        from malspark.schemas.sandbox_report import flow_image

        held = self.listed(actor)
        image = flow_image(self._images.get((held.detonation, held.task, held.pid), ""))
        return safe_finding_value(image) if image else ""

    def named(self, actor: _Actor, *, side: bool = True, detonation: bool = True) -> str:
        """``explorer.exe (sandbox process 104 in task t2, outside the sample's process tree)``.

        A process of a further detonation names it ("in task t2 of detonation 2").
        """
        number = f"{actor.pid} in task {actor.task}" if actor.task else actor.pid
        label = PROCESS_ROOT.format(pid=number)
        if detonation and actor.detonation:
            label += f" of detonation {actor.detonation.removeprefix('d')}"
        where = self.side(actor) if side else ""
        image = self.image(actor)
        said = f"{label}, {where}" if where else label
        return f"{image} ({said})" if image else said

    def root_named(self, root: str) -> str:
        """A process root with its image and side; ``""`` for a root that is no process.

        The label states no detonation: where several list the number and do not
        name it alike, the label stands as it is.
        """
        found = _PROCESS_LABEL.fullmatch(root)
        if found is None:
            return ""
        said = {
            self.named(actor, detonation=False)
            for name in self._trees
            if self.image(actor := _Actor(name, found[1], found[2] or "")) or self.side(actor)
        }
        return said.pop() if len(said) == 1 else root

    def roots_said(self, line: str, roots: Sequence[str]) -> str:
        """A question's roots line with each sandbox process named by its image and side.

        The line names a single root itself; of several it gives the count, and
        the processes among them follow it.
        """
        named = [said for root in roots if (said := self.root_named(root))]
        if not line or not named:
            return line
        if len(roots) == 1:
            return line.replace(roots[0], named[0], 1)
        return f"{line}; its sandbox processes: {_listed(named, _ROOTS_SHOWN)}"


def _signature_said(name: str) -> str:
    """A signature by its name as reported, cleaned and bounded."""
    from malspark.pipeline.events import safe_finding_value

    shown = safe_finding_value(name)
    return f'the signature "{shown}"' if shown else "a signature with no name"


def _listed(said: Sequence[str], shown: int) -> str:
    """The first ``shown`` of ``said``, then how many more there are."""
    more = len(said) - shown
    return ", ".join(said[:shown]) + (f" and {more} more" if more > 0 else "")


@dataclass
class _Rows:
    """What a set of signature indicator rows says of who acted."""

    # Each acting process, with the first entry whose row names it.
    acting: dict[_Actor, str] = field(default_factory=dict)
    # Each process acted on, with the processes that acted on it.
    acted_on: dict[_Actor, dict[_Actor, None]] = field(default_factory=dict)
    # Whether a row names an acting process the report does not settle, or the
    # signature states that a process of the tree raised it.
    unsettled: bool = False

    def add(self, row: Mapping[str, Any], detonation: str, entry: str) -> None:
        from malspark.schemas.process_identity import indicator_processes

        process = row.get("process")
        if not isinstance(process, Mapping):
            return
        held = [
            _Actor(detonation, str(one.get("id")), task) for one, task in indicator_processes(row)
        ]
        # The acting process comes first; where it is not settled, only the target is held.
        if not indicator_processes({"process": process}):
            self.unsettled = True
            return
        self.acting.setdefault(held[0], entry)
        for target in held[1:]:
            self.acted_on.setdefault(target, {})[held[0]] = None


@dataclass
class _Behind:
    """The processes behind one technique, the entries that name them, and what is unsettled."""

    # Each process with the entry whose row names it: the first of the sources
    # that lists such a row itself, else the first entry of the run that does.
    actors: dict[_Actor, str] = field(default_factory=dict)
    # The processes no source read so far lists a row of itself.
    elsewhere: set[_Actor] = field(default_factory=set)
    entries: dict[str, None] = field(default_factory=dict)
    unsettled: bool = False
    # Each signature with indicators left out whose row states every process it
    # names outside the tree and of which no answer lists an acting one.
    outside: dict[_Signature, None] = field(default_factory=dict)
    # Each signature with indicators left out whose row states a process it
    # names, acting or acted on, in the tree, with the entry of that row.
    inside: dict[_Signature, str] = field(default_factory=dict)
    # Whether a signature states no side of the processes no answer lists.
    untold: bool = False

    @property
    def placed(self) -> bool:
        """Whether a process stands behind it, named by a row or stated by a signature's own."""
        return bool(self.actors or self.outside)

    def add(self, source: str, actors: Mapping[_Actor, str], unsettled: bool = False) -> None:
        for actor, entry in actors.items():
            if actor not in self.actors:
                self.actors[actor] = entry
                if entry != source:
                    self.elsewhere.add(actor)
            elif entry == source and actor in self.elsewhere:
                self.actors[actor] = entry
                self.elsewhere.discard(actor)
            self.entries[source] = None
        self.unsettled = self.unsettled or unsettled

    def join(self, other: _Behind) -> None:
        """Adds what ``other`` holds after what is held."""
        for actor, entry in other.actors.items():
            self.actors.setdefault(actor, entry)
        self.entries.update(other.entries)
        self.unsettled = self.unsettled or other.unsettled
        self.outside.update(other.outside)
        self.untold = self.untold or other.untold


class _SignatureRows:
    """Every signature indicator row the run's answers hold, by signature and by source."""

    def __init__(self, ledger: Iterable[Any]) -> None:
        from malspark.analysis.detonation_reads import later_detonation_name
        from malspark.core.declared_reading import kind_of
        from malspark.schemas.sandbox_document import signature_pids
        from malspark.schemas.sandbox_report import (
            IN_TREE_ACTED_ON,
            IN_TREE_AS_KEY,
            SAMPLE_TREE_KEY,
        )

        self.by_signature: dict[_Signature, _Rows] = {}
        # What a signature's own row states of the processes it names, whether or
        # not this or any answer lists them: its name, whether one is in the
        # tree, and the first entry that says so.
        self.stated: dict[_Signature, tuple[str, bool, str]] = {}
        # The signatures whose own row states no side.
        self.untold: set[_Signature] = set()
        # The signatures whose own row states that one of the tree was only acted
        # on: every process that acted is outside it.
        self.acted_on_only: set[_Signature] = set()
        # The processes a signature's own rows name; ``None`` where one does not name all.
        self.pids: dict[_Signature, frozenset[str] | None] = {}
        # Per detonation, the rows its answers hold: from which one to which.
        self._pages: dict[str, list[tuple[int, float]]] = {}
        # The signatures an answer lists every indicator of: what those rows name is all they name.
        self.whole: set[_Signature] = set()
        self.by_source: dict[str, _Rows] = {}
        # The entry of a source that itself lists a row of a signature naming an acting process.
        self.listed: dict[tuple[str, str, _Actor], str] = {}
        self.detonations: dict[str, str] = {}
        # Each process acted on: the signature and the process that acted, once
        # each, with the first entry whose row says so.
        self.acts: dict[_Actor, dict[tuple[str, _Actor], str]] = {}
        for entry in ledger:
            if getattr(entry, "ok", True) is False or getattr(entry, "repeated_of", None):
                continue
            data = getattr(entry, "structured", None)
            if not isinstance(data, Mapping):
                continue
            eid = str(getattr(entry, "id", "") or "").strip().lower()
            detonation = later_detonation_name(entry)
            self.detonations[eid] = detonation
            kind = kind_of(entry)
            if kind == "sandbox_signatures":
                left_out = _left_out(data)
                if isinstance(data.get("signatures"), list):
                    self._pages.setdefault(detonation, []).append(_page_of(entry, data))
                # The signatures of this answer that state no side, and those of which it
                # lists a process that the report places outside the tree.
                silent: set[_Signature] = set()
                for row in _mappings(data.get("signatures")):
                    in_tree = row.get(SAMPLE_TREE_KEY)
                    name = str(row.get("name") or "").strip()
                    key = (detonation, signature_root(name))
                    if left_out is not None and key[1] not in left_out:
                        self.whole.add(key)
                    pids = signature_pids({"pids": row.get("pids")})
                    known = self.pids.setdefault(key, frozenset())
                    whole = bool(pids) and row.get("pids_total") is None and known is not None
                    self.pids[key] = (known or frozenset()) | frozenset(pids) if whole else None
                    if not isinstance(in_tree, bool):
                        self.untold.add(key)
                        silent.add(key)
                        continue
                    held = self.stated.get(key)
                    if held is None or (in_tree and not held[1]):
                        self.stated[key] = (name, in_tree, eid)
                    if in_tree and row.get(IN_TREE_AS_KEY) == IN_TREE_ACTED_ON:
                        self.acted_on_only.add(key)
                    elif in_tree:
                        self.by_signature.setdefault(key, _Rows()).unsettled = True
                for row in _mappings(data.get("indicators")):
                    name = str(row.get("signature") or "")
                    self._add(row, name, detonation, eid)
                    # The row states no side though a listed process is outside: the
                    # report does not settle one that an indicator left out names.
                    acting = row.get("process")
                    key = (detonation, signature_root(name.strip()))
                    if (
                        key in silent
                        and key not in self.whole
                        and isinstance(acting, Mapping)
                        and acting.get(SAMPLE_TREE_KEY) is False
                    ):
                        self.by_signature[key].unsettled = True
            elif kind == "sandbox_items":
                for item in _mappings(data.get("items")):
                    fields = item.get("fields")
                    name = str(fields.get("name") or "") if isinstance(fields, Mapping) else ""
                    for row in _mappings(item.get("indicators")):
                        self._add(row, name, detonation, eid, str(item.get("id") or "").lower())

    def _add(self, row: Mapping[str, Any], name: str, detonation: str, *sources: str) -> None:
        one = _Rows()
        one.add(row, detonation, sources[0])
        for on, acting in one.acted_on.items():
            for by in acting:
                self.acts.setdefault(on, {}).setdefault((name, by), sources[0])
        root = signature_root(name.strip())
        self.by_signature.setdefault((detonation, root), _Rows()).add(row, detonation, sources[0])
        for source in sources:
            self.by_source.setdefault(source, _Rows()).add(row, detonation, sources[0])
            for by in one.acting:
                self.listed[source, root, by] = sources[0]

    def read_whole(self, detonation: str) -> bool:
        """Whether the answers hold every signature's row of ``detonation``, page after page."""
        read = 0.0
        for start, end in sorted(self._pages.get(detonation, ())):
            if start > read:
                return False
            read = max(read, end)
        return read == float("inf")

    def named(self, key: _Signature, which: str) -> str:
        """The processes of a signature whose own row states their side, as the fact names them."""
        detonation = key[0].removeprefix("d")
        return PROCESSES_OF.format(
            which=which,
            signature=_signature_said(self.stated[key][0]),
            detonation=f" in detonation {detonation}" if detonation else "",
        )

    def detonation_of(self, source: str) -> str:
        from malspark.analysis.sandbox_sections import split_qualifier

        return self.detonations.get(source) or split_qualifier(source)[0]

    def behind(self, into: _Behind, source: str, roots: Iterable[str]) -> None:
        """Adds who acted behind ``roots`` of ``source``.

        A process root is the process itself, or, where the source's rows name
        it only as the one acted on, the processes that acted on it. A
        signature's name is the acting processes of its rows in the same
        detonation, each with the source's own entry where that lists such a
        row and else with the first that does; where no answer lists one, nor
        every indicator of it, it is what the signature's own row states of
        them: that none of the tree acted is no reading of a technique while a
        page of the signatures' rows is not read.
        """
        detonation = self.detonation_of(source)
        rows = self.by_source.get(source)
        for root in roots:
            process = _PROCESS_LABEL.fullmatch(root)
            if process is None:
                key = (detonation, root)
                held = self.by_signature.get(key)
                if held is not None:
                    acted = {
                        by: self.listed.get((source, root, by), entry)
                        for by, entry in held.acting.items()
                    }
                    into.add(source, acted, held.unsettled)
                if key in self.whole:
                    continue
                _name, in_tree, entry = self.stated.get(key, ("", None, ""))
                if in_tree and key not in self.acted_on_only:
                    into.inside[key] = entry
                elif held is None or not held.acting:
                    if in_tree is not None and not self.read_whole(detonation):
                        into.untold = True
                    elif in_tree is not None:
                        into.outside[key] = None
                        into.entries[source] = None
                    elif key in self.untold:
                        into.untold = True
                continue
            actor = _Actor(detonation, process[1], process[2] or "")
            acting: list[_Actor] = []
            if rows is not None and not any(_same(actor, one) for one in rows.acting):
                acting = [
                    by for on, held in rows.acted_on.items() if _same(actor, on) for by in held
                ]
            into.add(source, dict.fromkeys(acting or [actor], source))


def _acts_of_the_tree(
    rows: _SignatureRows, processes: SampleProcesses
) -> dict[_Actor, dict[tuple[str, _Actor], str]]:
    """``rows.acts`` of the tree's processes alone, each process as its listing names it."""
    out: dict[_Actor, dict[tuple[str, _Actor], str]] = {}
    for on, acts in rows.acts.items():
        for (name, by), entry in acts.items():
            if processes.side(by) == IN_THE_TREE:
                held = out.setdefault(processes.listed(on), {})
                held.setdefault((name, processes.listed(by)), entry)
    return out


def _acts_said(
    acted_on: Mapping[_Actor, str],
    acts: Mapping[_Actor, Mapping[tuple[str, _Actor], str]],
    processes: SampleProcesses,
) -> str:
    """What the tree's processes did to those of ``acted_on``, the first few acts; ``""`` for none.

    What ``acted_on`` holds of a process is said after each act on it.
    """
    said: list[str] = []
    left = {"": 0, PERHAPS_ONE: 0}
    for on, more_of_it in acted_on.items():
        held = acts.get(on, {})
        shown = min(len(held), _SHOWN - len(said))
        left[more_of_it] += len(held) - shown
        for (name, by), entry in islice(held.items(), shown):
            said.append(
                ACTED_ON_BY_THE_TREE.format(
                    signature=_signature_said(name),
                    entry=entry,
                    by=processes.named(by, side=False),
                    on=processes.named(on, side=False),
                )
                + more_of_it
            )
    for form, more in zip((MORE_ACTS, MORE_PERHAPS), left.values(), strict=True):
        if more:
            said.append(form.format(more=more, acts="act" if more == 1 else "acts"))
    return "".join(said)


def _left_out(data: Mapping[str, Any]) -> set[str] | None:
    """The signatures of which an answer does not list every indicator, by the root of their name.

    ``None`` where the answer does not count what its signatures state.
    """
    counts = data.get("indicators_stated")
    if not isinstance(counts, Mapping):
        return None
    names: Iterable[Any] = counts
    if isinstance(data.get("indicators"), list):
        names = (row.get("signature") for row in _mappings(data.get("indicators_left_out")))
    return {signature_root(str(name or "").strip()) for name in names}


def _page_of(entry: Any, data: Mapping[str, Any]) -> tuple[int, float]:
    """Which of the signatures' rows an answer holds: from which, and up to which one."""
    args = getattr(entry, "args", None) or {}
    asked = str(args.get("offset") or "") if isinstance(args, Mapping) else ""
    end = data.get("next_offset")
    return (
        int(asked) if asked.isdecimal() else 0,
        end if isinstance(end, int) and not isinstance(end, bool) else float("inf"),
    )


def _of_the_tree(tags: _Behind, rows: _SignatureRows, processes: SampleProcesses) -> dict[str, str]:
    """What the tagged rows place in the sample's tree, each with the entry that says it.

    The processes they name as acting, then each signature with indicators
    left out whose own row states that it names one of the tree, where no
    listed row of it names one of the tree, as acting or as acted on.
    """
    own: dict[str, str] = {}
    for actor, entry in tags.actors.items():
        if processes.side(actor) == IN_THE_TREE:
            own.setdefault(processes.named(processes.listed(actor), side=False), entry)
    for key, entry in tags.inside.items():
        held = rows.by_signature[key]
        if not any(processes.side(one) == IN_THE_TREE for one in (*held.acting, *held.acted_on)):
            own.setdefault(rows.named(key, "a"), entry)
    return own


def _statements(
    reports: Mapping[str, Any],
) -> dict[str, list[tuple[str, list[str], frozenset[str]]]]:
    """Per technique id, each statement's text, what it cites, and which of that for an absence.

    The absences are the ones the analyst states (``analysis.stated_absence``).
    """
    from malspark.analysis.stated_absence import absences_of
    from malspark.extractors.capability_matrix import _claim_statement, _finding_statement

    out: dict[str, list[tuple[str, list[str], frozenset[str]]]] = {}
    for isr in reports.values():
        said = [
            ([getattr(claim, "technique_id", None)], _claim_statement("", claim)[1], claim)
            for claim in getattr(isr, "claims", None) or []
        ]
        said += [
            (list(getattr(one, "technique_ids", None) or []), _finding_statement("", one)[1], one)
            for one in getattr(isr, "findings", None) or []
        ]
        for tids, (text, ids), statement in said:
            absent = absences_of(statement) or frozenset()
            for tid in tids:
                out.setdefault(str(tid or "").strip().upper(), []).append((text, ids, absent))
    return out


def _same(named: _Actor, listed: _Actor) -> bool:
    """Whether a root's process is an indicator row's: a root states a task only where it must."""
    return (named.detonation, named.pid) == (listed.detonation, listed.pid) and (
        not named.task or not listed.task or named.task == listed.task
    )


def _mappings(rows: Any) -> list[Mapping[str, Any]]:
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []


def _supports(reading: str, roots: Sequence[str], entry_roots: Sequence[str]) -> bool:
    """Whether a source is code or an artefact of the file, a rule that matched either included."""
    if reading == READING_CODE:
        return True
    if reading == READING_ARTEFACT:
        return not roots or not all(is_run_root(root) for root in roots)
    if reading == READING_RULE:
        held = roots or entry_roots
        return not held or not all(is_run_root(root) for root in held)
    return False


def foreign_techniques(
    technique_ids: Iterable[str],
    isr_reports: Mapping[str, Any] | None,
    ledger: Sequence[Any] | None,
    processes: SampleProcesses,
    roots: Any,
) -> dict[str, str]:
    """``{technique id: the fact}`` for each foreign technique of ``technique_ids``.

    The rows the analysts' statements pick out are read first; only a
    technique whose statements place no process is read by the rows a tool
    tagged with it, and the two are never pooled. A statement whose words hold
    a negation may speak of something else than the act, so where only such
    statements place a process, each of them outside the tree, the tagged rows
    are read instead where one lists an acting process that is not outside it. A statement places
    only a process that an answer lists: one that names a signature whose own
    row alone states a side is read by the tagged rows, like one that places
    none.
    ``roots`` is the run's ``RunRoots``. Linear in the ledger and the statements.
    """
    from malspark.pipeline.validation import technique_absence_sources, technique_sources

    entries = list(ledger or ())
    reports = dict(isr_reports or {})
    wanted = dict.fromkeys(str(tid).strip().upper() for tid in technique_ids)
    if not entries or not wanted:
        return {}
    rows = _SignatureRows(entries)
    said = technique_sources(reports, entries, roots, asserted=False)
    every = technique_sources(reports, entries, roots)
    absent = technique_absence_sources(reports, entries, roots)
    cited = _statements(reports)
    tagged = _tagged(roots, wanted)
    acts = _acts_of_the_tree(rows, processes)
    # Per detonation, each process outside the tree that one of the tree acted on.
    reached: dict[str, dict[_Actor, None]] = {}
    for on in acts:
        if processes.side(on) == OUTSIDE_THE_TREE:
            reached.setdefault(on.detonation, {})[on] = None
    found: dict[str, str] = {}
    for tid in wanted:
        denied = set(absent.get(tid, ()))
        if any(
            _supports(reading, placed, roots.of_entry(source).roots)
            for source, (reading, placed) in every.get(tid, {}).items()
            if source not in denied
        ):
            continue
        behind, tags = _Behind(), _Behind()
        for source, labels in tagged.get(tid, {}).items():
            rows.behind(tags, source, labels)
        for source, (_reading, placed) in said.get(tid, {}).items():
            if source not in denied:
                rows.behind(behind, source, placed)
        # Each statement is read on its own too: the merged reading leaves out
        # the rows of one whose words hold a negation.
        alone = _Behind()
        for text, ids, absent_here in cited.get(tid, ()):
            for source, (_reading, placed) in roots.sources_of_statement(text, ids).items():
                if source not in denied and source not in absent_here:
                    rows.behind(alone, source, placed)
            behind.unsettled = behind.unsettled or any(
                _unsettled(reason) for reason in roots.of_statement(text, ids)[1]
            )
        own = _of_the_tree(tags, rows, processes)
        if (
            behind.actors
            or alone.unsettled
            or any(processes.side(actor) != OUTSIDE_THE_TREE for actor in alone.actors)
            or all(processes.side(actor) == OUTSIDE_THE_TREE for actor in tags.actors)
        ):
            behind.join(alone)
        read = READ_FROM_STATEMENTS
        if not behind.actors and not behind.unsettled:
            tags.untold = tags.untold or behind.untold
            behind, read, own = tags, READ_FROM_TAGS, {}
        if (
            behind.placed
            and not behind.unsettled
            and (behind.actors or not behind.untold)
            and all(processes.side(actor) == OUTSIDE_THE_TREE for actor in behind.actors)
        ):
            acted_on = dict.fromkeys((processes.listed(actor) for actor in behind.actors), "")
            named = [processes.named(actor, side=False) for actor in acted_on]
            named += [
                ACTING_ON_THE_TREE.format(acting=rows.named(key, "every acting"))
                if key in rows.acted_on_only
                else rows.named(key, "every")
                for key in behind.outside
            ]
            for detonation in dict.fromkeys(name for name, _root in behind.outside):
                # The processes the signatures' rows name; none where one names not all of its.
                pids = [rows.pids.get(key) for key in behind.outside if key[0] == detonation]
                named_here = {pid for held in pids if held is not None for pid in held}
                for on in reached.get(detonation, ()):
                    if None in pids or on.pid in named_here:
                        acted_on.setdefault(on, PERHAPS_ONE)
            said_of = {
                "processes": _listed(named, _SHOWN),
                "entries": _listed(list(behind.entries), _SHOWN),
                "acts": _acts_said(acted_on, acts, processes),
            }
            if own:
                held_in = dict.fromkeys(own.values())
                one = len(own) == len(held_in) == 1
                by_tag = all(entry in tagged.get(tid, {}) for entry in held_in)
                forms = TAGGED_ROWS if by_tag else ROWS_OF_THE_TAGGED
                found[tid] = TAGGED_IN_THE_TREE_FACT.format(
                    **said_of,
                    rows=forms[0] if one else forms[1],
                    names="names" if one else "name",
                    own=_listed(list(own), _SHOWN),
                    own_entries=_listed(list(held_in), _SHOWN),
                )
            else:
                found[tid] = FOREIGN_FACT.format(**said_of, read=read)
    return found


def _tagged(roots: Any, wanted: Mapping[str, Any]) -> dict[str, dict[str, list[str]]]:
    """Per technique, each entry with the run roots of its rows that a tool tagged with it."""
    out: dict[str, dict[str, list[str]]] = {}
    for eid, held in roots.entries.items():
        for by_technique in (held.by_technique, held.by_technique_outside):
            for tid, labels in by_technique.items():
                run = [root for root in held.ordered(labels) if is_run_root(root)]
                if run and tid.upper() in wanted:
                    out.setdefault(tid.upper(), {}).setdefault(eid, []).extend(run)
    return out


def _unsettled(reason: str) -> bool:
    """Whether a citation gave no root because the listing does not settle its process."""
    return INDICATOR_UNSETTLED in reason or _ITEM_UNSETTLED_OPENING in reason
