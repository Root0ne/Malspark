"""The questions about citations and stated values object to no statement the record bears out.

- An entry id with a note in its brackets cites that entry; the note is not asked about.
- An address expression of quoted code is no citation.
- A value a sentence denies is not looked for in the entry the sentence cites.
- A configuration cell of several parts is asked for its literals, never for the
  writer's own words.
- A path the cited code joins from a root, a key and a name is held by that code, for the
  question alone.
- A path escaped once more inside a recorded value, and a file whose extension no list
  names, are read as what they are.

Each rule has a counter-case that is still asked, and one where a sample's text tries to
pass for the note, the operand or the denial.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from types import SimpleNamespace
from typing import Any

import pytest

from malspark.pipeline.validation import (
    CITATION_NOT_EVIDENCE_CODE,
    CITATION_WRONG_ENTRY_CODE,
    STATED_VALUE_UNHELD_CODE,
    EntryTexts,
    Haystack,
    Violation,
    _indicator_problem,
    citation_violations,
    stated_value_violations,
    wrong_entry_citations,
)
from malspark.reporting.unread_denials import denies_value
from malspark.schemas.evidence import LedgerEntry
from tests.linear_cost import assert_under

_ISSUED = ["ev_0004", "ev_0010", "ev_0081"]


def _entry(entry_id: str, tool: str, output: str) -> LedgerEntry:
    return LedgerEntry(id=entry_id, agent="pipeline", server="pipeline", tool=tool, output=output)


def _strings(entry_id: str, *values: str) -> LedgerEntry:
    return _entry(entry_id, "strings", json.dumps({"strings": list(values)}))


def _code(entry_id: str, source: str) -> LedgerEntry:
    return _entry(entry_id, "decompile", json.dumps({"code": source}))


def _texts(*entries: LedgerEntry) -> EntryTexts:
    return EntryTexts.from_ledger(list(entries))


def _cited(sentence: str) -> list[Violation]:
    return citation_violations({"body": sentence}, _ISSUED, prose=("body",))


def _wrong(sentence: str, *entries: LedgerEntry) -> list[Violation]:
    return wrong_entry_citations({"body": sentence}, _texts(*entries), prose=("body",))


def _items(value: str, *refs: str) -> dict[str, Any]:
    row = {"key": "Setting", "value": value, "how_obtained": "decompiled"}
    return {"items": [{**row, "evidence_refs": list(refs)}]}


def _identifiers(value: str, *refs: str) -> dict[str, Any]:
    return {"identifiers": [{"kind": "registry value", "value": value, "evidence_refs": [*refs]}]}


class TestANoteInsideTheBrackets:
    @pytest.mark.parametrize(
        "group",
        [
            "ev_0081 (function 0x140001000)",
            "ev_0081 function 0x140001000",
            "ev_0081 (function 0x140001000, first branch)",
            "ev_0081(import table)",
            "ev_0081 (call (0x10, 0x20), in the loop)",
            "ev_0081 (0x81 and 0x0081)",
            "ev_0081 (offsets 0040 and 0080)",
            "ev_0004, ev_0081 (function 0x140001000); ev_0010",
        ],
    )
    def test_an_issued_id_with_a_note_is_that_entry_s_citation(self, group: str) -> None:
        assert _cited(f"The routine reads the key [{group}].") == []

    @pytest.mark.parametrize(
        "group", ["ev_9999 (function 0x140001000)", "ev_9999", "ev_9999 (ev_0081)"]
    )
    def test_an_id_never_issued_is_asked_about_with_or_without_a_note(self, group: str) -> None:
        (found,) = _cited(f"The routine reads the key [{group}].")

        assert found.code == CITATION_NOT_EVIDENCE_CODE
        assert found.message.startswith("[ev_9999] is not an entry this answer was shown.")

    def test_an_id_never_issued_inside_a_note_is_asked_about(self) -> None:
        (found,) = _cited("The routine reads the key [ev_0081 (as in ev_9999)].")

        assert found.message.startswith("[ev_9999] is not an entry")

    @pytest.mark.parametrize(
        ("group", "asked"),
        [
            ("ev_0004 ev_81", "ev_81"),
            ("ev_0004 (ev-0081)", "ev-0081"),
            ("ev_0004 and 0081", "0081"),
            ("ev_0004 0081", "0081"),
            ("ev_0004 (proc:9999)", "proc:9999"),
            ("ev_0004 proc:9999", "proc:9999"),
        ],
    )
    def test_a_mistyped_id_and_a_sandbox_item_in_a_note_are_read(
        self, group: str, asked: str
    ) -> None:
        (found,) = _cited(f"The routine reads the key [{group}].")

        assert found.code == CITATION_NOT_EVIDENCE_CODE
        assert found.message.startswith(f"[{asked}] is ")

    @pytest.mark.parametrize("item", ["run state", "ev_0081x (note)", "note ev_0081"])
    def test_a_note_without_an_id_before_it_is_asked_about(self, item: str) -> None:
        (found,) = _cited(f"The routine reads the key [ev_0004, {item}].")

        assert found.message.startswith(f"[{item}] is cited")

    def test_the_values_of_a_sentence_cited_with_a_note_are_held_to_that_entry(self) -> None:
        entries = (_strings("ev_0010", "other"), _strings("ev_0081", "quillmark.dll"))

        assert _wrong("It loads quillmark.dll [ev_0081 (function 0x1000)].", *entries) == []
        (found,) = _wrong("It loads quillmark.dll [ev_0010 (function 0x1000)].", *entries)
        assert found.code == CITATION_WRONG_ENTRY_CODE


class TestAnAddressExpression:
    @pytest.mark.parametrize(
        "operand",
        [
            "R14",
            "rax",
            "R14+0x20",
            "rsp+8",
            "var_70h",
            "rbp-8",
            "rsp + local_res8",
            "rbx+rsi",
            "param_1 + 0x10",
            "lVar2*8",
            "var_70h-8",
            "r8d*4+rax",
            "x29",
            "sp",
        ],
    )
    def test_the_brackets_of_quoted_code_are_no_citation(self, operand: str) -> None:
        assert _cited(f"The routine writes the length to [{operand}] first.") == []
        assert _cited(f"The routine writes to [{operand}] first [ev_0081].") == []

    @pytest.mark.parametrize(
        "item",
        [
            "binary facts",
            "run state",
            "ev-0081",
            "ev0081",
            "evidence 81",
            "evidence81",
            "0081",
            "E12",
            "entry_0081",
            "proc84",
            "sig_12",
            "d2",
            "d2_net3",
            "R14 of the caller",
            "capa+FLOSS",
            "process84",
            "entry81",
            "81ev",
            "v81",
            "ref81",
            "flow3",
            "claim7",
            "claim7-9",
            "claim_7-9",
            "claim7+claim9",
            "local_res8",
            "IP",
            "finding_12",
            "table-3",
        ],
    )
    def test_words_and_mistyped_ids_are_still_asked_about(self, item: str) -> None:
        (found,) = _cited(f"The routine writes the length [{item}].")

        assert found.message.startswith(f"[{item}] is cited")


# An import table without the library, and a string list that holds its name.
_IMPORTS = _entry("ev_0004", "imports", json.dumps({"imports": ["KERNEL32.dll", "LoadLibraryA"]}))
_NAMES = _strings("ev_0010", "quillnet.dll", "inkwell.dll", "notes-example.txt", "--quill-path")


# Sentences by what makes them state the value: A is quillnet.dll, B is inkwell.dll.
_STATING = {
    "something else is denied of it": """
        Neither A nor B is signed
        Neither A nor B was blocked
        The loader is not signed, nor did A check its own signature
        The loader does not exit, nor could A be stopped
        No A process was killed
        No A entry was removed
        No A entry has a signature
        No valid A signature was found
        No A crash was recorded
        No A window is shown
        A was never deleted
        A is not the payload
        A is not a system file
        A was not the only file written
        The name A was not resolved
        No request to A was answered
        No launch of A failed
        No string of A is encrypted
        A leaves no trace in the log
        """,
    "the act is denied in one way only": """
        It does not load A before the mutex check
        It does not load A from disk
        It does not load A at start
        It does not load A if a debugger is present
        It does not import A by name
        It does not call A a second time
        It does not call A in a loop
        It does not use A for encryption
        It does not start A as a service
        It does not run A with arguments
        It does not name A in clear text
        It does not contain A in plain text
        It has not called A yet
        It never loads A itself
        It does not call A and B together
        A was not loaded twice
        A was not started by the user
        A was not loaded from the system folder
        A was not reported by Defender
        A was not observed running as SYSTEM
        A was not recorded as malicious
        A is not referenced by any other sample
        A was not seen in earlier versions of the family
        A was not written to disk
        A does not appear before the second stage
        A does not appear as a service
        A never appears twice
        Defender does not report A as malicious
        The table does not show A as signed
        The process does not hold A open
        No function calls A in the second branch
        No record shows A running
        No flow goes to A before the second stage
        """,
    "the value acts": """
        No file A drops is signed
        No service A stops is restarted
        No mutex A creates is checked
        No key A writes is listed
        No process A launches is recorded
        No host A contacts is listed
        No function A exports is called
        No file A or B writes is recorded
        None of the files A writes is listed
        The files A writes are not listed
        The DLL A imports is not listed
        It does not write the file A reads
        It does not call the function A exports
        There is no file A leaves unencrypted
        """,
    "it is a place, a means or a cause": """
        No elevation is needed to load A
        No installer is needed to use A
        No TLS is used for A
        No prompt is shown to load A
        No errors are recorded for A
        The loader aborts without A
        The call never returns from A
        Execution does not return to A
        No trace is left by A
        No answer to A was recorded
        There is no evidence of A failing
        There is no record of A exiting
        There are no signs of A exiting
        """,
    "what does not hold it is no record": """
        A is not part of Windows
        A is not present on a clean system
        A does not exist after the run
        A is not visible in Explorer
        A does not appear in Task Manager
        A is not in memory
        A is not on disk any more
        A is not in use in the code
        A is not in the same section as B
        A is not present in every run
        No process holds A
        No service holds A
        None of the processes holds A
        Neither process holds A
        The loader does not hold A
        The loader does not list A
        The children hold no A
        No child holds A
        They hold no A
        It holds no A
        It does not hold A
        It holds B and no A
        It holds no A mutex
        It holds no mutex A
        The sample does not hold A
        The sample has no A
        The binary holds no A
        The file does not carry A
        The library does not hold A
        The functions hold no A
        The processes hold no A
        The command has no A
        No function holds A
        No command holds A
        No connection holds A
        None of its files holds A
        The sample does not list A
        The sample logs no A
        The function does not show A
        The sample's output shows no A
        Its log lists no A
        The sandbox shows no A
        The sandbox recorded no contact with A
        The table is limited to hosts, and it has no A
        No list reports A
        No source reports A
        The library records no A
        It does not list A in the process list
        It does not log A
        None of them lists A
        No service lists A
        """,
    "a thing has it": """
        No A process was recorded
        No A file was recorded
        No A file was found
        No A service was recorded
        No A task is listed
        No A library is listed
        No A module was recorded
        No A command was recorded
        No A function is listed
        No B or A strings were found
        No B or A process was recorded
        The table has no A process
        The process tree holds no A process
        """,
    "some of the records lack it": """
        Two lists show no A
        Three rows name no A
        14 rows have no A
        A does not appear in two lists
        A is not in 14 rows
        Either list shows no A
        """,
    # True of an entry without it, and asked about all the same.
    "it is told of what is done with it": """
        No flow is attributed to A
        Neither B nor A was contacted
        No host A was contacted
        No domain A was queried
        No A was contacted
        No contact with A was recorded
        A was not exported
        No flow is attributed to the sample or to A
        No flow is tied to A
        No call to A was recorded
        No write to A was logged
        No launch of A was recorded
        No file named A was dropped
        No mutex named A was created
        No A file was written
        No A process was started
        A never appears in the list
        The table never lists A
        It never contains A
        """,
    "the definite form tells of a thing there is": """
        The A entry is not listed
        The A row is not shown in the list
        The A process is not listed
        The A mutex was not recorded
        The A symbol is not exported
        The A service does not appear in the list
        The A library is not in the import table
        The A file is not in the dropped-file list
        A mutex was not recorded
        A entry is not in the import table
        A process was not recorded
        A and B entries are not in the table
        B entry and A are not in the table
        """,
    "it is told as a new find": """
        A was never reported
        A has never been reported
        A has never been seen
        A was never recorded
        A is not reported
        A is not mentioned in any report
        A has not been reported in any scan
        A was not listed in any scan
        """,
    "some of it is there": """
        Not every row names A
        Not all A entries are listed
        The table does not list every A call
        There are no two A entries
        No second A entry stands in the table
        No other row carries A
        No process other than A was started
        No process but A was started
        No less than three entries name A
        """,
    "under a condition or as a wish": """
        With neither A nor B set, the function runs
        The tool: With neither A nor B, the function runs
        With no A entry, the loader stops
        If the table [ev_0004] has no A entry, the loader stops
        Should no A entry exist, the loader stops
        The table should hold no A entry
        It is wrong that no A entry stands in the table
        Whether A was deleted is not recorded
        Whether A was signed is not known
        """,
    "the sentence goes on about it": """
        There is no A entry [ev_0004], only a delayed one
        There is no A entry (only a delayed one)
        The table has no A entry, which is resolved by name
        The table has no A entry, so it is resolved by name
        The import table has no A entry; the delay table has one
        A was not dropped in the run, it was downloaded
        A is not in the export table, yet the loader finds the name
        No A entry stands in the table, while the strings hold the name
        No query for A, the fallback server, was recorded
        It never contacted A, its second server
        No request to A, the host in the decoded settings, was captured
        No A mutex, the marker of the family, was created
        It does not load A, the service does
        It does not start A; the scheduled task does
        The table has no A entry, as the name is built at run time
        The table has no A entry: the loader resolves the name by hash
        The table has no A entry \u2014 the loader resolves the name by hash
        The table has no A entry (resolved by hash)
        The table has no A entry, to hide the network code
        A is not imported, resolved by hash
        A was not executed, left on disk by the installer
        The list has no A process, a sign that the start failed
        It does not contact A, the name being a decoy
        It does not load A, for the reason given above
        It has no A import, despite the call in the main routine
        A is not in the import table and the loader maps its section
        A is not in the import table and the code calls its export
        A is not in the import table or the loader hides it
        The table has no A entry and nothing hides its name
        """,
    # What follows may be about the value: asked again, though the denial is true.
    "the sentence goes on about something else": """
        A is not in the table, and the list holds only two names
        The launch passed two flags, with no A, and the task was still created
        The file has no A import, so it makes no network call
        """,
    "a word before the value takes it for recorded": """
        The dropped file A was never executed
        The dropped A was not executed
        The imported function A is never called
        The exported function A is not called
        The export A is never called
        The decoded string A is not used
        The loader's mutex A was not created
        It never calls the imported function A
        The sample does not run the dropped file A
        The process does not launch the dropped A
        No process opened the dropped file A
        No function calls the imported A
        """,
    "a phrase stands before the denial": """
        At start, it does not load A
        Before the mutex check, the loader does not load A
        Under a debugger, it does not load A
        After the reboot, no A process was recorded
        During the first minute, no query for A was recorded
        By name, it does not import A
        As a service, it does not start A
        Unlike the second build, this one has no A entry
        In contrast to the older sample, this file has no A entry
        In some runs no query for A was recorded
        Sometimes no A process is listed
        It usually does not write A
        Only the import table has no A entry
        One of the two lists has no A entry
        Two of the four runs show no A process
        Dropped to the temp folder, A was not executed
        After being dropped, A was not executed
        Hard-coded in the loader, A was never contacted
        Started by the installer, A was not captured
        Resolved by hash, A is not imported
        As the fallback server, A was not contacted
        The patched table has no A entry
        The table once had no A entry
        My first answer named no A
        """,
    "a check or a condition without its word": """
        It checks that no A mutex exists
        It verifies that no A process is found
        It runs as long as no A process is found
        It goes on provided no A mutex exists
        Given no A argument, the tool prints its usage
        Finding no A process, it goes on
        In case no A file exists, it stops
        The tool prints its usage with no A argument
        The tool prints its usage, with no A argument
        It stops with neither A nor B
        It fails with no A file
        It returns 1 on no A process
        """,
    "a purpose or a cause": """
        It clears the log so that no A entry is shown
        It clears the log to leave no A entry
        It patches the table to show no A entry
        The tool is configured to never contact A
        The switch makes the loader never write A
        The note tells the user to never open A
        It ensures that the task list shows no A process
        It makes the list show no A process
        It leaves no A file
        It skips no A entry
        It tolerates no A process
        """,
    "the denial is itself denied or reported": """
        It is unlikely that no A entry exists
        It is a mistake that the table has no A entry
        The capture refutes the claim that no A process ran
        The capture contradicts the report that no A process ran
        The strings disprove that the file has no A import
        It pretends that no A process exists
        It hides that no A process exists
        The message says that no A file exists
        The report wrongly shows no A entry
        Its error text is: no A process
        """,
    "two clauses stand side by side": """
        The table has no B entry, A is imported
        It does not load B, A is loaded
        It never contacts B, A was contacted
        It drops no B, A was dropped
        The table names no B, A stands in the list
        It drops no B, the file A was dropped
        It never contacts B, the host A was contacted
        It loads no B, the dropped file A was executed
        It names no B, A and KERNEL9.dll were loaded
        No record shows A was loaded
        No row names A was found
        None of the rows shows A was dropped
        Neither record shows A was started
        The table does not show A was loaded
        The table shows no A was loaded
        """,
    "a word before the value says which it is": """
        The C2 host A was not contacted
        It never contacts the C2 domain A
        No request to the C2 host A was recorded
        The capture does not list the C2 host A
        The RC4 key A was not used
        The stage2 file A was not executed
        The MSI file A was not opened
        The Quill mutex A was not created
        The TOR address A was not contacted
        """,
    "a word before the value says whose it is": """
        Its mutex A was not created
        It never starts its A service
        It never contacted its host A
        Its library A is not in the import table
        """,
    "the writer did not look": """
        I did not open A
        We did not query A
        I do not list A
        """,
    "some of what it has is denied": """
        None of the A entries is used
        Neither A call was executed
        Neither A process was started
        """,
    "the record is another one than it was": """
        The import table (before the loader patches it) has no A entry
        The log (cleared by the sample) has no A entry
        The hand-edited table has no A entry
        The post-cleanup list has no A entry
        The re-written log has no A entry
        """,
    "a second denial goes back to it": """
        A was not executed and no longer exists on disk
        A was not executed and no second copy was dropped
        A was not executed and no user opened the dropped copy
        The table has no A entry and no loader resolves the hash behind the name
        A is not imported and none of the later loads was captured
        It never contacts A and no reply from the server was recorded
        A was not recorded and neither copy was found
        A was not found and no such file was listed
        The list has no A and neither file was recorded
        """,
    "the denial is a message's": """
        \u2018No A file exists.\u2019
        \u00ab No A process was found \u00bb
        \u00bb No A process was found \u00ab
        \u201eNo A file exists.\u201c
        \u2039No A file exists.\u203a
        \u300cNo A file exists.\u300d
        <No A file exists.>
        *No A file exists.*
        _No A file exists._
        > No A file exists.
        No A file exists?
        It shows \u2018No A file exists.\u2019
        """,
    "some of what was done with it is denied": """
        None of the calls to A was executed
        None of the calls to A was recorded
        None of the requests to A was captured
        None of the entries for A is used
        None of the A strings was found
        Neither launch of A was recorded
        Neither request to A was logged
        Neither A import was recorded
        Neither A nor B was started
        """,
    "what was done with it is told as known": """
        The report does not mention the call to A
        The capture does not show the request to A
        The list does not record the launch of A
        The log does not show the query for A
        The table does not list the file A
        The mutex A was not recorded
        The value A was not recorded
        No launch of the dropped A was recorded
        No query for the host A was recorded
        """,
    "a word before it, behind another value, says which it is": """
        The table names neither B nor the C2 host A
        The capture lists neither B nor the fallback host A
        It never contacts B or the decoded host A
        It never runs B or the dropped file A
        It opens neither B nor the loader's mutex A
        The list holds no B or dropped file A
        """,
    "a note in brackets goes on about it": """
        The table has no A entry [resolved by hash]
        The table has no A entry [the delay table has one]
        The table has no A entry [ev_0004: by hash]
        A was not recorded [left on disk by the installer]
        It does not import A [the service does]
        """,
    "what it has is denied, not it": """
        No A child was recorded
        No A section is listed
        No A strings were found
        No A strings are listed
        No A event was recorded
        No A mutex was recorded
        No A symbols are listed
        No A module was listed
        No A key was recorded
        The capture holds no A events
        No A command line appears in the 1,363-process list
        No A argument was recorded
        No A option is listed
        No A export is listed
        No A address was recorded
        No A value was recorded
        No A path was recorded
        No A query was logged
        No child of A was recorded
        No argument of A is listed
        No export of A was recorded
        No launch from A was recorded
        No request from A was captured
        No function A and B import is listed
        The A argument is not listed
        The names A and B import are not listed
        """,
    "the sample looked for it": """
        It finds no A
        The loader finds no A process
        The sample found no A process
        The function returns no A
        The loader finds no A on the host
        The search finds no A
        The process scan found no A
        The registry scan shows no A
        The network scan found no A
        """,
    "a place is no record": """
        A was not found on the host
        A is not on the hosts
        A was not found on srv01
        A was not found in srv01
        A is not present on win10
        Neither B nor A exists on srv01
        Neither B nor A exists
        No A exists
        No A was found
        A was not found
        The name A was not found
        A is not present
        A is not in the services
        A was not found in the processes
        A does not appear in its output
        A was not found in the sample's output
        A was not seen in the process
        A is not in the path
        The host has no A
        The process has no A
        """,
    # True of an entry without it, and asked about all the same.
    "it is an act of the sample's": """
        The sample doesn't load A
        It never loads A
        It uses no A function
        It never contacted the host A
        A was never contacted
        A was not executed
        The mutex A was not created
        The flows cannot be tied to A
        No A process was started in the second run
        Whether A was written is not recorded
        """,
}


def _of(sentences: str) -> list[str]:
    lines = (line.strip() for line in sentences.strip().splitlines())
    named = {"A": "quillnet.dll", "B": "inkwell.dll"}
    return [
        " ".join(re.sub(r"^[AB](?=\W|$)", lambda m: named[m[0]], word) for word in line.split(" "))
        + " [ev_0004]."
        for line in lines
    ]


class TestADeniedValue:
    @pytest.mark.parametrize(
        "sentence",
        [
            "The import table lists KERNEL32.dll only, with no quillnet.dll entry [ev_0004].",
            "It has no quillnet.dll or inkwell.dll entry and no send import [ev_0004].",
            "It has no KERNEL9.dll, inkwell.dll or quillnet.dll entry [ev_0004].",
            "No query for quillnet.dll was recorded [ev_0004].",
            "No row carries quillnet.dll [ev_0004].",
            "No file named quillnet.dll is listed [ev_0004].",
            "The table names neither quillnet.dll nor inkwell.dll [ev_0004].",
            "The table names neither inkwell.dll nor quillnet.dll [ev_0004].",
            "The table holds none of inkwell.dll, KERNEL9.dll, quillnet.dll [ev_0004].",
            "The sample does not import 'quillnet.dll' [ev_0004].",
            "quillnet.dll was not found among the imported libraries [ev_0004].",
            "quillnet.dll and inkwell.dll are not in the import table [ev_0004].",
            "The string quillnet.dll does not appear in the table [ev_0004].",
            *_of(
                """
                There is no A string
                The import table [ev_0004] has no A entry
                The import table has no A and no B
                No A string appears in the decoded texts I can read
                No A, B or KERNEL9.dll entry stands in the import table
                No A row appears in the 1,363-process list
                No A string was found
                No dropped file is named A
                No flow goes to A
                No connection to A was recorded
                No entry for A or B is listed
                The file has no A string
                The binary has no B or A import
                The sample contains no A
                The code does not name A
                It carries no A literal
                It imports neither B nor A
                The two lists show no A
                The sandbox's three hosts are IP addresses, and none of its network items carries A
                The table has no mention of A
                The string A was not found
                No A import exists
                No A exists in the strings
                None of the decoded strings contains A
                None of them names A
                None of its items carries B or A
                Neither ev_0010 nor ev_0011 lists A
                Neither record names A or B
                No row names either B or A
                Neither A nor B appears in the sandbox's DNS list
                It does not contain A or other files
                It does not contain the string A
                The string search finds no B or A
                A is not imported
                A is not among the imported DLLs
                The table lists only KERNEL32.dll, with no A
                No row of the d2 list I read carries B or A
                The detonation 2 process list has no A rows
                The dropped-file list (81 rows, 29 of them files) holds no A
                A and B are not in the DNS queries, the sandbox hosts or the flows
                The import table is complete at 46 functions, with no A or other networking library
                The import table holds 46 names from KERNEL32.dll only, and it has no A entry
                The strings contain no A text and no packer name was found
                The import table (46 names) has no A entry and no B
                The loaded-library list has no A
                The table has no B, KERNEL9.dll or A entry
                """
            ),
            # What a value written as an option is called names it.
            "No --quill-path option was recorded [ev_0004].",
            "The rows I read carry no --quill-path argument [ev_0004].",
            "No row carries a --quill-path argument [ev_0004].",
            "The launch line holds no --quill-path flag [ev_0004].",
            "--quill-path is not in the launch line [ev_0004].",
        ],
    )
    def test_a_value_the_sentence_denies_is_not_asked_about(self, sentence: str) -> None:
        assert _wrong(sentence, _IMPORTS, _NAMES) == []

    @pytest.mark.parametrize(
        "sentence",
        [
            "The import table lists quillnet.dll [ev_0004].",
            # A denial of something else beside it.
            "The file is not packed and imports quillnet.dll [ev_0004].",
            "The file is not packed, imports quillnet.dll [ev_0004].",
            "No packer; quillnet.dll is imported [ev_0004].",
            "No rule, quillnet.dll is loaded [ev_0004].",
            "Without a packer the file imports quillnet.dll [ev_0004].",
            "It writes without a prompt the file quillnet.dll [ev_0004].",
            "It connects without TLS to quillnet.dll on port 80 [ev_0004].",
            "The dropper does not check the signature of quillnet.dll [ev_0004].",
            "No check stops quillnet.dll [ev_0004].",
            "Neither check stops quillnet.dll [ev_0004].",
            "No other function calls quillnet.dll [ev_0004].",
            "Sample No 3 imports quillnet.dll [ev_0004].",
            "With neither inkwell.dll nor KERNEL9.dll, quillnet.dll is loaded [ev_0004].",
            # A verb that keeps the value.
            "The file does not fail to load quillnet.dll [ev_0004].",
            "It never stops calling quillnet.dll [ev_0004].",
            "The process does not terminate quillnet.dll [ev_0004].",
            "It does not hide quillnet.dll [ev_0004].",
            "It does not hide that it loads quillnet.dll [ev_0004].",
            "It does not run without quillnet.dll [ev_0004].",
            "No doubt it imports quillnet.dll [ev_0004].",
            "quillnet.dll is not signed [ev_0004].",
            "The rows of quillnet.dll do not show a window [ev_0004].",
            "What quillnet.dll returns was not read [ev_0004].",
            # An exception, a limit, a condition, a turn.
            "It imports nothing but quillnet.dll [ev_0004].",
            "It imports not only quillnet.dll [ev_0004].",
            "It does not only use quillnet.dll [ev_0004].",
            "It does not call quillnet.dll directly [ev_0004].",
            "It imports no library other than quillnet.dll [ev_0004].",
            "It has no quillnet.dll entry other than the delayed one [ev_0004].",
            "It has no quillnet.dll import, but the loader resolves it [ev_0004].",
            "quillnet.dll was not only recorded but executed [ev_0004].",
            "quillnet.dll was not seen before the run and is loaded here [ev_0004].",
            "quillnet.dll has not been observed to exit [ev_0004].",
            "quillnet.dll was not loaded at start, only on request [ev_0004].",
            "quillnet.dll is not in the export table; it is imported [ev_0004].",
            "The quillnet.dll row is not in conflict with the capture [ev_0004].",
            "If no quillnet.dll is given, it prints a banner [ev_0004].",
            "It loads quillnet.dll, and no quillnet.dll import stands in the table [ev_0004].",
        ],
    )
    def test_a_value_the_sentence_states_is_asked_about(self, sentence: str) -> None:
        (found,) = _wrong(sentence, _IMPORTS, _NAMES)

        assert "'quillnet.dll'" in found.message

    @pytest.mark.parametrize("why", _STATING)
    def test_a_sentence_no_closed_form_reads_states_its_value(self, why: str) -> None:
        silent = [s for s in _of(_STATING[why]) if not _wrong(s, _IMPORTS, _NAMES)]

        assert silent == []

    @pytest.mark.parametrize(
        ("value", "denied", "stated"),
        [
            ("Global\\QuillMutex7", "No {} mutex was recorded", "No {} mutexes were recorded"),
            ("Global\\QuillMutex7", "No {} mutex was recorded", "The {} mutex was not recorded"),
            ("QuillStart2", "The table lists no {} import", "The table lists no {} imports"),
            ("QuillStart2", "No {} name is listed", "No {} function is listed"),
            ("QuillStart2", "{} is not imported", "{} was not exported"),
            ("quillnet.dll", "No {} is linked", "No {} is loaded"),
            ("HKCU\\Software\\Quill", "{} is not listed", "{} was not imported"),
            ("CreateMutexW", "The file has no {} import", "The file has no {} call"),
            ("HKCU\\Software\\Quill", "No {} entry is listed", "No {} value is listed"),
            ("HKCU\\Software\\Quill", "The strings hold no {} text", "No {} process is listed"),
            ("Global\\QuillMutex7", "The table holds no {}", "The sample holds no {}"),
            ("Global\\QuillMutex7", "The sample has no {} string", "The sample has no {} mutex"),
            ("Global\\QuillMutex7", "No row lists {}", "No {} service was recorded"),
            ("relay.example.org", "The capture holds no {} record", "No {} address was recorded"),
            ("quill_two.exe", "No {} string was recorded", "No {} process was recorded"),
            ("relay.example.org", "No {} string was found", "No {} file was recorded"),
            ("quill_two", "No inkwell.dll or {} strings are listed", "No {} strings are listed"),
            ("quill_two.exe", "The list has no {} row", "The list has no {} section"),
            ("--quill-path", "No {} option is listed", "The {} option is not listed"),
            ("--quill-path", "No row holds a {} flag", "The {} flag is not in the launch line"),
            ("--quill-path", "No {} switch was recorded", "No {} command was recorded"),
        ],
    )
    def test_a_noun_behind_the_value_names_it_or_tells_what_it_has(
        self, value: str, denied: str, stated: str
    ) -> None:
        assert denies_value(denied.format(value), value)
        assert not denies_value(stated.format(value), value)

    @pytest.mark.parametrize(
        "text",
        [
            "The strings disprove that\nno A entry is listed.",
            "It is false that\nA was not recorded.",
            "It is false that \n  A was not recorded.",
            "The dropped file\nA was not recorded.",
            "The loader hides it, so\nthe table has no A entry.",
            "At start,\nno A entry stands in the table.",
            "Until the reboot\nA was not recorded.",
            "- It is false that\n  A was not recorded.",
            "1. The strings disprove that\n   no A entry is listed.",
            "The message reads:\nNo A entry is listed.",
            "The message reads:\n\nNo A entry is listed.",
            "The message reads:\n- No A entry is listed.",
            "The message reads:\n1. No A entry is listed.",
            "The strings disprove that\n1. no A entry is listed.",
            "The strings disprove that:\n- the file is packed\n- no A entry is listed",
            "The following is wrong:\n1. The file is packed.\n2. No A entry is listed.",
            "The following is wrong:\n\n1. The file is packed.\n\n2. No A entry is listed.",
            "The messages read:\n- Setup failed.\n- No A entry is listed.",
            "The message reads:\nSetup failed.\nNo A entry is listed.",
            "**The message reads:**\n\nNo A entry is listed.",
            "*The message reads:*\n\nNo A entry is listed.",
            "The message reads: [ev_0010]\n\nNo A entry is listed.",
            "The message reads (ev_0010):\n\nNo A entry is listed.",
            "The message reads: setup failed.\nNo A entry is listed.",
            "It prints these messages.\n- Setup failed.\n- No A entry is listed.",
            "The table is short:\n- It is read\n- No A entry stands in it",
            "```\nSetup failed.\n\nNo A entry is listed.\n```",
            "It prints this.\n\n    No A entry is listed.",
            "The table has no A entry\nbefore the loader patches it.",
            "No A entry is listed\nin the first table alone.",
            "- No A entry is listed\n  in the first table alone.",
            "No A entry is listed\n- in the first table alone",
        ],
    )
    def test_a_sentence_goes_on_over_a_line_break(self, text: str) -> None:
        (sentence,) = [line for line in text.splitlines() if re.search(r"\bA\b", line)]
        asked, alone = (
            _wrong(re.sub(r"\bA\b", "quillnet.dll [ev_0004]", said), _IMPORTS, _NAMES)
            for said in (text, re.sub(r"\A[ \-1.]*", "", sentence))
        )

        assert alone == []
        assert [found.values for found in asked] == [("quillnet.dll",)]

    @pytest.mark.parametrize(
        "text",
        [
            "The table is short.\nNo A entry stands in it.",
            "The table (short) is read [ev_0004].\nNo A entry stands in it.",
            "**The table is short.**\nNo A entry stands in it.",
            "No A entry stands in the table.\nThe loader writes a log.",
            "No A entry stands in the table [ev_0004].\nThe loader writes a log",
            "## Imports\nNo A entry stands in the table.",
            "Imports\n\nNo A entry stands in the table",
            "- The table is short\n- No A entry stands in it\n- It is read",
            "1. The table is short\n2. No A entry stands in it",
            "- The table is short. No A entry stands in it\n- It is read",
            "## Imports\n\n- The table is short\n\n- No A entry stands in it",
            "- Imports, 46 names\n- No A entry stands in the table",
            "It reads: two names.\n\n## Imports\n\nNo A entry stands in the table",
            "The run ended at 12:30:05. No A entry stands in the table.",
            "The run asks 10.1.2.3:8080 once. No A entry stands in the table.",
            "The table is short.\r\n\r\nNo A entry stands in it.\r\n",
            "It reads: two names.\n\n  ## Imports\n\nNo A entry stands in the table",
            "It opens `C:\\\\x` and C:\\\\y. No A entry stands in the table.",
            "- The table is short.\n  No A entry stands in it.",
            "Imports, 46 names\n\nNo A entry stands in the table",
            "```\nx: y\n```\n\nNo A entry stands in the table",
            "The table (two names: B, C) is short. No A entry stands in it.",
            'The note says "a: b". No A entry stands in the table.',
            "The *whole* table is short. No A entry stands in it.",
            "* The table is short.\n  No A entry stands in it.",
            "  - The table is short\n  - No A entry stands in it\n- It is read",
            "The table is _short_ and read [ev_0004]. No A entry stands in it.",
            "The sample's table isn't long. No A entry stands in it.",
            "The files' names are short. No A entry stands in the table.",
            "\n\nNo A entry stands in the table\n",
        ],
    )
    def test_a_line_of_its_own_is_read_alone(self, text: str) -> None:
        assert _wrong(re.sub(r"\bA\b", "quillnet.dll [ev_0004]", text), _IMPORTS, _NAMES) == []

    @pytest.mark.parametrize(
        "text",
        [
            "The message reads: Setup failed. No A entry is listed.",
            "The message reads: try again! No A entry is listed.",
            "It prints this.\n\n\tNo A entry is listed.",
            "| Message |\n| --- |\n| No A entry is listed. |",
            'It prints "Setup failed. No A entry is listed."',
            "It prints “Setup failed. No A entry is listed.”",
            "It prints 'Setup failed. No A entry is listed.'",
            "It prints `Setup failed. No A entry is listed.`",
            "It prints *Setup failed. No A entry is listed.*",
            "It prints “Setup failed.\nNo A entry is listed.”",
            "- It prints “Setup failed.\n  No A entry is listed.”",
            "It prints _Setup failed. No A entry is listed._",
            "It prints ~~Setup failed. No A entry is listed.~~",
            "It prints this.\n\n~~~\nSetup failed.\n\nNo A entry is listed.\n~~~",
            "> Setup failed.\nNo A entry is listed.",
            "The message reads …\n\nNo A entry is listed.",
            "The message reads ...\n\nNo A entry is listed.",
            "The message reads —\n\nNo A entry is listed.",
            "The message reads —\r\n\r\nNo A entry is listed.",
            "The message reads,\r\n\r\nNo A entry is listed.",
            "The message reads;\n  \nNo A entry is listed.",
            "The message says:Setup failed. No A entry is listed.",
            "The script prints:\n\n#1 failed.\n\nNo A entry is listed.",
            "The script prints:\n\n#!/bin/sh\n\nNo A entry is listed.",
            "The script prints:\n\n    # done\n\nNo A entry is listed.",
            "The strings disprove this.\n- No A entry is listed.",
            "The strings disprove this.\n\n- No A entry is listed.",
            "- The strings disprove this\n  - No A entry is listed",
            "- The strings disprove this\n  - The file is packed\n  - No A entry is listed",
            "- No A entry is listed\n  - in the first table alone",
            "The sample prints: Setup failed. Please retry. No A entry is listed.",
            "- Imports: 46 names\n- No A entry stands in the table",
            "**The message reads:** Setup failed. No A entry is listed.",
            "The message reads: [1]\n\nNo A entry is listed.",
            "The message reads: (see ev_0010)\n\nNo A entry is listed.",
            "The message reads:<br>\n\nNo A entry is listed.",
            "The message reads →\n\nNo A entry is listed.",
            "The message reads：\n\nNo A entry is listed.",
            "The message reads:\n\nSetup failed.\n\nNo A entry is listed.",
            "The message has two parts:\n\n1. Setup failed.\n\nNo A entry is listed.",
            'The note reads "Stop.\n\nNo A entry is listed.\n\nPay."',
            "It prints (Setup failed. No A entry is listed.)",
            "<blockquote>\n\nNo A entry is listed.\n\n</blockquote>",
            "Is this true? No A entry is listed.",
            "## The message reads:\n\nNo A entry is listed.",
        ],
    )
    def test_words_that_may_be_quoted_are_asked_about(self, text: str) -> None:
        (found,) = _wrong(re.sub(r"\bA\b", "quillnet.dll [ev_0004]", text), _IMPORTS, _NAMES)

        assert found.values == ("quillnet.dll",)

    def test_the_other_value_of_a_denying_sentence_is_asked_about(self) -> None:
        (found,) = _wrong(
            "The table holds inkwell.dll and no quillnet.dll entry [ev_0004].", _IMPORTS, _NAMES
        )

        assert found.values == ("inkwell.dll",)

    @pytest.mark.parametrize(
        "sentence",
        [
            'The note reads "there is no way back" and quillnet.dll is loaded [ev_0004].',
            "It runs `copy /y not` beside quillnet.dll [ev_0004].",
            "It writes never.txt beside quillnet.dll [ev_0004].",
        ],
    )
    def test_a_denial_in_quoted_text_or_a_file_s_name_denies_nothing(self, sentence: str) -> None:
        assert any("quillnet.dll" in f.values for f in _wrong(sentence, _IMPORTS, _NAMES))

    def test_a_row_s_text_is_read_sentence_by_sentence(self) -> None:
        def _row(text: str) -> list[Violation]:
            payload = {"steps": [{"action": text, "evidence_refs": ["ev_0004"]}]}
            return wrong_entry_citations(payload, _texts(_IMPORTS, _NAMES))

        assert _row("The table is short. No quillnet.dll entry stands in it.") == []
        (found,) = _row("No packer was seen. The sample loads quillnet.dll.")
        assert found.values == ("quillnet.dll",)

    def test_a_denial_is_read_in_linear_time(self) -> None:
        units = ("no ", "nor ", "a.dll ", "no x, ", "and no ", "'", "no b.c or ", "whether ")
        units += ("a.dll, ", "no a.dll in the ", "no d2 string ", "a.dll not in 1,000 ", "[", "(")
        units += ("the table has 2 ", "in the list, ", "the ", "no file, ", "list or ")
        units += ("x.dll and ", "it has 2 (", "among the ", "and no 2 ")
        units += ("\u2018", "\u00ab", "and no packer name ", "the table (2 ", "of them, ", "x-y ")
        units += ("[ev_", "(ev_1", "[ev_1, ", "none of ", "neither ", "a.dll entry, ", "no row of ")
        for unit in units:
            text = unit * 20_000 + "a.dll"
            assert_under(lambda text=text: denies_value(text, "a.dll"), 2.0, what=repr(unit))


class TestTheWritersOwnWords:
    _RUN = "Software\\Vendor\\Run"

    def _found(self, cell: str, *entries: LedgerEntry) -> list[Violation]:
        refs = [str(entry.id) for entry in entries]
        return stated_value_violations(_items(cell, *refs), _texts(*entries))

    @pytest.mark.parametrize(
        "cell",
        [
            "QuillUpd under Software\\Vendor\\Run",
            "quill / quill.exe",
            "SeQuillPrivilege and SeInkPrivilege (always requested), quill.exe (conditional)",
            "table at 0x102680; constants 0x04c11db7 and 0xedb88320",
            "10.1.2.3 port 8022 (no data in either direction), taken from the launch argument",
            "<original file name>.<16 hex characters>",
        ],
    )
    def test_only_the_literals_of_a_cell_are_looked_up(self, cell: str) -> None:
        held = _strings("ev_0010", "QuillUpd", self._RUN, "quill", "quill.exe", "SeQuillPrivilege")
        more = _strings("ev_0011", "SeInkPrivilege", "0x102680", "0x04c11db7", "0xedb88320")
        flow = _entry("ev_0012", "flows", json.dumps({"dst": "10.1.2.3", "dst_port": 8022}))

        assert self._found(cell, held, more, flow) == []

    @pytest.mark.parametrize(
        ("cell", "asked"),
        [
            ("QuillUpdate under Software\\Vendor\\Run", "'QuillUpdate'"),
            ("QuillUpd under Software\\Vendor\\RunOnce", "Vendor\\\\RunOnce'"),
            ('QuillUpd and "follower"', "'follower'"),
            ("QuillUpd and quill_two", "'quill_two'"),
            ("QuillUpd and quill9", "'quill9'"),
            ("QuillUpd and --force", "'--force'"),
            ("QuillUpd and MSQUILL", "'MSQUILL'"),
            ("QuillUpd at 0x102681", "'at 0x102681'"),
            ("QuillUpd, seed 0x2b", "'seed 0x2b'"),
            ("QuillUpd, <QuillTwo file>", "'<QuillTwo file>'"),
        ],
    )
    def test_a_literal_no_cited_entry_holds_is_asked_about(self, cell: str, asked: str) -> None:
        fields = _entry("ev_0011", "decoder", json.dumps({"seed": "0x5a17c0de", "key": "0x2b"}))

        (found,) = self._found(cell, _strings("ev_0010", "QuillUpd", self._RUN), fields)

        assert found.code == STATED_VALUE_UNHELD_CODE
        assert asked in found.message
        assert "'under'" not in found.message and "'and'" not in found.message

    @pytest.mark.parametrize("cell", ["follower", "amber quill", "codename inkpot", "campaign 3a"])
    def test_words_no_cited_entry_writes_are_asked_about(self, cell: str) -> None:
        (found,) = self._found(cell, _strings("ev_0010", "leader"))

        assert cell.split()[-1] in found.message

    def test_words_about_what_the_cited_entry_writes_are_not_asked_about(self) -> None:
        assert self._found("the leader process", _strings("ev_0010", "leader")) == []
        assert self._found("leader: the quill", _strings("ev_0010", "quill")) == []

    @pytest.mark.parametrize(
        "cell",
        ["Codename: inkpot", "folder amber, codename inkpot", "codename; amber inkpot"],
    )
    def test_a_word_of_the_entry_frees_no_other_part_of_the_cell(self, cell: str) -> None:
        (found,) = self._found(cell, _strings("ev_0010", "codename"))

        assert "inkpot" in found.message


# A tool the platform declares a listing of code for.
_LISTS_CODE = "disassemble_function"
_JOINS = (
    "void f(void) {\n"
    "  mask = 0x80000000;\n"
    "  r = open_key(&k, 0xffffffff80000002,\n"
    '               L"HARDWARE\\\\Vendor\\\\Quill\\\\0", 0x20019);\n'
    '  r = query(&k, L"QuillNameString", buf);\n'
    '  r = query(&k, L"~Ink", buf);\n'
    '  strcpy(dir, "C:\\\\Quill\\\\Cache"); strcat(dir, "\\\\"); strcat(dir, "*");\n'
    '  log("D:\\\\Attic\\\\Inkwell\\\\Page");\n'
    "}\n"
)


class TestAPathJoinedInCode:
    @pytest.mark.parametrize(
        "path",
        [
            "HKLM\\HARDWARE\\Vendor\\Quill\\0\\QuillNameString",
            "HKEY_LOCAL_MACHINE\\HARDWARE\\Vendor\\Quill\\0\\~Ink",
            "C:\\Quill\\Cache\\*",
        ],
    )
    @pytest.mark.parametrize("listing", [True, False])
    def test_a_path_whose_pieces_one_entry_holds_is_not_asked(
        self, path: str, listing: bool
    ) -> None:
        code = _code("ev_0010", _JOINS) if listing else _entry("ev_0010", "decompile", _JOINS)

        assert stated_value_violations(_identifiers(path, "ev_0010"), _texts(code)) == []

    @pytest.mark.parametrize(
        "path",
        [
            # Another hive, another name, and a key the code does not hold.
            "HKCU\\HARDWARE\\Vendor\\Quill\\0\\QuillNameString",
            "HKLM\\HARDWARE\\Vendor\\Quill\\0\\QuillName",
            "HKLM\\HARDWARE\\Vendor\\Quill\\1\\QuillNameString",
            # Steps of a longer path are no pieces of another.
            "C:\\Quill\\Cache\\Inkwell",
            "D:\\Attic\\Inkwell\\*",
        ],
    )
    def test_a_path_with_a_piece_the_code_does_not_hold_is_asked(self, path: str) -> None:
        texts = _texts(_code("ev_0010", _JOINS))

        (found,) = stated_value_violations(_identifiers(path, "ev_0010"), texts)

        assert found.code == STATED_VALUE_UNHELD_CODE

    def test_the_pieces_stand_in_one_entry(self) -> None:
        key = _code("ev_0010", 'open_key(0x80000001, "Software\\\\Quill");\n')
        name = _code("ev_0011", 'query(k, "InkwellNames");\n')
        row = _identifiers("HKCU\\Software\\Quill\\InkwellNames", "ev_0010", "ev_0011")

        assert len(stated_value_violations(row, _texts(key, name))) == 1

    def test_a_cited_sandbox_item_is_read_for_the_pieces_too(self) -> None:
        # An item stands in no lookup of the run's entries.
        calls = 'open_key(0x80000001, "Software\\\\Quill"); set_value(k, "InkwellNames");'
        items = SimpleNamespace(text={"proc:12": calls}.get)
        texts = EntryTexts(texts={"ev_0011": "nothing of it"}, items=items)

        held = _identifiers("HKCU\\Software\\Quill\\InkwellNames", "proc:12")
        assert stated_value_violations(held, texts) == []
        (found,) = stated_value_violations(
            _identifiers("HKCU\\Software\\Quill\\InkwellPages", "proc:12"), texts
        )
        assert found.code == STATED_VALUE_UNHELD_CODE

    @pytest.mark.parametrize(
        "path",
        [
            "C:\\Quill\\Inkwell32\\quillhost.exe",
            "C:\\cache\\inkexplorer.exe",
            "HKLM\\Software\\Quill\\Run\\inkexplorer.exe",
        ],
    )
    @pytest.mark.parametrize("tool", ["strings", "a_tool_never_declared"])
    def test_a_list_of_strings_joins_no_path(self, path: str, tool: str) -> None:
        words = ["C:", "Quill", "Inkwell32", "cache", "quillhost.exe", "inkexplorer.exe"]
        # A bracket the sample writes in a string of its own opens no call.
        listed = ["f(", *words, "HKLM", "Software\\Quill\\Run", "main(", "f(x"]
        texts = _texts(_entry("ev_0010", tool, json.dumps({"strings": listed})))

        assert stated_value_violations(_identifiers(path, "ev_0010"), texts)

    @pytest.mark.parametrize(
        "listed",
        [
            # A string of the sample that ends in an open call, its quote mark escaped.
            json.dumps({"strings": ['write("', "C:\\Quill\\Host", "quillhost.exe"]}),
            json.dumps({"strings": ['write("', "C:\\Quill\\Host", "quillhost.exe"]}, indent=1),
            json.dumps({"strings": ['a("x', "C:\\Quill\\Host", 'b("', "quillhost.exe"]}),
            'open(\n"C:\\Quill\\Host"\n"quillhost.exe"\n',
            json.dumps({"text": 'open(\n"C:\\Quill\\Host"\n"quillhost.exe"\n'}),
            'Strings ("C:\\Quill\\Host", "quillhost.exe")',
        ],
    )
    def test_an_open_call_among_strings_joins_no_path(self, listed: str) -> None:
        texts = _texts(_entry("ev_0010", "strings", listed))
        row = _identifiers("C:\\Quill\\Host\\quillhost.exe", "ev_0010")

        assert stated_value_violations(row, texts)

    @pytest.mark.parametrize(
        "code",
        [
            'join("C:\\Quill\\Host", "quillhost.exe")',
            'join(&dir,\n     "C:\\Quill\\Host",\n     "quillhost.exe")',
            'say("a (b"); join(f("x"), "C:\\Quill\\Host", "quillhost.exe")',
        ],
    )
    def test_a_call_joins_its_arguments_whoever_lists_it(self, code: str) -> None:
        row = _identifiers("C:\\Quill\\Host\\quillhost.exe", "ev_0010")

        for output in (code, json.dumps({"code": code})):
            assert not stated_value_violations(row, _texts(_entry("ev_0010", "a_tool", output)))

    def test_a_declared_listing_of_code_joins_pieces_outside_a_call(self) -> None:
        listing = 'lea rcx, "Software\\Quill\\Ink"\nlea rdx, "InkwellNames"\ncall r14\n'
        row = _identifiers("Software\\Quill\\Ink\\InkwellNames", "ev_0010")

        assert not stated_value_violations(row, _texts(_entry("ev_0010", _LISTS_CODE, listing)))
        assert stated_value_violations(row, _texts(_entry("ev_0010", "strings", listing)))

    def test_short_words_alone_tell_no_path(self) -> None:
        code = _code("ev_0010", 'join("quill", "ink", "run");')

        assert stated_value_violations(_identifiers("quill\\ink\\run", "ev_0010"), _texts(code))

    def test_more_than_four_pieces_are_asked_about(self) -> None:
        texts = _texts(_code("ev_0010", 'join("quillquillquill", "a1", "b2", "c3", "d4");'))

        assert not stated_value_violations(
            _identifiers("quillquillquill\\a1\\b2\\c3", "ev_0010"), texts
        )
        assert stated_value_violations(
            _identifiers("quillquillquill\\a1\\b2\\c3\\d4", "ev_0010"), texts
        )

    def test_a_joined_path_is_held_for_the_question_alone(self) -> None:
        texts = _texts(_code("ev_0010", _JOINS))
        path = "HKLM\\HARDWARE\\Vendor\\Quill\\0\\QuillNameString"

        assert not texts.holds("ev_0010", path)
        assert texts.holding(path) == []

    def test_another_entry_holding_the_whole_path_is_not_offered_for_it(self) -> None:
        path = "HKLM\\HARDWARE\\Vendor\\Quill\\0\\QuillNameString"
        whole = _strings("ev_0011", path)

        assert _wrong(f"It reads {path} [ev_0010].", _code("ev_0010", _JOINS), whole) == []


class TestOtherWritings:
    @pytest.mark.parametrize(
        "path", ["C:\\Program Files (x86)\\QuillNote.txt", "/tmp/spool/QuillNote.txt"]
    )
    def test_a_recorded_file_s_name_is_grounded_whatever_its_extension(self, path: str) -> None:
        pattern = "[file:name = 'QuillNote.txt']"

        assert _indicator_problem(pattern, _haystack({"path": path}), set()) == ""

    @pytest.mark.parametrize(
        "answer",
        [
            {"path": "C:\\Temp\\OtherQuillNote.txt"},
            {"path": "C:\\Temp\\QuillNote.txt.bak"},
            # A folder on the way to another file, its backslash written once or escaped.
            {"path": "C:\\Users\\QuillNote.txt\\Local\\x.exe"},
            {"path": "C:\\\\Users\\\\QuillNote.txt\\\\Local\\\\x.exe"},
            {"path": "/tmp/QuillNote.txt/x.exe"},
            {"text": "see QuillNote.txt"},
            {"url": "http://example.com/tmp/QuillNote.txt"},
        ],
    )
    def test_a_name_no_recorded_path_ends_with_is_refused(self, answer: dict[str, str]) -> None:
        problem = _indicator_problem("[file:name = 'QuillNote.txt']", _haystack(answer), set())

        assert "has no file extension" in problem

    @pytest.mark.parametrize("twice", [False, True])
    @pytest.mark.parametrize("after", ['"', "\r\nnext", "\n", "\tcreated", "\0", " <1>", ":one"])
    def test_an_escape_or_a_mark_ends_a_recorded_name(self, after: str, twice: bool) -> None:
        for path in ("C:\\Temp\\QuillNote.txt", "/tmp/QuillNote.txt"):
            line = f'open "{path}{after}'
            if twice and path[0] == "C":
                line = json.dumps({"inner": line})
            held = _haystack({"line": line})

            assert _indicator_problem("[file:name = 'QuillNote.txt']", held, set()) == ""

    @pytest.mark.parametrize(
        "text", ['"C:\\Temp\\QuillNote.txt\\"', "C:\\Temp\\QuillNote.txt\\new"]
    )
    def test_a_folder_is_none_as_plain_text_or_in_a_document(self, text: str) -> None:
        pattern = "[file:name = 'QuillNote.txt']"

        document = json.dumps({"inner": text})
        for held in (Haystack([text.lower()]), _haystack({"line": text}, {"line": document})):
            assert "has no file extension" in _indicator_problem(pattern, held, set())

    @pytest.mark.parametrize("depth", [0, 1, 2, 3])
    @pytest.mark.parametrize(
        ("line", "held"),
        [
            ("C:\\Temp\\QuillNote.txt", True),
            ('open "C:\\Temp\\QuillNote.txt"', True),
            ('open "C:\\Temp\\QuillNote.txt" now', True),
            ("C:\\Temp\\QuillNote.txt\\", False),
            ('open "C:\\Temp\\QuillNote.txt\\"', False),
            ('open "C:\\Temp\\QuillNote.txt\\x.exe"', False),
        ],
    )
    def test_a_path_ends_with_the_string_it_stands_in(
        self, line: str, held: bool, depth: int
    ) -> None:
        for _ in range(depth):
            line = json.dumps({"inner": line})
        problem = _indicator_problem(
            "[file:name = 'QuillNote.txt']", _haystack({"line": line}), set()
        )

        assert problem == "" if held else "has no file extension" in problem

    @pytest.mark.parametrize(
        "path",
        ["C:\\Users\\amber.quill", "/Users/amber.quill", "D:\\Documents and Settings\\amber.quill"],
    )
    def test_an_account_s_folder_is_no_file(self, path: str) -> None:
        pattern = "[file:name = 'amber.quill']"

        assert "has no file extension" in _indicator_problem(
            pattern, _haystack({"env": f"USERPROFILE={path}"}), set()
        )
        held = _haystack({"env": path}, {"path": "C:\\Temp\\amber.quill"})
        assert _indicator_problem(pattern, held, set()) == ""

    @pytest.mark.parametrize("name", ["v4.0.30319", "10.1.2.3"])
    def test_a_number_is_no_extension(self, name: str) -> None:
        held = _haystack({"path": f"C:\\Quill\\{name}"})

        assert "has no file extension" in _indicator_problem(f"[file:name = '{name}']", held, set())


def _haystack(*answers: dict[str, str]) -> Haystack:
    parts: Sequence[str] = [json.dumps(answer).lower() for answer in answers]
    return Haystack(parts)
