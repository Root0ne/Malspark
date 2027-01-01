"""One question once the report body is written: does a passage say otherwise than section 5?

The key findings, the summary, the execution flow, the host identifiers, the
background, the ATT&CK table's procedures and the composed sections shown no
function's code (the cipher table, the channel table, the packing prose) are
written from the analysts' claims, at the same time as section 5 is written
from the code and the tool answers; none of them is shown section 5. A claim
that calls a routine's body "not read", a key's use "not established" or a
mutex name "open" is that analyst's view, and a writer shown only the claim
repeats it beside a section 5 that states the thing (T-390). The absence
check (``validation.ledger_absence_contradictions``) decides such a sentence
only where it names an address, an entry or a value; "the sleep constants"
names none.

So, after every section is written, the reporter's model is shown, once:

- the facts the platform states: each decoded text the code passes to an API
  argument (``report.bound_values``), in the words every surface that
  publishes it uses (``call_bindings.binding_words``); each routine a read
  routine calls whose code no entry lists, a fact of its own where a passage
  names it (the rest counted), each routine whose code an entry lists where a
  passage calls code it names not read (``_said_unread``), and each failed
  call for an address with the later call that answered for it
  (``reporting.agreement_facts``), read off the ledger;
- section 5's passages written from the code: each prose subsection and each
  row of the configuration, command and flag tables, with the ids it cites;
- the debate's mediations, in round order, as the mediator wrote them;
- every passage written without the code, under an id naming where it stands;
  the composed conclusion and limitations paragraph among them, which sum up
  what sections 4 to 6 state (T-554); the limitations paragraph, held to the
  failed calls where a sentence of it says a call failed or a reading could not
  be made and the ledger says otherwise (a later call redid the call, or an
  entry lists the code, T-526); and, wherever the paragraph stands, the rows of
  the limitations inventory as facts (``inv.N``): the failed calls and the
  later calls that answered them, the code read, the tools not run, the
  recorded limitations, the sandbox's sections, the capture and the open
  questions (``reporting.limitation_inventory``, T-601), which speak of a
  sentence only where the paragraph is held.

It lists each sentence of a passage written without the code that calls
absent, unknown or open, or states the opposite of, what a section 5 passage,
a fact or a closed debate line states, and each sentence of a section 5
passage a fact contradicts; names the sources; and keeps the sentence or
rewrites it. Nothing here reads a sentence's words to decide: which
sentences, and on which subject, is the model's call (the words that call
code not read only choose which listed routines are shown). A sentence of a
passage written without the code may be rewritten on any source; a sentence of
a section 5 prose passage only on the platform's facts, never on another
model's words (a section 5 sentence was pulled toward an analyst's wrong claim
when it could be), and kept, it is listed, the listing recorded as the model's answer; a
passage marked read only (a row of the configuration, command or flag tables) is
shown for reading, and a sentence of one is listed and kept. Code checks the
answer's structure: the passage is one it was shown, the copied text is one
whole sentence of it standing there once, a section 5 passage is answered by a
fact alone, about an address or a value the sentence or its rewrite names, and
a rewrite keeps every id
its sentence cites, cites at least one id its sources cite (sources citing no
id ground no rewrite) and no id that neither they nor the passage cite;
and it reads each rewrite as the report rounds read their prose (its
citations, a value beside an entry that does not hold it, an entry said to
hold nothing, an absence the ledger contradicts); a rewrite of a limitations
sentence that still says a call failed that a later call redid is not one. The
model is told what is wrong and asked once more. A rewrite that passes takes
its sentence's place, read against the passage as it was written, its new ids
added to the record's own list, and what it replaced is recorded as the model's
answer; a sentence kept, or a rewrite that still fails, stays as written, and
the finding is recorded. A sentence of the conclusion or the limitations a row
lists against sources it may rest on, whose rewrite still fails, is left out
instead, and
recorded with what stood: neither states what section 5 says otherwise of. A
name the round holds no source for decides no such end: a row naming one beside
such a source, refused for more than that name, ends as the row without it, and a
rewrite the round reads as keeping its sentence whose keep is refused is left out
whatever the row names, the record naming only the sources the round holds, unless
the platform appends the ledger's listing fact to the sentence instead (T-895).
A sentence of either that calls open an address or a value a section 5
passage or a fact states, or says the run's own reading left something open,
is held (:func:`held_closing_sentences`): the prompt names it, and an answer
listing no row for it is asked once more; what becomes of it is the model's
answer, never this read's.

A sentence of any passage that may be rewritten, section 5 and the body
included, that calls code not read which an entry lists is held the same way
(:func:`unread_listed_sentences`): haiku11 rewrote the limitations' "the body
of 0x3728 was not read" and left section 5's twin standing, so the two sections
then said opposite things (T-562). Where the statement's own clause names the
routine (not a noun it modifies, not a clause about it), the ledger itself
contradicts the sentence: it is answered in the model's words, even in section
5, and a retry names the listing (``UNREAD_STANDING_CODE``); one the answer
still leaves standing gets the ledger's fact after it ("The record says: the
ledger lists the code of the routine at offset 0x2800 (decompiled or
disassembled) [ev_0003]."), never an inference about the sentence, recorded
(``QUALIFIED_CODE``), and is never left out. A sentence
that reports or refutes another's claim ("They say ... was not read",
"according to", "... is also wrong") is held only: what it calls not read is
that claim's, and the model answers it. A "not read as" or "not read at
runtime" says nothing of a listing and is not read.

A retry that answers only what it was asked keeps the first answer's rows
that passed every check, the retry's row winning for the same sentence.

Two more shapes are held, read by shape alone: a sentence of any writable
passage that calls something absent from the whole code read, naming no
address ("No X read appears in the analysed code", :func:`whole_code_absences`),
which names nothing a fact is about, so one of section 5 may be rewritten in
the model's words on a fact or another section 5 passage, its citations read as
any rewrite's; and every negation of the conclusion and the limitations
(:func:`closing_negations`), which the body may state otherwise of (haiku11's
limitations said no command identifiers were known beside section 6's table).
A held closing sentence the answer keeps is counted, and recorded
(``HELD_KEPT_CODE``) where no fact or section 5 passage backs it. A section 5
sentence answered in the model's words never rests on its own passage.

Three runs in a row held new shapes and slipped new contradictions into the
limitations (T-568), so the platform no longer chooses which closing sentences
are asked: every sentence of the conclusion and the limitations is held, and
each routine a closing passage names is shown with its listing where an entry
lists it. The answer keeps a closing sentence naming the sources it read and
quoting ("quote") the words of one that state the same (two or more of the
sentence's own words, an absence on words stating one), or naming none with its
reason where no fact about a routine it names, and no section 5 passage or fact
holding what it denies something of, is shown; rewrites it; or leaves it out
("drop") with its reason. A keep on a quote that passes is counted; a keep on no
source with its reason, and every drop, is recorded. A kept closing sentence
the ledger itself says otherwise of (a failed call a later call redid), or kept
on no source or a quote a check refused, is left out after the retry, and
recorded (a section 5 keep a check refuses stands, as before), unless it is a cell of
values alone that the entries it cites hold (:func:`_cell_held`); but one whose
quote the checks refused only on the words of what it denies something of, the
whole quote standing in one sentence of a section 5 passage the round leaves as
it is, stands as written, recorded (``KEPT_ON_ITS_QUOTE_CODE``, T-736). The analyst
report counts such sentences in one line at the end of the section that prints
them, and a value cell carries the platform's mark (``KEPT_ON_ITS_QUOTE_MARK``)
everywhere else, both drawn from that record when the report is rendered (T-881).
A number of
failed calls the ledger's count does not hold is recorded, never a reason to
leave a sentence out. A rewrite
resting on a fact that states again the
absence the fact contradicts, the same words on the same addresses
(``absence_answers.kept_absence``), or calling unread a routine a closing
passage's listing shows read, is refused. A section 5 sentence denying what a
decoded value's fact states is answered in the model's words; only where no
rewrite passes does the fact follow it, recorded. A fact set to any sentence
follows it as a sentence of its own ("The record says: ..."), the sentence
whole (:func:`_qualified`). A section 5 sentence calling something
not established, naming no address, is a whole-code absence. A sentence of any
section giving failed calls a number is held to the ledger's count
(``calls.1``).

haiku13's section 5 then said the sample was "not shown to use anti-debug or
environment checks" beside the gates section 4 and the ATT&CK table describe,
and its limitations kept the parents of two processes "not established" on no
source while the entry the sentence cites records them (T-580). A whole-code
absence of any section, section 5's and every passage's written without the
code alike, "not shown to", "not confirmed" and "no evidence of" among the
shapes, is held (:func:`body_absences`), and a keep of one is held as a closing
keep is: on the words of a source stating the same (any passage but its own),
or on the reason where no source, another passage of the body included, speaks
of it. It is never left out, unless the ledger's own lines hold it (below): a
keep a check still refuses after the retry stands, and every keep not tied to a
source's words is recorded. A closing
sentence or a held absence citing an entry whose rows record a value it names
is shown those rows as a fact that speaks of it (``entry.N``,
``reporting.entry_fields``), so a keep on no source is asked again with them; a
keep quoting them is recorded.

A held absence of section 5 may be rewritten in the model's words on any source that
speaks of it, a passage written without the code included where it names an address
the sentence's passage names and a fact holds: the passage stating the checks the
absence denies is the one that says otherwise of it, and a claim sharing only words or
a constant with it (another file's, another family's) neither speaks of it nor grounds
anything, so a keep on the reason passes where nothing else speaks. A held absence of a
passage written without the code rests on the sources it did before. A body keep's
quote states the absence: one negated clause of it, its quoted values left out, holds
what the sentence denies something of,
so a keep quoting the passage that states what it denies, or one negating something
else beside it, is refused, and a refusal offers a keep only on the words of a source
that pass that check (T-652).

A sentence the ledger's own lines hold (T-600): one denying something of a name
the run holds (``ledger.N``), one of the limitations naming a failed call a later
call redid, or saying such a call failed. A negated clause writing a word a text is
held under ("not decoded") that names a data address a routine's listing names after
a declared data label, where no decoded row holds a text at it, holds its sentence on
a ``ledger.N`` fact of that routine's data: the routines its lines naming them call,
the texts the function index ties to it, and that no decoded row holds a text there,
said only where a row's address and a listing's are spelled alike (T-652).
Where no answer for such a sentence passes the checks after the retry, refused or
never given, it is left out, of the body as of a closing section, and recorded with
what holds it, unless the platform's own end (its fact qualification, a closing
sentence it leaves out) already changes it; the
question and every refusal of it say so. A drop of it is an answer in the body too.
A rewrite of it follows each clause denying something with a citation of an entry
shown for it (in the limitations, also a failed call no later call redid). An answer
that passes answers it, whatever another row says; one written twice in its passage is
left out each time; a question that got no answer at all leaves each such sentence out
for that one reason.

A record's value cell (a channel's protocol, encryption and packet layout; a scheme's
cipher, mode, library and IV) and each capability bullet of the summary is answered
whole, as a closing section is, held for being that kind of field, never for its words
(T-600): a sentence of one no answer passes is left out, a cell left with no sentence
printing "-" and a bullet left with none not printed; where no row could be read, it
prints as written. Their facts on a name come after the conclusion's and the
limitations'. On every path an answer that passes answers its sentence, and a refused
row for the same sentence is not applied. A quote shorter than
``absence_answers.QUOTE_FLOOR`` is refused as such, and the question states the floor.

The judge's decision as the run records it (``reporting.judge_decision``: the verdict and its
confidence band where the judge assessed one, its family or none, each technique published by
id and name and each it dropped or did not answer, as recorded) is shown after the facts, one
passage each (``judge.verdict``, ``judge.family``, ``judge.technique.<ID>``). It is the source
of a drop and of nothing else, and only of a sentence of a section 5 passage the round may
rewrite, the conclusion, the limitations, a value cell or a capability bullet
(:func:`_judge_drops`): a drop naming it for another passage is refused, and a row of another
form naming it is checked and ended as the same row without it (:func:`_without_the_judge`),
naming it neither removing a sentence nor sparing it a check; its refusal is a question that is
no finding, told only in a retry another refusal opens, opening no turn and counted and recorded
nowhere. No sentence is read for what it asserts (T-717). Which sentence states otherwise
than it is the model's to say: code picks none. A sentence left out on it is counted where it
is left out and recorded with the row's sources, its reason and the sentence whole
(``JUDGE_LEFT_OUT_CODE``). The decision starts no question of its own, and nothing changes it.
A refusal of the round's last answer is recorded with the sentence its row was about, saying
no turn was left (:func:`_no_turn_left`). Every answer of the round, the first and the
retry's, is kept as parsed and whole in the round's record in the run summary (``answers``),
each text masked as every stored model answer is, with whether the mask changed it
(``answers_masked``), shown to no model and printed in no report. The round's own code
re-applies stored answers with no model call (:class:`StoredAnswers`), exactly, and only
where the mask left every answer of the round unchanged (T-736).

A sentence of any writable passage that denies a whole kind of record a detonation holds, or
gives one command its program's number of runs, is asked about with a ``record.N`` fact
(``reporting.recorded_kinds``): a keep of it by a model that saw the fact stands, and where no
answer for it passed the fact follows it (:func:`_after_the_sentence`).

Every step is one pass over the passages and the answer's rows.
"""

from __future__ import annotations

import bisect
import math
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache, partial
from typing import TYPE_CHECKING, Any, Literal

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage
from pydantic import BaseModel, ConfigDict, Field, model_validator

from malspark.agents.tool_fence import (
    QUOTED_VALUE_STATEMENT,
    quoted_value,
    template_tokens_written_out,
)
from malspark.core.logger import logger
from malspark.core.spend import SpendCeilingStop
from malspark.llm.transient import fault_for_log
from malspark.pipeline.events import safe_answer_text, safe_finding_value
from malspark.pipeline.feedback_mode import feeds_back
from malspark.pipeline.validation import (
    _BARE_ADDRESS,
    _HEX_ADDRESS,
    _MODIFIER_WORDS,
    _ROUTINE_NOUNS,
    _SUFFIXED_ADDRESS,
    RECORDED_ONLY_CODES,
    EntryTexts,
    ValidationTally,
    Violation,
    _NegationReader,
    _placed_inside,
    _read_dashes,
    citation_violations,
    echoed_argument_citations,
    generic_function_name,
    ledger_absence_contradictions,
    misstated_entry_contents,
    raised_only_in_retry,
    retry_with_feedback,
    schema_violations,
    wrong_entry_citations,
)
from malspark.reporting.absence_answers import (
    PREPOSITIONS,
    QUOTE_FLOOR,
    FailureCounts,
    carries_negation,
    clauses_of,
    content_words,
    count_disagrees,
    denied_groups,
    denied_heads,
    denied_items,
    denied_subject,
    denies_an_observation,
    denies_reading,
    frame_words,
    kept_absence,
    negated_clauses,
    observes,
    quote_stands,
    quote_too_short,
    reading_denied_in,
    said_of,
    set_in_a_run,
)
from malspark.reporting.entry_denials import (
    HeldValues,
    affirmed_values,
    called_unshown,
    checkable_values,
    entry_shown,
    new_denials,
    new_hedge,
    only_values,
    says_what,
    value_held,
)
from malspark.reporting.models import (
    C2Channel,
    EncryptionScheme,
    FlowStep,
    HostIdentifier,
    KeyFinding,
    LimitationInventory,
    MalwareReport,
    TechnicalAnalysis,
    TechnicalSubsection,
)
from malspark.reporting.own_command_words import CommandFact, command_facts
from malspark.reporting.recorded_kinds import RecordReader
from malspark.reporting.sentence_ends import FACT_AFTER, close_end, ends_sentence, pieces
from malspark.reporting.statement_nature import found_in, only_hedges
from malspark.schemas.evidence import entry_ids_in
from malspark.schemas.isr_models import (
    JUDGE_ANSWER_NOT_READ_MARKER,
    JUDGE_KEPT_WITHOUT_A_ROW_MARKER,
    JUDGE_MAPPED_WITHOUT_A_ROW_MARKER,
    JUDGE_NOT_ANSWERED_MARKER,
    NO_ANSWER_AND_NO_ROW_REASON,
    UNREAD_ANSWER_AND_NO_ROW_REASON,
)
from malspark.utils.sentence_cut import left_out_span
from malspark.utils.written_forms import pack_escaped, pack_reads

if TYPE_CHECKING:
    from malspark.reporting.agreement_facts import LedgerFacts
    from malspark.reporting.judge_decision import JudgeDecision
    from malspark.reporting.limitation_facts import FailedCall, LimitationFacts

# The producer the round's unresolved findings are recorded under.
AGREEMENT_PRODUCER = "agreement"
# The token ledger's name for the round's calls (``core.spend.TAIL_CALLS``).
AGREEMENT_CALL = "agreement"

# The round's answer, or one row of it, does not fit the object asked for.
SCHEMA_CODE = "agreement.schema"
# A row names a passage the round was not shown as one it may answer for.
UNKNOWN_PASSAGE_CODE = "agreement.unknown_passage"
# A row's sentence does not stand in its passage as copied.
SENTENCE_NOT_FOUND_CODE = "agreement.sentence_not_found"
# A row names a source the round was not shown, or answers a section 5
# passage with a source that is not a platform fact (a held absence of section 5
# rests a rewrite on any source that speaks of it too, a passage written without the
# code where it names an address the sentence's passage names and a fact holds).
UNKNOWN_SOURCE_CODE = "agreement.unknown_source"
# A rewrite cites an id that neither its sources nor its passage cite.
REWRITE_CITES_ELSEWHERE_CODE = "agreement.rewrite_cites_elsewhere"
# A rewrite that leaves out an id the sentence it replaces cites.
REWRITE_DROPS_CITATION_CODE = "agreement.rewrite_drops_citation"
# A rewrite that cites none of the ids its sources cite, or rests only on
# sources that cite none; for a section 5 sentence, one resting only on facts
# about nothing the sentence names (the routine or its caller, the address, the
# value or the call), or, for a routine or bound-value fact on a sentence
# stating that the run's own reading (the ledger, its entries, the listings or
# the function index) does not establish, show, settle, trace or list something
# and naming no address, nothing its passage names, or with no clause of their
# own; for a sentence the ledger's own lines hold, one with a clause denying
# something that no entry shown for that sentence follows at once.
REWRITE_UNGROUNDED_CODE = "agreement.rewrite_ungrounded"
# A sentence the agreement question rewrote: what stood, what replaced it and
# on which sources, recorded as the model's answer.
REWRITTEN_CODE = "agreement.rewritten"
# A sentence of a passage shown for reading only (a section 5 passage, a row
# of the configuration, command or flag tables), listed as saying otherwise than
# its sources and kept as written: the model's answer, recorded where a reader
# finds it. Also a sentence of a passage printed in its writer's own words that the
# round dropped naming none of the sources such a sentence is read against: recorded
# as a flagged statement naming the passage, asked about and left standing, as the
# text its place stores holds it. The analyst report treats it as any sentence a check
# left standing, the bundle marking it as asked about and left standing wherever that text
# prints, at every copy whatever the white space between its words.
LISTED_CODE = "agreement.listed"
# A rewrite of a limitations sentence that still says a call failed, or a
# reading could not be made, where a later call redid it.
FAILURE_REDONE_CODE = "agreement.failure_redone"
# A sentence of the conclusion or the limitations paragraph listed as saying
# otherwise than a section 5 passage, a fact or a closed debate line, whose
# rewrite passed no check: left out of the section, which only sums up what
# sections 4 to 6 state, and recorded here with what stood; one the answer
# leaves out with its reason, keeps while the ledger says otherwise (a failed call a
# later call redid), or keeps on no source or a quote the checks refused, the same
# way, with the refused keep's sources, quote or reason. Also a sentence the
# ledger's own lines hold, in the body as in a closing section, and a sentence of a
# record's value cell or a capability bullet of the summary, that no answer passing
# the checks answers after the retry (refused, never answered, or standing twice in
# its passage), or that the round dropped: left out with what holds it, a cell left
# with no sentence printing "-" and a bullet left with none not printed. Also a
# sentence of a passage printed in its writer's own words (an analyst's statement or claim
# sentence, the judge's words in its note, reason or sentences) that the round dropped naming
# a source it contradicts (a fact, a section 5 passage, a debate round or a passage shown as a
# source only), whether or not another check refused that drop, or listed and no keep passing
# the checks answers: left out of the analyst report at every place the sentence prints,
# whichever text it stands in there, and counted there, its passage's text and the bundle
# keeping it whole, and recorded naming the passage, as left out. A record of the
# round's own keeps its sentence whole on its row (``stood``), its message a bounded copy.
# A name the round holds no source for decides no closing sentence's end: a row
# also naming one is left out as the same row without it, where a refusal other than that
# name stands and it names a source the round holds, and where the round read its rewrite
# as keeping the sentence and refused that keep, whatever it names; but where the platform
# appends the ledger's listing fact instead. The record names only the sources the round
# holds, or says the row names none.
DROPPED_CODE = "agreement.dropped"
# A held sentence (any sentence of the conclusion or the limitations, of a
# record's value cell or of a capability bullet; one calling open an address or a
# value a section 5 passage or a fact states; one the ledger's own lines hold, in
# the body too) that no row of the answer lists: the model decides each one, and
# is asked once more, told its ends and what becomes of it where none passes.
HELD_UNLISTED_CODE = "agreement.held_unlisted"
# A held sentence whose own clause calls code not read that an entry lists,
# left standing by the answer (no row; in the body a kept row, a refused drop or a
# failed rewrite; in a closing section a refused drop or a rewrite that failed resting
# on no source): the platform adds what the ledger shows to it, in
# the facts' own words, and records what stood. Never left as written; a sentence
# the ledger's own lines hold, and one of a value cell or a capability bullet where
# a row was read, is left out instead, as its question says. Also a
# section 5 denial a decoded value's fact contradicts whose rewrite in the model's
# words passed no check: the fact follows it, and what stood recorded. And a sentence a
# ``record.N`` fact is about for which no answer passed, or a kept number of runs: the fact
# follows it.
QUALIFIED_CODE = "agreement.qualified"
# A sentence of the conclusion or the limitations, of a record's value cell or of a
# capability bullet, or a held absence of the body, that the answer kept on no
# source with its reason, or on a source a check refused (a body absence stands
# then too): it stands, and is recorded where a reader finds it. One kept on a
# source whose quote passed every check is counted, not recorded. A cell of values alone stands
# too where the checks refused its quote and the entries it cites hold each value
# (:func:`_cell_held`).
HELD_KEPT_CODE = "agreement.held_kept"
# A held sentence whose own clause calls code not read that an entry lists,
# which the answer left standing or rewrote still calling it not read: the
# retry names the listing, so the model may state it in its own words, and what
# becomes of the sentence where that answer is its last.
UNREAD_STANDING_CODE = "agreement.unread_standing"
# A rewrite resting on a fact that states again the absence of the sentence the
# fact contradicts, the same words on the same addresses.
ABSENCE_KEPT_CODE = "agreement.absence_kept"
# A kept closing sentence, or a kept held absence of the body, whose row quotes no
# words of a source it names that state the same (two, or all where fewer, of the words of
# what it denies something of, read before its negation, and what a denied item is; an
# absence on words stating one, of the body as of a closing section, a body absence's on
# a negated clause holding what it denies something of, so a quote of the passage stating
# what an absence denies backs no keep of it; never one shorter than
# ``absence_answers.QUOTE_FLOOR``, refused as such; one standing in a named passage written
# without the code, and in no source a keep rests on, is told so, "only" there where no other
# named passage holds it), or that names no source while a shown one speaks of
# it (the rows of an entry it cites among them). The refusal of a
# body absence names the sources that speak of it, which a rewrite of a section 5 one may
# rest on, and offers a keep on the words of each that state the same absence. Still so
# after the retry, a closing sentence is left out and recorded (``DROPPED_CODE``), but where
# only those two word tests refuse a quote standing whole in one sentence of a section 5
# passage: the sentence then stands as written (``KEPT_ON_ITS_QUOTE_CODE``); a body
# absence stands, recorded
# (``HELD_KEPT_CODE``). A rewrite the round reads as keeping its sentence
# (``repeats_sentence``) is refused as such a keep, the refusal saying that the rewrite
# changes too few of the sentence's words for the round's check to read it as a new sentence
# (a number written in digits alone not counted as a word), with no figure, and naming as
# sources only those its keep is read on: of a closing sentence, the facts, section 5
# passages and debate rounds the round holds; of a held body sentence, those and a passage
# written without the code, never a passage shown as a source only. Where the row names
# none, it says so, and nothing of a quote.
KEEP_UNQUOTED_CODE = "agreement.keep_unquoted"
# A sentence of the conclusion or the limitations, of a record's value cell or of a
# capability bullet, kept on a quote that stands whole, in whole words, in one sentence of a
# section 5 passage it names, the body the code's reading backs, and that the checks refused
# only on the words of what the sentence denies something of (the words before its negation,
# what a denied item is), still so after the retry: the composer's sentence stands as written,
# recorded with the source and the quote, and counted (``kept_on_quote``); the source's
# sentence is not moved. A quote no one sentence of a section 5 passage it names holds
# (one running across two, one standing only in a fact or a debate round, which the report
# does not print), or one whose sentence the round itself leaves out or changes, leaves the
# sentence out as before (``DROPPED_CODE``). The analyst report counts such sentences in one
# line at the end of the section that prints them; a value cell printed elsewhere carries the
# platform's mark (``KEPT_ON_ITS_QUOTE_MARK``), drawn from this record when the report is
# rendered.
KEPT_ON_ITS_QUOTE_CODE = "agreement.kept_on_its_quote"
# A row of the answer the row schema accepts, naming a passage no list of the question
# writes, whose copy exactly one passage a row may answer holds, each of its sentences once
# there and none of them in another passage: placed there by its text, checked and ended as
# any row naming that passage, and recorded with the passage it named and its sentence. A copy
# a sentence of which stands in two passages, in none, or twice in one leaves the row refused
# as naming an unknown passage (``UNKNOWN_PASSAGE_CODE``).
PLACED_BY_SENTENCE_CODE = "agreement.placed_by_sentence"
# A sentence, or a rewrite, giving failed calls a number the ledger's count
# does not.
FAILURE_COUNT_CODE = "agreement.failure_count"
# A sentence the answer left out on a passage of the judge's decision, the one end a row naming
# one may give, whatever else it names: recorded with the row's sources, the reason and the
# sentence whole, and counted where it is left out as a ``DROPPED_CODE`` sentence is.
JUDGE_LEFT_OUT_CODE = "agreement.judge_left_out"
# A sentence the statement check of an earlier version left out for want of evidence. Runs of it
# with the check on carry the row, and the renderers count and mark the sentence by it.
LEGACY_STATEMENT_LEFT_OUT_CODE = "statement.left_out"
# The records of a sentence left out, which the analyst report counts.
LEFT_OUT_CODES = frozenset({DROPPED_CODE, JUDGE_LEFT_OUT_CODE, LEGACY_STATEMENT_LEFT_OUT_CODE})
# A rewrite that turns a sentence giving the family the judge decided into a denial of it on
# a debate round, a step before that decision.
REWRITE_DENIES_JUDGE_CODE = "agreement.rewrite_denies_judge"
# A rewrite that calls a value of its sentence, or the noun it stands under, not shown while an
# entry of the run holds it: the entry decides, however many sections say so.
REWRITE_LOSES_HELD_VALUE_CODE = "agreement.rewrite_loses_held_value"
# The refusals after which a sentence stands as written, in every passage: what decides it is
# the run's record, not the section it was read against.
_STANDS_CODES = frozenset({REWRITE_DENIES_JUDGE_CODE, REWRITE_LOSES_HELD_VALUE_CODE})
# The question beside a rewrite that changes what a sentence says happened, with the rows of
# the entries cited on either side. No finding: asked beside one, recorded nowhere.
ENTRY_ROWS_CODE = "agreement.entry_rows_shown"
# What every retry turn of the round asks besides the fix: the whole answer.
_EVERY_ROW = " Answer with every row again, this one included."


# The kinds of passage the round is shown, by who wrote them from what.
CLAIM_LED = "claim-led"
SECTION_5 = "section 5"
FACT = "fact"
DEBATE = "debate"
# The judge's decision as the run recorded it (``reporting.judge_decision``): a source of
# every passage the round may rewrite, section 5 included.
JUDGE = "judge"

# The fields of each record that hold the report model's sentences, which a
# rewrite may replace, and the fields that hold a value in a record's cell (a
# cipher's name, a channel's protocol), each answered whole as a closing passage is,
# and printed "-" where no answer passes. A host identifier's value or a
# channel's endpoint is the indicator itself and is not shown at all.
_PROSE_FIELDS: dict[type[BaseModel], tuple[str, ...]] = {
    KeyFinding: ("text",),
    FlowStep: ("action",),
    HostIdentifier: ("purpose",),
    EncryptionScheme: ("key_source", "key_management", "partial_threshold"),
}
_VALUE_FIELDS: dict[type[BaseModel], tuple[str, ...]] = {
    EncryptionScheme: ("cipher", "mode", "library", "iv"),
    C2Channel: ("protocol", "encryption", "packet_layout"),
}


@dataclass
class Passage:
    """One text the round is shown, under its id, with the ids it cites.

    ``write`` puts a rewritten text where the passage stands; a passage with
    none (a fact, a debate round, a table row) is a source only.
    """

    id: str
    label: str
    text: str
    kind: str
    cites: frozenset[str] = frozenset()
    write: Callable[[str], None] | None = None
    # What a fact is about, which a section 5 sentence it grounds a rewrite of
    # must name: the addresses it names, in every spelling, or its value.
    addresses: frozenset[int] = frozenset()
    value: str = ""
    # The call a bound value is passed to, by the API's name.
    call: str = ""
    # The fact's own clause, which the platform adds to a section 5 sentence
    # the model chose to qualify on it (``_qualified``); none for a fact that
    # grounds no rewrite.
    qualifier: str = ""
    # A fact about a routine (one whose code no entry lists, or one an entry
    # lists) or a decoded value bound to a call: it grounds a section 5 sentence
    # stating that the run's own reading does not establish, show, settle, trace
    # or list something wherever the sentence's passage names it (``_grounds``).
    on_absence: bool = False
    # The checks the field a passage stands in holds its text to, run on a
    # rewrite before it is put in (an ATT&CK procedure: one sentence, carrying
    # its technique's values); none for a passage held to the round's alone.
    check: Callable[[str], list[Violation]] | None = None
    # The same, for a check that reads the sources the row names beside the
    # rewrite (the limitations paragraph: a failure a later call redid).
    sourced_check: Callable[[str, Sequence[str], str, str], list[Violation]] | None = None
    # A closing passage (the conclusion, the limitations paragraph): a sentence
    # of it listed against a source whose rewrite passes no check is left out,
    # never kept as written (T-554).
    closing: bool = False
    # The sentences of a closing passage that call open what a section 5
    # passage or a fact states (:func:`held_closing_sentences`): each one is
    # listed in the answer, as the model decides (T-554).
    held: tuple[str, ...] = ()
    # A fact about a routine an entry lists, which contradicts a sentence that
    # calls that routine's code not read (``listed.N``).
    lists_code: bool = False
    # The sentences of a writable passage that call code not read which a
    # ``listed.N`` fact lists, each with those facts' ids and the ids of the
    # ones about the routine its own clause names (:func:`unread_listed_sentences`):
    # each one is held, and one its own clause names that the answer leaves
    # standing is qualified by the platform on those facts (T-562).
    unread_listed: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = ()
    # The sentences of a writable passage that state a branch (a condition and an
    # outcome) or an argument of a routine an entry lists, each with the ids of
    # the ``listing.N`` facts that show that routine's code
    # (:func:`branch_sense_sentences`): each is held, to be checked against the
    # listing and rewritten on it where it says otherwise.
    branch_sense: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # The sentences of a writable passage that call something absent from the
    # whole code read, naming no address (:func:`whole_code_absences`): each
    # is held, and one of section 5 may be rewritten in the model's words on a
    # fact or a section 5 passage, as a passage written without the code is.
    whole_code: tuple[str, ...] = ()
    # The sentences of a writable passage other than a closing one that state an
    # absence the body or the ledger may say otherwise of (:func:`body_absences`):
    # each is held, and a keep of one is held as a closing keep is, naming the
    # source it rests on with its words or the reason no source speaks of it; it is
    # never left out, and a keep not tied to a source's words is recorded (T-580),
    # unless the ledger's own lines hold it (:func:`_held_by_the_ledger`, T-600). A
    # rewrite of one may rest on any source that speaks of it (T-652).
    absences: tuple[str, ...] = ()
    # The held sentences a fact read off the rows of an entry they cite bears on
    # (:func:`_entry_field_passages`): such a fact speaks of each one (T-580).
    speaks_to: tuple[str, ...] = ()
    # Such a fact's rows as shown, and the values the sentences name in them: a keep
    # quoting it quotes inside one row, a value named (T-580).
    row_texts: tuple[str, ...] = ()
    row_values: tuple[str, ...] = ()
    # The sentences of a section 5 passage that deny something a decoded value
    # bound to a call states (a ``bound.N`` fact grounds them): each is held,
    # and answered in the model's words, never with the fact's clause appended
    # beside the denial it contradicts (T-568).
    on_fact: tuple[str, ...] = ()
    # The ledger's count of failed calls, which a sentence or a rewrite giving
    # failed calls a number is held to; ``None`` where the ledger holds none.
    counts: FailureCounts | None = None
    # The sentences what the detonations recorded was counted otherwise than, each with the
    # ids of its ``record.N`` facts.
    recorded: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # The names a fact about a name the run holds is about (an API, an export, a
    # decoded text): a sentence writing one is about the fact (``_about``, T-600).
    names: tuple[str, ...] = ()
    # The sentences of a writable passage that deny something and name what a
    # ``ledger.N`` fact shows (:func:`name_readings`), each with those facts' ids: each
    # is held, the model reading it against the fact (T-600).
    ledger_named: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # The limitations sentences held to a failed call a later call redid that they name
    # or cite (:func:`redone_calls_named`), each with what a keep must cite: for each such
    # call, one of the calls that redid it (:func:`_redo_choices`, T-600).
    redone_named: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # The limitations sentences saying a call failed that a later call redid, which the
    # paragraph's failure check refuses as kept (:func:`_failure_redone_calls`), each with
    # the calls that redid those calls, one choice each (:func:`_redo_choices`).
    failure_said: tuple[tuple[str, tuple[str, ...]], ...] = ()
    # The failed calls the limitations paragraph's own facts show that no later call redid
    # (the redo map holds none for them), by entry id: a denial in a rewrite of a sentence of
    # it the ledger's lines hold may rest on one (:func:`_shown_entries`, T-600).
    unredone_failed: frozenset[str] = frozenset()
    # A passage answered whole by being that kind of field, a record's value cell or a
    # capability bullet of the summary (T-600): what its record of a sentence left out
    # says of it, and what an emptied one prints. A sentence of it no answer passing the
    # checks answers is left out, as one the ledger's lines hold is (:func:`_ends_on_answer`).
    whole: str = ""
    emptied: str = ""
    # The sentences of a closing passage all of whose denials are of what the analysis did
    # ("not confirmed by emulation", :func:`statement_nature.only_hedges`), which no line of the
    # ledger holds and nothing says otherwise of (:func:`_check_told`, for a value cell
    # :func:`_cell_told_otherwise` too): none is asked about, a keep of one needs no quote, and
    # one no row answers stands as written. A row that finds a source against one is read as
    # any other.
    hedges: tuple[str, ...] = ()
    # The sentences of a closing passage that no keep passes for, whatever it names: the
    # ledger itself says otherwise of each (a failed call a later call redid, code an entry
    # lists called not read, a count of failed calls the ledger's does not hold), as the
    # checks of a keep read it (:func:`_ledger_refuses_keep`). Each is offered a rewrite or a
    # drop alone (T-600).
    unkept: tuple[str, ...] = ()
    # A fact that speaks of no sentence: a row of the limitations inventory shown where the
    # paragraph is not held to the failed calls, where dev showed none of its facts. It is
    # shown and may be named, but raises no refusal of a row that does not name it, no item a
    # quote leaves out and no question of its own (T-601).
    silent: bool = False
    # A text the analyst report prints in its writer's own words (an analyst's statement or
    # claim sentence, the judge's note, reason or sentences): who wrote it, in the words of the
    # record of a sentence of it left out; ``""`` for any other passage. Such a passage is
    # shown to be listed and is never rewritten: a sentence of it listed is kept on a quote
    # that passes, or left out of the analyst report, the bundle printing it whole, but where a
    # drop of it names no source it is read against, which records it as asked about and left
    # standing (T-613).
    verbatim: str = ""
    # Where such a passage's sentence the round leaves out is recorded, the sentence given:
    # never its text, which stays whole for the bundle; and where one a drop names no source
    # for is recorded as asked and left standing (T-613).
    leave_out: Callable[[str], None] | None = None
    left_standing: Callable[[str], None] | None = None
    # The label of the place a sentence with no subject of its own ("Not established.",
    # "None.") stands in, which a keep's quote names: groups of words, the quote holding every
    # word of one choice of each group (:func:`_names_place`). A value cell's is its field's
    # own name and what names its record (:func:`_cell_label`); a text printed in its writer's
    # own words, the technique it stands under or the judge's field it is. ``()`` for a place
    # offering none, where such a sentence is kept on no quote; ``None`` for any other passage,
    # whose sentence is read by its own words alone (T-613).
    place_label: tuple[tuple[str, ...], ...] | None = None
    # An agent's own words the analyst report does not print, the rest of a text it prints in
    # part (``renderers.analyst.VerbatimText.whole``; the bundle prints them whole): shown as a
    # source only, named by another row, taking no row and no end of its own, and supplying no
    # keep's quote (T-613).
    source_only: bool = False
    # The family the judge decided, on the passage stating it (``judge.family``); else ``""``.
    family: str = ""


def _ids(*sources: Any) -> frozenset[str]:
    """The entry ids in every text and list given, in the spelling the counter issues."""
    found: set[str] = set()
    for source in sources:
        if isinstance(source, str):
            found |= entry_ids_in(source)
        elif isinstance(source, Iterable):
            for item in source:
                found |= entry_ids_in(str(item or ""))
    return frozenset(found)


def _setter(obj: Any, name: str) -> Callable[[str], None]:
    """Write ``name`` on ``obj``, and add each id the text cites to the object's own list.

    A record that lists its entries (``evidence_ids``, ``evidence_refs``)
    gains the ids a rewrite cites that it did not list, after the ones it did.
    """

    def _write(text: str) -> None:
        setattr(obj, name, text)
        for listing in ("evidence_ids", "evidence_refs"):
            held = getattr(obj, listing, None)
            if isinstance(held, list):
                known = {str(value).strip().lower() for value in held}
                held.extend(found for found in sorted(entry_ids_in(text)) if found not in known)

    return _write


# What the record of a sentence left out of a value cell or a capability bullet says
# holds it, and what an emptied one prints, as the question says (T-600).
_CELL_WHOLE = "a table cell, every sentence of which is answered"
_CELL_EMPTIED = 'a cell left with no sentence prints "-"'
_BULLET_WHOLE = "a capability bullet of the summary, every sentence of which is answered"
_BULLET_EMPTIED = "a bullet left with no sentence is not printed"


def _record_passages(
    prefix: str,
    label: str,
    rows: Sequence[Any],
    kind: str,
    *,
    number: bool = True,
    record: str = "",
) -> list[Passage]:
    """The written fields of each record of a list, one passage each, numbered from 1.

    ``record`` names what one record is ("channel"): a value cell's place label holds it
    (``Passage.place_label``, :func:`_cell_label`)."""
    out: list[Passage] = []
    names = Counter(_own_name(row) for row in rows)
    for index, row in enumerate(rows, 1):
        prose = _PROSE_FIELDS.get(type(row), ())
        fields = (*prose, *_VALUE_FIELDS.get(type(row), ()))
        refs = [
            *(getattr(row, "evidence_refs", None) or []),
            *(getattr(row, "evidence_ids", None) or []),
            getattr(row, "evidence_ref", None) or "",
        ]
        for name in fields:
            text = getattr(row, name, None)
            if not isinstance(text, str) or not text.strip():
                continue
            where = f"{prefix}.{index}" if number else prefix
            single = len(fields) == 1
            said = label + (f" {index}" if number else "")
            cell = name not in prose
            out.append(
                Passage(
                    id=where if single else f"{where}.{name}",
                    label=said if single else f"{said}, {name.replace('_', ' ')}",
                    text=text,
                    kind=kind,
                    cites=_ids(refs, text),
                    write=_setter(row, name),
                    # A value cell is answered whole, as a closing sentence is (T-600).
                    closing=cell,
                    whole=_CELL_WHOLE if cell else "",
                    emptied=_CELL_EMPTIED if cell else "",
                    place_label=(
                        _cell_label(
                            record,
                            index if number else None,
                            _own_name(row) if names[_own_name(row)] == 1 else "",
                            name,
                        )
                        if cell
                        else None
                    ),
                )
            )
    return out


def _own_name(row: Any) -> str:
    """A record's own name, ``""`` where it has none."""
    return str(getattr(row, "name", "") or "").strip()


def _cell_label(record: str, index: int | None, own: str, name: str) -> tuple[tuple[str, ...], ...]:
    """The label of a value cell's place (``Passage.place_label``): its field's own name, and
    what names its record: its index in its list ("channel 1"), so two records of one kind
    differ, and its ``own`` name, given only where no other record of its list shares it; or
    what the record is ("encryption scheme") where it stands alone (T-613)."""
    if index is None:
        names: tuple[str, ...] = (record,) if record else ()
    else:
        names = tuple(n for n in (own, f"{record} {index}".strip()) if n)
    return ((name.replace("_", " "),), *((names,) if names else ()))


# Who wrote a passage printed in its writer's own words, as the record of a sentence of it
# left out says (``Passage.verbatim``), by the writer the analyst report names; any other
# writer reads as an analyst (:data:`VERBATIM_DEFAULT`, T-613).
_VERBATIM_WRITERS = {
    "analyst": "an analyst's own words, printed as written",
    "judge": "the judge's own words, printed as written",
}
VERBATIM_DEFAULT = _VERBATIM_WRITERS["analyst"]


def _verbatim_passages(
    report: MalwareReport, degradations: list[str] | None = None
) -> list[Passage]:
    """The texts the analyst report prints in their writer's own words
    (``renderers.analyst.verbatim_texts``), in the order it prints them: one passage for each
    distinct text, naming every place it prints, shown to be listed and never rewritten; a
    sentence of it left out is left out at every place that sentence prints, whichever text it
    stands in there. After them, what of a writer's whole text that a text prints part of
    (``VerbatimText.whole``) no printed text holds, one passage shown as a source only for each
    distinct rest (T-613). None where the report is not rendered, which is said on
    ``degradations``."""
    from malspark.reporting.renderers.analyst import verbatim_texts

    try:
        shown = verbatim_texts(report)
    except Exception as exc:  # noqa: BLE001 — the round asks of every other passage
        logger.warning(
            "section agreement: the verbatim texts were not read (%s).", fault_for_log(exc)
        )
        if degradations is not None:
            degradations.append(
                "The section agreement question was shown none of the texts the analyst "
                "report prints in their writer's own words: they were not read "
                f"({type(exc).__name__})."
            )
        return []
    places: dict[str, list[Any]] = {}
    for text in shown:
        if text.text.strip():
            places.setdefault(text.text.strip(), []).append(text)
    # Every sentence of every printed text, indexed to the places it prints at, whichever
    # text it stands in: one sentence wherever it prints.
    cut = {said: _Sentences(said) for said in places}

    def _printed_at(sentence: str) -> list[str]:
        return list(
            dict.fromkeys(
                text.id
                for said, where in places.items()
                if cut[said].every(sentence)
                for text in where
            )
        )

    out: list[Passage] = []
    for said, where in places.items():
        first = where[0]
        subject = _places_stand_under(where)
        out.append(
            Passage(
                id=first.id,
                label="; ".join(dict.fromkeys(text.label for text in where)),
                text=said,
                kind=CLAIM_LED,
                cites=_ids(*(text.cites for text in where), said),
                verbatim=_VERBATIM_WRITERS.get(first.writer, VERBATIM_DEFAULT),
                leave_out=_flagged_out(report, first.id, _printed_at),
                left_standing=_flagged_out(report, first.id, None, first.stored, first.readings),
                place_label=(subject,) if subject else (),
            )
        )
    # What of a writer's whole text no printed text holds: a source only (T-613).
    rests: dict[str, list[Any]] = {}
    for text in shown:
        rest = [s for s in _sentences_of(text.whole) if not _printed_at(s)]
        if rest:
            rests.setdefault(" ".join(rest), []).append(text)
    for said, where in rests.items():
        first = where[0]
        out.append(
            Passage(
                id=f"{first.id}.unprinted",
                label=f"{'; '.join(dict.fromkeys(t.label for t in where))}, not printed in "
                "the analyst report",
                text=said,
                kind=CLAIM_LED,
                cites=_ids(*(text.cites for text in where), said),
                verbatim=_VERBATIM_WRITERS.get(first.writer, VERBATIM_DEFAULT),
                source_only=True,
            )
        )
    return out


def _places_stand_under(where: Sequence[Any]) -> tuple[str, ...]:
    """What the places of one text printed in its writer's own words stand under, each choice
    once: the technique, or the judge's field (``VerbatimText.subject``)."""
    return tuple(dict.fromkeys(word for text in where for word in text.subject if word))


def _flagged_out(
    report: MalwareReport,
    pid: str,
    printed_at: Callable[[str], list[str]] | None,
    stored: str = "",
    readings: Sequence[tuple[str, str]] = (),
) -> Callable[[str], None]:
    """Record a sentence of the passage ``pid`` printed in its writer's own words as a flagged
    statement naming the passage. Given ``printed_at``, one the round left out, under the
    round's code and left out of every place of the analyst report the sentence prints at,
    whichever text it stands in there (``models.FlaggedStatement.left_out``): that report
    leaves it out at each, and the bundle prints it whole beside the round's record. Else one
    a drop named no source for, recorded as listed: asked about and left standing, as it
    stands in the text its place ``stored`` (``renderers.analyst.as_stored``, read through the
    ``readings`` of its sentences), so the bundle marks it where that text prints and the
    analyst report treats it as any sentence a check left standing (T-613)."""
    from malspark.reporting.models import FlaggedStatement
    from malspark.reporting.renderers.analyst import as_stored

    def _record(sentence: str) -> None:
        rows = getattr(report, "flagged_statements", None)
        if not isinstance(rows, list) or not sentence.strip():
            return
        row = (
            FlaggedStatement(
                sentence=as_stored(sentence, stored, readings) if stored else sentence,
                code=LISTED_CODE,
                label=pid,
            )
            if printed_at is None
            else FlaggedStatement(
                sentence=sentence,
                code=DROPPED_CODE,
                label=pid,
                left_out=printed_at(sentence) or [pid],
            )
        )
        if row not in rows:
            rows.append(row)

    return _record


def left_out_of(text: str, sentences: Iterable[str]) -> tuple[str, int]:
    """``text`` without each of ``sentences`` at every place it stands in it whole, by its
    words whatever the white space between them (``_Sentences.every``), with the spaces
    ``left_out_span`` takes, and how many were left out: how the analyst report leaves out a
    sentence of a passage printed in its writer's own words that the round left out (T-613)."""
    kept, count, _stood = left_out_where(text, sentences)
    return kept, count


def left_out_where(text: str, sentences: Iterable[str]) -> tuple[str, int, list[int]]:
    """:func:`left_out_of`'s two values, and where in ``text`` each character of the text it
    keeps stood (T-780)."""
    cut = _Sentences(text)
    spans = sorted(
        {
            left_out_span(text, found[0], found[1])
            for sentence in dict.fromkeys(sentences)
            for found in cut.every(sentence)
        },
        reverse=True,
    )
    stood = list(range(len(text)))
    for start, end in spans:
        text = text[:start] + text[end:]
        del stood[start:end]
    return text, len(spans), stood


# The ids of the judge's passages (``JUDGE``): its verdict, its family, and a technique's.
JUDGE_VERDICT_ID = "judge.verdict"
JUDGE_FAMILY_ID = "judge.family"
JUDGE_TECHNIQUE_ID = "judge.technique."


def judge_passages(decision: JudgeDecision) -> list[Passage]:
    """The judge's decision as the round is shown it, one passage each: the verdict with its
    confidence band, the family or none, then each technique published, by id and name, and
    each the judge dropped with the record's words, which say so, the judge's reason among
    them (T-717), or did not answer about, or named no row for, likewise.
    None for a decision the run did not record. A dropped technique rests on the entries its
    reason cites, which its words show; no other passage of the judge's cites any."""
    out: list[Passage] = []
    if decision.assessed:
        out.append(
            Passage(
                id=JUDGE_VERDICT_ID,
                label="the judge's verdict",
                text=f"{decision.verdict}, {decision.band}",
                kind=JUDGE,
            )
        )
        out.append(
            Passage(
                id=JUDGE_FAMILY_ID,
                label="the judge's family",
                text=quoted_value(decision.family) if decision.family else "no family named",
                kind=JUDGE,
                family=decision.family or "",
            )
        )
    for technique in decision.techniques:
        out.append(
            Passage(
                id=f"{JUDGE_TECHNIQUE_ID}{technique.technique_id}",
                # A dropped one is said so once, by the record's own words.
                label=(
                    "a technique the judge published"
                    if technique.published
                    else "a technique the judge did not publish"
                ),
                text=f"{technique.technique_id} {_sample_text(technique.name)}: "
                + ("published" if technique.published else quoted_value(technique.said)),
                kind=JUDGE,
                # A dropped one rests on what its reason cites; a published one says nothing.
                cites=_ids(technique.said),
            )
        )
    return out


def passages_of(
    report: MalwareReport,
    *,
    narrative_written: bool = True,
    discussion: Iterable[Any] = (),
    entries: Iterable[Any] = (),
    degradations: list[str] | None = None,
) -> list[Passage]:
    """Every passage the round is shown, in the order the prompt lists them.

    The facts first, then the judge's decision (T-717), then section 5's passages written
    from the code, then the debate's mediations, then the passages written without the code,
    the texts the analyst report prints in their writer's own words last. The
    key findings and the summary are asked about only when the narrative round
    wrote them (``narrative_written``): the platform's own fallback is not the
    report model's to rewrite. ``entries`` is the run's ledger, in its order,
    which the facts after the bound values are read off. What could not be read is
    said on ``degradations`` where given.
    """
    from malspark.reporting.call_bindings import binding_words
    from malspark.reporting.composer import COMPOSED_SECTIONS
    from malspark.reporting.evidence_bundles import reads_code, sandbox_start_line
    from malspark.reporting.judge_decision import judge_decision

    facts: list[Passage] = []
    for index, bound in enumerate(report.bound_values, 1):
        facts.append(
            Passage(
                id=f"bound.{index}",
                label="decoded text passed to an API argument",
                # The value and the chain both carry the sample's own text (an
                # import's name, a decoder's): each one quoted value.
                text=f"{quoted_value(bound.value)}: {quoted_value(binding_words(bound))}",
                kind=FACT,
                cites=_ids([bound.entry, bound.named_by]),
                addresses=frozenset(
                    address
                    for address in (
                        _hex_address(where)
                        for where in (bound.function, bound.site, bound.decoder_call, bound.call_at)
                    )
                    if address is not None
                ),
                value=str(bound.value or ""),
                call=str(bound.api or ""),
                on_absence=True,
                qualifier=(
                    f'the code passes "{_sample_text(bound.value)}" to '
                    f"{_sample_text(bound.api)} as argument {bound.argument}"
                    + (f" ({_sample_text(bound.parameter)})" if bound.parameter else "")
                ),
            )
        )

    # The place the sandbox started the submitted file from, where a row is
    # marked: one fact, from the one writer (``evidence_bundles.sandbox_start_line``).
    started = sandbox_start_line(report)
    if started:
        facts.append(
            Passage(id="sandbox_start", label="sandbox start path", text=started, kind=FACT)
        )

    ta = report.technical_analysis
    coded: list[Passage] = []
    uncoded: list[Passage] = []
    for section in COMPOSED_SECTIONS:
        sub = getattr(ta, section, None) if ta is not None else None
        if not isinstance(sub, TechnicalSubsection) or not sub.body.strip():
            continue
        group, kind = (coded, SECTION_5) if reads_code(section) else (uncoded, CLAIM_LED)
        group.append(
            Passage(
                id=section,
                label=f"5. Technical analysis, '{sub.title}'",
                text=sub.body,
                kind=kind,
                cites=_ids(sub.evidence_refs, sub.body),
                # A section 5 sentence is rewritten on a platform fact alone
                # (``_row_violations`` names the sources it may rest on).
                write=_setter(sub, "body"),
            )
        )
    if ta is not None:
        # The table rows read from the code are sources: their cells are values.
        for section, rows, cells in (
            ("configuration", ta.configuration, ("key", "value", "how_obtained")),
            ("commands", ta.commands, ("id", "name", "description")),
            ("cli_flags", ta.cli_flags, ("flag", "description")),
        ):
            if not reads_code(section):
                continue
            for index, row in enumerate(rows, 1):
                said = " | ".join(str(getattr(row, cell, None) or "-") for cell in cells)
                refs = [
                    *(getattr(row, "evidence_refs", None) or []),
                    getattr(row, "evidence_ref", None) or "",
                ]
                coded.append(
                    Passage(
                        id=f"{section}.{index}",
                        label=f"5. Technical analysis, {section.replace('_', ' ')} row {index}",
                        text=said,
                        kind=SECTION_5,
                        cites=_ids(refs, said),
                    )
                )

    debate: list[Passage] = []
    rounds = [
        arg
        for arg in discussion or ()
        if str(_field(arg, "agent_name") or "") == _mediator_name()
        and str(_field(arg, "finding") or "").strip()
    ]
    for index, arg in enumerate(rounds, 1):
        finding = str(_field(arg, "finding") or "")
        debate.append(
            Passage(
                id=f"debate.{index}",
                label=f"debate round {index}, the mediator's words",
                text=finding,
                kind=DEBATE,
                cites=_ids(finding),
            )
        )

    if narrative_written:
        uncoded[:0] = [
            *_record_passages(
                "key_findings", "1. Key findings, bullet", report.key_findings, CLAIM_LED
            ),
            *(
                [
                    Passage(
                        id="executive_summary",
                        label="1. Key findings, the summary paragraph",
                        text=report.executive_summary,
                        kind=CLAIM_LED,
                        cites=_ids(report.executive_summary),
                        write=_setter(report, "executive_summary"),
                    )
                ]
                if report.executive_summary.strip()
                else []
            ),
        ]
    if ta is not None:
        # The summary's capability bullets, each answered whole (T-600): a bullet is a
        # passage of its own, tied to no key finding.
        uncoded.extend(_capability_passages(ta))
        steps = sorted(ta.execution_flow, key=lambda step: step.order)
        uncoded.extend(
            _record_passages("execution_flow", "4. Execution flow, step", steps, CLAIM_LED)
        )
        uncoded.extend(
            _record_passages(
                "host_identifiers", "9. Host identifiers, row", ta.host_identifiers, CLAIM_LED
            )
        )
        if not reads_code("encryption_scheme"):
            uncoded.extend(_scheme_passages(ta))
    if not reads_code("communications"):
        uncoded.extend(_channel_passages(report))
    if ta is not None and ta.technique_procedures:
        # The ATT&CK table's procedures are written from the claims, one sentence
        # each, beside section 5 (T-494): asked like every other such passage,
        # and a rewrite held to what the composer holds a procedure to.
        held_to = _procedure_check(report)
        for index, row in enumerate(ta.technique_procedures, 1):
            if not row.procedure.strip():
                continue
            uncoded.append(
                Passage(
                    id=f"procedures.{index}",
                    label=(
                        "ATT&CK table, the procedure for "
                        f"{_sample_text(_one_line(row.technique_id))}"
                    ),
                    text=row.procedure,
                    kind=CLAIM_LED,
                    cites=_ids(row.evidence_refs, row.procedure),
                    write=_setter(row, "procedure"),
                    check=held_to(row.technique_id),
                )
            )
    if report.intro_background.strip():
        uncoded.append(
            Passage(
                id="introduction",
                label="12.3 Background",
                text=report.intro_background,
                kind=CLAIM_LED,
                cites=_ids(report.intro_background),
                write=_setter(report, "intro_background"),
            )
        )
    # The conclusion and the limitations paragraph sum up what sections 4 to 6
    # state, written without them: each is asked like every other such passage
    # (T-554), and the ledger's facts are read for what they name too.
    closing: list[Passage] = []
    if ta is not None:
        closing.extend(_closing_passage(ta.analyst_conclusion, "conclusion", "7. Conclusion"))
        closing.extend(_closing_passage(ta.analyst_limitations, "limitations", "11. Limitations"))
    uncoded.extend(closing)
    held = list(entries or ())
    found = None
    if held:
        from malspark.reporting.agreement_facts import ledger_facts

        found = ledger_facts(held)
    shown = [*facts, *coded, *debate, *uncoded]
    # Every routine a closing passage names is shown with its listing where an
    # entry lists it: each closing sentence is answered (T-568), and "0x6328,
    # 0x3074 and 0x8560 were not read" or "read only in part" names its routine
    # in no shape the unread reading knows.
    facts.extend(_ledger_passages(held, shown, found, also=_named_addresses(closing)))
    # The limitations inventory's rows are shown wherever the limitations
    # paragraph stands (``inv.N``, T-601), after the ledger's own facts, which
    # they leave as they were. The paragraph is held to the failed calls only
    # where a sentence of it says a call failed that the ledger says otherwise
    # of (T-526); it then stands where the paragraph alone stood.
    limitations, limitation_facts, limited = _limitation_passages(report, held, found, facts)
    if limitations:
        # A false failure is wrong in any section: while the paragraph is held
        # to the failed calls, a rewrite of any other passage adds none. A
        # section 5 rewrite is the platform's own (``_qualified``), whose fact
        # clauses write kind words ("decompiled or disassembled"): it is read
        # by its citations alone.
        for passage in (*coded, *uncoded):
            if passage.id == "limitations":
                continue
            if _writable(passage) and passage.sourced_check is None:
                passage.sourced_check = (
                    _failure_cited_check(limited, passage)
                    if passage.kind == SECTION_5
                    else _failure_added_check(limited, passage)
                )
        uncoded[:] = [p for p in uncoded if p.id != "limitations"]
        uncoded.extend(limitations)
    else:
        # Not held, the rows are shown where dev showed none of the paragraph's facts:
        # they speak of no sentence, so every hold, end and refusal is dev's (T-601).
        for fact in limitation_facts:
            fact.silent = True
    facts.extend(limitation_facts)
    failed = _failed_calls(held, found)
    counts = _failure_counts(failed)
    writable = [p for p in (*coded, *uncoded) if _writable(p)]
    if counts is not None:
        # A sentence giving failed calls a number is held to the ledger's count
        # in every section; the count is shown where one disagrees, or where the
        # limitations are held to the failed calls (T-568).
        miscounted = any(
            count_disagrees(sentence, counts)
            for passage in writable
            for sentence in _sentences_of(passage.text)
        )
        if miscounted or limitations:
            facts.append(_count_fact(counts, failed))
        for passage in writable:
            passage.counts = counts
    commands = command_facts(held)
    facts.extend(_command_passages(commands, writable))
    facts.extend(_record_passages_of(writable, held))
    sources = [*facts, *coded]
    # The judge's decision as the run recorded it, after the facts: a source of every passage
    # the round may rewrite, section 5 included (T-717).
    decision = judge_decision(report)
    decided = judge_passages(decision)
    listed = [fact for fact in facts if fact.lists_code]
    valued = [fact for fact in facts if fact.value]
    for passage in (*coded, *uncoded):
        holding = held_closing_sentences(passage.text, sources) if passage.closing else ()
        if listed and _writable(passage):
            # A sentence calling code not read that an entry lists, in any
            # section, the body as well as the closing ones (T-562).
            passage.unread_listed = unread_listed_sentences(passage.text, listed)
            holding = (*holding, *(sentence for sentence, _ids, _own in passage.unread_listed))
        if _writable(passage):
            # A sentence calling something absent from the whole code read, and
            # a negation of the conclusion or the limitations, which the body
            # may state otherwise: each one is the model's to answer (T-562).
            # Section 5's and every other passage's alike: an absence the body or the
            # ledger may say otherwise of is the model's to answer in any section,
            # haiku13's "is therefore not shown to use anti-debug or environment checks"
            # beside the gates section 4 and the ATT&CK table describe (T-580).
            # A section 5 sentence naming an address is held where the clause stating
            # its absence names none (``by_clause``); one held as calling listed code
            # unread keeps that question, as before.
            listed_unread = {sentence for sentence, _ids, _own in passage.unread_listed}
            passage.whole_code = tuple(
                sentence
                for sentence in whole_code_absences(
                    passage.text,
                    unsettled=not passage.closing,
                    by_clause=passage.kind == SECTION_5,
                )
                if sentence not in listed_unread or not _addresses_named(sentence)
            )
            holding = (*holding, *passage.whole_code)
            holding = (*holding, *(sentence for sentence, _ids in passage.recorded))
            if passage.closing:
                holding = (*holding, *closing_negations(passage.text))
            else:
                passage.absences = body_absences(passage)
                holding = (*holding, *passage.absences)
            if passage.kind == SECTION_5 and valued:
                passage.on_fact = _denied_by_a_fact(passage.text, valued)
                holding = (*holding, *passage.on_fact)
            if passage.counts is not None:
                holding = (
                    *holding,
                    *(s for s in _sentences_of(passage.text) if count_disagrees(s, passage.counts)),
                )
        if passage.closing and _writable(passage):
            # Every sentence of the conclusion and the limitations is answered:
            # the closing sections are short, and three runs in a row slipped a
            # contradiction past every shape that chose which ones (T-568).
            holding = (*_sentences_of(passage.text), *holding)
        if commands and _writable(passage):
            holding = (*holding, *_naming_a_command(passage.text, commands))
        passage.held = tuple(dict.fromkeys(holding))
    if found is not None and found.listed:
        # A sentence stating a branch or an argument of a routine an entry lists is
        # held to that routine's listing, shown in part (D4, D5 of T-580): the model
        # reads the condition and the argument against the code; nothing is decided
        # here. Only the routines held this way are shown.
        facts.extend(
            _branch_sense_passages(
                [*coded, *uncoded], found, {str(_field(e, "id") or ""): e for e in held}
            )
        )
    if held and found is not None:
        # A negated sentence naming an API, an export or a text the run holds is
        # held to what the ledger holds of it, the call lines of the routines calling an
        # API shown with their slots named, so no keep rests on no source (T-600); a
        # sentence naming an address a strings row starts at is shown that row (T-749).
        from malspark.reporting.ledger_entities import run_names

        names = run_names(held, found.image_bases)
        by_entry = {str(_field(e, "id") or ""): e for e in held}
        if names.apis or names.exports or names.texts or names.strings_at or found.listed:
            name_facts, _readings = _name_passages(
                [*coded, *uncoded],
                names,
                found,
                by_entry,
                generic_words({p.id: p for p in coded}),
            )
            facts.extend(name_facts)
    if held:
        # A held sentence citing an entry whose rows record a value it names: the
        # rows are shown, and speak of it, so "no source states it" is read against
        # them (haiku13's parent of processes 83 and 88 beside ev_0012's ppids, T-580).
        facts.extend(
            _entry_field_passages(
                [p for p in (*coded, *uncoded) if _writable(p)],
                {str(_field(e, "id") or "").lower(): e for e in held},
            )
        )
    every = [
        *facts,
        *decided,
        *coded,
        *debate,
        *uncoded,
        # The texts the analyst report prints in their writer's own words, last: listed only where
        # a source says otherwise, so no fact is read off them (T-613).
        *_verbatim_passages(report, degradations),
    ]
    by_id = {passage.id: passage for passage in every}
    claimed = [row.claim for row in report.claims_in_force]
    for passage in (*coded, *uncoded):
        if _writable(passage):
            # Every sentence of a closing passage; in the body, those the ledger's lines hold,
            # the only ones a refusal there tells the ends of.
            passage.unkept = tuple(
                sentence
                for sentence in (
                    _sentences_of(passage.text)
                    if passage.closing
                    else [s for s, _ids in passage.ledger_named]
                )
                if _ledger_refuses_keep(passage, sentence, by_id)
            )
        if passage.closing and _writable(passage):
            # Last, over what every reading before it holds a sentence to.
            cell = passage.whole == _CELL_WHOLE
            field_name = passage.id.rpartition(".")[2].replace("_", " ") if cell else ""
            passage.hedges = tuple(
                sentence
                for sentence in _sentences_of(passage.text)
                if only_hedges(sentence, looked_up=bool(report.reputation))
                and sentence not in passage.unkept
                and not _held_by_the_ledger(passage, sentence)
                and not _check_told(sentence, coded, claimed, field_name)
                and not (field_name and _cell_told_otherwise(sentence, field_name, coded))
            )
            passage.held = tuple(s for s in passage.held if s not in passage.hedges)
    return every


def _naming_a_command(text: str, commands: Sequence[CommandFact]) -> Iterator[str]:
    """The sentences that write a name or a value one of ``commands`` is about."""
    for sentence in _sentences_of(text):
        if any(command.named_in(sentence) for command in commands):
            yield sentence


def _command_passages(
    commands: Sequence[CommandFact], writable: Sequence[Passage]
) -> Iterator[Passage]:
    """A fact for each of ``commands`` a passage writes the name or the value of, naming those
    passages: what the program's own code holds and no run ran is told as neither seen nor open."""
    for number, command in enumerate(commands, 1):
        named = [p.id for p in writable if next(_naming_a_command(p.text, [command]), None)]
        if named:
            yield Passage(
                id=f"command.{number}",
                label=f"command of the own code, for {', '.join(named)}",
                text=command.text,
                kind=FACT,
                cites=_ids(command.cites),
                value="" if command.parameter else command.value,
                names=(command.value,),
                qualifier=command.text,
            )


def _names_told(text: str) -> set[str]:
    """The names a value is told by: runs of letters and digits with a digit or two capitals."""
    return {
        run
        for run in re.findall(r"\b[A-Za-z0-9]+\b", text)
        if any(c.isdigit() for c in run) or sum(c.isupper() for c in run) > 1
    }


# A check of a finding, by the stems it is told with, whoever made it; and one told as made,
# which "the routine checks the length" and "verifies a tag" are not: the program does that.
_A_CHECK = re.compile(r"\b(?:confirm|verif|check(?!sum)|corroborat|emulat)\w*", re.IGNORECASE)
_CHECK_MADE = re.compile(
    r"\b(?:confirm\w*|verified|verification|checked|corroborat\w*|emulat\w*)\b", re.IGNORECASE
)
_EMULATED = re.compile(r"\bemulat\w*", re.IGNORECASE)


def _check_told(
    hedge: str, coded: Sequence[Passage], claims: Sequence[str], field_name: str = ""
) -> bool:
    """Whether section 5 says that what ``hedge`` calls unchecked was checked, or a claim that it
    was emulated: a sentence that finds a check and shares a name with ``hedge``, or, where that
    has no name, two of its words (its one word, where it has no other); in section 5, one that
    writes the name of the value cell's field (``field_name``) too."""
    if not _A_CHECK.search(hedge):
        return False
    names = _names_told(hedge)
    words = set(content_words(_A_CHECK.sub(" ", hedge)))
    least = min(len(words), 2)

    def _said(text: str, check: re.Pattern[str]) -> bool:
        return any(
            check.search(sentence)
            and check.search(found_in(sentence))
            and (
                names & _names_told(sentence)
                if names
                else bool(least) and len(words & set(content_words(sentence))) >= least
            )
            for sentence in _sentences_of(text)
        )

    of_field = re.compile(rf"\b{re.escape(field_name)}\b", re.IGNORECASE)
    return any(
        _said(passage.text, _CHECK_MADE)
        or (
            field_name
            and any(
                _CHECK_MADE.search(found_in(sentence)) and of_field.search(sentence)
                for sentence in _sentences_of(passage.text)
            )
        )
        for passage in coded
    ) or (_EMULATED.search(hedge) is not None and any(_said(claim, _EMULATED) for claim in claims))


def _cell_told_otherwise(cell: str, field_name: str, coded: Sequence[Passage]) -> bool:
    """Whether section 5 denies a name the value cell ``cell`` gives, or finds other names for
    the field ("the cipher is ...") and none of the cell's. A claim's names are not read: a claim
    names the ciphers of many things, and the question shows the model no claim."""
    names = _names_told(found_in(cell))
    of_field = re.compile(rf"\b{re.escape(field_name)}\b", re.IGNORECASE)
    for passage in coded:
        for sentence in _sentences_of(passage.text):
            told, found = _names_told(sentence), found_in(sentence)
            kept = _names_told(found)
            if names & (told - kept) or (kept and not kept & names and of_field.search(found)):
                return True
    return False


# What a fact read off an entry's rows shows at most: rows, fields of a row, and
# characters of a value; what is left out is counted in its text.
_ENTRY_ROWS = 4
_ENTRY_FIELDS = 8
_ENTRY_VALUE_CHARS = 80


def _entry_field_passages(passages: Sequence[Passage], entries: dict[str, Any]) -> list[Passage]:
    """One fact per entry a held sentence cites whose rows record a value the sentence
    names in a clause that denies something (:func:`entry_fields.cited_rows`): the
    rows' fields as the entry holds them, each value one quoted value, the sentences it
    bears on in :attr:`Passage.speaks_to`. Read for every closing sentence and every
    held absence of the body, each entry's answer read once; the same rows of one entry
    are one fact, naming every value the sentences name in its header."""
    from malspark.reporting.entry_fields import cited_rows

    answers: dict[str, Any] = {}
    found_by: dict[tuple[str, tuple[int, ...]], Any] = {}
    values_by: dict[tuple[str, tuple[int, ...]], dict[str, None]] = {}
    said_by: dict[tuple[str, tuple[int, ...]], dict[str, None]] = {}
    for passage in passages:
        asked = passage.held if passage.closing else passage.absences
        for sentence in asked:
            cited = sorted(entry_ids_in(sentence))
            for found in cited_rows(sentence, entries, cited, answers) if cited else ():
                key = (found.entry.lower(), tuple(at for at, _row in found.rows))
                found_by.setdefault(key, found)
                values_by.setdefault(key, {}).update(dict.fromkeys(found.values))
                said_by.setdefault(key, {})[sentence] = None
    out: list[Passage] = []
    for key, found in found_by.items():
        values = tuple(values_by[key])
        rows = tuple(_row_text(row) for _at, row in found.rows[:_ENTRY_ROWS])
        out.append(
            Passage(
                id=f"entry.{len(out) + 1}",
                label="rows of an entry a sentence cites, for a value it names",
                text=_rows_text(found, values, rows),
                kind=FACT,
                cites=_ids([found.entry]),
                speaks_to=tuple(said_by[key]),
                row_texts=rows,
                row_values=values,
            )
        )
    return out


def _entry_value(value: Any) -> str:
    """One field's value of an entry's row, as one quoted value."""
    return quoted_value(_capped(str(value), _ENTRY_VALUE_CHARS))


def _row_text(row: dict[str, Any]) -> str:
    """One row of an entry, field by field, in brackets."""
    scalar = [(k, v) for k, v in row.items() if not isinstance(v, (dict, list))]
    fields = "; ".join(
        f"{_sample_text(_one_line(key))} {_entry_value(value)}"
        for key, value in scalar[:_ENTRY_FIELDS]
    )
    more = len(row) - min(len(scalar), _ENTRY_FIELDS)
    return f"({fields}" + (f"; and {more} more fields" if more > 0 else "") + ")"


def _rows_text(found: Any, values: Sequence[str], rows: Sequence[str]) -> str:
    """The rows of an entry naming a sentence's values: a header naming the values, then
    each row shown, the rest counted, and where the entry's answer was read only in part."""
    left = len(found.rows) - len(rows)
    named = ", ".join(quoted_value(_capped(v, _ENTRY_VALUE_CHARS)) for v in values)
    return (
        f"{found.entry} ({quoted_value(found.tool)}) records "
        f"{len(found.rows)} {'row' if len(found.rows) == 1 else 'rows'} holding {named}: "
        + " ".join(rows)
        + (f"; and {left} more {'row' if left == 1 else 'rows'}" if left > 0 else "")
        + ("; the rest of the entry's answer was not read" if found.cut else "")
    )


def _failed_calls(entries: Sequence[Any], found: LedgerFacts | None) -> list[FailedCall]:
    """The calls that ran and failed (``limitation_facts.failed_calls``: the calls the run
    summary counts), with the later calls that redid them."""
    if not entries or found is None:
        return []
    from malspark.reporting.limitation_facts import failed_calls

    return failed_calls(entries, found.answered, found.image_bases, found.redone)


def _failure_counts(failed: Sequence[FailedCall]) -> FailureCounts | None:
    """The ledger's count of failed calls, by every kind stem and tool name too; ``None``
    for none."""
    if not failed:
        return None
    by_name: dict[str, tuple[int, int]] = {}
    for call in failed:
        for name in {*_stems_of(call), call.tool.lower()}:
            f, r = by_name.get(name, (0, 0))
            by_name[name] = (f + 1, r + (1 if call.redone else 0))
    return FailureCounts(
        failed=len(failed),
        redone=sum(1 for call in failed if call.redone),
        by_name=by_name,
    )


def _count_fact(counts: FailureCounts, failed: Sequence[FailedCall]) -> Passage:
    """The ledger's count of failed calls as a fact, citing each failed call and the calls
    that redid them."""
    left = counts.failed - counts.redone
    ids = [i for call in failed for i in (call.entry, *call.redone_by)]
    return Passage(
        id="calls.1",
        label="tool calls that failed, counted from the ledger",
        text=(
            f"{counts.failed} tool {'call' if counts.failed == 1 else 'calls'} failed; "
            f"{counts.redone} of them redone by a later call asking the same question; "
            f"{left} not redone"
        ),
        kind=FACT,
        cites=_ids(ids),
    )


# The label of a ``record.N`` fact on how often a command ran: a number it speaks against is wrong
# whatever the answer, where a denial may be true of the list it means.
RUNS_COUNTED = "how often a command ran in the detonations"


def _record_passages_of(passages: Sequence[Passage], entries: Sequence[Any]) -> list[Passage]:
    """Read each sentence of ``passages`` against what the detonations recorded
    (``recorded_kinds.RecordReader``): one fact for each thing counted otherwise."""
    from malspark.analysis.detonation_record import recorded_runs

    reader = RecordReader(recorded_runs(entries))
    facts: dict[str, Passage] = {}
    for passage in passages:
        found: dict[str, tuple[str, ...]] = {}
        for sentence in _sentences_of(passage.text):
            for said in reader.against(sentence):
                fact = facts.setdefault(
                    said.fact,
                    Passage(
                        id=f"record.{len(facts) + 1}",
                        label=RUNS_COUNTED if said.runs else "what the detonations recorded",
                        text=said.fact,
                        kind=FACT,
                        cites=_ids(said.cites),
                        qualifier=said.fact,
                    ),
                )
                found[sentence] = (*found.get(sentence, ()), fact.id)
        passage.recorded = tuple(found.items())
    return list(facts.values())


def _denied_by_a_fact(text: str, bound: Sequence[Passage]) -> tuple[str, ...]:
    """The sentences of a section 5 passage a bound value's fact grounds (:func:`_grounds`:
    it names the value, the call or where it is passed, or calls something the run's
    reading does not establish beside a passage naming it) and one of whose clauses
    denies what that fact states (:func:`_contradicted_absences`)."""
    out: list[str] = []
    for sentence in _sentences_of(text):
        if not carries_negation(sentence):
            continue
        reading = _Reading(sentence, text)
        if any(
            _grounds(fact, reading) and _contradicted_absences(text, sentence, [fact])
            for fact in bound
        ):
            out.append(sentence)
    return tuple(out)


def _procedure_check(report: MalwareReport) -> Callable[[str], Callable[[str], list[Violation]]]:
    """For a technique, the check a rewrite of its procedure passes: one sentence, for a
    technique the report publishes, carrying its claims' values
    (``composer_pro.procedure_violations``, ``procedure_value_violations``). The
    technique's claims are read once for every procedure."""
    from malspark.reporting.composer_pro import (
        ValueReader,
        first_claim_sentences,
        procedure_value_violations,
        procedure_violations,
        published_techniques,
    )

    published = list(published_techniques(report))
    firsts = first_claim_sentences(report)
    reader = ValueReader.of(report)

    def _for(tid: str) -> Callable[[str], list[Violation]]:
        def _check(text: str) -> list[Violation]:
            payload = {"procedures": [{"technique_id": tid, "procedure": text}]}
            return [
                *procedure_violations(payload, published),
                *procedure_value_violations(payload, firsts, reader),
            ]

        return _check

    return _for


# A closing sentence calling something open: not determined, named, recovered,
# resolved, visible or established; unexplained; unresolved (T-554). What it
# is about is read from what it names, never from these words alone.
_CALLS_OPEN = re.compile(
    r"\b(?:not|never)\s+(?:been\s+|be\s+)?"
    r"(?:determined|named|recovered|resolved|visible|established)\b"
    r"|\bunexplained\b|\bunresolved\b",
    re.IGNORECASE,
)
# The run's own reading named by a closing sentence: what a held sentence naming
# no address must name ("the claims were not visible in this review").
_OWN_READING = re.compile(r"\b(?:claims?|review|reading|listings?|decompil\w*)\b", re.I)
# A value a sentence quotes: the text between a pair of straight or curly
# quotes, at least this long, so a quoted letter or digit names nothing.
_QUOTED = re.compile(r"[\"'\u2018\u201c]([^\"'\u2019\u201d\n]{3,200})[\"'\u2019\u201d]")


def held_closing_sentences(text: str, sources: Sequence[Passage]) -> tuple[str, ...]:
    """The sentences of a closing passage that call open what a source states, in order.

    A sentence is held where it calls something open (:data:`_CALLS_OPEN`) and
    names an address, or quotes a value, that a section 5 passage or a bound
    value's fact states: the address among those the passage names, the value
    in its text or the fact's own value; or, naming no address, where it says
    the run's own reading left that open (:func:`_unsettled_by_reading`: "the
    claims were not visible in this review"), beside a section 5 written from
    that reading. Holding only obliges the answer to
    list the sentence; whether a source says otherwise, and what becomes of
    the sentence, is the model's answer and the checks', never this read's.
    One pass over the sentences; the sources are read once.
    """
    named: set[int] = set()
    texts: list[str] = []
    values: set[str] = set()
    for source in sources:
        if source.kind == SECTION_5:
            named.update(_addresses_named(source.text))
            texts.append(source.text)
        elif source.kind == FACT and source.value:
            named.update(source.addresses)
            values.add(source.value)
    if not named and not texts and not values:
        return ()
    joined = "\n".join(texts)
    out: list[str] = []
    for sentence in _sentences_of(text):
        if not _CALLS_OPEN.search(sentence):
            continue
        addresses = set(_addresses_named(sentence))
        if (
            addresses & named
            or any(
                quoted in values or quoted in joined
                for quoted in (m.group(1).strip() for m in _QUOTED.finditer(sentence))
                if quoted
            )
            # Naming nothing, it says the run's own reading (a claim, the review,
            # a listing) left something open, which section 5, written from that
            # reading, may state.
            or (
                texts
                and not addresses
                and _OWN_READING.search(sentence)
                and _unsettled_by_reading(sentence)
            )
        ):
            out.append(sentence)
    return tuple(dict.fromkeys(out))


def _closing_passage(sub: TechnicalSubsection | None, pid: str, label: str) -> list[Passage]:
    """A closing section the composer wrote (the conclusion, the limitations), or none."""
    if not isinstance(sub, TechnicalSubsection) or not sub.body.strip():
        return []
    return [
        Passage(
            id=pid,
            label=label,
            text=sub.body,
            kind=CLAIM_LED,
            cites=_ids(sub.evidence_refs, sub.body),
            write=_setter(sub, "body"),
            closing=True,
        )
    ]


# The label of the limitations paragraph where it is held to the failed calls (T-526).
_LIMITATIONS_HELD_LABEL = (
    "11. Limitations, the composed paragraph (each sentence saying a call failed or a "
    "reading could not be made is held to the failed calls, the tools not run, the "
    "recorded limitations and the open questions among the facts)"
)


def _capability_passages(ta: TechnicalAnalysis) -> list[Passage]:
    """The summary's capability bullets, each answered whole (T-600): a bullet is a passage of
    its own, tied to no key finding, numbered by its place in the list."""
    return [
        Passage(
            id=f"capability_summary.{index}",
            label=f"1. Executive summary, capability bullet {index}",
            text=bullet.text,
            kind=CLAIM_LED,
            cites=_ids(bullet.evidence_refs, bullet.text),
            write=_setter(bullet, "text"),
            closing=True,
            whole=_BULLET_WHOLE,
            emptied=_BULLET_EMPTIED,
        )
        for index, bullet in enumerate(ta.capability_summary, 1)
        if bullet.text.strip()
    ]


def _scheme_passages(ta: TechnicalAnalysis) -> list[Passage]:
    """The encryption scheme's written fields, its value cells among them, or none."""
    if ta.encryption_scheme is None:
        return []
    return _record_passages(
        "encryption_scheme",
        "5. Technical analysis, encryption scheme",
        [ta.encryption_scheme],
        CLAIM_LED,
        number=False,
        record="encryption scheme",
    )


# The label a channel row's passages stand under, its place in the list after it.
_CHANNEL_ROW_LABEL = "5. Technical analysis, channel row"


def _channel_passages(report: MalwareReport) -> list[Passage]:
    """Each channel's written fields, its value cells, numbered from 1."""
    return _record_passages(
        "communications",
        _CHANNEL_ROW_LABEL,
        report.c2_channels,
        CLAIM_LED,
        record="channel",
    )


def channel_cells(index: int) -> dict[str, tuple[str, ...]]:
    """The id of each value cell of the channel at ``index`` (from 1), by its field, as the
    round names it (:func:`_channel_passages`): what a report printing the cell reads its
    records by (T-881)."""
    return {name: (f"communications.{index}.{name}",) for name in _VALUE_FIELDS[C2Channel]}


def channel_cell_label(index: int, name: str) -> str:
    """The label the round shows the value cell ``name`` of the channel at ``index`` (its place
    in the list, from 1, a channel with no name counted) under (:func:`_channel_passages`):
    what a surface reading the records off a stored channel row reads them by (T-881)."""
    return f"{_CHANNEL_ROW_LABEL} {index}, {name.replace('_', ' ')}"


def scheme_cells() -> dict[str, tuple[str, ...]]:
    """The id of each value cell of the encryption scheme, by its field, as the round names it
    (:func:`_scheme_passages`) (T-881)."""
    return {name: (f"encryption_scheme.{name}",) for name in _VALUE_FIELDS[EncryptionScheme]}


def _closing_places(report: MalwareReport) -> list[Passage]:
    """Every passage the round may keep a sentence of as written on its quote
    (:func:`_in_source_words`), as the report holds it now: the conclusion, the limitations
    paragraph under either label, each capability bullet and each value cell (T-881)."""
    ta = report.technical_analysis
    out: list[Passage] = []
    if ta is not None:
        out.extend(_closing_passage(ta.analyst_conclusion, "conclusion", "7. Conclusion"))
        out.extend(_closing_passage(ta.analyst_limitations, "limitations", "11. Limitations"))
        out.extend(_closing_passage(ta.analyst_limitations, "limitations", _LIMITATIONS_HELD_LABEL))
        out.extend(_capability_passages(ta))
        out.extend(_scheme_passages(ta))
    out.extend(_channel_passages(report))
    return [passage for passage in out if passage.closing]


def _one_line(text: Any, limit: int = 40) -> str:
    """A short field as one line: whitespace collapsed, cut at ``limit`` characters."""
    return " ".join(str(text or "").split())[:limit]


def _sample_text(text: Any) -> str:
    """Text the sample may control, as the composer writes it in prose: escaped, every
    ledger id and every chat-template token written out, so it can neither cite an
    entry nor speak as the template."""
    return template_tokens_written_out(pack_escaped(str(text or ""), ids=True, delimiters=True))


def _hex_address(where: str) -> int | None:
    """An address a bound value's record writes (``0x…``), or ``None``."""
    found = re.fullmatch(r"\s*0x([0-9a-fA-F]{1,16})\s*", str(where or ""))
    return int(found.group(1), 16) if found else None


# Where a word ends, for reading an address a text names: a space, a bracket, a
# quote, a list or clause mark, an operator, an arrow. A path, a file name, a URL
# or a registry key is one word, and a longer identifier is one word.
_WORD_BREAK = re.compile(
    r"(?:->|<-|=>|[\s()\[\]{}<>\"'`,;:!?=*+&@|~#%"
    r"\u2014\u2018\u2019\u201c\u201d\u2190-\u21ff])+"
)
# What joins addresses into one word: a range or a pair (``0x10-0x40``,
# ``0x10..0x40``, ``0x7504/0xd1c8``). Every part of such a word is an address,
# or none is.
_ADDRESS_JOIN = re.compile(r"\.\.|[/\\\-\u2013]")


# A decompiler's name for a function written with ``0x`` before its address
# (``fcn.0x33ac``): the word before the address is read as a declared one.
_NAMED_HEX = re.compile(r"([A-Za-z]\w*?)([_.])0x([0-9a-f]{1,16})", re.IGNORECASE)


def _whole_address(part: str, function: re.Pattern[str]) -> int | None:
    """The address ``part`` is, written whole in a spelling the absence check reads, or
    ``None``. ``function`` is the declared decompiler names' pattern."""
    for pattern in (_HEX_ADDRESS, function, _SUFFIXED_ADDRESS, _BARE_ADDRESS):
        found = pattern.fullmatch(part)
        if found:
            return int(found.group(1), 16)
    named = _NAMED_HEX.fullmatch(part)
    if named and function.fullmatch(f"{named.group(1)}{named.group(2)}0"):
        return int(named.group(3), 16)
    return None


def _addresses_named(text: str) -> list[int]:
    """Every address ``text`` names as an address: a word that is one (``0x6f48``,
    ``FUN_00406f48``, ``6f48h``, bare hex), or a range or pair of them.

    A hex run inside a path, a file name, a URL, a registry key or a longer
    identifier (``files/0x00020000000003ba-104.dat``) names no address: it is
    part of a word that is not one. A slash with nothing on its other side
    (``0x401000/``, ``/0x5a10``) joins no path segment. One pass over the text.
    """
    function = generic_function_name()
    out: list[int] = []
    for word in _WORD_BREAK.split(text):
        word = word.rstrip(".\u2026").strip("/")
        if not word:
            continue
        found = [_whole_address(part, function) for part in _ADDRESS_JOIN.split(word)]
        if all(value is not None for value in found):
            out.extend(value for value in found if value is not None)
    return out


def _named_addresses(passages: Iterable[Passage]) -> set[int]:
    """Every address the passages name, in a spelling the absence check reads (``0x…``,
    a decompiler's name, ``…h``, bare hex), as a word of its own (:func:`_addresses_named`).
    One pass over each text."""
    named: set[int] = set()
    for passage in passages:
        named.update(_addresses_named(passage.text))
    return named


def _spelled_both(addresses: Iterable[int], bases: Sequence[int]) -> frozenset[int]:
    """Each address and its offset, where the one image base read makes one."""
    out: set[int] = set()
    for address in addresses:
        out.add(address)
        if len(bases) == 1 and address >= bases[0]:
            out.add(address - bases[0])
    return frozenset(out)


def _offsets(addresses: Sequence[int], bases: Sequence[int]) -> str:
    """Addresses by their offsets where the one base read makes them offsets, else as written."""
    if len(bases) == 1 and all(a >= bases[0] for a in addresses):
        word = "offset " if len(addresses) == 1 else "offsets "
        return word + ", ".join(hex(a - bases[0]) for a in addresses)
    return ", ".join(hex(a) for a in addresses)


# What a fact about a routine whose code no entry lists says, in the facts' words: of the
# answers read as code, since a tool the run holds no declaration of may have listed it.
_NOT_LISTED = "no entry lists its code (decompiled or disassembled) in an answer read as code"


# Words that call code not read, not listed or not in the evidence: what makes a
# listed routine a passage names a fact worth showing (``_said_unread``). Which
# sentence the listing contradicts is still the model's call.
_UNREAD_VERB = r"(?:read|decompiled|disassembled|listed|examined|opened|obtained)"
_SAID_UNREAD = re.compile(
    r"\b(?:is|are|was|were|be|been|being|has|have|had|remains?|remained)\s+(?:still\s+)?"
    rf"(?:not|never)\s+(?:yet\s+)?(?:been\s+)?{_UNREAD_VERB}\b"
    rf"|\b(?:code|body|bodies|listing|listings)\s+(?:not|never)\s+{_UNREAD_VERB}\b"
    r"|\b(?:is|are|was|were)\s+not\s+(?:in|part\s+of)\s+(?:this|the|my)\s+"
    r"(?:evidence|ledger|rows)\b"
    r"|\bunread\b",
    re.IGNORECASE,
)
# Where a clause ends inside a sentence: the code an absence is about stands in
# its own clause, or right before it ("0x7504 is called. Its body was not read.").
_CLAUSE_BREAK = re.compile(r"[;:,()\u2014\u2013]|\s(?:but|while|whereas|although|so)\s")


# The clause the platform adds to a section 5 sentence on an unread callee
# (``unread_callee_clause``): its callers are read routines, named by the fact.
# ``whole`` is empty where the clause has no such end: what is matched then runs to the
# semicolon or the text's end, holds no whole clause, and stays. A report written before the
# clause named the answers read as code ends it at the bracket.
_UNREAD_CLAUSE = re.compile(
    r"the routine at [^;]*?(?:, called by the read routines? at [^;]*?"
    r"(?:(?P<whole>, has no listed code \(decompiled or disassembled\)"
    r"(?: in the answers read as code)?)|(?=;)|\Z)|(?=;)|\Z)",
    re.IGNORECASE,
)


def _without_unread_clauses(text: str) -> str:
    """``text`` without the platform's own clauses on an unread callee."""
    return _UNREAD_CLAUSE.sub(lambda m: "" if m["whole"] else m[0], text)


def _addresses_before(text: str) -> set[int]:
    """The last address ``text`` names, read word by word from its end."""
    for word in reversed(text.split()):
        found = _addresses_named(word)
        if found:
            return set(found)
    return set()


def _said_unread(passages: Iterable[Passage]) -> set[int]:
    """Every address a passage says the code of is not read or not in the evidence.

    The passive statement only ("was not read", "is not in this evidence", never
    "does not read the key"), and only the addresses in its own clause, else the
    nearest one before it in the sentence, else the last one of the sentence
    before ("0x7504 is called. Its body was not read."). The platform's own
    clause on an unread callee names none. One pass over each text.
    """
    out: set[int] = set()
    for passage in passages:
        starts, _ends = _sentence_units(_without_unread_clauses(passage.text))
        ordered = [s for _at, s in sorted((at, s) for s, ats in starts.items() for at in ats)]
        for index, sentence in enumerate(ordered):
            found, _own = _unread_addresses(sentence, ordered[index - 1] if index else "")
            out.update(found)
    return out


# Words that make the address after them a modifier of a statement's subject
# ("the link from 0x4d20 to 0x5030", "the caller of 0x1400"), but for a routine's
# code ("the body of 0x3728") and a routine at an address ("the routine at 0x3728").
_MODIFYING = frozenset({*_MODIFIER_WORDS, "to", "into", "between"})
_CODE_NOUNS = frozenset(
    {
        "body",
        "bodies",
        "code",
        "listing",
        "listings",
        "decompile",
        "decompiles",
        "decompilation",
        "disassembly",
        "pseudocode",
    }
)


# The words that open a relative clause whose subject the clause before names.
_RELATIVE_OPENERS = frozenset({"which", "that"})
# A kind noun before an address ("routine 0x3728"): after "of" or "for" it is
# itself a modifier ("the callee 0x5000 of routine 0x3728").
_KIND_NOUN_WORDS = frozenset({*_ROUTINE_NOUNS, "callee", "callees", "caller", "callers"})


# A place that is not the run's listings, and a measure: a table or a part of the file, the
# sandbox, the run of the program, "in full". Read only where it ends the sentence, a
# citation aside: "not read in the sandbox or in the listings" says more.
_ELSEWHERE_ENDS = (
    r"\s++(?:(?:in|on|among|under|during)\s++(?:(?:the|its|an?|any|this|that)\s++)?"
    r"(?:(?:delay-)?(?:exports?|imports?|resources?|sections?|symbols?|relocations?|strings?)"
    r"\s++(?:tables?|lists?|headers?)"
    r"|sandbox(?:\s++run)?|dynamic\s++analysis|detonation|trace|capture|debugger|memory)"
    r"|(?:at|during)\s++(?:run-?\s?time|execution)|fully|completely|in\s++full)"
    r"(?:\s*+\[ev_\d++\])*+\s*+(?:[.!?](?=\s|\Z)|\Z)"
)
_ELSEWHERE_ENDS_RE = re.compile(_ELSEWHERE_ENDS, re.IGNORECASE)
# What makes a "not read" say nothing of whether the code was listed: read as
# something ("is not read as a debug check"), not watched running ("was not read
# at runtime"), or said of such a place or measure ("is not listed in the export
# table.", "was not read in full.").
_NOT_A_LISTING = re.compile(
    rf"\s++(?:as\b|(?:at|during)\s++(?:run-?\s?time|execution)\b)|{_ELSEWHERE_ENDS}",
    re.IGNORECASE,
)
# What a routine does not do with a thing it read or opened itself: "does not close the
# file it opened" denies no reading of the routine.
_A_THING_IT_READ = re.compile(
    r"\bdoes\s++not\s++\w++\s++(?:the|its|an?|any)\s++\w++\s++(?:that\s++)?it\s++(?:has\s++)?"
    r"(?:read|listed|examined|opened)\b",
    re.IGNORECASE,
)


class _Words:
    """A sentence's words, their places, lowered forms and addresses, and its clause
    breaks, read once, so every statement in it is read by bisection."""

    def __init__(self, text: str) -> None:
        self.text = text
        spans = [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]
        self.starts = [a for a, _b in spans]
        self.ends = [b for _a, b in spans]
        self.lower = [text[a:b].strip(",;:()[]\"'`").lower() for a, b in spans]
        found = [frozenset(_addresses_named(text[a:b])) for a, b in spans]
        self.addressed = [i for i, named in enumerate(found) if named]
        self.addressed_ends = [self.ends[i] for i in self.addressed]
        self.found = found
        breaks = list(_CLAUSE_BREAK.finditer(text))
        self.break_starts = [m.start() for m in breaks]
        self.break_ends = [m.end() for m in breaks]
        self._clauses: dict[tuple[int, int], set[int]] = {}

    def clause_at(self, at: int) -> tuple[int, int]:
        """The index of the last break ending at or before ``at`` (-1 for none), and
        where the clause ``at`` stands in begins."""
        b = bisect.bisect_right(self.break_ends, at) - 1
        return b, self.break_ends[b] if b >= 0 else 0

    def clause_end(self, at: int) -> int | None:
        """Where the clause that ``at`` ends a statement of ends: the next break's start."""
        b = bisect.bisect_left(self.break_starts, at)
        return self.break_starts[b] if b < len(self.break_starts) else None

    def last_address(self, begin: int, end: int) -> int | None:
        """The index of the last word naming an address that ends by ``end`` and starts
        at or after ``begin``, or ``None``."""
        k = bisect.bisect_right(self.addressed_ends, end) - 1
        if k >= 0 and self.starts[self.addressed[k]] >= begin:
            return self.addressed[k]
        return None

    def addresses_between(self, begin: int, end: int | None) -> set[int]:
        """Every address the words from ``begin`` to ``end`` name, read once per span."""
        key = (begin, -1 if end is None else end)
        if key not in self._clauses:
            low = bisect.bisect_left(self.addressed_ends, begin + 1)
            out: set[int] = set()
            for k in range(low, len(self.addressed)):
                i = self.addressed[k]
                if end is not None and self.starts[i] >= end:
                    break
                out |= self.found[i]
            self._clauses[key] = out
        return self._clauses[key]

    def first_word(self, at: int) -> int:
        """The index of the first word starting at or after ``at``."""
        return bisect.bisect_left(self.starts, at)


# How many words may stand between a routine's address and the noun that ends
# its subject ("the 0x3728 task routine", "0x3728's body").
_TRAILING_WORDS = 3
# Determiners before an address, read past; words that call it an address; the
# nouns that name another routine than the one the address is.
_SUBJECT_DETERMINERS = frozenset({"the", "a", "an", "this", "its", "that's"})
_ADDRESS_WORDS = frozenset({"offset", "address", "va", "rva"})
_RELATED_NOUNS = frozenset({"callee", "callees", "caller", "callers"})
# The words that may end a subject after its address: a routine or its code, or
# the routine itself.
_SUBJECT_ENDS = frozenset({*_ROUTINE_NOUNS, *_CODE_NOUNS, "itself"})
# The marks that open and close an appositive after an address, and which closes
# which: "0x3728 (the registration routine)", "0x3728, the routine,", "0x3728 — it —".
_APPOSITIVES = {"(": ")", ",": ",", "\u2014": "\u2014", "\u2013": "\u2013"}


def _subject_address(words: _Words, begin: int, end: int, stop: int | None = None) -> set[int]:
    """The address a statement's clause, from ``begin`` to the statement at ``end``, writes
    last, where it heads the subject.

    The words after it may be a relative clause of its own ("0x3728 that
    performs the registration") or a few that end on a routine or its code ("the
    0x3728 task routine", "0x3728's body", "function 0x3728 itself"); any others
    make it a word inside another subject ("the registry value 0x2800 sets").
    Not one a relative word puts in another clause ("the buffer that 0x2800
    fills"), nor one a modifier word puts after another noun ("the link from
    0x4d20 to 0x5030"), unless the noun is a routine's code ("the body of 0x3728",
    "the code at 0x3728") or a routine at the address ("the routine at 0x3728");
    a kind noun before it ("routine 0x3728") is a modifier only after "of" or
    "for" that an address or a callee or caller noun stands before ("the callee
    0x5000 of routine 0x3728"). Read by bisection over the sentence's words; the
    words after the address are read up to ``stop`` where an aside follows it.
    """
    at = words.last_address(begin, end)
    if at is None:
        return set()
    first = words.first_word(begin)
    after = words.first_word(end if stop is None else stop)
    trailing = words.lower[at + 1 : after]
    if trailing and trailing[0] not in _RELATIVE_OPENERS:
        if len(trailing) > _TRAILING_WORDS or trailing[-1] not in _SUBJECT_ENDS:
            return set()
        # A callee or caller after it is another routine ("the 0x2800 routine's
        # callee body"), and a possessive owns a routine's code only.
        if any(_bare(word) in _RELATED_NOUNS for word in trailing):
            return set()
    if not _possessives_own_code([words.lower[at], *trailing]):
        return set()
    # Determiners say nothing of what the address is: read past them ("decrypted
    # by the 0x2800 routine" is a modifier, "the 0x2800 routine" a subject).
    lead = at - 1
    while lead >= first and words.lower[lead] in _SUBJECT_DETERMINERS:
        lead -= 1
    # An address read as such ("at offset 0x2800") is still the address.
    if lead >= first and words.lower[lead] in _ADDRESS_WORDS:
        lead -= 1
        while lead >= first and words.lower[lead] in _SUBJECT_DETERMINERS:
            lead -= 1
    before = words.lower[lead] if lead >= first else ""
    head = words.lower[lead - 1] if lead - 1 >= first else ""
    at_lead = lead
    if before in _RELATIVE_OPENERS:
        return set()
    if before in _MODIFYING and not (
        (before in ("of", "for") and head in _CODE_NOUNS)
        or (before == "at" and head in (_ROUTINE_NOUNS | _CODE_NOUNS))
    ):
        return set()
    if before in _KIND_NOUN_WORDS and head in ("of", "for"):
        owner = words.lower[at_lead - 2] if at_lead - 2 >= first else ""
        if owner in _RELATED_NOUNS or (at_lead - 2 >= first and words.found[at_lead - 2]):
            return set()
    # Any other noun before it makes the address its modifier ("the string table
    # 0x2800"): only a routine or its code is the subject.
    if before and before not in (_MODIFYING | _ROUTINE_NOUNS | _CODE_NOUNS):
        return set()
    return set(words.found[at])


def _bare(word: str) -> str:
    """A word without a possessive ending."""
    for ending in ("'s", "\u2019s"):
        if word.endswith(ending):
            return word[: -len(ending)]
    return word


def _possessives_own_code(run: Sequence[str]) -> bool:
    """Whether every possessive in ``run`` is followed by a routine's code ("0x3728's
    body"), never by another noun ("0x3728's callee's body")."""
    for index, word in enumerate(run):
        if _bare(word) != word:
            following = run[index + 1] if index + 1 < len(run) else ""
            if following not in _CODE_NOUNS:
                return False
    return True


def _appositive_subject(words: _Words, b: int) -> tuple[int, int] | None:
    """Where the subject before an appositive the break ``b`` closes stands, or ``None``.

    "Routine 0x3728 (the registration routine) was not read": the statement's
    own clause holds no word, and the pair of marks before it opens and closes
    an aside on the subject before them.
    """
    if b < 1:
        return None
    opened = words.text[words.break_starts[b - 1] : words.break_ends[b - 1]].strip()
    closed = words.text[words.break_starts[b] : words.break_ends[b]].strip()
    if _APPOSITIVES.get(opened) != closed:
        return None
    return (words.break_ends[b - 2] if b >= 2 else 0, words.break_ends[b - 1])


def _unread_addresses(sentence: str, previous: str) -> tuple[set[int], set[int]]:
    """The addresses ``sentence`` says the code of is not read, as :func:`_said_unread`
    reads them, and the one its statement's own clause writes last before it.

    A statement read as something, about a run or, where that ends the sentence,
    about a place of its own ("not read as", "not read at runtime", "not listed in
    the export table.") says nothing of a listing and is not read
    (:data:`_NOT_A_LISTING`). The sentence's words and
    breaks are read once; each statement is read by bisection over them, so a
    sentence of many statements costs time linear in its length.
    """
    found: set[int] = set()
    own: set[int] = set()
    words: _Words | None = None
    before_previous: set[int] | None = None
    for match in _SAID_UNREAD.finditer(sentence):
        if _NOT_A_LISTING.match(sentence, match.end()):
            continue
        if words is None:
            words = _Words(sentence)
        b, begin = words.clause_at(match.start())
        named = words.addresses_between(begin, words.clause_end(match.end()))
        if match.group(0).lower() != "unread":
            # The bare word may be said of anything ("the buffer is unread in
            # 0x3728"); only a statement that code is not read names its own:
            # the address its clause writes last before it, its subject's; for
            # a clause a relative word opens ("routine 0x6634, which is not
            # read"), the one the clause before it writes last.
            first = words.first_word(begin)
            opener = words.first_word(match.start()) - first == 1
            aside = (
                _appositive_subject(words, b) if words.first_word(match.start()) == first else None
            )
            if opener and words.lower[first] in _RELATIVE_OPENERS and b >= 0:
                earlier = words.break_ends[b - 1] if b >= 1 else 0
                own |= _subject_address(words, earlier, words.break_ends[b])
            elif aside is not None:
                # The aside says what the subject is; the subject stands before it.
                own |= _subject_address(words, aside[0], aside[1], words.break_starts[b - 1])
            else:
                own |= _subject_address(words, begin, match.start())
        here = set(named)
        if not here:
            at = words.last_address(0, match.start())
            here = set(words.found[at]) if at is not None else set()
        if not here and previous:
            if before_previous is None:
                before_previous = _addresses_before(previous)
            here = before_previous
        found |= here
    return found, own


def unread_listed_sentences(
    text: str, listed: Sequence[Passage]
) -> tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]:
    """Each sentence of ``text`` that calls code not read which a ``listed.N`` fact lists.

    Read as :func:`_said_unread` reads a sentence (the statement's own clause,
    else the nearest address before it, else the last of the sentence
    before), each with the ids of the facts about those addresses and of the
    ones about the address the statement's own clause names: such a sentence is
    contradicted by the ledger itself ("The body of 0x3728 that performs the
    registration is not read" beside an entry listing 0x3728, haiku11 §5.3),
    where an address read from around it may be another routine's. The
    platform's own clause on an unread callee is no part of a sentence here.
    One pass over the sentences, in the order they stand.
    """
    out: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = []
    ordered = _sentences_of(text)
    for index, sentence in enumerate(ordered):
        if not _SAID_UNREAD.search(sentence):
            continue
        found, own = _unread_addresses(
            _without_unread_clauses(sentence),
            _without_unread_clauses(ordered[index - 1]) if index else "",
        )
        facts = [fact for fact in listed if not fact.addresses.isdisjoint(found)]
        if facts:
            named = tuple(fact.id for fact in facts if not fact.addresses.isdisjoint(own))
            out.append((sentence, tuple(fact.id for fact in facts), named))
    return tuple(out)


# A sentence stating a branch: a condition ("if", "when", "unless", "otherwise",
# a failure or a success, a zero or nonzero result) and an outcome that is a
# branch's own (the code returns, loops, exits, skips, rejects, aborts, stops,
# sleeps or waits); and a sentence naming an argument or a parameter with such
# an outcome, or an argument by its place ("param_3", "argument 2", "its first
# argument").
_BRANCH_CONDITION = re.compile(
    r"\b(?:if|when|whenever|unless|otherwise|else|fail(?:s|ed|ure)?|succeed(?:s|ed)?"
    r"|success(?:ful)?|non-?zero|zero)\b",
    re.IGNORECASE,
)
_BRANCH_OUTCOME = re.compile(
    r"\b(?:return(?:s|ed)?|loop(?:s|ed)?|exit(?:s|ed)?|skip(?:s|ped)?|reject(?:s|ed)?"
    r"|abort(?:s|ed)?|stop(?:s|ped)?|sleep(?:s)?|wait(?:s|ed)?|branch(?:es|ed)?"
    r"|call(?:s|ed)?|runs?|proceed(?:s|ed)?|continue(?:s|d)?|jump(?:s|ed)?"
    r"|retr(?:y|ies|ied)|falls?\s+through|(?:is|are)\s+(?:taken|reached))\b",
    re.IGNORECASE,
)
# "calls" and "runs" say what code does on any path: they state a branch only
# beside a condition word of its own, never beside a failure, a zero or an
# argument alone ("0x3728 packs these arguments … and calls 0xb344").
_WEAK_OUTCOME = re.compile(r"call(?:s|ed)?|runs?", re.IGNORECASE)
_STRONG_CONDITION = re.compile(
    r"\b(?:if|when|whenever|unless|otherwise|else|only|until|while)\b"
    r"|\bon\s+(?:the\s+|its\s+)?(?:success|failure)\b",
    re.IGNORECASE,
)
_ARGUMENT_WORD = re.compile(r"\b(?:argument|arguments|parameter|parameters)\b", re.IGNORECASE)
_ARGUMENT_PLACE = re.compile(
    r"\bparam_\d+\b|\b(?:argument|parameter|arg)\s*\d+\b"
    r"|\b(?:first|second|third|fourth|fifth|sixth)\s+(?:argument|parameter)\b",
    re.IGNORECASE,
)
# What a routine's listing shows at most in a ``listing.N`` fact; the lines left
# out are counted where they fall.
_LISTING_CHARS = 1200
# The lines shown on each side of a line a held sentence anchors.
_LISTING_WINDOW = 3
# What one line of a listing shown in part (its signature included) shows at most;
# the rest of it is counted.
_SIGNATURE_CHARS = 200
# What the listings of one question show at most, filled in passage order; a
# routine past it is not shown, and the round says how many were left out.
_LISTINGS_PER_QUESTION = 24_000
LISTINGS_LEFT_ID = "listings.left"


def branch_sense_sentences(
    text: str, listed: Sequence[Passage]
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Each sentence of ``text`` that states a branch or an argument of a listed routine.

    ``listed`` holds one passage per routine an entry lists (its ``addresses``).
    A sentence is held when it states a condition (:data:`_BRANCH_CONDITION`; "only
    when" and "only if" among them) and a branch's outcome (:data:`_BRANCH_OUTCOME`),
    an argument with such an outcome, or an argument by its place
    (:data:`_ARGUMENT_PLACE`). It is held on every listed routine the clause of
    each outcome or argument names (:func:`_branch_clause_addresses`), else, for a
    clause naming none whose words before the outcome point back ("With a path
    argument it rejects …"), the first address of the sentence before it; never on
    an address another clause names. The listing shows which way the code goes and
    which argument it reads, and the model reads them. One pass over the
    sentences, in the order they stand.
    """
    out: list[tuple[str, tuple[str, ...]]] = []
    ordered = _sentences_of(text)
    for index, sentence in enumerate(ordered):
        places = list(_ARGUMENT_PLACE.finditer(sentence))
        if places:
            anchors = places
        elif _BRANCH_CONDITION.search(sentence) or _ARGUMENT_WORD.search(sentence):
            strong = _STRONG_CONDITION.search(sentence) is not None
            anchors = [
                m
                for m in _BRANCH_OUTCOME.finditer(sentence)
                if strong or not _WEAK_OUTCOME.fullmatch(m.group(0))
            ]
        else:
            continue
        named: list[int] = []
        for at in anchors:
            found = _branch_clause_addresses(sentence, at.start(), at.end())
            if found is None and index:
                earlier = _addresses_named(ordered[index - 1])
                found = earlier[:1]
            named.extend(found or ())
        ids = tuple(p.id for p in listed if not p.addresses.isdisjoint(named))
        if ids:
            out.append((sentence, ids))
    return tuple(out)


def _branch_clause_addresses(sentence: str, at: int, end: int) -> list[int] | None:
    """The addresses the clause of the outcome or argument at ``at`` names: every one
    of the clause (a clause a relative "which" opens adds the last address before
    that word); ``None`` where the clause names none and its words before ``at``
    point back ("it rejects"), for the sentence before to answer."""
    start = 0
    opened_by = ""
    for mark in _ABSENCE_CLAUSE_END.finditer(sentence):
        if mark.start() >= at:
            break
        start, opened_by = mark.end(), mark.group(0)
    stop = next((m.start() for m in _ABSENCE_CLAUSE_END.finditer(sentence, end)), len(sentence))
    found = list(_addresses_named(sentence[start:stop]))
    if opened_by.strip().lower() == "which":
        earlier = _addresses_named(sentence[: start - len(opened_by)])
        if earlier:
            found.insert(0, earlier[-1])
    if found:
        return found
    if _POINTS_BACK.search(sentence[start:at]):
        return None
    return []


def _listing_excerpt(code: str, sentences: Sequence[str], bases: Sequence[int]) -> str:
    """A routine's code as a ``listing.N`` fact shows it: whole within
    :data:`_LISTING_CHARS`; else its signature and the lines around each line that
    names what the held sentences name (another address in any spelling the image
    bases make, a ``param_N``, a function they name), :data:`_LISTING_WINDOW` lines on
    each side, joined within the budget with each gap counted ("[… N lines …]");
    else, where no line matches, its head, with what was left out counted."""
    from malspark.agents.function_map import address_spellings
    from malspark.reporting.claim_coverage import code_names

    if len(code) <= _LISTING_CHARS:
        return code
    lines = code.splitlines()
    words: set[str] = set()
    for sentence in sentences:
        for address in _addresses_named(sentence):
            for spelled_as in address_spellings(address, bases):
                digits = f"{spelled_as:x}"
                if len(digits) >= 4:
                    words.add(digits)
        words.update(m.group(0).lower() for m in _PARAM_NAME.finditer(sentence))
        words.update(
            written.lower()
            for (kind, _value), written in code_names(sentence).items()
            if kind == "name"
        )
    hits = [
        index
        for index, line in enumerate(lines)
        if any(_names_word(line.lower(), word) for word in words)
    ]
    signature = next((i for i, line in enumerate(lines) if "(" in line and line.strip()), 0)
    if not hits:
        head = code[:_LISTING_CHARS]
        return f"{head}[… {len(code) - len(head)} characters left out …]"
    # A line longer than a signature may be (a long signature, a string literal) is
    # cut, its rest counted, so no one line takes the budget; a line naming what the
    # sentences name keeps the window centred on that name.
    lines = [_line_window(line, words) for line in lines]
    keep: set[int] = {signature}
    used = len(lines[signature]) + 1
    # Each named thing's first line first, then the lines around those, then the
    # windows of its other lines: what the sentences name is shown before context.
    firsts = list(
        dict.fromkeys(
            next(i for i in hits if _names_word(lines[i].lower(), word))
            for word in words
            if any(_names_word(lines[i].lower(), word) for i in hits)
        )
    )
    firsts.sort()

    def _take(indexes: Iterable[int]) -> None:
        nonlocal used
        for index in indexes:
            if index in keep:
                continue
            cost = len(lines[index]) + 1
            if used + cost > _LISTING_CHARS:
                continue
            keep.add(index)
            used += cost

    def _around(hit: int) -> list[int]:
        return [
            i
            for step in range(1, _LISTING_WINDOW + 1)
            for i in (hit - step, hit + step)
            if 0 <= i < len(lines)
        ]

    _take(firsts)
    for hit in firsts:
        _take(_around(hit))
    for hit in hits:
        _take([hit, *_around(hit)])
    shown: list[str] = []
    previous = -1
    for index in sorted(keep):
        if index - previous > 1:
            shown.append(f"[… {index - previous - 1} lines …]")
        shown.append(lines[index])
        previous = index
    if previous < len(lines) - 1:
        shown.append(f"[… {len(lines) - 1 - previous} lines …]")
    return "\n".join(shown)


_PARAM_NAME = re.compile(r"\bparam_\d+\b", re.IGNORECASE)


def _line_window(line: str, words: Iterable[str]) -> str:
    """``line`` whole within :data:`_SIGNATURE_CHARS`; else that many characters,
    centred on the first thing it names of ``words`` (else its start), each cut
    counted."""
    if len(line) <= _SIGNATURE_CHARS:
        return line
    lowered = line.lower()
    at = min(
        (
            m.start()
            for word in words
            for m in [re.search(rf"(?<![0-9a-z])0*{re.escape(word)}(?![0-9a-z_])", lowered)]
            if m is not None
        ),
        default=0,
    )
    start = max(0, min(at - _SIGNATURE_CHARS // 2, len(line) - _SIGNATURE_CHARS))
    stop = start + _SIGNATURE_CHARS
    before = f"[… {start} characters …]" if start else ""
    after = f"[… {len(line) - stop} characters …]" if stop < len(line) else ""
    return f"{before}{line[start:stop]}{after}"


def _names_word(line: str, word: str) -> bool:
    """Whether ``line`` names ``word`` as a whole token (hex digits or a name); a
    decompiler's prefix before it (``FUN_``, ``DAT_``, ``fcn.``) and the zeros a 32-bit
    name is padded with (``FUN_004012f0``) are no part of the token."""
    return re.search(rf"(?<![0-9a-z])0*{re.escape(word)}(?![0-9a-z_])", line) is not None


def _routine_code(
    entries: dict[str, Any], address: int, listed_in: Sequence[str], bases: Sequence[int]
) -> str:
    """The code an entry of ``listed_in`` lists for the routine at ``address`` (spelled
    as ``agreement_facts`` spells a read routine), or ``""``: a batch answer's function
    under that address, or a single listing answered for it alone."""
    from malspark.agents.function_map import one_spelling
    from malspark.pipeline.validation import _batch_listings, _listing_text
    from malspark.reporting.agreement_facts import answered_addresses

    for entry_id in listed_in:
        entry = entries.get(entry_id)
        if entry is None:
            continue
        output = str(_field(entry, "output") or "")
        shown, listings = _batch_listings(output)
        if shown:
            for key, code in listings.items():
                if one_spelling(key, bases) == address:
                    return code
            continue
        answered = {one_spelling(a, bases) for a in answered_addresses(entry)}
        if answered == {address}:
            code = _listing_text(output)
            if code.strip():
                return code
    return ""


def _branch_sense_passages(
    passages: Sequence[Passage], found: LedgerFacts, entries: dict[str, Any]
) -> list[Passage]:
    """The ``listing.N`` facts of the routines a writable passage's branch or argument
    sentence names, and each such sentence held on them (:func:`branch_sense_sentences`).

    A fact shows the routine's code from an entry that lists it, whole or in the
    part its held sentences anchor (:func:`_listing_excerpt`), with what is left out
    counted; a routine none of whose entries' code is read here is not shown, and
    its sentences are not held on it.
    """
    from malspark.reporting.agreement_facts import spelled

    bases = tuple(found.image_bases)
    routines = [
        Passage(
            id=f"routine.{index}",
            label="",
            text="",
            kind=FACT,
            addresses=_spelled_both([routine.address], bases),
            cites=_ids(routine.listed_in),
        )
        for index, routine in enumerate(found.listed)
    ]
    held: dict[str, list[tuple[Passage, str]]] = {}
    for passage in passages:
        # A closing sentence is answered whole already (T-568).
        if not _writable(passage) or passage.closing:
            continue
        for sentence, ids in branch_sense_sentences(passage.text, routines):
            for rid in ids:
                held.setdefault(rid, []).append((passage, sentence))
    out: list[Passage] = []
    by_routine: dict[str, str] = {}
    used = 0
    left = 0
    by_id = {f"routine.{index}": routine for index, routine in enumerate(found.listed)}
    # In passage order: the routines the first held sentences name come first.
    for rid in held:
        routine = by_id[rid]
        code = _routine_code(entries, routine.address, routine.listed_in, bases)
        if not code.strip():
            continue
        shown = _listing_excerpt(code, [sentence for _p, sentence in held[rid]], bases)
        cut = f" [shown in part: {len(shown)} of {len(code)} characters]" if shown != code else ""
        text = (
            f"{spelled(routine.address, bases)}: "
            f"{', '.join(sorted(_ids(routine.listed_in)))} list "
            f"{f'only part of its code ({routine.in_part})' if routine.in_part else 'its code'}: "
            f"{quoted_value(shown)}{cut}"
        )
        if used + len(text) > _LISTINGS_PER_QUESTION:
            # Past the question's budget: no sentence is held on this routine.
            left += 1
            continue
        used += len(text)
        fid = f"listing.{len(out) + 1}"
        by_routine[rid] = fid
        out.append(
            Passage(
                id=fid,
                label="the listing of a routine a sentence states a branch or an argument of",
                text=text,
                kind=FACT,
                cites=_ids(routine.listed_in),
                addresses=_spelled_both([routine.address], bases),
            )
        )
    if left:
        out.append(
            Passage(
                id=LISTINGS_LEFT_ID,
                label="routine listings not shown",
                text=(
                    f"{left} {'listing' if left == 1 else 'listings'} not shown: budget "
                    f"({_LISTINGS_PER_QUESTION} characters of listings per question); a "
                    "sentence held only on them is not held"
                ),
                kind=FACT,
            )
        )
    for rid, uses in held.items():
        fact_id = by_routine.get(rid)
        if fact_id is None:
            continue
        for passage, sentence in uses:
            known = dict(passage.branch_sense)
            known[sentence] = tuple(dict.fromkeys([*known.get(sentence, ()), fact_id]))
            passage.branch_sense = tuple(known.items())
            if sentence not in passage.held:
                passage.held = (*passage.held, sentence)
    return out


# ---------------------------------------------------------------------------
# A denial of a name the run holds, read against the ledger (T-600)
# ---------------------------------------------------------------------------

# What the ``ledger.N`` facts of one question show at most, filled closing passages
# first, then in passage order (T-580's bound for the round's facts); a name past it
# is not shown, and the round says how many were left out.
_NAMES_PER_QUESTION = 24_000
NAMES_LEFT_ID = "ledger.left"
# What the id of every such fact opens with.
_NAME_FACT = "ledger."


def _not_shown_for(source: Passage, sentence: str) -> bool:
    """Whether ``source`` is a fact of a name the run holds that was not shown for
    ``sentence``: such a fact speaks only to the sentences held on it
    (:attr:`Passage.speaks_to`), never to another sentence sharing its words."""
    return source.id.startswith(_NAME_FACT) and sentence not in source.speaks_to


# How many routines a fact names calling an API, and how many of their listings it
# shows the call lines of, at most; the rest are counted.
_CALLERS_SHOWN = 4
_CALL_LISTINGS = 2
# How many callees of an export, and of each of those, a fact names at most.
_CALLEES_SHOWN = 4
# What an export's own listing shows at most in its fact.
_EXPORT_LISTING_CHARS = 600
# A hex run as a listing writes an address, a decompiler's prefix aside
# (``FUN_``, ``DAT_``, ``fcn.``): what a line is read for a slot by.
_LINE_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9A-Fa-f]{4,16})(?![0-9A-Za-z_])")
_NAME_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


# The endings a key's inflected word takes on its stem: "calls" is written "call",
# "calls", "called", "calling"; "decoded" "decode", "decodes", "decoded", "decoding".
_ENDINGS = ("", "s", "e", "es", "ed", "d", "ing")


def word_forms(word: str) -> frozenset[str]:
    """The words a key's word is written as: an inflected one ("calls", "resolved",
    "callees") its stem with each of :data:`_ENDINGS`, any other ("plain", "text",
    "slot") itself alone. Only these words are read as it, never a word that merely
    begins with its stem ("callee", "importer", "plainly")."""
    stem = word[:-2] if word.endswith("ed") else word
    stem = stem[:-1] if stem.endswith("s") else stem
    if stem == word:
        return frozenset({word})
    return frozenset(stem + ending for ending in _ENDINGS)


def _relation_forms() -> tuple[dict[str, frozenset[str]], dict[str, tuple[str, ...]]]:
    """The words each relation is written with, and the key words it is only held in,
    read off the keys the run's answers hold it under (``ledger_entities.RELATION_KEYS``).

    A word of a key one of whose forms (:func:`word_forms`) is the relation's own name
    writes the relation, in each of its forms: "slot_calls" gives "call", "calls",
    "called", "calling"; "plain_strings" gives "plain". A key's other words say what
    the relation is held in ("slot", "callees", "strings", "text"), never the relation
    itself."""
    from malspark.reporting.ledger_entities import NAME_FLOOR, RELATION_KEYS

    out: dict[str, frozenset[str]] = {}
    held_in: dict[str, tuple[str, ...]] = {}
    for relation, keys in RELATION_KEYS.items():
        forms: set[str] = set()
        other: dict[str, None] = {}
        for key in keys:
            for word in key.split("_"):
                found = word_forms(word)
                if min(len(form) for form in found) < NAME_FLOOR:
                    continue
                if relation in found:
                    forms |= found
                else:
                    other[word] = None
        out[relation] = frozenset(forms)
        held_in[relation] = tuple(other)
    return out, held_in


_RELATIONS, _HELD_IN = _relation_forms()
# The relations a name of each kind is held under where a clause writes it by its kind
# alone: the export table's word, or the words a quoted text is held in. Read only to
# hold a sentence for the model, never to decide one.
_KIND_RELATIONS = {
    "export": ("exported",),
    "text": ("decoded", "plain"),
}


def _kind_words(kind: str) -> frozenset[str]:
    """The word forms every relation of a kind is held in ("string", "text" of a decoded
    and a plain text: they say which kind of name it is)."""
    held = [set(_HELD_IN[relation]) for relation in _KIND_RELATIONS[kind]]
    every = set.intersection(*held) if held else set()
    return frozenset(form for word in every for form in word_forms(word))


_KIND_WORDS_HELD = {kind: _kind_words(kind) for kind in _KIND_RELATIONS}


def relation_of(word: str, relations: Sequence[str]) -> str | None:
    """The relation of ``relations`` a word writes, the word one of its forms
    (:func:`_relation_forms`), or ``None``."""
    return next((r for r in relations if word in _RELATIONS[r]), None)


def _writes_kind(word: str, kind: str) -> bool:
    """Whether a word writes a relation of ``kind`` or a word all of them are held in."""
    return relation_of(word, _KIND_RELATIONS[kind]) is not None or word in _KIND_WORDS_HELD[kind]


# The empty parentheses a name written as a call ends in ("connect()"): they say no
# word, and a parenthesis would otherwise end the clause the name stands in.
_CALL_MARKS = re.compile(r"(?<=[A-Za-z0-9_])\(\s*\)")


@dataclass(frozen=True)
class NameReading:
    """A name a negated sentence writes (or, pointing back, the sentence before it writes),
    which holds the sentence to what the ledger holds of it: ``kind`` is "api", "export",
    "text", "data" or "string", ``key`` the name as the ledger holds it (an API's key,
    ``RunNames.api_key``, an export's address in hex, a text lowered, a routine and its
    data addresses, a strings row's offset and file), ``shown`` as the sentence writes
    it."""

    sentence: str
    kind: str
    key: str
    shown: str
    back: bool = False


# How far either side of a word its cue is read (``function_map._named_as_a_function``:
# a cue, a quote or a parenthesis stands straight beside it), so each look costs the
# same however long the text.
_CUE_REACH = 32


def _named_here(text: str, start: int, end: int) -> bool:
    """Whether the word at ``text[start:end]`` is written as code or beside a word saying
    it is a function (``function_map._named_as_a_function``), read around it."""
    from malspark.agents.function_map import _named_as_a_function

    window = text[max(0, start - _CUE_REACH) : end + _CUE_REACH]
    return _named_as_a_function(window, text[start:end])


def _held_names(text: str, names: Any, exports_denied: bool = False) -> list[tuple[str, str, str]]:
    """``(kind, key, shown)`` of each name the run holds that ``text`` writes, once each:
    an API in any spelling an answer may hold it in (``RunNames.api_key``) or an export
    by its name as the ledger writes it, one spelled like a word of prose ("connect",
    "Sleep", "run") only as code or beside a word saying it is a function
    (``function_map._named_as_a_function``); every export where
    ``exports_denied`` (a negated clause denies something of what it writes with the word
    the export table is held under) and the text names none ("Which export the loader
    calls is not established"); a decoded text by its quoted words. Each occurrence is
    read where it stands, so the text is walked once."""
    from malspark.agents.function_map import _WORD_NAME
    from malspark.analysis.function_index_reads import WRITTEN_NAME, plain_name

    # Each name's key and words, by its kind and the spelling the text writes it in.
    out: dict[tuple[str, str], tuple[str, str]] = {}
    done: set[str] = set()
    for match in WRITTEN_NAME.finditer(text):
        written = match.group(0)
        # The word alone; an import by ordinal is no word without its library.
        token = written if "!" in written else match.group(1)
        if token in done:
            # Each word is read until it is found: a name written many times is one name.
            continue
        key = names.api_key(written)
        api = names.apis.get(key)
        export = names.exports.get(token)
        prose = bool(_WORD_NAME.fullmatch(token))
        cued: bool | None = None
        if api is not None and ("api", token.lower()) not in out:
            own = api.name.rpartition("!")[2]
            if prose or plain_name(written, names.libraries).rpartition("!")[2] != own:
                cued = _named_here(text, match.start(), match.end(1))
            if cued is not False and (cued or not prose):
                same = token.lower() == api.name.lower()
                out[("api", token.lower())] = (key, api.name if same else token)
        if export is not None and ("export", hex(export.address)) not in out:
            if prose and cued is None:
                cued = _named_here(text, match.start(), match.end(1))
            if not prose or cued:
                out[("export", hex(export.address))] = (hex(export.address), token)
        if (api is None or ("api", token.lower()) in out) and (
            export is None or ("export", hex(export.address)) in out
        ):
            done.add(token)
    if exports_denied and names.by_address and not any(kind == "export" for kind, _key in out):
        # The word must be what a clause denies something of: "the export tables of the
        # DLLs" a hash set was not reproduced against is no export of the sample's.
        for address, export in names.by_address.items():
            out.setdefault(("export", hex(address)), (hex(address), ", ".join(export.names)))
    for match in _QUOTED.finditer(text):
        quoted = match.group(1).strip()
        if quoted.lower() in names.texts:
            out.setdefault(("text", quoted.lower()), (quoted.lower(), quoted))
    return [(kind, key, shown) for (kind, _spelled), (key, shown) in out.items()]


@lru_cache(maxsize=256)
def _subject_of(clause: str) -> frozenset[str]:
    """``absence_answers.denied_subject`` of a clause, read once per clause."""
    return denied_subject(clause)


@dataclass(frozen=True)
class _Clause:
    """A negated clause's words, read once for every name its sentence writes: its words
    (lowered), those after its negation, what it denies something of
    (``absence_answers.denied_subject``), its quoted texts and the addresses it names."""

    text: str
    words: frozenset[str]
    after: frozenset[str]
    subject: frozenset[str]
    quoted: frozenset[str]
    addresses: tuple[int, ...]


def _read_clause(clause: str) -> _Clause:
    from malspark.reporting.absence_answers import _NEGATION as NEGATION

    found = NEGATION.search(clause)
    after = clause[found.end() :] if found else ""
    return _Clause(
        text=clause,
        words=frozenset(w.lower() for w in _NAME_TOKEN.findall(clause)),
        after=frozenset(w.lower() for w in _NAME_TOKEN.findall(after)),
        subject=_subject_of(clause),
        quoted=frozenset(m.group(1).strip().lower() for m in _QUOTED.finditer(clause)),
        addresses=tuple(_addresses_named(clause)),
    )


class _Clauses:
    """The negated clauses of a sentence, read once and looked up by word, so a name is
    found in them by its words, never by walking them again (linear in the sentence and
    the names, T-600)."""

    def __init__(self, clauses: Sequence[str]) -> None:
        self.read = [_read_clause(clause) for clause in clauses]
        self.after: set[str] = set()
        self.by_word: dict[str, list[int]] = {}
        self.by_subject: dict[str, list[int]] = {}
        self.by_quote: dict[str, list[int]] = {}
        # The addresses a clause writing a word a text is held under names (T-652).
        self.text_at: dict[int, None] = {}
        # Whether one denies something of what it writes with the word the export table
        # is held under.
        self.exports_denied = False
        for at, clause in enumerate(self.read):
            self.after |= clause.after
            for word in clause.words:
                self.by_word.setdefault(word, []).append(at)
            for word in clause.subject:
                self.by_subject.setdefault(word, []).append(at)
            if any(relation_of(word, ("exported",)) for word in clause.subject):
                self.exports_denied = True
            if any(_writes_kind(word, "text") for word in clause.words):
                for quoted in clause.quoted:
                    self.by_quote.setdefault(quoted, []).append(at)
                self.text_at.update(dict.fromkeys(clause.addresses))

    def data(self, names: Any, sentence: str) -> list[tuple[str, str, str]]:
        """``(kind, key, shown)`` of each routine whose listing names a data address
        ``sentence`` names, where a clause writing a word a text is held under names one
        such address ("The texts at 0xf9a0 and 0xf9b0 are not decoded") and no decoded row
        holds a text at it in any spelling (``RunNames.decoded``): keyed by the routine and
        those addresses, shown as the sentence writes them. A routine's own address is no
        datum; where a decoded row's address and a listing's cannot be told one spelling
        (``RunNames.decoded_reconciled``), nothing is held (T-652)."""
        from malspark.agents.function_map import one_spelling

        if not names.decoded_reconciled():
            return []

        def _held(address: int) -> int | None:
            at = one_spelling(address, names.bases)
            if names.routine_at(at) or names.decoded(at) or at not in names.data_at:
                return None
            return at

        if not any(_held(address) is not None for address in self.text_at):
            return []
        out: dict[int, dict[int, str]] = {}
        for address in dict.fromkeys(_addresses_named(sentence)):
            at = _held(address)
            if at is None:
                continue
            for routine in names.data_at[at]:
                out.setdefault(routine, {})[at] = hex(address)
        return [
            ("data", f"{routine:x}:" + ",".join(f"{at:x}" for at in held), ", ".join(held.values()))
            for routine, held in out.items()
        ]

    def denies(self, kind: str, shown: str) -> bool:
        """Whether a clause denies something of a name: the name stands after its negation
        ("no call to OpenProcess is shown"), or among the words of what it denies
        something of ("the mutex name passed to CreateMutexW is not confirmed"); never a
        name a clause only writes beside a denial of something else ("emulating against the
        CreateMutexW value returned no match"). A decoded text is denied only where the
        clause writes a word it is held under; the export table's word only as what is
        denied something of."""
        if kind == "text":
            return shown.lower() in self.by_quote
        if kind == "export" and self.exports_denied:
            return True
        if any(part.strip().lower() in self.after for part in shown.split(",")):
            return True
        own = content_words(shown.replace(",", " "))
        if not own:
            return False
        rarest = min(own, key=lambda word: len(self.by_subject.get(word, ())))
        return any(own <= self.read[at].subject for at in self.by_subject.get(rarest, ()))


def _bare_clause(clause: str, generic: frozenset[str]) -> bool:
    """Whether a negated clause writes no word of its own but what it denies: its subject
    stands elsewhere in the sentence ("..., the target of the calls in 0x463c, and whether
    a write follows, were not established")."""
    skip = _ABSENCE_PREDICATES | PREPOSITIONS | generic
    return all(_plain_word(word, skip) for word in content_words(clause))


def _plain_word(word: str, skip: frozenset[str]) -> bool:
    """Whether a word says nothing of its own: one of ``skip``, or an address
    (:func:`_addresses_named`: "0x" alone begins none)."""
    return word in skip or bool(_addresses_named(word))


_WORD_CHARACTER = re.compile(r"\w")


def _uncited(text: str) -> str:
    """``text`` without its citations (``composer_pro._CITATIONS``): one written between
    two word characters ("QueryHostMode[ev_0109]is not called") leaves a space, so the
    words around it stay two; one inside a code span ("`Query[ev_0109]HostMode`"), which
    is one name, and any other leave nothing ("… `QueryHostMode` [ev_0109].")."""
    from malspark.reporting.composer_pro import _CITATIONS

    # Where each backtick stands: a citation with an odd number of them before it and one
    # after it stands inside a code span.
    ticks = [at for at, character in enumerate(text) if character == "`"]

    def _cut(match: re.Match[str]) -> str:
        start, end = match.span()
        before = bisect.bisect_left(ticks, start)
        if before % 2 and before < len(ticks):
            return ""
        between = (
            start > 0
            and _WORD_CHARACTER.match(text, start - 1) is not None
            and _WORD_CHARACTER.match(text, end) is not None
        )
        return " " if between else ""

    return _CITATIONS.sub(_cut, text)


def name_readings(
    sentence: str, previous: str, names: Any, generic: frozenset[str] = frozenset()
) -> list[NameReading]:
    """Each name the run holds that a negated sentence writes, each read as the model's to
    answer against the ledger's fact (T-600).

    A sentence denying nothing, or denying what a run saw (``absence_answers.set_in_a_run``:
    "was not observed at run time"), names nothing here: the ledger's code facts do not
    speak of a run. A sentence is held where a negated clause denies something of a name it
    writes (:meth:`_Clauses.denies`), or where a negated clause writes nothing of its own but
    what it denies (:func:`_bare_clause`), its subject the rest of the sentence; it is then
    held on every name it writes ("No call to A, B or C is shown"). A negated
    sentence naming no name the run holds and no address that opens pointing back ("These
    names are shown only as resolved; the code does not show them being called") is held on
    the names of the sentence before it: what "them" is the model reads. It is so held only
    where its denial is of what it points back to: a negated clause writes a word pointing
    back, or denies something of no subject of its own (``absence_answers.denied_subject``:
    "They serve the lookup, not a shadow-copy routine"); "It resolves the hashes, so the
    working API set is not in the import table" denies something of its own. Code decides
    nothing of a reading: each is a question for the model, with the fact shown. A name
    written as a call ("`connect()` is not called") is read as the name: the empty
    parentheses after it close no clause. Both sentences are read without their citations:
    an entry id in brackets, wherever it stands, cuts no clause and writes no name. The
    reading keeps the sentence as written. Linear in the sentence and the names: the
    sentence is read once, and a name is found in its clauses by its own words."""
    uncited = _uncited(sentence).strip()
    clauses = negated_clauses(_CALL_MARKS.sub("", uncited))
    if not clauses or set_in_a_run(uncited):
        return []
    read = _Clauses(clauses)
    bare = any(_bare_clause(clause, generic) for clause in clauses)
    written = _held_names(uncited, names, read.exports_denied)
    # A data address is held only where the clause denying a text names it (T-652).
    data = read.data(names, uncited) if names.data_at else []
    if any((bare and kind != "text") or read.denies(kind, shown) for kind, _key, shown in written):
        # Held on every name it writes: where a list of names is cut into clauses is no
        # reading of which of them the denial is of.
        return [NameReading(sentence, *name) for name in (*written, *data)]
    if data:
        return [NameReading(sentence, *name) for name in data]
    opening = next(iter(clauses_of(uncited)), "").strip()
    if (
        previous
        and _POINTS_BACK.match(opening)
        and any(_POINTS_BACK.search(clause.text) or not clause.subject for clause in read.read)
        and not _held_names(uncited, names)
        and not _addresses_named(uncited)
    ):
        # Only the names the sentence before writes: what "them" stands for is the model's.
        before = _uncited(previous)
        return [NameReading(sentence, *name, back=True) for name in _held_names(before, names)]
    return []


def _slot_noted(line: str, slots: dict[int, str], bases: Sequence[int]) -> str:
    """A listing's line with the API each slot it writes resolves to named after it."""
    from malspark.agents.function_map import one_spelling

    said = [
        f"{m.group(0)} = {slots[at]}"
        for m in _LINE_HEX.finditer(line)
        if (at := one_spelling(int(m.group(1), 16), bases)) in slots
    ]
    return f"{line}  /* {'; '.join(dict.fromkeys(said))} */" if said else line


def _call_lines(
    code: str, words: Sequence[str], slots: dict[int, str], bases: Sequence[int]
) -> str:
    """The lines of a routine's listing naming any of ``words`` (a slot's hex digits in any
    spelling, an API's name), each with the line on either side, the slots each line
    writes named (:func:`_slot_noted`), within :data:`_LISTING_CHARS` with each gap
    counted; ``""`` where no line names one."""
    lines = code.splitlines()
    lowered = [w.lower() for w in words if w]
    hits = [i for i, line in enumerate(lines) if any(_names_word(line.lower(), w) for w in lowered)]
    if not hits:
        return ""
    keep: list[int] = []
    used = 0
    for hit in hits:
        for index in (hit - 1, hit, hit + 1):
            if not 0 <= index < len(lines) or index in keep:
                continue
            line = _slot_noted(_line_window(lines[index], lowered), slots, bases)
            if used + len(line) + 1 > _LISTING_CHARS:
                break
            keep.append(index)
            lines[index] = line
            used += len(line) + 1
    shown: list[str] = []
    previous = -1
    for index in sorted(keep):
        if index - previous > 1:
            shown.append(f"[… {index - previous - 1} lines …]")
        shown.append(lines[index])
        previous = index
    if previous < len(lines) - 1:
        shown.append(f"[… {len(lines) - 1 - previous} lines …]")
    return "\n".join(shown)


@dataclass
class _NameFact:
    """A ``ledger.N`` fact's parts before its id is given."""

    text: str
    qualifier: str
    cites: frozenset[str]
    rows: tuple[str, ...]
    values: tuple[str, ...]
    addresses: frozenset[int] = frozenset()


# What is said where the run holds no function index answer at all.
NO_INDEX_READ = "no function index was read"
_INDEX_ENTRIES_SHOWN = 6


def _no_index_read(names: Any, ids: bool) -> str:
    """Why no routine of a function index was read: none was asked for, or what became of
    the answers there are."""
    missing = names.index_reads.missing(ids=ids)
    return f"no routine of a function index was read ({missing})" if missing else NO_INDEX_READ


def _how_index_read(names: Any) -> str:
    """How an index of another form than the pack's rows was read, and what is not kept of
    the others; ``""`` where the pack's own rows are read whole and every other answer was
    read to its last line. The entries are named only where they are not the ones the
    sentence names as the index already; an index whole for its own answers alone is said
    to be theirs."""
    from malspark.analysis.function_index_reads import ANSWERS_INDEX

    reads = names.index_reads
    entries = ", ".join(dict.fromkeys(read.entry for read in reads.used()))
    said = reads.said(ids=entries != names.index_entry)
    missing = reads.missing()
    unread = f"; no routine was read from {missing}" if missing else ""
    if reads.odd:
        unread += f"; a routine's line could not be read in {reads.odd_lines()}"
    if not said:
        return unread
    whose = ANSWERS_INDEX if reads.complete() and not names.index_whole else "it"
    return f"; {whose} was {said}{unread}"


def _index_entries(names: Any) -> str:
    """The function index's entries as a sentence names them: the first few, the rest counted."""
    every = names.index_entry.split(", ")
    more = len(every) - _INDEX_ENTRIES_SHOWN
    shown = ", ".join(every[:_INDEX_ENTRIES_SHOWN])
    return f"{shown} and {more} more" if more > 0 else shown


def _index_named(names: Any, routines: Iterable[int]) -> str:
    """The entries whose index rows list ``routines``."""
    held = names.row_entry
    return ", ".join(dict.fromkeys(held.get(at) or _index_entries(names) for at in routines))


def _no_call_listed(name: str, names: Any, said: Sequence[str]) -> tuple[str, str]:
    """What is stated of an API no routine is listed calling, and the clause printed of it.

    Both speak for what the index lists: of an index read in part, the routines it lists;
    with none read, only that is said, and why: a listing may still show the call. An index
    read in another form than the pack's rows is said with its entries, who read it and what
    that form lacks."""
    also = f"; {'; '.join(said)}" if said else ""
    if not names.index_entry:
        return (
            f"{quoted_value(name)}: {_no_index_read(names, True)}, so none lists whether a "
            f"routine calls it{also}",
            f"{_no_index_read(names, False)}, so none lists whether a routine calls "
            f"{_sample_text(name)}",
        )
    part = "" if names.index_whole else " among the routines it lists"
    if part and names.index_reads.used():
        part = " among the routines read from it"
    return (
        f"{quoted_value(name)}: the function index ({_index_entries(names)}) lists no call to it"
        f"{part}{_how_index_read(names)}{also}",
        f"the function index lists no call to {_sample_text(name)}{part}",
    )


# A clause :func:`_no_call_listed` prints of one name: what it says before and after the name.
_ONE_NAME = re.compile(
    r"(?P<head>(?:no function index was read|no routine of a function index was read \(.*\)), "
    r"so none lists whether a routine calls |the function index lists no call to )"
    r"(?P<name>.+?)(?P<tail> among the routines (?:it lists|read from it))?",
    re.DOTALL,
)


def _joined_clauses(clauses: Iterable[str]) -> str:
    """The clauses in order, those that say the same of several names as one naming each."""
    said: dict[tuple[str, str], list[str]] = {}
    for clause in dict.fromkeys(clauses):
        one = _ONE_NAME.fullmatch(clause)
        if one is None:
            said[(clause, "")] = []
        else:
            said.setdefault((one["head"], one["tail"] or ""), []).append(one["name"])
    return "; ".join(
        head + " or ".join(filter(None, (", ".join(names[:-1]), *names[-1:]))) + tail
        for (head, tail), names in said.items()
    )


# What a report written before wrote in a clause: "ev_0003 lists the code of" for the ledger,
# and an unread callee's clause without the answers it speaks of.
_CLAUSE_BEFORE = re.compile(r"\bev_\w+ lists? (?=the code of |only part of the code )")
_CLAUSE_SINCE = " in the answers read as code"


def _carries_clause(text: str, clause: str) -> bool:
    """Whether ``text`` says ``clause`` already as it is printed, now or in a report written
    before, alone or among the names of a joined one."""
    text = _CLAUSE_BEFORE.sub("the ledger lists ", text.lower())
    clause = clause.lower().removesuffix(_CLAUSE_SINCE)
    one = _ONE_NAME.fullmatch(clause)
    if one is None:
        return clause in text
    head, name, tail = (re.escape(one[part] or "") for part in ("head", "name", "tail"))
    # The name whole: one that begins another name is not said by it.
    before, after = r"(?:[^;\[]*(?:, | or ))?", r"(?:(?:, | or )[^;\[]*)?"
    named = rf"{head}{before}{name}(?!\w){after}{tail}"
    return re.search(named, text) is not None


def _api_fact(
    key: str, names: Any, listed: dict[int, tuple[str, ...]], entries: dict[str, Any]
) -> _NameFact | None:
    """What the ledger holds of an API: the routines the index lists calling it and through
    which slot, with the call lines of the listed ones; else that it lists no call
    (:func:`_no_call_listed`), and where the API is resolved or imported."""
    from malspark.agents.function_map import address_spellings

    held = names.apis.get(key)
    if held is None:
        return None
    bases = names.bases
    routines: dict[int, int | None] = {}
    listing: dict[int, str] = {}
    sources: dict[str, None] = {}
    for call in held.calls:
        routines.setdefault(call.routine, call.slot)
        listing.setdefault(call.routine, call.entry or names.index_entry)
        sources.update(dict.fromkeys(call.named_by))
    rows: list[str] = []
    listings: list[str] = []
    index = names.index_entry
    if routines:
        shown = list(routines.items())[:_CALLERS_SHOWN]
        index = ", ".join(dict.fromkeys(listing[routine] for routine, _slot in shown))
        where = ", ".join(
            f"the routine at {_offsets([routine], bases)}"
            + (f" through the slot at {_offsets([slot], bases)}" if slot is not None else "")
            for routine, slot in shown
        )
        more = len(routines) - len(shown)
        head = (
            f"{quoted_value(held.name)}: the function index ({index}) lists a call to it from "
            f"{where}" + (f"; and {more} more routines" if more > 0 else "")
        )
        qualifier = (
            f"the function index lists a call to {_sample_text(held.name)} from the routine at "
            f"{_offsets([r for r, _slot in shown], bases)}"
        )
        for routine, slot in shown:
            if len(listings) >= _CALL_LISTINGS or routine not in listed:
                continue
            code = _routine_code(entries, routine, listed[routine], bases)
            words = names.written(key)
            if slot is not None:
                words.extend(f"{s:x}" for s in address_spellings(slot, bases) if s >= 0x1000)
            lines = _call_lines(code, words, names.slots, bases) if code.strip() else ""
            if not lines:
                continue
            ids = ", ".join(sorted(_ids(listed[routine])))
            listings.append(
                f"{ids} {'lists' if len(_ids(listed[routine])) == 1 else 'list'} the code of "
                f"the routine at {_offsets([routine], bases)}: {quoted_value(lines)}"
            )
            rows.extend(line for line in lines.splitlines() if not line.startswith("[…"))
            sources.update(dict.fromkeys(listed[routine]))
    else:
        said = []
        if held.resolved_in:
            said.append(
                "it lists it resolved in the routine at "
                + _offsets(list(held.resolved_in)[:_CALLERS_SHOWN], bases)
            )
        if held.imported:
            said.append(f"{', '.join(sorted(_ids(held.imported)))} list it imported")
        head, qualifier = _no_call_listed(held.name, names, said)
        sources.update(held.resolved)
        sources.update(held.imported)
    text = "; ".join([head, *listings])
    return _NameFact(
        text=text,
        qualifier=qualifier,
        cites=_ids([index, *sources]),
        rows=(head, *rows),
        values=(held.name,),
        addresses=_spelled_both(routines, bases),
    )


def _export_fact(
    key: str, names: Any, listed: dict[int, tuple[str, ...]], entries: dict[str, Any]
) -> _NameFact | None:
    """What the ledger holds of an export: the names at its address and the entries listing
    them, the callees the index lists (and theirs), and its listing where an entry lists it."""
    address = int(key, 16)
    export = names.by_address.get(address)
    if export is None:
        return None
    bases = names.bases
    said = ", ".join(quoted_value(n) for n in export.names)
    head = (
        f"the export table ({', '.join(sorted(_ids(export.entries)))}) names {said} at "
        f"{_offsets([address], bases)}"
    )
    parts = [head]
    cites: dict[str, None] = dict.fromkeys(export.entries)
    callees = list(names.callees.get(address, ()))[:_CALLEES_SHOWN]
    if callees:
        nested = []
        for callee in callees:
            theirs = list(names.callees.get(callee, ()))[:_CALLEES_SHOWN]
            nested.append(
                _offsets([callee], bases)
                + (f" (which calls {_offsets(theirs, bases)})" if theirs else "")
            )
        index = _index_named(names, [address])
        parts.append(f"the function index ({index}) lists it calling {', '.join(nested)}")
        cites[index] = None
    if address in listed:
        code = _routine_code(entries, address, listed[address], bases)
        if code.strip():
            shown = code if len(code) <= _EXPORT_LISTING_CHARS else code[:_EXPORT_LISTING_CHARS]
            cut = (
                f" [shown in part: {len(shown)} of {len(code)} characters]" if shown != code else ""
            )
            ids = sorted(_ids(listed[address]))
            parts.append(
                f"{', '.join(ids)} {'lists' if len(ids) == 1 else 'list'} its code: "
                f"{quoted_value(shown)}{cut}"
            )
            cites.update(dict.fromkeys(listed[address]))
    qualifier = (
        f"the export table names {', '.join(export.names)} at {_offsets([address], bases)}"
        + (f", which calls {_offsets(callees, bases)}" if callees else "")
    )
    return _NameFact(
        text="; ".join(parts),
        qualifier=qualifier,
        cites=_ids(cites),
        rows=tuple(parts),
        values=export.names,
        addresses=_spelled_both([address], bases),
    )


def _text_fact(key: str, names: Any) -> _NameFact | None:
    """What the ledger holds of a decoded or plain text: the routines the index ties it to,
    and the entries it rests on."""
    held = names.texts.get(key)
    if held is None:
        return None
    bases = names.bases
    index = _index_named(names, list(held.routines)[:_CALLERS_SHOWN])
    head = (
        f"{quoted_value(held.text)}: the function index ({index}) ties it to the "
        f"routine at {_offsets(list(held.routines)[:_CALLERS_SHOWN], bases)}"
        + (f", from {', '.join(sorted(_ids(held.sources)))}" if _ids(held.sources) else "")
    )
    return _NameFact(
        text=head,
        qualifier=(
            f"the function index ties the text {quoted_value(_sample_text(held.text))} to the "
            f"routine at {_offsets(list(held.routines)[:_CALLERS_SHOWN], bases)}"
        ),
        cites=_ids([index, *held.sources]),
        rows=(head,),
        values=(held.text,),
        addresses=_spelled_both(held.routines, bases),
    )


# How many data addresses, and texts, a fact of a routine's data names at most; the rest
# are counted.
_DATA_SHOWN = 6
_TEXTS_SHOWN = 6


def _hold_listed_data(names: Any, found: LedgerFacts, entries: dict[str, Any]) -> None:
    """Each data address the listing of a routine an entry lists names after a data label a
    source declares (``undeclared_tools.declared_labels``), held on ``names``
    (``ledger_entities.hold_data``, T-652). Each batch answer is read once."""
    from malspark.agents.function_map import one_spelling
    from malspark.core.undeclared_tools import declared_labels
    from malspark.pipeline.validation import _batch_listings
    from malspark.reporting.ledger_entities import hold_data

    prefixes = declared_labels().data
    batches: dict[str, dict[int, str]] = {}
    for routine in found.listed:
        code = ""
        for entry_id in routine.listed_in:
            if entry_id not in batches:
                entry = entries.get(entry_id)
                output = str(_field(entry, "output") or "") if entry is not None else ""
                shown, listings = _batch_listings(output)
                batches[entry_id] = (
                    {one_spelling(k, names.bases): c for k, c in listings.items()} if shown else {}
                )
            code = batches[entry_id].get(routine.address, "")
            if code:
                break
        if not code:
            # A single listing answered for the routine alone.
            code = _routine_code(entries, routine.address, routine.listed_in, names.bases)
        if code.strip():
            hold_data(names, routine.address, code, routine.listed_in, prefixes)


def _more(listed: str, more: int) -> str:
    """``listed``, and the count of what a cap left out."""
    return f"{listed} and {more} more" if more > 0 else listed


def _calls_said(called: Sequence[int], data: int, bases: Sequence[int]) -> str:
    """How the lines naming ``data`` addresses name the routines ``called``: one routine on a
    line naming each address, or several among the lines naming them, the first
    :data:`_CALLEES_SHOWN` and the count of the rest."""
    if not called:
        return ""
    if len(called) == 1:
        each = "" if data == 1 else ", each"
        return f"{each} on a line that calls the routine at {_offsets(list(called), bases)}"
    shown = list(called)[:_CALLEES_SHOWN]
    listed = _more(_offsets(shown, bases), len(called) - len(shown))
    return f" on one or more lines that call the routines at {listed}"


def _no_text_tied(names: Any, routine: int) -> str:
    """What the function index says of a routine it writes no text for: that it ties none to
    it, that its row counts strings and writes none, that it holds nothing of its own, or
    that no row of it was read."""
    if counted := names.strings_counted.get(routine):
        return (
            f"that routine's line in the function index ({counted}) counts its strings and does "
            "not write them"
        )
    if routine not in names.rows:
        if bare := names.rows_bare.get(routine):
            return f"the function index ({bare}) lists no string for that routine"
        if names.index_cut:
            return (
                f"no row of that routine was read from the function index "
                f"({_index_entries(names)}), so whether it ties a text to it is not known"
            )
    return f"the function index ({_index_named(names, [routine])}) ties no text to that routine"


def _text_at_fact(key: str, names: Any) -> _NameFact | None:
    """What the ledger holds of data addresses a routine's listing names (``key``: the routine
    and the addresses) that no decoded row holds a text at: the routines its lines naming
    each call, the texts the function index ties to the routine, and that no decoded row
    holds a text at them (T-652). A line naming a datum and a routine is what the ledger
    holds, never that the datum is passed to it; nor which text is stored where. Each list
    a cap cuts counts the rest."""
    head_key, _, held_key = key.partition(":")
    routine = int(head_key, 16)
    ref = names.refs_of.get(routine)
    if ref is None or not names.decoded_reconciled():
        return None
    bases = names.bases
    every = [int(a, 16) for a in held_key.split(",") if a]
    every = [a for a in every if a in ref.addresses and not names.decoded(a)]
    data = every[:_DATA_SHOWN]
    if not data:
        return None
    more = len(every) - len(data)
    # The addresses by the routines the lines naming them call, in the order read.
    by_callee: dict[tuple[int, ...], list[int]] = {}
    for address in data:
        by_callee.setdefault(tuple(ref.addresses[address]), []).append(address)
    groups = list(by_callee.items())
    named = "; ".join(
        "names the data at "
        + _more(_offsets(at, bases), more if i == len(groups) - 1 else 0)
        + _calls_said(to, len(at), bases)
        for i, (to, at) in enumerate(groups)
    )
    keys = names.texts_of.get(routine, ())
    texts = [names.texts[k] for k in keys[:_TEXTS_SHOWN]]
    tied = _more(
        ", ".join(
            quoted_value(t.text)
            + (f" ({', '.join(sorted(_ids(t.sources)))})" if _ids(t.sources) else "")
            for t in texts
        ),
        len(keys) - len(texts),
    )
    listed = ", ".join(sorted(_ids(ref.listed_in)))
    head = f"the routine at {_offsets([routine], bases)} {named} ({listed})"
    index = (
        f"the function index ({_index_named(names, [routine])}) ties to that routine the texts "
        f"{tied}"
        if texts
        else _no_text_tied(names, routine)
        if names.index_entry
        else ""
    )
    decoded = ", ".join(sorted(_ids(names.decoded_entries)))
    tail = f"no decoded row holds a text at {_more(_offsets(data, bases), more)}" + (
        f" ({decoded})" if decoded else ""
    )
    rows = tuple(part for part in (head, index, tail) if part)
    one = len(bases) == 1
    return _NameFact(
        text="; ".join(rows),
        qualifier=tail.split(" (", 1)[0],
        cites=_ids(
            [names.index_entry, *ref.listed_in, *names.decoded_entries]
            # The answer that says the routine holds nothing may be no index named.
            + ([] if texts or routine in names.rows else [names.rows_bare.get(routine, "")])
            + [source for t in texts for source in t.sources]
        ),
        rows=rows,
        values=tuple(hex(a - bases[0]) if one and a >= bases[0] else hex(a) for a in data),
        addresses=_spelled_both([routine, *data], bases),
    )


# An address as a sentence writes it in hex: only such a word is read for a strings row.
_HEX_WORD = re.compile(r"0x([0-9a-fA-F]+)")
# A hex word the sentence states as a file offset: "file offset" right before it.
_FILE_OFFSET_BEFORE = re.compile(r"\bfile[\s-]+offset\s*(?:of\s+)?$", re.IGNORECASE)


def _strings_named(sentence: str, names: Any) -> list[tuple[str, str, str]]:
    """``(kind, key, shown)`` of each address ``sentence`` writes as a hex word at which a
    strings row of the ledger starts (``RunNames.strings_at``): read against each file's
    layout as a virtual address and as an offset from the image base
    (``Layout.rvas_of``), keyed by that offset and the file, shown as the sentence writes
    it. A hex word the sentence states as a file offset ("file offset 0x4410") is placed
    as one, through the file's section table (``Layout.rva_of_offset``), and never read
    as an address; one no section places names no row. One look per address and file."""
    if not names.strings_at:
        return []
    as_offset: set[int] = set()
    as_address: set[int] = set()
    for match in _HEX_WORD.finditer(sentence):
        stated = _FILE_OFFSET_BEFORE.search(sentence[: match.start()])
        (as_offset if stated else as_address).add(int(match.group(1), 16))
    out: dict[str, str] = {}
    for address in dict.fromkeys(_addresses_named(sentence)):
        if address not in as_offset | as_address:
            continue
        for file, layout in names.layouts.items():
            readings = list(layout.rvas_of(address)) if address in as_address else []
            placed = layout.rva_of_offset(address) if address in as_offset else None
            if placed is not None:
                readings.append(placed)
            for rva in dict.fromkeys(readings):
                if (file, rva) in names.strings_at:
                    out.setdefault(f"{rva:x}" + (f":{file}" if file else ""), hex(address))
    return [("string", key, shown) for key, shown in out.items()]


def _denies_something(sentence: str) -> bool:
    """Whether ``sentence`` denies something a run's code facts may speak of, as
    :func:`name_readings` reads a sentence: a negated clause, not set in what a run saw."""
    uncited = _uncited(sentence).strip()
    return bool(negated_clauses(_CALL_MARKS.sub("", uncited))) and not set_in_a_run(uncited)


def _string_fact(key: str, names: Any) -> _NameFact | None:
    """What the ledger holds at an address a sentence names (``key``: its offset from the
    image base, and the file where it is not the sample): the texts strings rows state
    there, each with the entries stating it, and the file offset the row was read at and
    the section the file's own section table places it in (T-749). Each list a cap cuts
    counts the rest."""
    head_key, _, file = key.partition(":")
    rva = int(head_key, 16)
    placed = names.strings_at.get((file, rva))
    layout = names.layouts.get(file)
    if not placed or layout is None:
        return None
    texts: dict[str, dict[str, None]] = {}
    for row in placed:
        texts.setdefault(row.text, {})[row.entry] = None
    shown = list(texts.items())[:_TEXTS_SHOWN]
    listed = _more(
        ", ".join(
            quoted_value(_capped(text)) + f" ({', '.join(sorted(_ids(ids)))})"
            for text, ids in shown
        ),
        len(texts) - len(shown),
    )
    first = placed[0]
    where = f"offset {hex(rva)}" + (f" of {file}" if file else "")
    head = (
        f"the ledger holds {'a string' if len(texts) == 1 else 'strings'} at {where}: {listed}, "
        f"its row read at file offset {hex(first.offset)} in section {first.section}"
    )
    said = ", ".join(quoted_value(_sample_text(text)) for text, _ids_of in shown)
    bases = layout.bases
    return _NameFact(
        text=head,
        qualifier=f"the ledger holds {said} at {where}",
        cites=_ids([entry for _text, ids in shown for entry in ids]),
        rows=(head,),
        values=(*(text for text, _ids_of in shown), hex(rva)),
        addresses=frozenset({rva, *(rva + base for base in bases[:1] if len(bases) == 1)}),
    )


def _name_passages(
    passages: Sequence[Passage],
    names: Any,
    found: LedgerFacts,
    entries: dict[str, Any],
    generic: frozenset[str],
) -> tuple[list[Passage], list[NameReading]]:
    """The ``ledger.N`` facts of the names the writable passages' negated sentences write,
    each held on them (:func:`name_readings`), and every reading made.

    One fact per name, shared by every sentence naming it, filled for the conclusion
    and the limitations first, then for the value cells and capability bullets, and then
    in passage order within :data:`_NAMES_PER_QUESTION` characters; a
    name past it is not shown, its sentences not held on it, and the count is said. A
    sentence held this way is answered as a held absence of the body is (or as every
    closing sentence is): code decides none of them. The data addresses the listings name
    are read first (:func:`_hold_listed_data`, T-652). An address any sentence writes at
    which a strings row starts is shown its row (:func:`_string_fact`), a negated sentence
    held on it (T-749); the facts only shown, for a sentence denying nothing, are built
    after every fact a sentence is held on, so the budget never takes a held one's."""
    _hold_listed_data(names, found, entries)
    listed = {routine.address: routine.listed_in for routine in found.listed}
    # The conclusion and the limitations first, then the fields answered whole (a value
    # cell, a capability bullet), then the rest: a cell or bullet never takes a closing
    # sentence's fact (T-600).
    ordered = sorted(
        (p for p in passages if _writable(p)),
        key=lambda p: 0 if p.closing and not p.whole else 1 if p.whole else 2,
    )
    made: dict[tuple[str, str], str | None] = {}
    out: list[Passage] = []
    # The sentences each fact speaks to, by its id, in the order they are read: set on
    # the facts once every sentence is read, so each costs one look.
    speaks: dict[str, dict[str, None]] = {}
    # The spellings the sentences write each fact's API in.
    spelled: dict[str, dict[str, None]] = {}
    readings: list[NameReading] = []
    used = 0
    left = 0

    def _fact(kind: str, key: str, sentence: str) -> str | None:
        nonlocal used, left
        if (kind, key) in made:
            fid = made[(kind, key)]
            if fid is not None:
                speaks[fid][sentence] = None
            return fid
        built = (
            _api_fact(key, names, listed, entries)
            if kind == "api"
            else _export_fact(key, names, listed, entries)
            if kind == "export"
            else _text_at_fact(key, names)
            if kind == "data"
            else _string_fact(key, names)
            if kind == "string"
            else _text_fact(key, names)
        )
        if built is None or not built.cites:
            made[(kind, key)] = None
            return None
        if used + len(built.text) > _NAMES_PER_QUESTION:
            left += 1
            made[(kind, key)] = None
            return None
        used += len(built.text)
        fid = f"ledger.{len(out) + 1}"
        out.append(
            Passage(
                id=fid,
                # What the fact is: a string fact is shown for any sentence naming the
                # address, every other fact for a sentence that denies something.
                label=(
                    "what the run's answers hold at an address a sentence names"
                    if kind == "string"
                    else "what the run's answers hold of a name a sentence denies something of"
                ),
                text=built.text,
                kind=FACT,
                cites=built.cites,
                addresses=built.addresses,
                qualifier=built.qualifier,
                names=built.values,
                row_texts=built.rows,
                row_values=built.values,
            )
        )
        speaks[fid] = {sentence: None}
        made[(kind, key)] = fid
        return fid

    # The facts of strings rows a sentence denying nothing names: built once every fact a
    # sentence is held on is, so a held denial never loses its fact to the budget.
    shown_only: list[tuple[str, str, str]] = []
    for passage in ordered:
        previous = ""
        named: dict[str, list[str]] = {}
        for sentence in _sentences_of(passage.text):
            found_here = name_readings(sentence, previous, names, generic)
            previous = sentence
            readings.extend(found_here)
            for reading in found_here:
                fid = _fact(reading.kind, reading.key, sentence)
                if fid is not None:
                    named.setdefault(sentence, []).append(fid)
                    if reading.kind == "api":
                        spelled.setdefault(fid, {})[reading.shown] = None
            # The strings rows at the addresses it names: shown for any sentence, held on a
            # negated one only, as a denial of a name is (T-749).
            strings = [NameReading(sentence, *name) for name in _strings_named(sentence, names)]
            readings.extend(strings)
            denies = bool(strings) and _denies_something(sentence)
            for reading in strings:
                if not denies:
                    shown_only.append((reading.kind, reading.key, sentence))
                    continue
                fid = _fact(reading.kind, reading.key, sentence)
                if fid is not None:
                    named.setdefault(sentence, []).append(fid)
        if not named:
            continue
        passage.ledger_named = tuple((s, tuple(dict.fromkeys(ids))) for s, ids in named.items())
        if not passage.closing:
            passage.absences = tuple(dict.fromkeys([*passage.absences, *named]))
        passage.held = tuple(dict.fromkeys([*passage.held, *named]))
    for kind, key, sentence in shown_only:
        _fact(kind, key, sentence)
    for fact in out:
        fact.speaks_to = tuple(speaks[fact.id])
        fact.names = tuple(dict.fromkeys([*fact.names, *spelled.get(fact.id, ())]))
    if left:
        out.append(
            Passage(
                id=NAMES_LEFT_ID,
                label="facts of names not shown",
                text=(
                    f"{left} {'name' if left == 1 else 'names'} the ledger holds not shown: "
                    f"budget ({_NAMES_PER_QUESTION} characters of such facts per question); a "
                    "sentence held only on them is not held"
                ),
                kind=FACT,
            )
        )
    return out, readings


# How a listed routine's code was read, in the facts' words.
_LISTED_AS = "decompiled or disassembled"


def listed_routine_clause(routine: str, in_part: str = "") -> str:
    """The clause a section 5 sentence qualified on a listed routine gains, in its words:
    ``in_part`` is how much of its code is kept, where no entry keeps it whole."""
    some = f"only part of the code ({in_part})" if in_part else "the code"
    return f"the ledger lists {some} of the routine at {routine} ({_LISTED_AS})"


def unread_callee_clause(routine: str, callers: str, plural: str) -> str:
    """The clause a section 5 sentence qualified on an unread callee gains, in its words.

    The renderers read it back by these words (``renderers.prose_forms``) to
    print a long caller list as a list.
    """
    return (
        f"the routine at {routine}, called by the read {plural} at {callers}, has no listed "
        "code (decompiled or disassembled) in the answers read as code"
    )


def _ledger_passages(
    entries: Sequence[Any],
    shown: Sequence[Passage],
    found: LedgerFacts | None = None,
    also: Iterable[int] = (),
) -> list[Passage]:
    """The ledger's facts as passages: the unread callees, the listed routines, then each
    failed call answered later.

    An unread callee is a fact of its own where a passage shown names its
    address; the ones no passage names are one count, citing nothing: a
    routine no passage names bears on no sentence by its address, and listing
    each one per caller cost the prompt more than every fact of its own. A
    routine whose code an entry lists is a fact only where a passage shown
    names it in a sentence that, or whose next sentence, calls code not read or
    not in the evidence (:func:`_said_unread`): it bears on such a sentence
    (T-494) and on no other, and every read routine a passage names would be
    most of the prompt; a routine a closing passage names (``also``) is one too, as every
    closing sentence is answered (T-568). Which passage a fact bears on is the model's call.
    The addresses are the
    platform's own; a tool's name is the run's record of a server's word, one
    quoted value. ``found`` is what the ledger's facts were read as, read here
    when not given.
    """
    from malspark.reporting.agreement_facts import ledger_facts, spelled

    if not entries:
        return []
    if found is None:
        found = ledger_facts(entries)
    bases = found.image_bases
    named = _named_addresses(shown)
    out: list[Passage] = []
    left = 0
    for unread in found.unread:
        cites = _ids([*unread.read_in, *unread.stated_in])
        if _spelled_both([unread.address], bases) & named:
            plural = "routine" if len(unread.callers) == 1 else "routines"
            out.append(
                Passage(
                    id=f"unread.{len(out) + 1}",
                    label="routine a read routine calls whose code no answer read as code lists",
                    # The entries that read the callers and state the calls are
                    # the passage's citations, listed beside it.
                    text=(
                        f"{spelled(unread.address, bases)} is called by the read {plural} at "
                        f"{_offsets(unread.callers, bases)}; {_NOT_LISTED}"
                    ),
                    kind=FACT,
                    cites=cites,
                    addresses=_spelled_both([unread.address, *unread.callers], bases),
                    on_absence=True,
                    qualifier=unread_callee_clause(
                        _offsets([unread.address], bases), _offsets(unread.callers, bases), plural
                    ),
                )
            )
            continue
        left += 1
    if left:
        out.append(
            Passage(
                id=f"unread.{len(out) + 1}",
                label="routines read routines call whose code no answer read as code lists",
                text=(
                    f"{left} more {'routine' if left == 1 else 'routines'} that read routines "
                    f"call, none of them named by a passage; for each, {_NOT_LISTED}"
                ),
                kind=FACT,
            )
        )
    listed_facts = 0
    said_unread = _said_unread(shown) if found.listed else set()
    if found.listed:
        said_unread |= _spelled_both(also, bases)
    for listed in found.listed:
        cites = _ids(listed.listed_in)
        if not cites or not _spelled_both([listed.address], bases) & said_unread:
            continue
        ids = ", ".join(sorted(cites))
        verb = "lists" if len(cites) == 1 else "list"
        listed_facts += 1
        out.append(
            Passage(
                id=f"listed.{listed_facts}",
                label="routine whose code an entry lists",
                text=(
                    f"{spelled(listed.address, bases)}: {ids} {verb} "
                    + (
                        f"only part of its code ({listed.in_part}; {_LISTED_AS})"
                        if listed.in_part
                        else f"its code ({_LISTED_AS})"
                    )
                ),
                kind=FACT,
                cites=cites,
                addresses=_spelled_both([listed.address], bases),
                on_absence=True,
                qualifier=listed_routine_clause(_offsets([listed.address], bases), listed.in_part),
                lists_code=True,
            )
        )
    for index, link in enumerate(found.answered, 1):
        out.append(
            Passage(
                id=f"answered.{index}",
                label="failed call answered by a later call for the same address",
                text=(
                    f"{link.failed} ({quoted_value(link.failed_tool)}) for "
                    f"{spelled(link.address, bases)} failed; the later call {link.answered} "
                    f"({quoted_value(link.answered_tool)}) for the same address answered"
                    # The call the run summary names as its redo (``redone_calls.redo_map``).
                    + (", asking the same question again" if link.redone else "")
                ),
                kind=FACT,
                cites=_ids([link.failed, link.answered]),
                addresses=_spelled_both([link.address], bases),
                qualifier=(
                    f"a later call for {_offsets([link.address], bases)} answered it"
                    # Read only where the answer is a listing of the code there.
                    + (", so the address was not left unread" if link.answered_lists_code else "")
                ),
            )
        )
    return out


# Words that say a call failed or a reading could not be made: what holds a
# sentence of the limitations paragraph to the ledger's failed calls (T-526).
# Which sentence a fact contradicts is still the model's call.
_SAYS_FAILED = re.compile(
    r"\b(?:failed|fails|failing|errored|impossible)\b"
    r"|\b(?:was|were|is|are)\s+not\s+possible\b"
    r"|\b(?:could|can)\s*not\s+(?:be\s+)?(?:read|run|decompiled?|disassembled?|emulated?|"
    r"listed|lifted|loaded|opened|reached)\b"
    r"|\bdid\s+not\s+(?:run|complete|succeed|answer)\b",
    re.IGNORECASE,
)
# Words that say the call was redone. Read only where no negation stands within
# the three words before it ("never redone", "no later call answered it"), and
# only to tell which sentences are held: a rewrite is decided by what it cites.
# A later call is named as one or by its kind ("its code was read in a later
# disassembly of the same address", haiku13's rewrite of its own limitation).
_SAYS_REDONE = re.compile(
    r"\b(?:redone|redid|re-?ran|re-?run|retried|re-?read|re-?issued|"
    r"later\s+(?:calls?|decompil\w*|disassembl\w*|emulat\w*|listings?)|"
    r"answered\s+later)\b",
    re.IGNORECASE,
)
_NEGATION = frozenset({"no", "not", "never", "without"})
# The words before a redo word read for a negation.
_NEGATION_REACH = 3
# What a call's kind is called in prose, by the start of a word: a sentence
# naming one names every call of that kind.
_KIND_WORDS = {
    "decompil": re.compile(r"\bdecompil\w*", re.IGNORECASE),
    "disassembl": re.compile(r"\bdisassembl\w*", re.IGNORECASE),
    "emulat": re.compile(r"\bemulat\w*", re.IGNORECASE),
}
# A listing named as one of code, which is what a call that lists code is: a
# "process listing" or a "listing of the server's commands" is none.
_CODE_LISTING = re.compile(
    r"\b(?:routine|function|decompiler|disassembly|code)\s+listings?\b"
    r"|\blistings?\s+of\s+(?:the\s+|its\s+|a\s+)?(?:routine|function|code)",
    re.IGNORECASE,
)
# Any listing or lister, which the rewrite check reads as naming a call that
# lists code (``_names_call`` with ``broad``).
_ANY_LISTING = re.compile(r"\blist(?:ing|er)s?\b", re.IGNORECASE)
# Words that deny a call was ever redone, whatever the rewrite cites; read, like
# a redo word, only where no negation stands before them ("did not fail for good").
_SAYS_FOR_GOOD = re.compile(r"\bfor\s+good\b|\bpermanently\b|\bnever\s+succeeded\b", re.I)
# A tool's name shorter than this is never read as named by a sentence.
_TOOL_NAME_FLOOR = 3
# What a fact quotes of a tool's message or an analyst's question, at most.
_QUOTED_CHARS = 200


def _capped(text: Any, limit: int = _QUOTED_CHARS) -> str:
    """Text on one line, cut at ``limit`` characters with the cut marked."""
    line = " ".join(str(text or "").split())
    return line if len(line) <= limit else line[: limit - 1].rstrip() + "…"


def _negated(text: str, at: int) -> bool:
    """Whether a negation stands within the few words before ``at``."""
    before = re.findall(r"[a-z']+", text[:at].lower())[-_NEGATION_REACH:]
    return bool(_NEGATION.intersection(before))


def _says_redone(sentence: str) -> bool:
    """Whether the sentence says a call was redone, in words no negation stands before."""
    return any(not _negated(sentence, m.start()) for m in _SAYS_REDONE.finditer(sentence))


def _denies_redo(text: str) -> bool:
    """Whether the text says a call was never redone: a redo word under a negation, or a
    failure "for good", "permanently", "never succeeded" no negation stands before."""
    return any(_negated(text, m.start()) for m in _SAYS_REDONE.finditer(text)) or any(
        not _negated(text, m.start()) for m in _SAYS_FOR_GOOD.finditer(text)
    )


def _sentences_of(text: str) -> list[str]:
    """The sentences of ``text`` in the order they stand."""
    starts, _ends = _sentence_units(text)
    return [s for _at, s in sorted((at, s) for s, ats in starts.items() for at in ats)]


def _names_call(
    text: str,
    call: FailedCall,
    bases: Sequence[int],
    *,
    broad: bool = False,
    words_only: bool = False,
) -> bool:
    """Whether the text names a failed call: an address it was asked for, its tool's name
    as a whole word, or the kind its entry stored (never read off the tool's name), a
    call that lists code by a listing of code.

    ``broad`` is the rewrite check's reading, where naming a call too often only
    keeps a sentence as written: any word starting "listing" or "lister" names
    every call that lists code ("the listing tool"). The gate reads narrowly, as
    a sentence held too often costs the prompt: only a listing of code does.
    ``words_only`` reads its tool's name alone, as the rewrite check reads a
    clause, which reads the kind words itself.
    """
    if not words_only and set(_addresses_named(text)) & _spelled_both(call.asked, bases):
        return True
    tool = call.tool.lower()
    if len(tool) >= _TOOL_NAME_FLOOR:
        for spelling in dict.fromkeys((tool, tool.replace("_", " "))):
            if re.search(r"(?<![\w-])" + re.escape(spelling) + r"(?![\w-])", text, re.I):
                return True
    if words_only:
        return False
    kind = call.kind.lower()
    if any(stem in kind and word.search(text) for stem, word in _KIND_WORDS.items()):
        return True
    listing = _ANY_LISTING if broad else _CODE_LISTING
    return call.lists_code and bool(listing.search(text))


def redone_calls_named(
    sentence: str, failed: Sequence[FailedCall], bases: Sequence[int]
) -> list[FailedCall]:
    """The calls a later call redid that a negated sentence is held to (T-600), read by
    entities alone: each it names by an address the call asked for together with the call's
    tool or kind (:func:`_names_call`, the narrow listing of code among them), or cites,
    while it cites none of the calls that redid it. What the sentence says of the call or of
    the code its redo read is the model's to answer, citing a call that redid it."""
    if not carries_negation(sentence):
        return []
    cited = entry_ids_in(sentence)
    named: set[int] | None = None
    out: list[FailedCall] = []
    for call in failed:
        if not call.redone or cited & {by.lower() for by in call.redone_by}:
            continue
        if call.entry.lower() in cited:
            out.append(call)
            continue
        if not call.asked:
            continue
        if named is None:
            named = set(_addresses_named(sentence))
        if named & _spelled_both(call.asked, bases) and _names_call(
            sentence, replace(call, asked=()), ()
        ):
            out.append(call)
    return out


def _redo_choices(calls: Sequence[FailedCall]) -> tuple[str, ...]:
    """What a text naming ``calls`` must cite, once each: for each call, one of the calls
    that redid it ("ev_0063 or ev_0065")."""
    return tuple(dict.fromkeys(" or ".join(call.redone_by) for call in calls))


def _redone_calls_in(
    text: str, failed: Sequence[FailedCall], bases: Sequence[int]
) -> list[FailedCall]:
    """The calls the sentences of ``text`` are held to (:func:`redone_calls_named`), once
    each, in the order they are read."""
    return list(
        dict.fromkeys(
            call
            for sentence in _sentences_of(text)
            for call in redone_calls_named(sentence, failed, bases)
        )
    )


def _stale_citations(sentence: str, redone: Sequence[FailedCall]) -> list[FailedCall]:
    """The redone calls a sentence cites without citing a call that redid them."""
    cited = entry_ids_in(sentence)
    return [
        call
        for call in redone
        if call.entry.lower() in cited and not cited & {by.lower() for by in call.redone_by}
    ]


def held_limitation_sentences(
    text: str, failed: Sequence[FailedCall], listed: Iterable[int], bases: Sequence[int]
) -> list[str]:
    """The sentences of a limitations paragraph held to the ledger's failed calls.

    A negated sentence naming a call a later call redid by an address it asked for and
    its tool or kind, or citing it, and citing none of the calls that redid it, is held
    (:func:`redone_calls_named`, T-600), whatever else it says. A sentence that says a
    call failed or a reading could not be made is held where it cites a failed call a
    later call redid and none of the calls that redid it, whatever else it says; and,
    where it does not say the call was redone, where it names a redone call
    (:func:`_names_call`: an address it was asked for, its tool, its kind) or an address
    whose code an entry lists, whatever it cites. A sentence of a sample's behaviour
    ("the beacon failed to connect", "the process listing failed") names none. One pass
    over the sentences.
    """
    redone = [call for call in failed if call.redone]
    listed = _spelled_both(listed, bases)
    if not redone and not listed:
        return []
    held: list[str] = []
    for sentence in _sentences_of(text):
        if redone_calls_named(sentence, redone, bases):
            held.append(sentence)
            continue
        if not _SAYS_FAILED.search(sentence):
            continue
        if _stale_citations(sentence, redone):
            held.append(sentence)
            continue
        if _says_redone(sentence):
            continue
        if set(_addresses_named(sentence)) & listed or any(
            _names_call(sentence, call, bases) for call in redone
        ):
            held.append(sentence)
    return held


def _clauses_of(text: str) -> list[str]:
    """The clauses of ``text``: its sentences, each cut at its semicolons."""
    return [part for sentence in _sentences_of(text) for part in sentence.split(";") if part]


def _stems_of(call: FailedCall) -> set[str]:
    """The kind words a call answers to: its stored kind's stems, and a listing where it
    lists code."""
    kind = call.kind.lower()
    stems = {stem for stem in _KIND_WORDS if stem in kind}
    if call.lists_code:
        stems.add("listing")
    return stems


def _stale_calls(
    text: str,
    failed: Sequence[FailedCall],
    bases: Sequence[int],
    *,
    broad: bool,
    sourced: Sequence[FailedCall] = (),
) -> list[FailedCall]:
    """The redone calls ``text`` says failed for good, clause by clause.

    In each clause a redone call is named where the clause cites it or a call
    that redid it, writes its tool's name whole, or (``broad`` only) an address
    it was asked for; and by a kind word ("decompiling", or with ``broad`` any
    "listing"), every redone call of that kind, unless the clause, or a fact the
    row rests on (``sourced``), already accounts for a call of that kind. A
    named call is stale where no call that redid it is cited anywhere in the
    text, or where its own clause denies the redo (:func:`_denies_redo`). With
    ``broad``, each redone call of ``sourced`` is named too.
    """
    redone = [call for call in failed if call.redone]
    if not redone:
        return []
    cited_all = entry_ids_in(text)

    def _ids_of(call: FailedCall) -> set[str]:
        return {call.entry.lower(), *(by.lower() for by in call.redone_by)}

    def _redo_cited(call: FailedCall) -> bool:
        return bool(cited_all & {by.lower() for by in call.redone_by})

    sourced_stems = set().union(*(_stems_of(call) for call in sourced)) if sourced else set()
    stale: list[FailedCall] = []
    before: list[FailedCall] = []
    for clause in _clauses_of(text):
        cited = entry_ids_in(clause)
        named = [
            call
            for call in redone
            if cited & _ids_of(call)
            or _names_call(clause, call, (), words_only=True)
            or (broad and bool(set(_addresses_named(clause)) & _spelled_both(call.asked, bases)))
        ]
        # A kind word names its kind's calls, unless the clause or the row's
        # facts account for a call of that kind already.
        accounted: set[str] = set()
        for call in failed:
            if cited & _ids_of(call):
                accounted |= _stems_of(call)
        said = {stem for stem, word in _KIND_WORDS.items() if word.search(clause)}
        if broad and _ANY_LISTING.search(clause):
            said.add("listing")
        for stem in sorted(said - accounted):
            # The facts the row rests on account for their calls of the kind,
            # which the clause then speaks of; else it names every one. In the
            # stems' order, so the finding reads the same in every run.
            of_kind = [c for c in sourced if stem in _stems_of(c)] if stem in sourced_stems else []
            pool = of_kind or [c for c in redone if stem in _stems_of(c)]
            named.extend(c for c in pool if c.redone and c not in named)
        denied = _denies_redo(clause)
        if denied and not named:
            # A denial of its own ("; it was never redone", ". It never
            # succeeded") is about the calls the clause before it named.
            stale.extend(call for call in before if call not in stale)
        for call in named:
            if (denied or not _redo_cited(call)) and call not in stale:
                stale.append(call)
        before = named
    if broad:
        for call in sourced:
            if call.redone and not _redo_cited(call) and call not in stale:
                stale.append(call)
    return stale


def _failure_cited_check(
    failed: Sequence[FailedCall], passage: Passage
) -> Callable[[str, Sequence[str], str, str], list[Violation]]:
    """What a rewrite of the section 5 ``passage`` is held to while the limitation facts are
    shown: by its citations alone, it cites no failed call a later call redid that the
    sentence it replaces did not cite, unless it cites a call that redid it. No kind word
    and no address is read: the platform's own fact clauses write them."""
    redone = [call for call in failed if call.redone]

    def _check(
        rewrite: str, sources: Sequence[str], sentence: str = "", _kept: str = ""
    ) -> list[Violation]:
        cited, had = entry_ids_in(rewrite), entry_ids_in(sentence)
        stale = [
            call
            for call in redone
            if call.entry.lower() in cited
            and call.entry.lower() not in had
            and not cited & {by.lower() for by in call.redone_by}
        ]
        return (
            _failure_redone_violation(stale, otherwise=_otherwise(passage, sentence))
            if stale
            else []
        )

    return _check


def _failure_redone_violation(
    stale: Sequence[FailedCall],
    says_failed: bool = True,
    *,
    otherwise: str = "",
    held: Sequence[FailedCall] = (),
    of_held: bool = False,
    unredone: bool = False,
    keep: bool = False,
) -> list[Violation]:
    """The finding on a text naming calls a later call redid: one saying a call failed is
    told the call was redone; one held only by the calls it names
    (:func:`redone_calls_named`) is told what it may do: a rewrite in its own words on what
    the calls that redid them answered, citing them, or a drop. The same words with a
    citation added are a keep (:func:`repeats_sentence`), so they are no way out.

    ``otherwise``: what the sentence the text answers may do instead (:func:`_otherwise`),
    offered beside citing the redo, where a keep of it passes. ``""``: the text answers a
    sentence of a closing passage where a keep of it is refused (the limitations sentence
    saying a redone call failed, a closing sentence the ledger's lines hold): it is told to
    rewrite citing the calls that redid it, or to drop it.
    ``held``: the redone calls the sentence a rewrite replaces is held to; the rewrite
    cites none of the calls that redid ``stale``, some or all of them, and is told the ends
    a keep of that sentence is told, for every call in ``held``.
    ``of_held``: the text answers a sentence the ledger's lines hold (a keep of it), whose
    rewrite is told to cite each denial (:func:`_denial_cited`, with ``unredone``: a failed
    call no later call redid is among the facts shown), as with ``held``.
    ``keep``: the text is a keep, read as its own text: it is told what it says, never what a
    rewrite still says, and ``otherwise`` is the keep that passes for its sentence."""
    said = "; ".join(f"{call.entry} by {', '.join(call.redone_by)}" for call in stale)
    choices = _redo_choices(held or stale)
    ends = (
        _cite_redo(choices, otherwise)
        if says_failed and otherwise and not held
        else _failed_ends(choices, held=bool(held) or of_held, unredone=unredone)
        if says_failed
        else _redone_ends(choices, held=bool(held) or of_held, unredone=unredone)
    )
    return [
        Violation(
            code=FAILURE_REDONE_CODE,
            message=(
                (
                    "it replaces a sentence held to a call that failed and a later call redid "
                    f"({safe_finding_value(said)}) and cites none of the calls that redid it. "
                    if len(stale) == 1
                    else "it replaces a sentence held to calls that failed and later calls "
                    f"redid ({safe_finding_value(said)}) and cites none of the calls that redid "
                    "them. "
                )
                + _sentence_start(ends)
                if held
                else "the rewrite still says a call failed or a reading could not be made, "
                f"but a later call redid it ({safe_finding_value(said)}). " + _sentence_start(ends)
                if says_failed and otherwise and not keep
                else "it says a call failed or a reading could not be made, while a later call "
                f"redid it ({safe_finding_value(said)}). " + _sentence_start(ends)
                if says_failed
                else "it names a call that failed and a later call redid "
                f"({safe_finding_value(said)}) and cites none of the calls that redid it. "
                + _sentence_start(ends)
            ),
            path="rewrite",
        )
    ]


def _failure_redone_check(
    failed: Sequence[FailedCall],
    facts: Sequence[Passage],
    bases: Sequence[int],
    held: Mapping[str, tuple[bool, Sequence[FailedCall]]],
) -> Callable[[str, Sequence[str], str, str], list[Violation]]:
    """What a rewrite of the limitations paragraph is held to: it says no call failed for
    good that a later call redid.

    A rewrite of a sentence ``held`` to redone calls (whether it says a call failed, and
    the calls) cites, for each of those calls, one of the calls that redid it, read by its
    entry ids alone; else it is told the ends a keep of the sentence is told
    (:func:`_failure_redone_violation`).

    A rewrite that says a call failed fails for each redone call it cites,
    rests on (a fact among its sources citing that call: a failed-call fact,
    an answered-later fact, an open question) or names, read clause by clause
    and broadly (:func:`_stale_calls`), unless it cites a call that redid it
    and the clause naming it does not deny the redo. Its words for a redo
    never pass it alone. Any other fails for exactly the redone calls its
    sentences are held to (:func:`redone_calls_named`), the ones the question
    names for it. ``facts`` are the facts shown, read when the check runs. The check's
    fourth argument is what the sentence may do instead where a keep of it passes
    (:func:`_otherwise`, ``""`` where none does): a text refused for a redone call is told it
    beside citing the calls that redid them, as for any other passage.
    """

    # Whether the facts shown hold a failed call no later call redid, which a denial in a
    # rewrite of a held sentence may rest on (``Passage.unredone_failed``).
    unredone = any(not call.redone for call in failed)

    def _check(
        rewrite: str, sources: Sequence[str], sentence: str = "", kept: str = ""
    ) -> list[Violation]:
        says, calls = held.get(sentence, (False, ()))
        cited = entry_ids_in(rewrite)
        uncited = [call for call in calls if not cited & {by.lower() for by in call.redone_by}]
        if uncited:
            return _failure_redone_violation(uncited, says, held=calls, unredone=unredone)
        says_failed, stale = _failure_redone_calls(rewrite, sources, failed, facts, bases)
        # A keep is read as its own text (``sentence`` empty): held, it is told so.
        of_held = (sentence or rewrite) in held
        return (
            _failure_redone_violation(
                stale,
                says_failed,
                otherwise=kept,
                of_held=of_held,
                unredone=unredone,
                keep=not sentence,
            )
            if stale
            else []
        )

    return _check


def _failure_redone_calls(
    text: str,
    sources: Sequence[str],
    failed: Sequence[FailedCall],
    facts: Sequence[Passage],
    bases: Sequence[int],
) -> tuple[bool, list[FailedCall]]:
    """Whether a text of the limitations paragraph says a call failed, and the redone
    calls it is held to (:func:`_failure_redone_check`)."""
    if not _SAYS_FAILED.search(text):
        # Held by the calls its sentences name or cite alone: those, and no other, are
        # what it is told to cite, as the question names them.
        return False, _redone_calls_in(text, failed, bases)
    by_entry = {call.entry.lower(): call for call in failed}
    by_id = {fact.id: fact for fact in facts}
    sourced: list[FailedCall] = []
    for source in sources:
        fact = by_id.get(_form(source))
        for entry in sorted(fact.cites & by_entry.keys()) if fact is not None else ():
            if by_entry[entry] not in sourced:
                sourced.append(by_entry[entry])
    return True, _stale_calls(text, failed, bases, broad=True, sourced=sourced)


def _failure_added_check(
    failed: Sequence[FailedCall], passage: Passage
) -> Callable[[str, Sequence[str], str, str], list[Violation]]:
    """What a rewrite of ``passage``, any other than the limitations paragraph, is held to
    while the limitation facts are shown: it adds no failure of a call a later call redid.

    Read narrowly (:func:`_stale_calls` without ``broad``: the ids it cites, a
    tool's name, a kind word; never an address or a bare listing, which a
    sentence of the sample's behaviour writes), and only for what the rewrite
    adds: a failure the sentence it replaces did not claim, or a redone call
    it did not name. A rewrite that keeps what the sentence said passes. The finding
    offers a closing sentence no keep passes for (:func:`_closing_ends`) a drop, and so a
    keep of a closing sentence, read as its own text (no ``sentence``), which it refuses; any
    other the keep that passes for it (:func:`_otherwise`, :func:`_failure_redone_violation`).
    """

    def _check(
        rewrite: str, sources: Sequence[str], sentence: str = "", kept: str = ""
    ) -> list[Violation]:
        if not _SAYS_FAILED.search(rewrite):
            return []
        stale = _stale_calls(rewrite, failed, (), broad=False)
        if not stale:
            return []
        if _SAYS_FAILED.search(sentence):
            before = _stale_calls(sentence, failed, (), broad=False)
            stale = [call for call in stale if call not in before]
        # A keep, read as its own text (``sentence`` empty), is told what its caller says a
        # keep of it may do instead (``kept``: ``""`` where none passes); a closing sentence
        # no keep passes for, its ends (``""``); any other, what passes for it.
        otherwise = (
            kept
            if not sentence
            else ""
            if _closing_ends(passage, sentence)
            else _otherwise(passage, sentence)
        )
        return (
            _failure_redone_violation(stale, otherwise=otherwise, keep=not sentence)
            if stale
            else []
        )

    return _check


def _limitation_passages(
    report: MalwareReport,
    entries: Sequence[Any],
    found: LedgerFacts | None,
    shown_facts: Sequence[Passage] = (),
) -> tuple[list[Passage], list[Passage], list[FailedCall]]:
    """The limitations paragraph where it is held to the failed calls, the limitations
    inventory's rows as facts, and the failed calls those rows show.

    The rows (``inv.N``, :func:`_inventory_passages`) are shown wherever the composed
    paragraph stands, read off the report's limitations inventory, or built from the
    ledger for a report stored without one (T-601). The paragraph is held this way only
    where a sentence of it is held to the ledger (:func:`held_limitation_sentences`): a
    paragraph that agrees with the ledger, or one written where no call failed, stays the
    closing passage it is (:func:`passages_of`), and the first list is empty. ``shown_facts``
    are the facts shown before these, which a rewrite may rest on too.
    """
    from malspark.reporting.limitation_facts import limitation_facts

    ta = report.technical_analysis
    sub = ta.analyst_limitations if ta is not None else None
    if not isinstance(sub, TechnicalSubsection) or not sub.body.strip() or found is None:
        return [], [], []
    bases = found.image_bases
    read = limitation_facts(report, entries, found.answered, bases, found.redone)
    inventory = report.limitation_inventory
    if inventory is None:
        from malspark.reporting.limitation_inventory import build_inventory

        inventory = build_inventory(report, entries)
    facts = _inventory_passages(inventory, read, bases)
    failed = list(read.failed)
    # A paragraph that says a call failed, or names a failed call (an address it was
    # asked for, its tool, its kind) or cites one, is read further (T-600).
    cited = entry_ids_in(sub.body)
    if not _SAYS_FAILED.search(sub.body) and not any(
        call.entry.lower() in cited or _names_call(sub.body, call, bases) for call in read.failed
    ):
        return [], facts, failed
    listed = [routine.address for routine in found.listed]
    held = held_limitation_sentences(sub.body, read.failed, listed, bases)
    if not held:
        return [], facts, failed
    # The sentences held by the redone calls they name, with the calls that redid them:
    # the entries a keep must cite (T-600).
    redone_named = []
    failure_said = []
    # Each held this way, with whether it says a call failed and its calls: what a rewrite
    # of it cites.
    held_to: dict[str, tuple[bool, Sequence[FailedCall]]] = {}
    for sentence in held:
        calls = redone_calls_named(sentence, read.failed, bases)
        if calls:
            redone_named.append((sentence, _redo_choices(calls)))
            held_to[sentence] = (False, calls)
            continue
        # A sentence saying a redone call failed, as the failure check reads a keep of it.
        says, stale = _failure_redone_calls(sentence, (), read.failed, (), bases)
        if says and stale:
            failure_said.append((sentence, _redo_choices(stale)))
            held_to[sentence] = (True, stale)
    paragraph = Passage(
        id="limitations",
        label=_LIMITATIONS_HELD_LABEL,
        text=sub.body,
        kind=CLAIM_LED,
        cites=_ids(sub.evidence_refs, sub.body),
        write=_setter(sub, "body"),
        sourced_check=_failure_redone_check(read.failed, [*shown_facts, *facts], bases, held_to),
        closing=True,
        redone_named=tuple(redone_named),
        failure_said=tuple(failure_said),
        unredone_failed=_ids([call.entry for call in read.failed if not call.redone]),
    )
    return [paragraph], facts, failed


# The label every row of the limitations inventory is shown under.
_INVENTORY_LABEL = "limitations inventory row, measured by the platform"


def _inventory_passages(
    inventory: LimitationInventory, read: LimitationFacts, bases: Sequence[int]
) -> list[Passage]:
    """The limitations inventory's rows as the round's facts, ``inv.1`` onwards (T-601).

    Each failed call with the later calls that redid it, or, where none did, the ones that
    answered for some of its addresses (one fact each, citing the call and its redo, which
    the paragraph's failure check reads its sources by); then every other row of the
    inventory in its own words (``limitation_inventory.inventory_rows``), a reason the run
    recorded one quoted value cut at :data:`_QUOTED_CHARS` characters with the cut marked;
    after the open questions' row, each one filed on a failed call or a missing tool
    (:func:`_open_question_facts`). Which sentence a row bears on is the model's call.
    """
    from malspark.reporting.limitation_inventory import (
        FAILED,
        QUESTIONS,
        REDONE,
        inventory_rows,
    )

    facts: list[Passage] = []

    def _add(label: str, text: str, cites: Iterable[str] = (), **more: Any) -> None:
        facts.append(
            Passage(
                id=f"inv.{len(facts) + 1}",
                label=label,
                text=text,
                kind=FACT,
                cites=_ids(list(cites)),
                **more,
            )
        )

    for call in inventory.failed:
        if call.redone_by:
            ids = ", ".join(call.redone_by)
            # A call asked for no address was redone by the same question asked again
            # (``redone_calls``): no empty address list is written (T-568).
            asked = (
                f"answered for every address it asked ({_offsets(list(call.asked), bases)})"
                if call.asked
                else "asked the same question again and was answered"
            )
            after = (
                f"the later call{'s' if len(call.redone_by) > 1 else ''} {ids} {asked}, so it "
                "did not fail for good"
            )
        elif call.answered:
            answered = dict(call.answered)
            missing = [a for a in call.asked if a not in answered]
            by = ", ".join(dict.fromkeys(answered.values()))
            after = f"later calls answered for {_offsets(list(answered), bases)} ({by})" + (
                f"; none for {_offsets(missing, bases)}"
                if missing
                else "; none asked the same question whole, so it is not read as redone"
            )
        elif call.asked:
            after = f"no later call answered for {_offsets(list(call.asked), bases)}"
        else:
            after = "it asked for no address, so no later call is read as its redo"
        _add(
            "tool call that failed, and whether a later call redid it",
            f"{call.entry} ({quoted_value(call.tool)}) failed: "
            f"{quoted_value(_capped(call.error))}; {after}",
            [call.entry, *call.redone_by],
            addresses=_spelled_both(call.asked, bases),
        )
    for row in inventory_rows(inventory, quote=lambda text: quoted_value(_capped(text))):
        if row.part in (FAILED, REDONE):
            continue
        if row.part == QUESTIONS:
            _add(_INVENTORY_LABEL, row.text, row.cites)
            for fact in _open_question_facts(read.questions, read.failed, bases):
                _add(fact.label, fact.text, fact.cites, addresses=fact.addresses)
            continue
        _add(_INVENTORY_LABEL, row.text, row.cites)
    return facts


def _open_question_facts(
    questions: Sequence[Any], failed: Sequence[FailedCall], bases: Sequence[int]
) -> list[Passage]:
    """Each open question filed on a failed call or a missing tool.

    A question is marked where a later call redid a failed call for an
    address it names, or a failed call it cites: an analyst may have
    filed it on that failure, which did not stand. Whether the question is
    answered is the model's reading; the mark says only what the ledger says.
    It is shown, never dropped. The others are counted in the inventory's own row.
    """
    from malspark.reporting.limitation_facts import FAILURE_REASONS

    redid: dict[int, tuple[str, str]] = {}
    for call in failed:
        if not call.redone:
            continue
        for address in call.asked:
            for spelling in _spelled_both([address], bases):
                redid.setdefault(spelling, (call.entry, ", ".join(call.redone_by)))
    by_entry = {call.entry.lower(): call for call in failed if call.redone}
    out: list[Passage] = []
    for question in questions:
        if question.reason not in FAILURE_REASONS:
            continue
        marks: dict[str, tuple[str, str]] = {}
        for address in question.addresses:
            if address in redid:
                failed_id, by = redid[address]
                marks.setdefault(
                    f"the failed call {failed_id} for {_offsets([address], bases)}, an address "
                    "it names,",
                    (failed_id, by),
                )
        for cited in question.cites:
            redone = by_entry.get(cited.lower())
            if redone is not None:
                marks.setdefault(
                    f"the failed call {redone.entry} it cites",
                    (redone.entry, ", ".join(redone.redone_by)),
                )
        said = "; ".join(f"{what} was answered by {by}" for what, (_id, by) in marks.items())
        out.append(
            Passage(
                id=f"open.{len(out) + 1}",
                label="open question an analyst filed on a failed call or a missing tool",
                text=(
                    f"{quoted_value(_capped(question.question))}, filed as {question.reason}"
                    + (f"; redone: {said}" if said else "")
                ),
                kind=FACT,
                cites=_ids([*question.cites, *(i for pair in marks.values() for i in pair)]),
                addresses=_spelled_both(question.addresses, bases),
            )
        )
    return out


def _field(obj: Any, name: str) -> Any:
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)


def _mediator_name() -> str:
    from malspark.core.config import MEDIATOR_AGENT_NAME

    return MEDIATOR_AGENT_NAME


# ---------------------------------------------------------------------------
# The answer
# ---------------------------------------------------------------------------


class AgreementRow(BaseModel):
    """One sentence as the report model answers for it."""

    model_config = ConfigDict(extra="ignore")

    passage: str = Field(min_length=1)
    sentence: str = Field(min_length=1)
    # Every row but one on a closing sentence names its sources; the row checks
    # say which (``_row_violations``), as the schema cannot see the passage.
    sources: list[str] = Field(default_factory=list)
    decision: Literal["keep", "rewrite", "drop"]
    rewrite: str = ""
    # A kept closing sentence: the words of a named source that state the same.
    quote: str = ""
    # A closing sentence kept with no source, or left out: why, in the model's words.
    reason: str = ""

    @model_validator(mode="after")
    def _a_rewrite_is_written(self) -> AgreementRow:
        if self.decision == "rewrite" and not self.rewrite.strip():
            raise ValueError("a row whose decision is rewrite gives the rewritten sentence")
        if self.decision == "drop" and not self.reason.strip():
            raise ValueError("a row whose decision is drop gives the reason")
        return self


class AgreementOutput(BaseModel):
    """The round's answer: one row per sentence that says otherwise, or none."""

    model_config = ConfigDict(extra="ignore")

    sentences: list[AgreementRow] = Field(default_factory=list)


def _rows(payload: Any) -> list[tuple[int, AgreementRow]]:
    """Each row of the payload that fits the schema, with its place.

    A row that does not fit costs only itself.
    """
    raw = payload.get("sentences") if isinstance(payload, dict) else None
    out: list[tuple[int, AgreementRow]] = []
    for index, row in enumerate(raw if isinstance(raw, list) else []):
        try:
            out.append((index, AgreementRow.model_validate(row)))
        except Exception:  # noqa: BLE001 — the schema check says why
            continue
    return out


def _sentence_units(text: str) -> tuple[dict[str, list[int]], set[int]]:
    """Where each sentence of ``text`` starts, by its words, and where each one ends.

    A sentence ends after a mark the one sentence-end rule reads as its end
    (``sentence_ends.ends_sentence``, with any closing quote, bracket or emphasis
    after it), or at a line break, or at the end of the text: the analyst report
    reads the same rule (T-719). One pass. A sentence is keyed by its text from
    its first character to its end, so a copied sentence is found whole by its
    words.
    """
    starts: dict[str, list[int]] = {}
    ends: set[int] = set()
    length = len(text)
    at = 0
    while at < length and text[at].isspace():
        at += 1
    begin = at
    while at < length:
        char = text[at]
        stop = None
        if char in "\n\r":
            stop = at
        elif char in ".!?" and ends_sentence(text, at):
            after = close_end(text, at)
            stop = after
            at = after - 1
        if stop is not None:
            end = stop
            while end > begin and text[end - 1].isspace():
                end -= 1
            if end > begin:
                starts.setdefault(text[begin:end], []).append(begin)
                ends.add(end)
            at = stop
            while at < length and text[at].isspace():
                at += 1
            begin = at
            continue
        at += 1
    end = length
    while end > begin and text[end - 1].isspace():
        end -= 1
    if end > begin:
        starts.setdefault(text[begin:end], []).append(begin)
        ends.add(end)
    return starts, ends


class _Sentences:
    """One passage's sentences, cut once, for every row about the passage. ``by_words`` for a
    text printed in its writer's own words, whose sentence is found by :meth:`every` (T-613)."""

    def __init__(self, text: str, *, by_words: bool = False) -> None:
        self.text = text
        self.starts, self.ends = _sentence_units(text)
        self.by_words = by_words
        self._words: dict[str, list[tuple[int, int]]] | None = None

    def every(self, sentence: str) -> list[tuple[int, int, str, int]]:
        """Every place the sentence copied stands, in order, as :meth:`span` gives one: by its
        words, whatever the white space between them, as copied or with the escapes a quoted
        value is shown with read back, the first reading that stands. A sentence is the same
        sentence however often the text holds it (T-613)."""
        if self._words is None:
            self._words = {}
            for said, starts in self.starts.items():
                for start in starts:
                    self._words.setdefault(" ".join(said.split()), []).append(
                        (start, start + len(said))
                    )
        for reading, form in enumerate((sentence, *pack_reads(sentence)), -1):
            words = " ".join(form.split())
            found = sorted(self._words.get(words, [])) if words else []
            if found:
                return [(start, end, self.text[start:end], reading) for start, end in found]
        return []

    def span(self, sentence: str, *, whole: bool = False) -> tuple[int, int, str, int] | None:
        """Where the one sentence copied stands, once, or ``None``; for a text cut
        ``by_words``, the first place :meth:`every` gives.

        As copied, or with the escapes a quoted value is shown with read back
        (``written_forms.pack_reads``): the model was shown each passage quoted.
        The last item says which: ``-1`` as copied, else the reading's place in
        ``pack_reads``, so a rewrite is read back the same way. It has to be
        exactly one sentence of the passage; cut otherwise than ``by_words``, one
        standing there exactly once: a fragment, a word, a run of sentences short of
        the whole text or a sentence the passage writes twice is not one. With
        ``whole``, a copy of the whole text, by its words, is found as one span however
        many sentences it holds (:meth:`whole`, T-719).
        """
        if self.by_words:
            places = self.every(sentence)
            if places:
                return places[0]
            return self.whole(sentence) if whole else None
        for reading, form in enumerate((sentence, *pack_reads(sentence)), -1):
            copied = form.strip()
            found = self.starts.get(copied, []) if copied else []
            if len(found) == 1:
                return found[0], found[0] + len(copied), copied, reading
        return self.whole(sentence) if whole else None

    def whole(self, sentence: str) -> tuple[int, int, str, int] | None:
        """The whole text as one span, where the sentence copied is all of it by its words
        (as copied, or with the escapes read back, as :meth:`span` reads it), else ``None``:
        an answer copying the whole field answers each sentence of it (T-719)."""
        text = " ".join(self.text.split())
        if not text:
            return None
        for reading, form in enumerate((sentence, *pack_reads(sentence)), -1):
            if " ".join(form.split()) == text:
                start = len(self.text) - len(self.text.lstrip())
                end = len(self.text.rstrip())
                return start, end, self.text[start:end], reading
        return None

    def units(self, span: tuple[int, int, str, int]) -> list[tuple[int, int, str, int]]:
        """Each sentence ``span`` holds, as :meth:`span` gives one: the span itself where it is
        one sentence, each sentence of the text where it is the whole text (:meth:`whole`), so
        every check a sentence is asked by reads each of them (T-719)."""
        inside = sorted(
            (start, start + len(said), said, span[3])
            for said, starts in self.starts.items()
            for start in starts
            if span[0] <= start < span[1]
        )
        return inside if len(inside) > 1 else [span]


def _naming(found: Sequence[Violation], sentence: str) -> list[Violation]:
    """``found``, each naming ``sentence`` as what it is about where it names nothing yet."""
    return [v if v.quoted else replace(v, quoted=(sentence,)) for v in found]


def _with_sentence(row: AgreementRow, sentence: str) -> AgreementRow:
    """``row`` answering ``sentence`` alone: a whole-field answer read sentence by sentence."""
    return AgreementRow.model_validate({**row.model_dump(), "sentence": sentence})


def _answered_span(
    sentences: _Sentences, sentence: str, decision: Any
) -> tuple[int, int, str, int] | None:
    """Where the sentence a row copied stands (:meth:`_Sentences.span`): a copy of the whole
    field is found for a keep or a drop, which answer each of its sentences; a rewrite of more
    than one sentence would put one text in place of several, and is not one (T-719)."""
    return sentences.span(sentence, whole=decision != "rewrite")


def _cut(passage: Passage) -> _Sentences:
    """A passage's sentences, those of a text printed in its writer's own words found by
    their words (``_Sentences.every``, T-613)."""
    return _Sentences(passage.text, by_words=bool(passage.verbatim))


def located(text: str, sentence: str) -> str | None:
    """The spelling of ``sentence`` that stands whole and once in ``text``, or ``None``."""
    span = _Sentences(text).span(sentence)
    return span[2] if span else None


def _form(value: Any) -> str:
    return str(value or "").strip().strip("[]").strip()


def _writable(passage: Passage) -> bool:
    """Whether a sentence of the passage may be rewritten: prose written without the code,
    or section 5 prose, whose rows rest on facts alone (``_row_violations``)."""
    return passage.write is not None and passage.kind in (CLAIM_LED, SECTION_5)


# What else grounds a rewrite of a held absence of section 5, as the refusals say (T-652).
_HELD_ABSENCE_GROUNDS = (
    "; a held absence of section 5 also by a source that speaks of it, a passage written "
    "without the code where it names an address the sentence's passage names and a fact holds"
)


def _an_open_question(source: Passage) -> bool:
    """Whether ``source`` is the fact of a question an analyst left open (``open.N``, and its
    ``inv.N`` copy): its words, and the addresses read off them, are an analyst's, so it
    states nothing to say otherwise with and holds no address of the ledger's."""
    return source.kind == FACT and "open question" in source.label


# The platform's own label of an open question, as a rewrite copies it off the fact: what the
# question is about "is an open question, filed as tool_failed", or was "not established; the
# question is filed as tool_failed". Read only where the sentence stays whole without it: a
# mark, a citation, "and" or "whether" follows, and neither "there" nor "was and" stands before.
_FILED = (
    r"filed\s+(?:as|after|on)\s+(?:an?\s+)?"
    r"(?:tool_failed|no[_ ]capable[_ ]tool|failed\s+(?:tool\s+)?call)"
)
_LABEL_ENDS = r"(?=\s*(?:$|[.;:,)\[]|(?:and|whether)\b))"
_OPEN_LABEL = re.compile(
    r"(?<!\bthere )(?<!\bis and )(?<!\bare and )(?<!\bwas and )(?<!\bwere and )"
    r"\b(?:(?P<one>is|was|remains)|are|were|remain)\s+(?:an\s+)?open\s+questions?\b"
    r"(?:\s+that\s+no\s+(?:capable\s+)?tool\s+answered)?"
    rf"(?:,?\s+(?:that\s+(?:is|was)\s+)?{_FILED}|\s+\({_FILED}\))?{_LABEL_ENDS}",
    re.IGNORECASE,
)
_FILED_BESIDE = re.compile(
    rf"[;:,]\s+(?:and\s+)?the\s+question(?:\s+about\s+\w+)?\s+(?:is|was)\s+{_FILED}{_LABEL_ENDS}",
    re.IGNORECASE,
)
_RUN_WORDS = re.compile(r"\bfiled\b|\bopen\s+question|tool_failed|no_capable_tool", re.IGNORECASE)


def _on_open_questions(passage: Passage, sources: Sequence[Passage | None]) -> bool:
    """Whether a rewrite of ``passage`` rests on open questions alone."""
    return (
        not passage.verbatim
        and bool(sources)
        and all(s is not None and _an_open_question(s) for s in sources)
    )


def _without_the_label(rewrite: str) -> str:
    """``rewrite`` saying "was not established" where it copies the label of an open question
    and stays a sentence so; every other copy is left as written, for the refusal."""
    text = _FILED_BESIDE.sub("", rewrite)
    return _OPEN_LABEL.sub(lambda m: ("was" if m["one"] else "were") + " not established", text)


def _open_question_alone(
    row: AgreementRow, index: int, passage: Passage, sources: Sequence[Passage | None]
) -> list[Violation]:
    """The refusal of a rewrite resting on open questions alone: what an analyst could not
    settle, or filed after a failed call, states nothing a sentence could say otherwise of.
    One citing an entry the sentence or its passage cites, in no word of the run's own for
    the question, says what that entry leaves unsettled, and is read as any other."""
    if (
        row.decision != "rewrite"
        or not _on_open_questions(passage, sources)
        or (
            _RUN_WORDS.search(row.rewrite) is None
            and set(entry_ids_in(row.rewrite)) & {*entry_ids_in(row.sentence), *passage.cites}
        )
    ):
        return []
    named = ", ".join(s.id for s in sources if s is not None)
    return [
        Violation(
            code=UNKNOWN_SOURCE_CODE,
            message=(
                f"row {safe_finding_value(index + 1)} names {safe_finding_value(named)} as what "
                f"states otherwise than {safe_finding_value(passage.id)}, but an open question "
                "says what an analyst did not settle: it states nothing, and no sentence is "
                "rewritten on it. Keep the sentence, name the source that states otherwise, or "
                "say what was not established, citing an entry the passage cites."
            ),
            path=f"sentences.{index}.sources",
        )
    ]


def _decided_by_none(
    row: AgreementRow, index: int, passage: Passage, sentence: str, by_id: Mapping[str, Passage]
) -> bool:
    """Whether a rewrite resting on open questions alone is refused for that, or says once
    their label is off it what the sentence says (:func:`repeats_sentence`)."""
    sources = [by_id.get(_form(name)) for name in row.sources]
    return bool(_open_question_alone(row, index, passage, sources)) or (
        row.decision == "rewrite"
        and _on_open_questions(passage, sources)
        and repeats_sentence(sentence, row.rewrite)
    )


def _ledger_named(passage: Passage, by_id: dict[str, Passage]) -> frozenset[int]:
    """The addresses ``passage`` names that a fact shown holds (a routine, a slot, a datum
    the ledger's own lines name): a constant both passages write is no such address, nor
    one only an open question names (:func:`_an_open_question`)."""
    held = frozenset().union(
        *(s.addresses for s in by_id.values() if s.kind == FACT and not _an_open_question(s))
    )
    return frozenset(_addresses_named(passage.text)) & held


def _tied(source: Passage, held: frozenset[int]) -> bool:
    """Whether ``source`` speaks of a held absence of section 5 and grounds its rewrite
    beyond the facts and section 5: any source but a passage written without the code, and
    one of those where it names an address of ``held`` (:func:`_ledger_named`), so a claim
    about another routine, file or family sharing only words, or a constant, does neither;
    and then a keep on the reason passes where no other source speaks (T-652)."""
    if source.kind != CLAIM_LED:
        return True
    return not held.isdisjoint(_addresses_named(source.text))


def _listed_when_kept(passage: Passage) -> bool:
    """Whether a kept sentence of the passage is recorded as listed: section 5, or read only; a
    passage printed in its writer's own words is counted, as a closing keep is (T-613)."""
    return (passage.kind == SECTION_5 or not _writable(passage)) and not passage.verbatim


def _row_violations(
    row: AgreementRow,
    index: int,
    by_id: dict[str, Passage],
    sentences_of: Callable[[Passage], _Sentences],
) -> list[Violation]:
    """What is structurally wrong with one row, against the passages shown; a whole-field row
    is checked as its rows sentence by sentence (:func:`_checked_rows`, T-719)."""
    path = f"sentences.{index}"
    passage = by_id.get(_form(row.passage))
    if passage is None or passage.kind not in (CLAIM_LED, SECTION_5):
        return [
            Violation(
                code=UNKNOWN_PASSAGE_CODE,
                message=(
                    f"row {safe_finding_value(index + 1)} names the passage "
                    f"{safe_finding_value(row.passage)!r}, "
                    "which is not one of the passages listed for you to answer for. Name a "
                    "passage by its id in square brackets as the list writes it."
                ),
                path=f"{path}.passage",
            )
        ]
    if passage.source_only:
        # The words the analyst report does not print: a source only (T-613).
        return [
            Violation(
                code=UNKNOWN_PASSAGE_CODE,
                message=(
                    f"row {safe_finding_value(index + 1)} names "
                    f"{safe_finding_value(passage.id)}, which is shown as a source only: name "
                    'it in "sources" of the row whose passage it states otherwise than; it '
                    "takes no row of its own."
                ),
                path=f"{path}.passage",
            )
        ]
    out: list[Violation] = []
    if row.decision == "rewrite" and passage.verbatim:
        # Its writer's own words: a rewrite would not be them (T-613).
        out.append(
            Violation(
                code=UNKNOWN_PASSAGE_CODE,
                message=(
                    f"row {safe_finding_value(index + 1)}: {safe_finding_value(passage.id)} "
                    f"prints {safe_finding_value(passage.verbatim)} and is never rewritten: "
                    f"{_VERBATIM_ENDS}."
                ),
                path=f"{path}.decision",
            )
        )
    elif row.decision == "rewrite" and not _writable(passage):
        out.append(
            Violation(
                code=UNKNOWN_PASSAGE_CODE,
                message=(
                    f"row {safe_finding_value(index + 1)}: {safe_finding_value(passage.id)} is "
                    "shown for reading: list its sentence with the decision keep; it is not "
                    "rewritten."
                ),
                path=f"{path}.decision",
            )
        )
    span = _answered_span(sentences_of(passage), row.sentence, row.decision)
    if span is None:
        out.append(
            Violation(
                code=SENTENCE_NOT_FOUND_CODE,
                message=(
                    f"row {safe_finding_value(index + 1)}: the sentence does not stand in "
                    f"{safe_finding_value(passage.id)} as copied. {_COPY_THE_SENTENCE}; it "
                    "must stand there once."
                ),
                path=f"{path}.sentence",
            )
        )
    sources = [by_id.get(_form(source)) for source in row.sources]
    if unsettled := _open_question_alone(row, index, passage, sources):
        return [*out, *unsettled]
    judged = _judge_named(sources)
    if judged and not _judge_drops(passage):
        # The judge's decision leaves a sentence out of the passages :func:`_judge_drops` names
        # and supports no answer for any other: a drop naming it there is refused; a row of
        # another form reaches no check naming it (:func:`_without_the_judge`, T-717).
        out.append(_judge_refusal(row, index, passage, judged))
        return out
    # A section 5 sentence calling something absent from the whole code read
    # names nothing a fact is about: it may rest on a fact or a section 5
    # passage, never on a debate round, nor on another model's claim unless that
    # claim speaks of a held absence (T-562, T-652, below).
    whole = span is not None and _in_own_words(passage, span[2], sources)
    in_words = span is not None and (
        _whole_code_sentence(passage, span[2])
        or (passage.kind == SECTION_5 and bool(_decisive_unread(passage, span[2])))
        or (passage.kind == SECTION_5 and span[2] in passage.on_fact)
    )
    # A held absence of the body kept on a passage that states the same absence: any
    # passage but its own, since a keep changes no word of it (T-580).
    absent_keep = (
        row.decision == "keep"
        and span is not None
        and not passage.closing
        and span[2] in passage.absences
    )
    # The judge's decision is a source of every passage the round may rewrite, section 5
    # included; another analyst's words and the judge's free notes stay none (T-717).
    allowed = (
        (FACT, JUDGE, SECTION_5, DEBATE, CLAIM_LED)
        if absent_keep
        else (FACT, JUDGE, SECTION_5)
        if in_words
        else (FACT, JUDGE)
        if passage.kind == SECTION_5
        else (FACT, JUDGE, SECTION_5, DEBATE)
    )
    # A held absence of section 5 rewritten rests on any source that speaks of it
    # (:func:`_body_speaking`), a passage written without the code included where it names
    # an address of the sentence's passage a fact holds (:func:`_tied`): the passage stating
    # what it denies is the one that says otherwise of it (T-652).
    widened = (
        row.decision == "rewrite"
        and span is not None
        and passage.kind == SECTION_5
        and not passage.closing
        and span[2] in passage.absences
    )
    speaking = (
        frozenset(pid for pid, _excerpt in _body_speaking(span[2], by_id, passage))
        if widened
        and span is not None
        and any(s is not None and s.kind not in allowed for s in sources)
        else frozenset()
    )
    # A drop of a body sentence nothing holds is refused for that alone
    # (:func:`_answer_violations`): the sources it names ask nothing more. A section 5
    # sentence left out on the judge's decision is answered (T-717).
    unheld_drop = (
        row.decision == "drop"
        and not passage.closing
        and not passage.verbatim
        and span is not None
        and not _held_by_the_ledger(passage, span[2])
        and not judged
    )
    wrong = [
        _form(name)
        for name, source in zip(row.sources, sources, strict=True)
        if source is None
        or (
            source.kind not in allowed
            and source.id not in speaking
            # An agent's words the analyst report does not print stand where a debate round
            # does (T-613).
            and not (source.source_only and DEBATE in allowed)
        )
        # A sentence answered in the model's words never rests on its own
        # passage: that would state what the passage says otherwise of.
        or ((in_words or absent_keep) and source.id == passage.id)
        # The count of listings left out says nothing of the code: no rewrite rests on it.
        or (row.decision == "rewrite" and source.id == LISTINGS_LEFT_ID)
    ]
    if unheld_drop:
        wrong = []
    # The refusal names the judge's decision where the round shows it and a sentence of the
    # passage may be left out on it (T-717).
    judge_shown = (
        _judge_drops(passage) and any(p.kind == JUDGE for p in by_id.values()) if wrong else False
    )
    if wrong:
        out.append(
            Violation(
                code=UNKNOWN_SOURCE_CODE,
                message=(
                    f"row {safe_finding_value(index + 1)} names "
                    f"{safe_finding_value(', '.join(wrong))} as what "
                    f"states otherwise than {safe_finding_value(passage.id)}, but "
                    + (
                        "a section 5 passage is answered by a platform fact (bound.N, "
                        "unread.N, listed.N, answered.N, ledger.N) alone"
                        + (f"{_HELD_ABSENCE_GROUNDS}" if widened else "")
                        + (_JUDGE_SOURCE_SAID if judge_shown else "")
                        + "."
                        if passage.kind == SECTION_5
                        else "only the facts, the section 5 passages and the debate rounds listed "
                        "are sources"
                        + (", and the judge's decision of a drop alone" if judge_shown else "")
                        + "."
                    )
                    + f" {_NAME_THE_SOURCES}"
                ),
                path=f"{path}.sources",
            )
        )
    decisive = _decisive_unread(passage, span[2]) if span is not None else ()
    if passage.closing and span is not None:
        # A closing rewrite calls no routine unread that a listing it rests on, or
        # one about any routine the sentence names, shows read (T-568).
        named = frozenset(_addresses_named(span[2]))
        decisive = (
            *decisive,
            *(s.id for s in sources if s is not None and s.lists_code),
            *(f.id for f in by_id.values() if f.lists_code and not f.addresses.isdisjoint(named)),
        )
    if row.decision == "rewrite" and decisive:
        facts = [f for f in (by_id.get(i) for i in dict.fromkeys(decisive)) if f is not None]
        if any(
            ids if passage.closing else own
            for _s, ids, own in unread_listed_sentences(row.rewrite, facts)
        ):
            out.append(
                replace(
                    _unread_standing(
                        passage,
                        span[2] if span else row.sentence,
                        facts,
                        _unread_end(passage, span[2] if span else row.sentence, row, by_id),
                        row.rewrite,
                    ),
                    path=f"{path}.rewrite",
                )
            )
    out.extend(_answer_violations(row, index, passage, sources, span, by_id))
    if row.decision == "rewrite" and passage.check is not None:
        # What the field the passage stands in holds its text to holds the
        # rewrite too: a procedure stays one sentence carrying its values.
        out.extend(
            replace(
                violation,
                message=(
                    f"row {safe_finding_value(index + 1)}: the rewrite of "
                    f"{safe_finding_value(passage.id)}: "
                    f"{safe_finding_value(violation.message, whole=violation.instructs)}"
                ),
                sentence="",
                path=f"{path}.rewrite",
            )
            for violation in passage.check(row.rewrite)
        )
    if row.decision == "rewrite" and passage.sourced_check is not None:
        out.extend(
            replace(
                failure_finding,
                # The finding of a failure check (:func:`_failure_redone_violation`) is the
                # platform's words, each value in it already made fit to print: whole, so
                # what it says to do is never cut off.
                message=(
                    f"row {safe_finding_value(index + 1)}: the rewrite of "
                    f"{safe_finding_value(passage.id)}: {failure_finding.message}"
                ),
                sentence="",
                path=f"{path}.rewrite",
            )
            for failure_finding in passage.sourced_check(
                row.rewrite,
                row.sources,
                span[2] if span is not None else row.sentence,
                # What the sentence may do instead, where a keep of it passes (T-600).
                ""
                if span is None or _keep_refused(passage, span[2])
                else _otherwise(passage, span[2]),
            )
        )
    if row.decision == "rewrite" and _writable(passage):
        # Only a source the passage may rest on grounds its rewrite: a section
        # 5 sentence's, a fact about what the sentence or its rewrite names.
        grounds = [s for s in sources if s is not None and (s.kind in allowed or s.id in speaking)]
        if passage.kind == SECTION_5 and not whole:
            reading = _Reading(row.sentence, passage.text)
            about = [s for s in grounds if _grounds_section_5(s, reading)]
            if about and span is not None and row.rewrite != _qualified(span[2], about):
                # Every section 5 rewrite is the platform's (``_platform_rewrites``):
                # a row carrying other words is not one.
                about = []
            if grounds and not about:
                out.append(
                    Violation(
                        code=REWRITE_UNGROUNDED_CODE,
                        message=(
                            f"row {safe_finding_value(index + 1)}: "
                            f"{safe_finding_value(', '.join(s.id for s in grounds))} "
                            "is about nothing the sentence names. A fact qualifies a "
                            "section 5 sentence only where the sentence names the routine, "
                            "the address, the value or the call it is about, or, for a "
                            "fact about a routine or a bound value, where the sentence "
                            "states that the run's own reading (the ledger, its entries, "
                            "the listings or the function index) does not establish, "
                            "show, settle, trace or list something, names no address and "
                            "its passage names what the fact is about. Keep the sentence."
                        ),
                        path=f"{path}.rewrite",
                    )
                )
                out.extend(
                    _grounding_violations(row, index, passage, grounds, span, ungrounded=False)
                )
                return out
            grounds = about
        out.extend(_grounding_violations(row, index, passage, grounds, span))
    return out


# What becomes of a sentence the ledger's own lines hold (:func:`_held_by_the_ledger`) that no
# answer passing the checks answers after the round's retry, refused or never answered, as the
# question and every refusal of an answer for it say: it is left out, in a closing passage and
# in the body alike (T-600).
_LEFT_OUT_END = "if no answer for it passes the checks, it is left out of the report"
# What a text describing the end of such a sentence adds of one the entries alone may bear out
# (:func:`_cell_held`).
_VALUES_STAND = (
    "a sentence of values alone stands where only its quote is refused and the entries it "
    "cites hold each value"
)
# What a rewrite of such a sentence carries, as every text describing one says: each clause
# denying something (``absence_answers.negated_clauses``) followed at once by a citation of an
# entry shown for that sentence (:func:`_uncited_denials`, T-600).
_DENIAL_CITED = "each denial in it followed at once by the entry it rests on, one shown for it"
# The same in a closing passage: in the limitations a denial may rest on a failed call the
# paragraph's facts show that no later call redid (``Passage.unredone_failed``, T-600).
_UNREDONE_DENIAL_CITED = f"{_DENIAL_CITED} or a failed call the facts show that no later call redid"

# The words by which a refusal, or the question, offers an end, each where the texts write it:
# what a test reads off a message to know the ends it offers (T-600).
# A drop; a keep as written; a keep naming a source.
_OR_DROP = "or drop it"
_OR_KEEP = "or keep the sentence"
_OR_KEEP_NAMING = "or keep it naming"
# A rewrite on the lines a ledger.N fact shows, on what the calls that redid a failed call
# answered, or citing those calls.
_ON_THE_LINES = "rewrite it in your own words on the lines shown"
_ON_THE_REDO = "rewrite it in your own words on what"
_CITING_THE_REDO = "rewrite it citing"
_SAY_THE_REDO = "and say what"
# What a row naming no source is told: a drop on its reason (a keep every keep of which is
# refused, this alone), a keep or a drop on it, a kept absence on it; the sources a row
# names; the passage's own sentence, copied.
_LEAVING_REASON = "leaving it out, give the reason"
_REASON_LEAVING = f"or, {_LEAVING_REASON}"
_REASON_KEEPING = "or, keeping a sentence no source speaks of, or leaving one out, give the reason"
_REASON_ABSENCE = "or, keeping an absence no source speaks of, give the reason"
_NAME_THE_SOURCES_READ = "Name the ids of the sources you read for the sentence of"
_NAME_THE_SOURCES = "Name the sources by their ids."
_COPY_THE_SENTENCE = "Copy the whole sentence as the passage writes it"
# A body sentence that is not left out.
_KEEP_OR_REWRITE = "with keep or rewrite"
# A rewrite mended: its citations, a clause the fact contradicts, a reading of listed code,
# the ledger's count.
_CITE_ONLY = "Cite only what the sources you name, or the passage itself, cite."
_KEEP_EVERY_ID = "Keep every id the sentence cites"
_CITE_A_SOURCE = "Cite the entry a source rests on"
_EACH_DENIAL_CITED = (
    "in a rewrite of this sentence each denial is followed at once by the entry it rests on"
)
_LEAVE_THE_CLAUSE = "Leave that clause out and state what the fact states"
_STATE_THE_READING = "Rewrite it in your own words to state that the code was read"
_STATE_THE_COUNT = "State the ledger's count, or no number."
# A keep refused for its quote or its sources: what it may do instead.
_QUOTE_OR_REWRITE = (
    "quote the words of a source that state the same thing, or rewrite the sentence on the "
    "source that states otherwise."
)
_NAME_AND_QUOTE = (
    "name the source and quote its words that state the same thing, or rewrite the sentence on it."
)
_TO_THE_SOURCES = "rewrite it to what the sources state, or drop it."
_ON_THE_ROWS = "rewrite it on them, or drop it"
_ON_A_CANDIDATE = "Keep it on one of these, quoting its words, or rewrite or drop it."
_ON_THE_ONE = "Rewrite it on the one that states otherwise"
# A held sentence no row lists, asked to be listed.
_LIST_IT = (
    "rewrite it on the source that states otherwise, or keep it naming the source you read "
    "and found agreeing"
)
_LIST_IT_LEAVING = "or leave it out giving the reason"
_LIST_IT_ABSENCE = "or with the reason where no source speaks of it"


def _denial_cited(unredone: bool) -> str:
    """:data:`_DENIAL_CITED`, or, where the passage's own facts show a failed call no later
    call redid (``unredone``), :data:`_UNREDONE_DENIAL_CITED`."""
    return _UNREDONE_DENIAL_CITED if unredone else _DENIAL_CITED


def _judge_named(sources: Sequence[Passage | None]) -> list[str]:
    """The ids of the passages of the judge's decision among a row's ``sources``, each once:
    a row naming one is a drop or is refused (T-717)."""
    return list(dict.fromkeys(s.id for s in sources if s is not None and s.kind == JUDGE))


def _judge_less(names: Sequence[Any], decision: Any, by_id: Mapping[str, Passage]) -> list[Any]:
    """``names``, a row's sources, as every check and every end reads them: without the
    passages of the judge's decision on a row that is no drop, which ends as the same row
    without them would; a drop's as they stand (T-717)."""
    if decision == "drop":
        return list(names)
    return [
        name for name in names if (source := by_id.get(_form(name))) is None or source.kind != JUDGE
    ]


def _without_the_judge(row: AgreementRow, by_id: Mapping[str, Passage]) -> AgreementRow:
    """``row`` as every check and every end reads it (:func:`_judge_less`): a row naming a
    passage of the judge's decision that is no drop is read without it; naming it neither
    removes a sentence nor spares it a check, and its refusal (:func:`_judge_refusal`) is
    only told (T-717). Any other row as it is."""
    kept = _judge_less(row.sources, row.decision, by_id)
    if len(kept) == len(row.sources):
        return row
    return AgreementRow.model_validate({**row.model_dump(), "sources": kept})


def _judge_refusal(
    row: AgreementRow, index: int, passage: Passage, judged: Sequence[str]
) -> Violation:
    """The refusal of a row naming the passages ``judged`` of the judge's decision where it
    supports no such answer: a drop for a passage :func:`_judge_drops` does not name, or any
    row of another form; the latter is a question that is no finding
    (``Violation.question_only``): told only beside a refusal that opens a turn, counted and
    recorded nowhere, its row ending as it would without them (:func:`_without_the_judge`,
    T-717)."""
    number = safe_finding_value(index + 1)
    told = row.decision != "drop"
    if not _judge_drops(passage):
        return Violation(
            code=UNKNOWN_SOURCE_CODE,
            message=(
                f"row {number} names {safe_finding_value(', '.join(judged))}, of the judge's "
                "decision, which "
                + (
                    "is no source of a passage marked (verbatim)"
                    if passage.verbatim
                    else "supports no answer for a sentence of "
                    f"{safe_finding_value(passage.id)}: it leaves a sentence out only of "
                    f"{_JUDGE_DROPS}"
                )
                + f". Name no judge passage for a sentence of {safe_finding_value(passage.id)}."
            ),
            path=f"sentences.{index}.sources",
            question_only=told,
        )
    return Violation(
        code=UNKNOWN_PASSAGE_CODE,
        message=(
            f"row {number}: {safe_finding_value(', '.join(judged))} "
            + ("is a passage" if len(judged) == 1 else "are passages")
            + f" of the judge's decision, {_ON_THE_JUDGE}."
        ),
        path=f"sentences.{index}.decision",
        question_only=told,
    )


def _judge_drops(passage: Passage) -> bool:
    """Whether a sentence of ``passage`` may be left out on the judge's decision, the one answer
    that decision supports: a sentence of a section 5 passage the round may rewrite, or of the
    conclusion, the limitations, a value cell or a capability bullet, each of which a drop
    leaves a sentence out of; never one of a passage printed in its writer's own words, which
    the round never rewrites, nor of any other passage, whose sentences no drop on a source
    leaves out (T-717)."""
    return _writable(passage) and (passage.kind == SECTION_5 or passage.closing)


# The passages a sentence may be left out of on the judge's decision (:func:`_judge_drops`), as
# the question and the refusals name them (T-717).
_JUDGE_DROPS = (
    "a section 5 passage you may rewrite, the conclusion, the limitations, a value cell or a "
    "capability bullet"
)
# What the refusal of a source a section 5 passage may not rest on says of the judge's
# decision, where the round shows it (T-717).
_JUDGE_SOURCE_SAID = (
    "; or left out on a passage of the judge's decision (judge.verdict, judge.family, "
    "judge.technique.ID), the one answer that decision supports"
)
# What the refusal of a row naming the judge's decision in another form than a drop says
# (T-717).
_ON_THE_JUDGE = (
    'which supports a drop alone: answer the sentence "decision": "drop", naming the judge '
    'passage in "sources", with "reason", or name no judge passage for it'
)


def _held_by_the_ledger(passage: Passage, sentence: str) -> str:
    """What holds ``sentence`` of ``passage`` to the ledger's own lines (T-600), in the words
    of the record of one left out: what the ``ledger.N`` facts shown for it hold lines on, the
    redone calls it names, or a failed call a later call redid that it says failed; ``""``
    for a sentence none of these holds."""
    said = []
    ids = dict(passage.ledger_named).get(sentence, ())
    if ids:
        said.append(
            f"held on what {', '.join(ids)} {'holds' if len(ids) == 1 else 'hold'} lines on"
        )
    redos = dict(passage.redone_named).get(sentence, ())
    if redos:
        said.append(f"held to the redone calls it names (redone by {' and '.join(redos)})")
    failed = dict(passage.failure_said).get(sentence, ())
    if failed:
        said.append(f"saying a call failed that a later call redid ({' and '.join(failed)})")
    return "; ".join(said)


def _ends_on_answer(passage: Passage, sentence: str) -> str:
    """What leaves ``sentence`` of ``passage`` out where no answer for it passes the checks,
    in the words of its record: the ledger's lines that hold it (:func:`_held_by_the_ledger`),
    or the kind of field answered whole it stands in (``Passage.whole``), or who wrote the
    passage printed in its writer's own words it stands in (``Passage.verbatim``, T-613);
    ``""`` for any other sentence, which ends by the other rules."""
    return (
        _held_by_the_ledger(passage, sentence)
        or passage.whole
        or ("" if passage.source_only else passage.verbatim)
    )


def _shown_entries(passage: Passage, sentence: str, by_id: Mapping[str, Passage]) -> frozenset[str]:
    """The entries the round was shown for ``sentence`` of ``passage``, held by the ledger's
    lines: the ones each ``ledger.N`` fact shown for it cites, the calls that redid the
    redone calls it names or says failed, and, in the limitations paragraph, each failed
    call its own facts show that no later call redid: a denial resting on one is what the
    paragraph is for."""
    shown: set[str] = set(passage.unredone_failed)
    for fid in dict(passage.ledger_named).get(sentence, ()):
        fact = by_id.get(fid)
        if fact is not None:
            shown |= fact.cites
    for choice in (
        *dict(passage.redone_named).get(sentence, ()),
        *dict(passage.failure_said).get(sentence, ()),
    ):
        shown |= entry_ids_in(choice)
    return frozenset(shown)


def _uncited_denials(rewrite: str, shown: frozenset[str]) -> list[str]:
    """The clauses of ``rewrite`` that deny something (``absence_answers.negated_clauses``,
    cut by ``clauses_of``, which parts a citation's bracket from its clause) that no entry of
    ``shown`` follows at once: the clauses made only of entry ids directly after one name
    none of them (T-600). In order; one pass over the clauses."""
    from malspark.schemas.evidence import ENTRY_ID_RE

    out: list[str] = []
    denial = ""
    cited: set[str] = set()
    for clause in [*clauses_of(rewrite), "."]:
        ids = entry_ids_in(clause)
        if ids and _WORD_CHARACTER.search(ENTRY_ID_RE.sub("", clause)) is None:
            cited |= ids
            continue
        if denial and not cited & shown:
            out.append(denial)
        denial = clause if carries_negation(clause) else ""
        cited = set()
    return out


def _told_the_end(
    passage: Passage | None,
    sentence: str | None,
    found: Sequence[Violation],
    *,
    beside: Sequence[Violation] = (),
    last: bool = True,
) -> list[Violation]:
    """``found``, the refusals of an answer for ``sentence`` of ``passage``, each saying what
    becomes of a sentence the ledger's lines hold when its last answer is refused
    (:data:`_LEFT_OUT_END`) where it does not say so already, and, once, on its last refusal,
    its own ends where no refusal of the row carries them; a closing sentence no keep passes
    for (``Passage.unkept``) that nothing else holds is told its ends the same way, once, and
    ends as before, unsaid; as they are for any other.
    A row answering a sentence of a field answered whole is told, once, on its last refusal
    (``last``: ``found`` holds it), what the field is, every end that passes for it and that
    end (:func:`_whole_ends`), each part no refusal of the row (``found`` and ``beside``, its
    others) carries already (T-600)."""
    if not found or passage is None or sentence is None:
        return list(found)
    if _stands(found):
        # Such a sentence is not left out, whatever its passage: it stands as written.
        return list(found)
    held = bool(_ends_on_answer(passage, sentence))
    if not held and not (passage.closing and sentence in passage.unkept):
        return list(found)
    if passage.whole:
        if not last:
            return list(found)
        ends = _whole_ends(passage, sentence)
        what = f"{safe_finding_value(passage.id)} is {safe_finding_value(passage.whole)}"
        said = [violation.message for violation in (*beside, *found)]
        if any(what in message for message in said):
            return list(found)
        *before, violation = found
        return [
            *before,
            replace(violation, message=f"{violation.message.rstrip()} {what}.")
            if any(ends in message for message in said)
            else replace(violation, message=f"{violation.message.rstrip()} {what}: {ends}"),
        ]
    # What becomes of it, said by every refusal: a sentence the ledger's lines hold is left
    # out; one no keep passes for that nothing else holds ends as before, unsaid (``""``).
    end = _left_out_end(passage) if held else ""
    told = [
        violation
        if end[:-1] in violation.message or _LEFT_OUT_END in violation.message
        else replace(violation, message=f"{violation.message.rstrip()} {end}")
        for violation in found
    ]
    # Its own ends, ahead of what becomes of it (:func:`_held_ends`, :func:`_named_body_ends`),
    # are told once, on the row's last refusal, where none of its refusals carries them.
    ends = (_closing_ends(passage, sentence) or _named_body_ends(passage, sentence)).removesuffix(
        f" {end}"
    )
    said = [violation.message for violation in (*beside, *found)]
    offers = _held_offers(passage, sentence)
    if (
        not last
        or not ends
        or all(
            any(offer in m or _sentence_start(offer)[:-1] in m for m in said) for offer in offers
        )
    ):
        return told
    violation = found[-1]
    ends = _sentence_start(ends)[:-1]
    return [
        *told[:-1],
        replace(violation, message=f"{violation.message.rstrip()} {ends}")
        if end[:-1] in violation.message or _LEFT_OUT_END in violation.message
        else replace(violation, message=f"{violation.message.rstrip()} {ends} {end}"),
    ]


def _held_name_ends(unredone: bool = False) -> str:
    """What a closing sentence held on a name the run holds may do, as the question and
    every refusal of a keep of it say: the same words with a citation added are a keep
    (:func:`repeats_sentence`), and a keep of a held sentence is refused; ``unredone`` as
    for :func:`_denial_cited`."""
    return (
        "a keep of it as written is refused, and the same words with a citation added are a "
        f"keep; {_ON_THE_LINES}, citing the entry they come from, saying what the lines show "
        f"and what stays unknown, {_denial_cited(unredone)}, {_OR_DROP}"
    )


# What a body sentence held on a name the run holds may do, as the question and every
# refusal of a keep of it say: the fact speaks to it, so a keep names the fact and quotes a
# row of it naming what the sentence names; a drop leaves it out, as one no answer passes is.
_HELD_NAME_BODY_ENDS = (
    'keep it naming that fact, with "quote": words inside one of its rows that name what '
    f"the sentence names, copied exactly; or {_ON_THE_LINES}, citing an entry the fact "
    f"cites, {_DENIAL_CITED}; {_OR_DROP}"
)
# The same for one no keep passes for, whatever it names (``Passage.unkept``).
_HELD_UNKEPT_BODY_ENDS = (
    f"a keep of it is refused whatever it names; {_ON_THE_LINES}, citing an entry the fact "
    f"cites, {_DENIAL_CITED}; {_OR_DROP}"
)


def _redone_ends(redos: Sequence[str], *, held: bool = True, unredone: bool = False) -> str:
    """What a sentence held to the redone calls it names may do: ``redos`` are the calls
    that redid them, one choice each (:func:`_redo_choices`); ``held``: the rewrite replaces
    a sentence the ledger's lines hold, so each denial in it is cited (:func:`_denial_cited`,
    with ``unredone``)."""
    return (
        _redone_rewrite(
            safe_finding_value(" and ".join(redos)), len(redos), held=held, unredone=unredone
        )
        + "; the same words with a citation added are a keep"
    )


def _redone_rewrite(said: str, count: int, *, held: bool = True, unredone: bool = False) -> str:
    """The rewrite or drop a sentence held to ``count`` redone calls may end as, ``said``
    naming the calls that redid them: in the number of the calls, and, for a rewrite of a
    sentence the ledger's lines hold (``held``), each denial in it cited."""
    return (
        f"{_ON_THE_REDO} {said} answered, citing "
        f"{'it' if count == 1 else 'each'}, "
        + (f"{_denial_cited(unredone)}, " if held else "")
        + _OR_DROP
    )


def _failed_ends(redos: Sequence[str], *, held: bool = True, unredone: bool = False) -> str:
    """What a closing sentence saying a call failed that a later call redid may do:
    ``redos`` are the calls that redid them, one choice each (:func:`_redo_choices`);
    ``held`` and ``unredone`` as for :func:`_redone_rewrite`."""
    return (
        f"{_CITING_THE_REDO} {safe_finding_value(' and '.join(redos))} and saying what "
        f"{'it' if len(redos) == 1 else 'each'} answered, "
        + (f"{_denial_cited(unredone)}, " if held else "")
        + _OR_DROP
    )


def _cite_redo(redos: Sequence[str], otherwise: str) -> str:
    """What a text of a passage other than a closing one still saying a redone call failed
    may do: cite the calls that redid them, ``redos`` (:func:`_redo_choices`), in their
    number, or what ``otherwise`` says (:func:`_otherwise`)."""
    return (
        f"cite {safe_finding_value(' and '.join(redos))} {_SAY_THE_REDO} "
        f"{'it' if len(redos) == 1 else 'each'} answered, {otherwise}"
    )


def _sentence_start(text: str) -> str:
    """``text`` as a sentence of its own: its first letter upper case, a full stop after."""
    return f"{text[:1].upper()}{text[1:]}."


def _left_out_end(passage: Passage) -> str:
    """:data:`_LEFT_OUT_END` as a sentence of its own, saying, for a field answered whole,
    what it prints once every sentence of it is left out (``Passage.emptied``), and for a
    passage printed in its writer's own words that the bundle prints it whole."""
    if passage.verbatim:
        return _sentence_start(_VERBATIM_LEFT_OUT)
    return _sentence_start(
        f"{_LEFT_OUT_END}, and {passage.emptied}" if passage.whole else _LEFT_OUT_END
    )


# What a sentence of a field answered whole (a value cell, a capability bullet) may end as,
# as the question and every text asking for it say: an answer a closing sentence may give.
_WHOLE_ENDS = (
    "rewrite it on the source that states otherwise, citing an entry that source cites; keep "
    'it naming the source you read and found agreeing, with "quote": its words that state '
    'the same thing, copied exactly, or with "sources": [] and "reason" where no source '
    'speaks of it; or drop it with "reason"'
)


# What a sentence of a passage printed in its writer's own words (``Passage.verbatim``) may end
# as, as the question and every refusal of an answer for it say: a keep on a source's words, or
# a drop naming one of the round's own sources (:func:`_names_a_source`); never a rewrite
# (T-613).
_VERBATIM_ENDS = (
    'keep it naming the source you read and found agreeing, with "quote": its words that state '
    'the same thing, copied exactly, or drop it naming in "sources" the source it contradicts '
    "(a fact, a section 5 passage, a debate round or a passage marked (verbatim, a source "
    'only)), with "reason"'
)
# What a drop of such a sentence naming no source is told: it is left out only on the source
# it contradicts, as a keep stands only on its quote (T-613).
_VERBATIM_DROP = 'name in "sources" the source it contradicts: only that leaves it out'
# What becomes of such a sentence where its answer does not pass (``apply_rows``): left out of
# the analyst report, which the bundle prints whole, on a keep or on a drop naming one of those
# sources; recorded as asked about and left standing on a drop naming none, which the analyst
# report treats as any sentence a check left standing (T-613).
_VERBATIM_LEFT_OUT = (
    "a keep no check passes, or a refused drop naming such a source, leaves it out of the "
    "analyst report, which the bundle prints whole; a drop naming no such source is recorded "
    "as asked about and left standing"
)


def _whole_ends(passage: Passage, sentence: str) -> str:
    """Every end that passes for ``sentence`` of a field answered whole, and what becomes of
    it where none does: its own where the ledger's lines hold it or no keep passes for it
    (:func:`_closing_ends`), :data:`_WHOLE_ENDS` for any other."""
    values = f" {_sentence_start(_VALUES_STAND)}" if _values_alone(passage, sentence) else ""
    return _closing_ends(passage, sentence) or (
        f"{_WHOLE_ENDS}. {safe_finding_value(_left_out_end(passage))}{values}"
    )


# What a closing sentence no keep passes for (``Passage.unkept``) may end as, as every refusal
# of an answer for it and the retry's question on it say: a rewrite or a drop (T-600).
_UNKEPT_ENDS = (
    "a keep of it is refused whatever it names, and the same words with a citation added are "
    "a keep; rewrite it on the source that states otherwise, citing an entry that source cites, "
    'or drop it with "reason"'
)


def _closing_ends(passage: Passage, sentence: str) -> str:
    """What a closing ``sentence`` of ``passage`` may do where a keep of it never passes: its
    own ends where the ledger's lines hold it (:func:`_held_ends`), else, for one the ledger
    says otherwise of whatever a keep names (``Passage.unkept``), :data:`_UNKEPT_ENDS`, with
    what becomes of a field answered whole where none passes; ``""`` for any other."""
    held = _held_ends(passage, sentence)
    if held or not passage.closing or sentence not in passage.unkept:
        return held
    return f"{_UNKEPT_ENDS}." + (
        f" {safe_finding_value(_left_out_end(passage))}" if passage.whole else ""
    )


def _denies_its_code(sentence: str) -> bool:
    """Whether ``sentence`` denies a reading of code (:func:`denies_reading`) beside what it
    says of another place at its end (:data:`_ELSEWHERE_ENDS`) and of a thing the routine
    itself read or opened (:data:`_A_THING_IT_READ`)."""
    said = _A_THING_IT_READ.sub(" ", sentence)
    for match in _SAID_UNREAD.finditer(said):
        if _ELSEWHERE_ENDS_RE.match(said, match.end()):
            said = said[: match.start()]
            break
    return denies_reading(said)


def _listing_says_read(
    passage: Passage, sentence: str, by_id: Mapping[str, Passage]
) -> list[Passage]:
    """The ``listed.N`` facts that say otherwise of a keep of ``sentence`` of a closing
    ``passage``: about each routine its own clause calls not read (:func:`_decisive_unread`),
    or, where it names none such, about the address the clause denying a reading of it names
    (:func:`_denies_its_code`); none for any other sentence."""
    listing = [by_id[i] for i in _decisive_unread(passage, sentence) if i in by_id]
    if not listing and _denies_its_code(sentence):
        # "read only in part" of code an entry lists: the listing says otherwise. Only the
        # address the denying clause names ("the routine at 0x1030 was read" beside it
        # is no denial of 0x1030).
        clause = reading_denied_in(sentence)
        # A denying clause naming none ("…at 0x3868, which calls X, was read only in
        # part") is said of the address written last before it.
        named = frozenset(_addresses_named(clause)) or frozenset(
            _addresses_named(sentence[: sentence.find(clause)])[-1:]
        )
        listing = [f for f in by_id.values() if f.lists_code and not f.addresses.isdisjoint(named)]
    return listing


def _ledger_refuses_keep(passage: Passage, sentence: str, by_id: Mapping[str, Passage]) -> bool:
    """Whether the checks of a keep refuse every keep of ``sentence`` of a closing ``passage``,
    whatever sources it names: the ledger's listing says otherwise of it
    (:func:`_listing_says_read`), its failure check refuses it as kept on none (a failed call a
    later call redid; a keep naming sources is held to their calls too), or it gives failed
    calls a number the ledger's count does not; of a body sentence, the count, or its own
    clause calling code an entry lists not read, which a keep leaves to be asked again
    (:func:`_held_unlisted`, T-600)."""
    if not passage.closing:
        return bool(
            count_disagrees(sentence, passage.counts) or _decisive_unread(passage, sentence)
        )
    return bool(
        _listing_says_read(passage, sentence, by_id)
        or (passage.sourced_check is not None and passage.sourced_check(sentence, (), "", ""))
        or count_disagrees(sentence, passage.counts)
    )


def _unread_end(
    passage: Passage, sentence: str, row: AgreementRow | None, by_id: dict[str, Passage]
) -> str:
    """What becomes of ``sentence`` where ``row`` (``None``: no row lists it), a row whose
    refusal names a listing of code it or its rewrite calls not read, is its last answer and
    refused: in a closing passage, a keep leaves it out, and a rewrite too where every source
    it names is one the passage rests on (:func:`_rests_on_a_source`); else, for a sentence
    whose own clause calls code not read that an entry lists (:func:`_decisive_unread`), the
    platform appends the ledger's listing fact to it, in the body whatever the row, in a
    closing passage where a rewrite names no such source, where a drop of it is refused, or
    where no row lists it. ``""`` for any other sentence, which ends as before, unsaid; for
    a sentence of a field answered whole or one the ledger's lines hold, each told its own
    end, left out (:func:`_told_the_end`, T-600)."""
    appended = "the platform appends the ledger's listing fact to it"
    if passage.whole or _held_by_the_ledger(passage, sentence):
        return ""
    if passage.closing and row is not None and row.decision == "keep":
        return "a keep of it is refused whatever it names, and leaves it out of the report"
    if passage.closing and row is not None and row.decision == "rewrite":
        if _rests_on_a_source(row, by_id):
            return "refused, a rewrite resting on the sources it names leaves it out of the report"
    if not _decisive_unread(passage, sentence):
        return ""
    if not passage.closing:
        return f"left standing, {appended}"
    if row is None:
        return f"left with no row, {appended}"
    if row.decision == "drop":
        return f"refused, a drop leaves it standing, and {appended}"
    return (
        "refused, a rewrite naming no source, or one that is no fact, section 5 passage or "
        f"debate round, leaves it standing, and {appended}"
    )


def _held_offers(passage: Passage, sentence: str) -> list[str]:
    """The ends a sentence the ledger's lines hold is offered, one per thing that holds it, as
    :func:`_held_ends` and :func:`_named_body_ends` write them, and those of a closing
    sentence no keep passes for that nothing else holds, :data:`_UNKEPT_ENDS`: a refusal
    carrying each one has told it its ends (:func:`_told_the_end`)."""
    if not passage.closing:
        if not dict(passage.ledger_named).get(sentence, ()):
            return []
        return [_HELD_UNKEPT_BODY_ENDS if sentence in passage.unkept else _HELD_NAME_BODY_ENDS]
    unredone = bool(passage.unredone_failed)
    redos = dict(passage.redone_named).get(sentence, ())
    failed = dict(passage.failure_said).get(sentence, ())
    held = [
        *([_held_name_ends(unredone)] if dict(passage.ledger_named).get(sentence, ()) else []),
        *([_redone_ends(redos, unredone=unredone)] if redos else []),
        *([_failed_ends(failed, unredone=unredone)] if failed else []),
    ]
    return held or ([_UNKEPT_ENDS] if sentence in passage.unkept else [])


def _held_ends(passage: Passage, sentence: str) -> str:
    """For a closing sentence held on a name the run holds, to the redone calls it names,
    or saying a call failed that a later call redid, what it may do, naming the facts it
    was shown or the calls to cite; ``""`` for any other. No source states such a
    sentence's absence, so none is offered to quote."""
    if not passage.closing:
        return ""
    ids = dict(passage.ledger_named).get(sentence, ())
    redos = dict(passage.redone_named).get(sentence, ())
    failed = dict(passage.failure_said).get(sentence, ())
    unredone = bool(passage.unredone_failed)
    said = []
    if ids:
        said.append(
            f"it names what {safe_finding_value(', '.join(ids))} "
            f"{'holds' if len(ids) == 1 else 'hold'} lines on: {_held_name_ends(unredone)}"
        )
    if redos:
        said.append(
            "it names a call that failed and a later call redid: a keep of it as written is "
            f"refused; {_redone_ends(redos, unredone=unredone)}"
        )
    if failed:
        said.append(
            "it says a call failed that a later call redid: a keep of it as written is "
            f"refused; {_failed_ends(failed, unredone=unredone)}"
        )
    if not said:
        return ""
    return " ".join(
        [
            f"{said[0]}.",
            *(_sentence_start(part) for part in said[1:]),
            _left_out_end(passage),
        ]
    )


def _named_body_ends(passage: Passage, sentence: str) -> str:
    """For a body sentence held on a name the run holds, what it may do, naming the facts
    it was shown; ``""`` for any other."""
    if passage.closing:
        return ""
    ids = dict(passage.ledger_named).get(sentence, ())
    if not ids:
        return ""
    return (
        f"it names what {safe_finding_value(', '.join(ids))} "
        f"{'holds' if len(ids) == 1 else 'hold'} lines on: "
        + (_HELD_UNKEPT_BODY_ENDS if sentence in passage.unkept else _HELD_NAME_BODY_ENDS)
        + ". "
        + _sentence_start(_LEFT_OUT_END)
    )


def _keep_refused(passage: Passage, sentence: str) -> bool:
    """Whether every keep of ``sentence`` of ``passage`` is refused, whatever it names: a
    closing sentence told its own ends (:func:`_closing_ends`), or a body sentence held on a
    name the run holds that the ledger says otherwise of (``Passage.unkept``)."""
    return bool(_closing_ends(passage, sentence)) or (
        not passage.closing and sentence in passage.unkept
    )


def _otherwise(passage: Passage, sentence: str) -> str:
    """What a refusal offers a sentence beside mending the text that answers it: a closing
    sentence no keep passes for (:func:`_closing_ends`) is dropped; a body
    sentence held on a name the run holds (:func:`_named_body_ends`) is kept naming the
    facts shown for it and quoting a row of one, in their number, or dropped; any other is
    kept."""
    if _keep_refused(passage, sentence):
        return _OR_DROP
    ids = () if passage.closing else dict(passage.ledger_named).get(sentence, ())
    if not ids:
        return _OR_KEEP
    rows = "its" if len(ids) == 1 else "their"
    return (
        f'{_OR_KEEP_NAMING} {safe_finding_value(" or ".join(ids))}, with "quote": words '
        f"inside one of {rows} rows that name what the sentence names, copied exactly, "
        f"{_OR_DROP}"
    )


def _answer_violations(
    row: AgreementRow,
    index: int,
    passage: Passage,
    sources: Sequence[Passage | None],
    span: tuple[int, int, str, int] | None,
    by_id: dict[str, Passage] | None = None,
) -> list[Violation]:
    """What is wrong with how a row answers its sentence (T-568).

    A row names its sources, but one on a closing sentence that keeps it where no
    source speaks of it, or leaves it out, with the reason; only a closing
    sentence is left out. A kept closing sentence quotes the words of a source it
    names that state the same (:func:`_quote_problem`); one kept on no source has
    no shown source speaking of it (:func:`_speaking_of`). A kept sentence the
    ledger itself contradicts (a failed call a later call redid) is not kept; one
    giving failed calls a number the ledger's count does not is told so. A rewrite
    gives failed calls no such number, and states no absence again that a fact it
    rests on contradicts (:func:`absence_answers.kept_absence`), whatever either cites.
    """
    path = f"sentences.{index}"
    number = safe_finding_value(index + 1)
    where = safe_finding_value(passage.id)
    out: list[Violation] = []
    # A sentence the ledger's own lines hold is left out where no answer for it passes
    # (:data:`_LEFT_OUT_END`): a drop of it is an answer, in the body as in a closing passage.
    held = span is not None and bool(_held_by_the_ledger(passage, span[2]))
    # A passage printed in its writer's own words: a sentence of it is kept on a source's words
    # or dropped on its reason, never rewritten (T-613).
    verbatim = bool(passage.verbatim)
    # A sentence left out on the judge's decision, of a passage it may leave one out of (T-717).
    judge_drop = row.decision == "drop" and bool(_judge_named(sources))
    # A row whose sentence does not stand in its passage is refused for that alone: which
    # sentence it drops is not known.
    unheld_drop = (
        row.decision == "drop"
        and not passage.closing
        and not held
        and not verbatim
        and not judge_drop
        and span is not None
    )
    if unheld_drop:
        out.append(
            Violation(
                code=UNKNOWN_PASSAGE_CODE,
                message=(
                    f"row {number}: only a sentence of the conclusion, the limitations, a "
                    "value cell or a capability bullet, or one the ledger's lines hold, is "
                    f"left out; answer the sentence of {where} {_KEEP_OR_REWRITE}."
                ),
                path=f"{path}.decision",
            )
        )
    # A held absence of the body is kept as a closing sentence is: on a source's words,
    # or on the reason where no source speaks of it (T-580).
    absent = (
        not passage.closing
        and span is not None
        and span[2] in passage.absences
        and row.decision == "keep"
    )
    reasoned = (
        (
            passage.closing
            or absent
            or (held and row.decision == "drop")
            # A verbatim sentence is left out only on the source it contradicts (T-613).
            or (verbatim and row.decision == "drop" and bool(row.sources))
        )
        and row.decision != "rewrite"
        and bool(row.reason.strip())
    )
    # A closing sentence held on a name the run holds, or to a redone call, is told its
    # ends, not a source to quote; a body sentence held on a name, the row to quote. Neither
    # is kept on a reason.
    closing_ends = _closing_ends(passage, span[2]) if span is not None else ""
    body_ends = _named_body_ends(passage, span[2]) if span is not None else ""
    verbatim_ends = f"{_VERBATIM_ENDS}." if verbatim else ""
    # A drop of the body naming no sentence of its passage is refused for that alone: which
    # sentence it drops is not known, so no source it names is asked for (T-600).
    unknown_drop = row.decision == "drop" and not passage.closing and span is None
    # A drop of a body sentence nothing holds is refused for that alone, above (T-652).
    if not row.sources and not reasoned and not unknown_drop and not unheld_drop:
        out.append(
            Violation(
                code=UNKNOWN_SOURCE_CODE,
                message=(
                    # A keep of a sentence every keep of which is refused is asked for no
                    # source: only its drop's reason (T-600).
                    f"row {number} drops a sentence of {where} naming no source; {_VERBATIM_DROP}."
                    if verbatim and row.decision == "drop"
                    else f"row {number} names no source; {_LEAVING_REASON}."
                    if row.decision == "keep"
                    and span is not None
                    and _keep_refused(passage, span[2])
                    else f"row {number} names no source. {_NAME_THE_SOURCES_READ} {where}"
                    + (
                        f", or, leaving it out, {_VERBATIM_DROP}"
                        if verbatim_ends
                        else f", {_REASON_LEAVING}"
                        if closing_ends or body_ends
                        else f", {_REASON_KEEPING}"
                        if passage.closing
                        else f", {_REASON_ABSENCE}"
                        if absent
                        else ""
                    )
                    + "."
                ),
                path=f"{path}.sources",
            )
        )
    if span is None:
        return out
    sentence = span[2]
    # A rewrite of a body sentence the ledger's lines hold in the same words, a citation
    # added wherever it stands, is the keep it is: the keep's checks run on it, its quote
    # one of a fact's rows (T-600). A section 5 rewrite the platform writes on a fact
    # (``_qualified``) is not the model's.
    kept_as_written = (
        row.decision == "rewrite"
        and not passage.closing
        and held
        and (passage.kind != SECTION_5 or _in_own_words(passage, sentence, sources))
        and repeats_sentence(sentence, row.rewrite)
    )
    keeping = row.decision == "keep" and (passage.closing or absent or verbatim)
    held_ends = closing_ends or body_ends or verbatim_ends
    if row.decision == "rewrite" and passage.closing and repeats_sentence(sentence, row.rewrite):
        # A rewrite saying what the sentence says is a keep on the sources it names,
        # quoting the one of their sentences that matches it best (T-568).
        named_sources = [
            s for s in sources if s is not None and s.kind in (FACT, SECTION_5, DEBATE)
        ]
        quote = _best_quote(sentence, named_sources, generic_words(by_id or {}))
        problem = (
            _quote_problem(sentence, quote, named_sources, generic_words(by_id or {}), by_id or {})
            if quote
            else "no sentence of the sources it names states it"
        )
        if problem and _rests_on_its_own_sources(sentence, quote, row.sources, by_id or {}):
            # The sources it names hold the absence in their own words, and no other
            # source speaks of it: kept, and recorded by the rewrite's own record.
            problem = ""
        if problem:
            # What the check read, and only the sources it read: a name the round holds no
            # such source for is no source the keep was read on (T-895).
            held_names = ", ".join(dict.fromkeys(s.id for s in named_sources))
            out.append(
                Violation(
                    code=KEEP_UNQUOTED_CODE,
                    message=(
                        f"row {number}: {where} rewrites {safe_finding_value(sentence)!r} "
                        f"{_READ_AS_KEPT}, "
                        + (
                            f"on {safe_finding_value(held_names)}, but the best sentence of "
                            "those sources "
                            f"{safe_finding_value(_quote_said(problem, passage, sentence))}"
                            if quote
                            else f"on {safe_finding_value(held_names)}, but no sentence of "
                            "those sources states it"
                            if named_sources
                            else _NAMES_NO_SOURCE
                        )
                        + ": "
                        + (
                            held_ends
                            or _TO_THE_SOURCES + _candidates(sentence, by_id or {}, passage)
                        )
                    ),
                    path=f"{path}.rewrite",
                )
            )
    if (keeping or kept_as_written) and row.sources:
        body = absent or kept_as_written
        named_sources = _keep_sources(sources, body=body)
        problem = _quote_problem(
            sentence,
            row.quote,
            named_sources,
            generic_words(by_id or {}),
            by_id or {},
            body=body,
            place=passage.place_label,
            # A closing keep's quote of a passage written without the code is told so.
            uncounted=(
                [] if body else [s for s in sources if s is not None and s.kind == CLAIM_LED]
            ),
            elsewhere=[
                s
                for s in sources
                if s is not None and s not in named_sources and s.kind != CLAIM_LED
            ],
        )
        if problem:
            # A rewrite read as keeping its sentence names only the sources its quote may stand
            # in; a keep, every name it gives (T-895).
            held_names = ", ".join(dict.fromkeys(s.id for s in named_sources))
            out.append(
                Violation(
                    code=KEEP_UNQUOTED_CODE,
                    message=(
                        f"row {number}: {where} "
                        + (
                            f"rewrites {safe_finding_value(sentence)!r} {_READ_AS_KEPT}"
                            + (
                                f", on {safe_finding_value(held_names)}, but "
                                if named_sources
                                # No passage it names is one a quote may stand in: said, and
                                # nothing of the quote.
                                else ", but it names no passage listed that a quote may stand in: "
                            )
                            if kept_as_written
                            else f"keeps {safe_finding_value(sentence)!r} on "
                            f"{safe_finding_value(', '.join(_form(n) for n in row.sources))}, but "
                        )
                        + (
                            ""
                            if kept_as_written and not named_sources
                            else ("" if problem == _QUOTE_NONE else "its quote ")
                            + f"{safe_finding_value(_quote_said(problem, passage, sentence))}: "
                        )
                        + (
                            held_ends
                            or _QUOTE_OR_REWRITE + _candidates(sentence, by_id or {}, passage)
                            # The candidates the platform found, so a true limitation is
                            # kept on its source on the retry rather than lost (T-568).
                        )
                    ),
                    path=f"{path}.quote",
                )
            )
    repeating = (
        row.decision == "rewrite" and passage.closing and repeats_sentence(sentence, row.rewrite)
    )
    # Code an entry lists, called not read: the ledger itself says otherwise of a closing
    # keep; a body sentence's is qualified on the listing as before (T-562).
    ledger_read = (keeping and passage.closing) or repeating
    listing = _listing_says_read(passage, sentence, by_id or {}) if ledger_read else []
    if listing:
        # A closing sentence calling code not read that an entry lists says the
        # opposite of the ledger whatever it is kept on (T-568).
        out.append(
            replace(
                _unread_standing(
                    passage, sentence, listing, _unread_end(passage, sentence, row, by_id or {})
                ),
                path=f"{path}.decision",
            )
        )
    speaking = (
        _speaking_of(sentence, by_id or {}, passage)
        if keeping and not row.sources and not verbatim
        else []
    )
    if speaking:
        # "No source speaks of it" while a fact about a routine it names, or a
        # passage or fact about what it denies something of, is shown: the model
        # names it and quotes it, or rewrites (T-568).
        out.append(
            Violation(
                code=KEEP_UNQUOTED_CODE,
                message=(
                    f"row {number}: {where} keeps {safe_finding_value(sentence)!r} naming no "
                    f"source, but {safe_finding_value(', '.join(speaking))} speaks of what it "
                    "names: "
                    + (held_ends or _NAME_AND_QUOTE + _candidates(sentence, by_id or {}, passage))
                ),
                path=f"{path}.sources",
            )
        )
    # The same words with a citation added are a keep, of a sentence no keep passes for as
    # of any other (T-600); a sentence the ledger's lines hold is told so by its own checks.
    kept_same = (
        repeating and sentence in passage.unkept and not _held_by_the_ledger(passage, sentence)
    )
    if (
        (row.decision == "keep" or kept_same)
        and passage.closing
        and passage.sourced_check is not None
    ):
        # A keep is read as its own text (no sentence it replaces): told the ends of a
        # sentence no keep passes for (:func:`_failure_added_check`), and, of one a keep of
        # which can pass, the keep that does beside citing the calls that redid them.
        kept_otherwise = "" if _keep_refused(passage, sentence) else _otherwise(passage, sentence)
        out.extend(
            replace(
                failure_finding,
                # The finding is the platform's words, each value in it already made fit
                # to print: whole, so what it says to do is never cut off.
                message=(
                    f"row {number}: {where} "
                    + (
                        f"rewrites the sentence {_READ_AS_KEPT}"
                        if kept_same
                        else "keeps the sentence"
                    )
                    + f", but {failure_finding.message}"
                ),
                sentence="",
                path=f"{path}.decision",
            )
            for failure_finding in passage.sourced_check(sentence, row.sources, "", kept_otherwise)
        )
    counted = (
        row.rewrite if row.decision == "rewrite" else sentence if row.decision == "keep" else ""
    )
    if counted and count_disagrees(counted, passage.counts):
        out.append(_count_violation(number, where, passage.counts, path))
    if (
        row.decision == "rewrite"
        and held
        and (passage.kind != SECTION_5 or _in_own_words(passage, sentence, sources))
        and not repeats_sentence(sentence, row.rewrite)
    ):
        # A rewrite in the model's words of a sentence the ledger's lines hold: each clause of
        # it denying something is followed at once by an entry shown for that sentence (T-600).
        # A section 5 rewrite the platform writes on a fact (``_qualified``) is not the model's,
        # and the same words with a citation added are a keep, answered as one.
        shown = _shown_entries(passage, sentence, by_id or {})
        denials = _uncited_denials(row.rewrite, shown)
        if denials:
            # One finding, naming the first few denials and counting the rest.
            more = len(denials) - _DENIALS_NAMED
            out.append(
                Violation(
                    code=REWRITE_UNGROUNDED_CODE,
                    message=(
                        f"row {number}: the rewrite of {where} denies something in "
                        + "; ".join(repr(safe_finding_value(d)) for d in denials[:_DENIALS_NAMED])
                        + (
                            f" and in {safe_finding_value(more)} more "
                            + ("clause" if more == 1 else "clauses")
                            if more > 0
                            else ""
                        )
                        + " and no entry shown for the sentence follows "
                        + ("that denial" if len(denials) == 1 else "any of them")
                        + f" at once: {_EACH_DENIAL_CITED}, cited in square brackets, one of "
                        f"{safe_finding_value(', '.join(sorted(shown)))}."
                    ),
                    path=f"{path}.rewrite",
                )
            )
    if row.decision == "rewrite":
        facts = [s for s in sources if s is not None and s.kind == FACT]
        # Both read without their citations: an entry id in brackets cuts no clause, so a
        # rewrite citing an entry mid-sentence restates the same absence.
        kept = kept_absence(
            _contradicted_absences(passage.text, _uncited(sentence), facts),
            _uncited(row.rewrite),
        )
        if kept:
            out.append(
                Violation(
                    code=ABSENCE_KEPT_CODE,
                    message=(
                        f"row {number}: the rewrite of {where} still states "
                        f"{safe_finding_value(kept)!r}, which "
                        f"{safe_finding_value(', '.join(f.id for f in facts if f is not None))} "
                        f"states otherwise. {_LEAVE_THE_CLAUSE}, keeping what else the "
                        "sentence says that no source contradicts."
                    ),
                    path=f"{path}.rewrite",
                )
            )
    return out


# How many uncited denials of a rewrite its one finding names; the rest are counted.
_DENIALS_NAMED = 3
# How many of a kept sentence's own words its quote shares, at least (fewer where the
# sentence has fewer), so "is not established" quotes no particular absence.
_QUOTE_SHARED = 2
# How many sources a no-source keep is told of, at most; the count of the rest is said.
_SPEAKING_SHOWN = 3


# Words that say what an absence denies, not what it is about: an overlap on them
# ties a quote to no particular subject ("established", "read").
_ABSENCE_PREDICATES = frozenset(
    (
        "established establish known recovered read observed shown passed found appears "
        "appear present attributed determined identified resolved confirmed listed "
        "recorded seen captured reached executed exercised completed tied matched examined "
        "decompiled disassembled traced stated"
    ).split()
)


def kept_subject(sentence: str, generic: frozenset[str] = frozenset()) -> frozenset[str]:
    """What a kept closing sentence denies something of (:func:`absence_answers.denied_subject`:
    the item before its negation, never a frame), but the words saying what is denied
    (:data:`_ABSENCE_PREDICATES`) and the report's generic words (:func:`generic_words`)."""
    own = frozenset(
        w
        for w in denied_subject(sentence)
        if w not in _ABSENCE_PREDICATES and w not in PREPOSITIONS
    )
    # Where the generic words are all it names, what it names stands as it is.
    return (own - generic) or own


# A word standing in at least this share of the section 5 prose passages, and in at
# least :data:`_GENERIC_LEAST` of them, says nothing of what one sentence is about.
_GENERIC_SHARE = 0.8
_GENERIC_LEAST = 3


# A word the body's own frames use in at least this many sentences is a scene word.
_FRAME_LEAST = 2


def generic_words(by_id: dict[str, Passage]) -> frozenset[str]:
    """The report's generic words, read off its own vocabulary, never off a list of tool
    or sample names: those standing in four fifths or more (three at least) of its
    section 5 prose passages ("sandbox", "code", "routine"), and those its section 5
    sentences set the scene with in two or more frames ("analysed", "sample" of "In the
    analysed sample, …"). A table row is no passage here."""
    texts = [p.text for p in by_id.values() if p.kind == SECTION_5 and p.write is not None]
    return _generic_of(tuple(texts))


@lru_cache(maxsize=32)
def _generic_of(texts: tuple[str, ...]) -> frozenset[str]:
    counts: dict[str, int] = {}
    framed: dict[str, int] = {}
    for text in texts:
        for word in content_words(text):
            counts[word] = counts.get(word, 0) + 1
        for sentence in _sentences_of(text):
            for word in frame_words(sentence):
                framed[word] = framed.get(word, 0) + 1
    least = max(_GENERIC_LEAST, math.ceil(len(texts) * _GENERIC_SHARE))
    common = {w for w, n in counts.items() if n >= least} if len(texts) >= _GENERIC_LEAST else set()
    scene = {w for w, n in framed.items() if n >= _FRAME_LEAST}
    # An address names one routine however often it is written: never generic.
    return frozenset(w for w in common | scene if not _addresses_named(w))


def quote_overlap(sentence: str, quote: str, generic: frozenset[str] = frozenset()) -> int:
    """How many of :func:`kept_subject`'s words the quote holds (a shared beginning
    counts)."""
    return said_of(quote).count(kept_subject(sentence, generic))


# The refusals of a quote that read what the sentence denies something of off its words: the
# words before its negation (:func:`kept_subject`) and what a denied item is
# (``denied_heads``). A quote standing whole in one sentence of a section 5 passage that fails
# these alone keeps the closing sentence as written (T-736).
_QUOTE_TOO_FEW = "shares too few of the words the sentence denies something of"
_QUOTE_NAMES_NONE = "names none of what the sentence denies something of"
_SUBJECT_REFUSALS = frozenset({_QUOTE_TOO_FEW, _QUOTE_NAMES_NONE})
# What a quote shorter than :data:`absence_answers.QUOTE_FLOOR` is refused for, and what the
# TASK says of every quote once (T-600).
_QUOTE_SHORT = f"is shorter than {QUOTE_FLOOR} characters, so it quotes nothing"
# What a keep naming a source with no quote at all is refused for (T-600).
_QUOTE_NONE = "gives no quote"
# The mend of either, said only where a keep of the sentence can pass (:func:`_quote_said`).
_QUOTE_MEND = f"quote at least {QUOTE_FLOOR} characters of the source's words"
_QUOTE_FLOOR_SAID = (
    f'A "quote" is at least {QUOTE_FLOOR} characters of the source\'s words, copied exactly.'
)


def _quote_said(problem: str, passage: Passage, sentence: str) -> str:
    """``problem``, what :func:`_quote_problem` refuses a quote for, as a refusal says it: a
    quote too short, or none, is told the floor (:data:`_QUOTE_MEND`) only where a keep of
    ``sentence`` can pass (:func:`_keep_refused`), never where every keep is refused."""
    if problem in (_QUOTE_SHORT, _QUOTE_NONE) and not _keep_refused(passage, sentence):
        return f"{problem}; {_QUOTE_MEND}"
    return problem


def _quote_problem(
    sentence: str,
    quote: str,
    sources: Sequence[Passage],
    generic: frozenset[str] = frozenset(),
    by_id: dict[str, Passage] | None = None,
    *,
    body: bool = False,
    speaking: bool = False,
    place: tuple[tuple[str, ...], ...] | None = None,
    subject: bool = True,
    uncounted: Sequence[Passage] = (),
    elsewhere: Sequence[Passage] = (),
) -> str:
    """What is wrong with a kept closing sentence's quote, or ``""``.

    ``place``: the label of the place the sentence stands in (``Passage.place_label``). A
    sentence with no subject of its own ("Not established.", "None.", one whose only content
    words are generic, "Not established for this sample.") is read against it, so
    its quote names that place (:func:`_names_place`): "the request path … is not
    established" backs no "Not established." of a channel's encryption, and a place offering
    no label keeps no such sentence on a quote (T-613).

    ``body``: a held absence of the body, left out only where the ledger's own lines hold
    it (:func:`_held_by_the_ledger`), which may be kept on the rows of an entry it cites:
    a keep on them is the model's reading of them, and is recorded
    (:func:`entry_keep_reason`, T-580). ``speaking``: the quote is read for whether its
    source speaks of the sentence at all (:func:`_body_speaking`), where a source stating
    what the sentence denies does, so it need state no absence; a keep's quote, of the
    body as of a closing section, does: the passage stating what an absence denies backs
    no keep of it (T-652).

    It stands whole in a named source (:func:`absence_answers.quote_stands`), and
    states an absence where the sentence does. Where the sentence names addresses, the
    quote, or a fact it names, names one of them (haiku12's "0x3868 was read only in
    part" kept on a sentence about 0x7acc). A quote taken from a fact tying the address,
    where both deny that code was read or listed ("0xc42c was not read" on "no entry
    lists its code"), needs no more: the address is the subject. Any other quote holds
    two (all, where fewer) of the words of what the sentence denies something of
    (:func:`kept_subject`: never a frame, a word saying what is denied or a generic
    word) and names what a denied item is, so "no entry lists its code" backs no "the
    routine at 0xc42c never contacts the C2 host". A quote leaving out an item of a
    coordinated list that a shown source could say otherwise of is refused; one leaving
    out an item no source speaks of is recorded (:func:`_unbacked_items`).

    ``subject`` false reads the quote without the two tests of what the sentence denies
    something of (:data:`_SUBJECT_REFUSALS`, :func:`_in_source_words`). ``uncounted``: the
    named passages written without the code, which back no keep here; a quote standing in
    one of them is told so, as standing there only where it stands in no passage of
    ``elsewhere``, the other named passages backing no keep (one shown as a source only)
    (T-705).
    """
    if quote_too_short(quote):
        # Shorter than the floor it quotes nothing, wherever it stands: said so, as the
        # TASK states the floor; an empty one is said to give none (T-600).
        return _QUOTE_SHORT if quote.strip() else _QUOTE_NONE
    if not quote_stands(quote, [s.text for s in sources]):
        written = [s.id for s in uncounted if quote_stands(quote, [s.text])]
        if written:
            one = len(written) == 1
            only = "" if quote_stands(quote, [s.text for s in elsewhere]) else "only "
            return (
                f"stands {only}in {', '.join(written)}, {'a passage' if one else 'passages'} "
                f"written without the code, which {'backs' if one else 'back'} no keep of "
                "this sentence"
            )
        return "does not stand in a source it names"
    rows = [s for s in sources if sentence in s.speaks_to and quote_stands(quote, [s.text])]
    if rows:
        # The rows of an entry the sentence cites (T-580): a quote of them lies inside
        # one row and names a value the sentence names, never the header alone. They
        # state no absence, so they back no closing keep; a body absence kept on them
        # is the model's reading, recorded (:func:`entry_keep_reason`).
        if not any(_quotes_a_row(quote, s) for s in rows):
            return "quotes no single row of the entry holding a value the sentence names"
        if not body:
            return (
                "quotes the rows of an entry, which state no absence, while the sentence "
                f"states one: {_ON_THE_ROWS}"
            )
        return ""
    absent = carries_negation(sentence)
    if absent and not speaking and not carries_negation(quote):
        return "states no absence, while the sentence states one"
    named = frozenset(_addresses_named(sentence))
    by_quote = bool(named & set(_addresses_named(quote)))
    tying = [s for s in sources if s.kind == FACT and not s.addresses.isdisjoint(named)]
    if named and not (by_quote or tying):
        return "names none of the addresses the sentence names"
    if (
        named
        and any(quote_stands(quote, [s.text]) for s in tying)
        and denies_reading(sentence)
        and denies_reading(quote)
    ):
        return ""
    denied = kept_subject(sentence, generic)
    # A sentence with no subject of its own: no word but what an absence denies, or words
    # generic to the run.
    if place is not None and not (
        content_words(sentence) - _ABSENCE_PREDICATES - PREPOSITIONS - generic
    ):
        if not place:
            return "backs no sentence with no subject of its own where its place names none"
        if not _names_place(quote, place):
            said = "; ".join(" or ".join(choices) for choices in place)
            return f"does not name the place the sentence stands in ({said})"
    elif subject and quote_overlap(sentence, quote, generic) < min(_QUOTE_SHARED, len(denied)):
        return _QUOTE_TOO_FEW
    # What an item denied is ("protocol" of "The C2 protocol beyond the request keys in
    # the decoded strings"): a quote holding only its modifiers ("decoded strings") is
    # about something else.
    heads = frozenset(h for h in denied_heads(sentence) if h not in _ABSENCE_PREDICATES)
    if subject and heads and not said_of(quote).count(heads):
        return _QUOTE_NAMES_NONE
    if absent and body and not speaking and not _states_the_denial(sentence, quote, generic):
        # A negation of something else ("it does not sleep") beside the words stating
        # what the sentence denies is no statement of its absence (T-652).
        return "states no absence of what the sentence denies something of"
    if by_id is not None:
        contradicted = [
            item for item in _unbacked_items(sentence, quote) if _could_contradict(item, by_id)
        ]
        if contradicted:
            return "leaves out an item of the sentence a source speaks of: " + "; ".join(
                " ".join(sorted(item)) for item in contradicted
            )
    return ""


def _names_place(quote: str, place: tuple[tuple[str, ...], ...]) -> bool:
    """Whether ``quote`` names the place ``place`` labels (``Passage.place_label``): for each
    group of it, every word of one choice, a content word as the absence checks read one
    (``said_of``) and any other (a number, an id, a short word) whole: "T1059" is named by
    "T1059" alone, never by "T1059.001" (T-613)."""
    said = said_of(quote)
    lowered = quote.lower()

    def _holds(word: str) -> bool:
        if not any(c.isdigit() for c in word) and word in content_words(word):
            return said.holds(word)
        return re.search(rf"(?<![\w.]){re.escape(word)}(?!\w|\.\w)", lowered) is not None

    return all(
        any(
            all(_holds(w.lower().strip(".")) for w in re.findall(r"[\w.]+", choice))
            for choice in choices
        )
        for choices in place
    )


def _states_the_denial(sentence: str, quote: str, generic: frozenset[str]) -> bool:
    """Whether one negated clause of ``quote`` (``absence_answers.negated_clauses``), its
    quoted values left out (:data:`_QUOTED_VALUE`), holds what ``sentence`` denies something
    of, as a closing keep's quote holds it (:func:`quote_overlap`: two of those words, all
    where fewer)."""
    least = min(_QUOTE_SHARED, len(kept_subject(sentence, generic)))
    # A negation inside a quoted value is the sample's text ('compares the reply with "no"').
    bare = _QUOTED_VALUE.sub(" ", quote)
    return any(
        quote_overlap(sentence, clause, generic) >= least for clause in negated_clauses(bare)
    )


# A value quoted in double, single, curly or back quotes, however short, each bounded by
# what is no word character, so an apostrophe inside a word ("sample's") opens none.
_QUOTED_VALUE = re.compile(
    r"(?<!\w)(?:\"[^\"\n]{0,200}\"|\u201c[^\u201d\n]{0,200}\u201d|'[^'\n]{0,200}'(?!\w)"
    r"|\u2018[^\u2019\n]{0,200}\u2019(?!\w)|`[^`\n]{0,200}`)"
)


# How much of a sentence's own words a rewrite repeats, and the reverse, to say the same.
_REPEAT_SHARE = 0.8
# What a refusal says the round read where it reads a rewrite as keeping its sentence
# (:func:`repeats_sentence`): only what holds of every such reading, never "the same words",
# which a changed count, negation or qualifier is not, and no figure or list of what the
# reading counts, which a detail left out of it would make untrue (T-895). A number written
# in digits alone is never one of the words it counts (``content_words``).
_READ_AS_KEPT = (
    "changing too few of its words for the round's check to read the rewrite as a new sentence "
    "(a number written in digits alone not being counted as a word), so the round reads it as "
    "keeping the sentence"
)
# What such a refusal says of a row naming none of the sources a keep is read on (T-895).
_NAMES_NO_SOURCE = "but it names none of the facts, section 5 passages and debate rounds listed"


def repeats_sentence(sentence: str, rewrite: str) -> bool:
    """Whether a rewrite says what its sentence says: each holds at least
    :data:`_REPEAT_SHARE` of the other's content words (case, spacing and citations aside),
    so changing a word or two is no way round the keep checks, and it still states every
    absence of the sentence (:func:`absence_answers.kept_absence`): "0x2800 and 0x2c00
    were read, 0x7000 was not" corrects "0x2800, 0x2c00 and 0x7000 were not read" in the
    same words. Both are read without their citations, wherever they stand: an entry id
    in brackets cuts no clause, so the same words citing an entry mid-sentence are the
    same words."""
    sentence, rewrite = _uncited(sentence), _uncited(rewrite)
    mine, theirs = content_words(sentence), content_words(rewrite)
    if not mine or not theirs:
        return False
    if said_of(rewrite).count(mine) < _REPEAT_SHARE * len(mine):
        return False
    if said_of(sentence).count(theirs) < _REPEAT_SHARE * len(theirs):
        return False
    return all(
        kept_absence([clause], rewrite) is not None
        for clause in negated_clauses(sentence)
        if len(content_words(clause)) >= _QUOTE_SHARED
    )


def _rests_on_its_own_sources(
    sentence: str, quote: str, cited: Sequence[str], by_id: dict[str, Passage]
) -> bool:
    """Whether a closing sentence repeated as its own rewrite rests on the sources it names
    though no word check proves it: their best sentence states the absence where it does
    and names a word of what a denied item is ("a file-mode download does not store the
    body" of "The file-mode disk write is not reached"), and every source that could say
    otherwise of it (:func:`_speaking_sources`) is one of them."""
    if carries_negation(sentence) and not carries_negation(quote):
        return False
    groups = frozenset(w for w in denied_groups(sentence) if w not in _ABSENCE_PREDICATES)
    if not groups or not said_of(quote).count(groups):
        return False
    named = {_form(n) for n in cited}
    return all(pid in named for pid, _excerpt in _speaking_sources(sentence, by_id))


def _best_quote(sentence: str, sources: Sequence[Passage], generic: frozenset[str]) -> str:
    """The sentence of the sources that matches a closing sentence best: naming one of its
    addresses, stating an absence where it does, then holding the most of what it denies
    something of (:func:`kept_subject`); ``""`` for no source."""
    named = frozenset(_addresses_named(sentence))
    absent = carries_negation(sentence)
    subject = kept_subject(sentence, generic)
    best: tuple[tuple[int, int, int], str] | None = None
    for source in sources:
        for part in _sentences_of(source.text):
            score = (
                int(bool(named & set(_addresses_named(part)))),
                int(carries_negation(part) or not absent),
                said_of(part).count(subject),
            )
            if best is None or score > best[0]:
                best = (score, part)
    return best[1] if best else ""


def _unbacked_items(sentence: str, quote: str, least: int = 1) -> list[frozenset[str]]:
    """The own words of each item of a coordinated list the sentence denies something of
    that the quote names none of ("the C2 reply format" of "Whether the gates pass, and
    the C2 reply format, were not established" on a quote about the gates), or fewer than
    ``least`` of (all, where the item has fewer)."""
    items = denied_items(sentence)
    if len(items) < _QUOTE_SHARED:
        return []
    said = said_of(quote)
    return [
        words - PREPOSITIONS
        for words, group in items
        if group and said.count(group) < min(least, len(group))
    ]


def _could_contradict(item: frozenset[str], by_id: dict[str, Passage]) -> bool:
    """Whether a shown section 5 passage, or a fact citing an entry, holds two or more of an
    item's words (all, where it has one, the report's generic words left out): "the
    request keys in the decoded strings" of the protocol item, which section 6 states."""
    words = (item - generic_words(by_id) - _ABSENCE_PREDICATES) or item
    least = min(_QUOTE_SHARED, len(words))
    return any(
        said_of(p.text).count(words) >= least
        for p in by_id.values()
        if (p.kind == SECTION_5 or (p.kind == FACT and p.cites))
        and not _an_open_question(p)
        and not p.silent
    )


def _quotes_a_row(quote: str, fact: Passage) -> bool:
    """Whether ``quote`` stands inside one row an entry fact shows and names a value the
    sentences it speaks to name, as a whole word ("41" is no part of "412") (T-580)."""
    return any(quote_stands(quote, [row]) for row in fact.row_texts) and any(
        re.search(r"(?<!\w)" + re.escape(value) + r"(?!\w)", quote, re.IGNORECASE)
        for value in fact.row_values
    )


def entry_keep_reason(sentence: str, quote: str, sources: Sequence[Passage | None]) -> str:
    """Why a keep quoting the rows of an entry the sentence cites is recorded, or ``""``:
    the rows state no absence, so the keep is the model's reading of them (T-580)."""
    if any(s is not None and sentence in s.speaks_to and _quotes_a_row(quote, s) for s in sources):
        return "resting on the rows of an entry the sentence cites, which state no absence"
    return ""


def absence_keep_reason(
    sentence: str, quote: str, sources: Sequence[Passage | None], passage: Passage
) -> str:
    """Why a kept held absence of the body is recorded, or ``""`` (T-580): it rests only on
    other written passages or debate rounds (one model's words agreeing with another's
    ground nothing); or it is a section 5 sentence, every keep of which is recorded, as
    before it could be rewritten. A keep whose quote states no absence passes no check
    (:func:`_quote_problem`, T-652), so none is recorded for that; ``quote`` is read by the
    caller's other readers."""
    named = [s for s in sources if s is not None]
    if named and all(s.kind in (CLAIM_LED, DEBATE) for s in named):
        return "resting only on another written passage, not on the code or the ledger"
    if passage.kind == SECTION_5:
        return "a section 5 sentence, whose every keep is recorded"
    return ""


def keep_record_reason(sentence: str, quote: str, generic: frozenset[str] = frozenset()) -> str:
    """Why a closing keep on a quote that passed the checks is still recorded, or ``""``:
    it rests on fewer than two of the words the sentence denies something of, or leaves
    out an item of a coordinated list (named), or shares one word alone with it: one shared
    word ("host") does not say the quote speaks of that item."""
    if quote_overlap(sentence, quote, generic) < _QUOTE_SHARED:
        return "resting on fewer than two of the words the sentence denies something of"
    left = _unbacked_items(sentence, quote)
    if left:
        return "leaving out " + "; ".join(" ".join(sorted(item)) for item in left)
    thin = _unbacked_items(sentence, quote, _QUOTE_SHARED)
    if thin:
        return "sharing one word alone with " + "; ".join(" ".join(sorted(i)) for i in thin)
    return ""


# What a candidate source's excerpt quotes at most, in characters.
_EXCERPT_CHARS = 160


def _speaking_sources(
    sentence: str, by_id: dict[str, Passage], passage: Passage | None = None
) -> list[tuple[str, str]]:
    """The shown sources that could say otherwise than a closing sentence, each with an
    excerpt, best first.

    A source could where it is a fact about an address the sentence names, or where it
    (a section 5 passage, or a fact citing an entry) holds two or more words of what the
    sentence denies something of (:func:`kept_subject`, the report's generic words left
    out), one of them what a denied item is (:func:`absence_answers.denied_groups`): in one
    sentence where the sentence denies an observation
    (:func:`absence_answers.denies_an_observation`), anywhere in it otherwise. A question
    an analyst left open states nothing to say otherwise with, and a fact of a name the run
    holds speaks only to the sentences it is shown for (:func:`_not_shown_for`). The
    excerpt is the source's sentence whose own first address the closing sentence names,
    then the one naming the most of those words; the sources rank the same way, a fact
    writing that address first ("0x7acc … is called by …") before one naming it as a
    caller. On one line, cut at :data:`_EXCERPT_CHARS`
    characters with the cut marked. Each source's sentences are read once per text.

    For a held absence of the body (``passage`` given, not a closing one, holding the
    sentence among its :attr:`Passage.absences`), :func:`_body_speaking`: a source speaks
    only where one sentence of it is a quote the keep check passes but for stating an
    absence, so every refusal can be answered by rewriting on what it names, or by quoting
    it where it states the same absence (T-580, T-652).
    """
    body = passage is not None and not passage.closing and sentence in passage.absences
    if body and passage is not None:
        return _body_speaking(sentence, by_id, passage)
    own_id = passage.id if passage is not None else ""
    named = frozenset(_addresses_named(sentence))
    # An address it names speaks through the facts tying it, never as a word of its own.
    subject = frozenset(
        w for w in kept_subject(sentence, generic_words(by_id)) if not _addresses_named(w)
    )
    observed = denies_an_observation(sentence)
    reading_denied = denies_reading(sentence)
    # What each denied item is: a source says otherwise of it only naming one of these.
    heads = frozenset(h for h in denied_groups(sentence) if h in subject)
    ranked: list[tuple[tuple[int, int, int, int], int, str, str]] = []
    for order, source in enumerate(by_id.values()):
        if source.id == own_id or source.silent or _not_shown_for(source, sentence):
            continue
        claimed = body and source.kind == CLAIM_LED and _writable(source)
        if not claimed and (
            source.kind not in (FACT, SECTION_5) or not (source.kind == SECTION_5 or source.cites)
        ):
            continue
        if _an_open_question(source):
            # A question an analyst left open states nothing to say otherwise with.
            continue
        # A fact on whether a routine's code was listed says otherwise only of a sentence
        # denying a reading ("0x463c's purpose was not established" it does not touch).
        reading_fact = source.lists_code or _NOT_LISTED in source.text
        by_address = bool(
            named
            and source.kind == FACT
            and not source.addresses.isdisjoint(named)
            and (reading_denied or not reading_fact)
        )
        # A denied observation is said otherwise of only by a sentence holding two of its
        # words (a passage of code describing an exchange observes none); any other
        # denial by a passage holding them (the request built over several sentences).
        texts = _sentences_of(source.text) if observed else [source.text]
        by_subject = len(subject) >= _QUOTE_SHARED and any(
            said_of(text).count(subject) >= _QUOTE_SHARED
            and (not heads or said_of(text).count(heads) > 0)
            for text in texts
        )
        # The rows of an entry the sentence cites, recording a value it names (T-580).
        by_entry = source.kind == FACT and sentence in source.speaks_to
        if not (by_address or by_subject or by_entry):
            continue
        best: tuple[tuple[int, int, int, int], str] | None = None
        for part in _sentences_of(source.text):
            words = said_of(part).count(subject) if subject else 0
            # A fact writes its address first, the virtual address and its offset.
            first = _addresses_named(part)[:2] if named else []
            own = int(any(address in named for address in first))
            # A fact opening on the address is about that routine ("0x…c42c (offset
            # 0xc42c) is called by …"), before a question or a passage naming it.
            head = " ".join(part.split()[:3])  # the address, and its offset in brackets
            opens = int(bool(named) and bool(named & set(_addresses_named(head))))
            score = (int(by_entry), opens, own, words)
            if best is None or score > best[0]:
                best = (score, part)
        if best is not None:
            ranked.append((best[0], order, source.id, _capped(best[1], _EXCERPT_CHARS)))
    ranked.sort(key=lambda item: (tuple(-n for n in item[0]), item[1]))
    return [(pid, excerpt) for _score, _order, pid, excerpt in ranked]


def _body_speaking(
    sentence: str, by_id: dict[str, Passage], passage: Passage
) -> list[tuple[str, str]]:
    """The sources that speak of a held absence of the body, each with the sentence of it
    the keep check passes as a quote but for stating an absence (:func:`_quote_problem`
    with ``speaking``), best first. A rewrite of a held absence of section 5 may rest on any
    of them (:func:`_tied`); a keep quoting one passes only where its words state the same
    absence (:func:`_keep_quotes`, T-652).

    Every other passage written without the code speaks as section 5 does: the body's
    claims say otherwise of an absence too (haiku13's "not shown to use anti-debug or
    environment checks" beside section 4's gates, T-580); its own passage never does,
    and nor does an open question. An absence set in what a run saw ("in the sandbox",
    "not observed") is spoken of only by a sentence stating what a run saw and denying
    nothing (:func:`absence_answers.observes`): no passage of code says otherwise of
    it, and a run that saw nothing agrees with it. Each excerpt is the shortest run of
    a sentence (or row) between clause marks that the check passes
    and a finding row prints whole (:func:`_shortest_quote`); a source with none does
    not speak, so every refusal names an excerpt the model can rest an answer on. The
    rows of an entry it cites speak through a row naming a value. Such a keep is never left
    out, so a source speaking costs a question, never the sentence.
    """
    generic = generic_words(by_id)
    subject = kept_subject(sentence, generic)
    least = min(_QUOTE_SHARED, len(subject))
    run_set = set_in_a_run(sentence)
    # Of a section 5 passage, the addresses it names that a fact shown holds: a passage
    # written without the code speaks of its absence only naming one (:func:`_tied`).
    held = _ledger_named(passage, by_id) if passage.kind == SECTION_5 else None
    ranked: list[tuple[int, int, str, str]] = []
    for order, source in enumerate(by_id.values()):
        if source.id == passage.id or source.silent:
            continue
        if sentence in source.speaks_to and source.row_texts:
            row = next(
                (
                    q
                    for r in source.row_texts
                    if (q := _shortest_quote(r, partial(_quotes_a_row, fact=source)))
                ),
                None,
            )
            if row is not None:
                ranked.append((len(subject) + 1, order, source.id, row))
            continue
        if _not_shown_for(source, sentence):
            continue
        claimed = source.kind == CLAIM_LED and _writable(source)
        if not (claimed or source.kind == SECTION_5 or (source.kind == FACT and source.cites)):
            continue
        if _an_open_question(source):
            continue
        if claimed and held is not None and not _tied(source, held):
            continue
        best: tuple[int, str] | None = None
        for part in _sentences_of(source.text):
            words = said_of(part).count(subject)
            if not subject or words < least:
                continue
            if run_set and (not observes(part) or carries_negation(part)):
                # A run-set absence is said otherwise of only by a run seeing something;
                # a sentence that saw nothing either agrees with it or speaks of another.
                continue
            quote = _shortest_quote(
                part, partial(_passes_as_body_quote, sentence, [source], generic, by_id)
            )
            if quote is None:
                continue
            if best is None or words > best[0]:
                best = (words, quote)
        if best is not None:
            ranked.append((best[0], order, source.id, best[1]))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [(pid, excerpt) for _score, _order, pid, excerpt in ranked]


def _passes_as_body_quote(
    sentence: str,
    sources: Sequence[Passage],
    generic: frozenset[str],
    by_id: dict[str, Passage],
    quote: str,
) -> bool:
    """Whether ``quote`` speaks of a held body absence as :func:`_quote_problem` reads a
    keep's quote, but for stating an absence: what states what it denies speaks of it."""
    return not _quote_problem(sentence, quote, sources, generic, by_id, body=True, speaking=True)


# Where a quote of a source sentence may end short of its end: a clause mark.
_QUOTE_CUT = re.compile(r"[,;:](?=\s)")


def _shortest_quote(part: str, passes: Callable[[str], bool]) -> str | None:
    """The shortest run of ``part``'s words between clause marks (or its ends), on one
    line, that ``passes`` and that a finding row prints whole (``FINDING_VALUE_LIMIT``
    characters), the earliest of equal length, or ``None``: a refusal names only a
    quote the model can copy and the keep check passes (T-580). Each start reads ends
    only up to that length, so a sentence of many clauses costs no more than its marks."""
    from malspark.pipeline.events import FINDING_VALUE_LIMIT

    line = " ".join(part.split())
    marks = [m.start() for m in _QUOTE_CUT.finditer(line)]
    starts = [0, *(at + 1 for at in marks)]
    ends = [*marks, len(line)]
    best: str | None = None
    for start in starts:
        for end in ends:
            if end <= start:
                continue
            quote = line[start:end].strip()
            if len(quote) > FINDING_VALUE_LIMIT:
                break
            if best is not None and len(quote) >= len(best):
                break
            if passes(quote):
                best = quote
                break
    return best


def _speaking_of(
    sentence: str, by_id: dict[str, Passage], passage: Passage | None = None
) -> list[str]:
    """The ids of :func:`_speaking_sources`, the first :data:`_SPEAKING_SHOWN` and the
    count of the rest."""
    out = [pid for pid, _excerpt in _speaking_sources(sentence, by_id, passage)]
    if len(out) > _SPEAKING_SHOWN:
        return [*out[:_SPEAKING_SHOWN], f"{len(out) - _SPEAKING_SHOWN} more"]
    return out


def _candidates(sentence: str, by_id: dict[str, Passage], passage: Passage | None = None) -> str:
    """The retry's list of the sources a refused closing keep may rest on, each by id with
    its excerpt as one quoted value, and what to do with them; ``""`` for none (T-568).
    For a held absence of the body, what it may do instead: it is never left out
    (T-580)."""
    found = _speaking_sources(sentence, by_id, passage)
    if not found:
        return ""
    shown = "; ".join(
        f"[{safe_finding_value(pid)}] {quoted_value(safe_finding_value(excerpt))}"
        for pid, excerpt in found[:_SPEAKING_SHOWN]
    )
    more = len(found) - _SPEAKING_SHOWN
    body = passage is not None and not passage.closing
    # A keep of a body absence quoting a source passes only where its words state the same
    # absence (:func:`_quote_problem`): the shortest such words of each source shown, which
    # need not be its excerpt; the rest are rewritten on (T-652).
    keeps = _keep_quotes(sentence, found[:_SPEAKING_SHOWN], by_id) if body else []
    return (
        f" The shown sources that speak of it: {shown}"
        + (f"; and {more} more" if more > 0 else "")
        + (
            f". {_ON_THE_ONE}"
            + (
                " (a section 5 sentence too: on any of these, a passage written without the "
                "code where it names an address the sentence's passage names and a fact holds)"
                if (passage is not None and passage.kind == SECTION_5)
                else ""
            )
            + (
                f", {_OR_KEEP_NAMING} the one you read, quoting its words that state the same "
                "absence: "
                + "; ".join(
                    f"[{safe_finding_value(pid)}] {quoted_value(safe_finding_value(quote))}"
                    for pid, quote in keeps
                )
                + "."
                if keeps
                else "; the excerpts shown state no absence, so no keep rests on them."
            )
            if body
            else f". {_ON_A_CANDIDATE}"
            + (
                # Rows state no absence: they back no closing keep (T-580).
                f" The rows of an entry state no absence: rewrite the sentence on them, {_OR_DROP}."
                if any(by_id[pid].row_texts for pid, _excerpt in found if pid in by_id)
                else ""
            )
        )
    )


def _keep_quotes(
    sentence: str, found: Sequence[tuple[str, str]], by_id: dict[str, Passage]
) -> list[tuple[str, str]]:
    """Each source of ``found`` with the shortest run of its words a keep of the held body
    absence ``sentence`` passes every check on (:func:`_quote_problem` with ``body``): its
    excerpt where that passes, else the shortest of its sentences' runs between clause marks
    (:func:`_shortest_quote`); a source with none is left out (T-652)."""
    generic = generic_words(by_id)
    out: list[tuple[str, str]] = []
    for pid, excerpt in found:
        source = by_id.get(pid)
        if source is None:
            continue

        def passes(quote: str, source: Passage = source) -> bool:
            return not _quote_problem(sentence, quote, [source], generic, by_id, body=True)

        if passes(excerpt):
            out.append((pid, excerpt))
            continue
        quotes = [q for part in _sentences_of(source.text) if (q := _shortest_quote(part, passes))]
        if quotes:
            out.append((pid, min(quotes, key=len)))
    return out


def _count_violation(number: str, where: str, counts: FailureCounts | None, path: str) -> Violation:
    said = (
        f"{counts.failed} failed, {counts.redone} of them redone, "
        f"{counts.failed - counts.redone} not redone"
        if counts is not None
        else ""
    )
    return Violation(
        code=FAILURE_COUNT_CODE,
        message=(
            f"row {safe_finding_value(number)}: {safe_finding_value(where)} gives failed calls "
            f"a number the ledger's count (calls.1: {safe_finding_value(said)}) does not. "
            f"{_STATE_THE_COUNT}"
        ),
        path=f"{path}.rewrite",
    )


def _contradicted_absences(text: str, sentence: str, facts: Sequence[Passage]) -> list[str]:
    """The clauses of ``sentence`` denying what a fact a row rests on states: a decoded
    value bound to a call, or a routine an entry lists.

    The negated clauses naming what the fact is about (its address, value or call);
    for a bound value's fact about the sentence whose clauses name none of it ("so
    the mutex name is not passed in that call"), the negated clauses sharing at least
    two of the fact's own words ("name", "mutex", "call" of "the name of the mutex
    the call creates"). A routine's listing is about its address alone: another
    absence of the sentence ("whether they pass is not known") stays its own.
    """
    clauses = negated_clauses(sentence)
    if not clauses:
        return []
    reading = _Reading(sentence, text)
    out: list[str] = []
    for fact in facts:
        if not (fact.value or fact.lists_code):
            continue
        named = [clause for clause in clauses if _about(fact, clause)]
        if named or fact.lists_code:
            out.extend(named)
        elif _about(fact, sentence, reading.named) or _grounds(fact, reading):
            words = content_words(fact.text)
            out.extend(c for c in clauses if len(content_words(c) & words) >= _SHARED_WORDS)
    return list(dict.fromkeys(out))


# How many of a fact's own words a clause shares to be the absence the fact is about.
_SHARED_WORDS = 2


def _whole_code_sentence(passage: Passage, sentence: str) -> bool:
    """Whether ``sentence``, as it stands, is one of a section 5 passage's whole-code
    absences, rewritten in the model's words rather than qualified by the platform."""
    return passage.kind == SECTION_5 and sentence in passage.whole_code


# How much of the text before a sentence is read for the routine it is about.
_BEFORE_CHARS = 2000


def _of_the_routine_before(before: str, sentence: str) -> bool:
    """Whether ``sentence``, naming no address, calls not read the routine at the last address
    of the text ``before`` it: a routine, its code, anything decompiled, or the noun written
    there for the address ("The gate at 0x2800 ...", "The gate (`0x2800`) ..."), not "the
    contents of the dropped files"."""
    between = r"[\s(,`*]+"
    # Words that stand between a routine's noun and its address, and name nothing themselves.
    joins = r"(?:at|offset|address|routine|function|the|of|and|or|in|from|by|to|with|is|are)\b"
    noun = re.findall(
        rf"\b(?!{joins})(\w+)(?:{between}{joins})*{between}(?:0x|fun_)", before.lower()
    )[-1:]
    unread = " ".join(c.lower() for c in clauses_of(sentence) if _SAID_UNREAD.search(c))
    said = _SUBJECT_ENDS.union(noun, ("decompiled", "disassembled"))
    return not denied_heads(unread) or not said.isdisjoint(re.findall(r"\w+", unread))


def _decisive_unread(passage: Passage, sentence: str) -> tuple[str, ...]:
    """The ``listed.N`` facts about the routine ``sentence``'s own clause calls not read,
    or none: a sentence reporting or refuting another's claim is that claim's. In a
    closing passage, every routine it calls not read: each of its sentences is answered,
    and "0x6328, 0x3074 and 0x8560 were not read" names three (T-568); of a routine only the
    text before it names, one on that routine (:func:`_of_the_routine_before`)."""
    for held, ids, own in passage.unread_listed:
        if held == sentence:
            if _reports_a_claim(sentence):
                return ()
            if not passage.closing:
                return own
            if _addresses_named(sentence):
                return ids
            at = passage.text.find(sentence)
            before = passage.text[max(0, at - _BEFORE_CHARS) : at]
            return ids if _of_the_routine_before(before, sentence) else ()
    return ()


def _in_own_words(passage: Passage, sentence: str, sources: Sequence[Passage | None]) -> bool:
    """Whether a row on a section 5 sentence is answered in the model's words.

    A sentence whose own clause calls listed code not read is, always: the
    platform never puts the listing beside words saying the opposite, and adds
    its correction only to one the answer leaves standing (T-562). A whole-code
    absence is, unless every source it names is a fact that grounds the
    sentence, where the platform qualifies it as any section 5 sentence
    (``_qualified``). The words are read as any passage's rewrite is; the
    passage itself is never their source.
    """
    if passage.kind == SECTION_5 and _decisive_unread(passage, sentence):
        return True
    if passage.kind == SECTION_5 and sentence in passage.on_fact:
        # A denial a bound value's fact contradicts: the fact's clause beside it
        # would state both (haiku12's mutex sentences, T-568).
        return True
    if passage.kind == SECTION_5 and sentence in dict(passage.recorded):
        return True
    listings = dict(passage.branch_sense).get(sentence, ())
    if (
        passage.kind == SECTION_5
        and listings
        and any(s is not None and s.id in listings for s in sources)
    ):
        # A branch or an argument rewritten on the routine's listing: what the listing
        # shows is the model's to state; no fact clause says which way the code goes.
        # A row on another fact is the platform's, as before.
        return True
    if not _whole_code_sentence(passage, sentence):
        return False
    others = [s for s in sources if s is None or s.id != passage.id]
    if not others:
        return False
    reading = _Reading(sentence, passage.text)
    return not all(s is not None and s.kind == FACT and _grounds(s, reading) for s in others)


def _grounds_section_5(fact: Passage, reading: _Reading) -> bool:
    """Whether a fact grounds a rewrite of a section 5 sentence: where the sentence names
    what the fact is about (a routine whose code no entry lists or its caller, the address
    of an answered call, a bound value, its call or where it is passed), or, for a
    fact about a routine or a bound value, where the sentence states that the run's own
    reading (the ledger, its entries, the listings or the function index) does not
    establish, show, settle, trace or list something, names no address and its passage
    names what the fact is about. The platform writes the rewrite (``_qualified``); a fact
    with no clause of its own grounds none."""
    return _grounds(fact, reading)


class _Reading:
    """What a section 5 sentence and its passage name, read once for every fact asked
    about the sentence."""

    def __init__(self, sentence: str, passage: str) -> None:
        self.sentence = sentence
        self.lowered = sentence.lower()
        self.passage = passage

    @cached_property
    def named(self) -> frozenset[int]:
        return frozenset(_addresses_named(self.sentence))

    @cached_property
    def passage_named(self) -> frozenset[int]:
        return frozenset(_addresses_named(self.passage))

    @cached_property
    def unestablished(self) -> bool:
        return _unsettled_by_reading(self.sentence) and _states_an_absence(self.sentence)


def _grounds(fact: Passage, reading: _Reading) -> bool:
    """:func:`_grounds_section_5` for a sentence as copied: a fact with a clause of its
    own, whose clause the sentence does not already carry, about what the sentence
    names; or a fact about a routine or a bound value, about what the passage names,
    where the sentence states that the run's own reading does not establish, show,
    settle, trace or list something (:func:`_unsettled_by_reading`) and names no
    address of its own ("No environment check is established.", T-404; "The mutex name
    is not established.", T-398; "The ledger does not show whether the gate passed.").
    An absence naming an address is about that address ("The call at 0x3808 was not
    read"); an absence the run recorded ("The sandbox recorded no API call trace.") is
    about no routine (T-537).

    Any other fact is about the sentence alone: a section names many routines, and
    a failed call answered later is not about every sentence beside the one naming
    it (a sentence on dropped files gained a clause on a download routine two
    paragraphs on). A fact of a name the run holds grounds only the sentences it is
    shown for (:func:`_not_shown_for`).
    """
    if not fact.qualifier or _carries_clause(reading.lowered, fact.qualifier):
        return False
    if _not_shown_for(fact, reading.sentence):
        return False
    if _about(fact, reading.sentence, reading.named):
        return True
    return (
        fact.on_absence
        and reading.unestablished
        and not reading.named
        and _about(fact, reading.passage, reading.passage_named)
    )


# An absence a routine or bound-value fact bears on without the sentence naming its
# address: one the run's own reading (the ledger, its entries, the listings or the
# function index) leaves unsettled. It is said by a negation and a reading word in one
# clause ("No environment check is established.", "The mutex name is not established.",
# "No listed call path selects Startup."); by that reading as the subject of a negated
# reading verb ("The ledger does not show whether the gate passed.", "This run did not
# trace the key assembly.", "we do not settle that question"); by a negation beside the
# code read ("No row of the function index lists them."); or by a routine, a caller or a
# call site not in that reading ("That caller trace is not in the ledger."). An absence
# the run recorded ("The sandbox recorded no API call trace."), a reading word before the
# negation ("all packets read, contains no DNS query") or a reading word in another clause
# ("carries no api_calls section [ev_0026], so the test is established from static
# reading") is not about code a routine fact is about (T-537).
#
# A negation reaches its reading word across at most this many characters of its
# clause: the longest reach in the stored runs' prose is 118. The bound keeps the read
# linear on a sentence quoting the sample's own text ("no no no ..."); a negation
# farther from its verb than this, within one clause, is not read as one.
_CLAUSE_REACH = 240
_IN_CLAUSE = rf"[^.;:()\u2014\u2013]{{0,{_CLAUSE_REACH}}}?"
# A sentence calling something absent from the whole code read: "no X ...
# appears", "no Y is present" or "is found", in one clause, in the present: what
# a run did not see ("no C2 was seen") is an observation, not the code's. Which code, and
# whether a fact or section 5 says otherwise, is the model's to read; a
# sentence naming an address is about that address and is held by what it names.
_WHOLE_CODE_ABSENCE = re.compile(
    r"\bno\b" + _IN_CLAUSE + r"\b(?:appears?|(?:is|are)\s+(?:present|found))\b"
    # In the past only where the same clause names the code read ("no reference
    # was found in the listings read"); never what a run saw or observed.
    r"|\bno\b(?="
    + _IN_CLAUSE
    + r"\b(?:code|listings?|decompil\w*|disassembl\w*)\b)"
    + _IN_CLAUSE
    + r"\b(?:was|were)\s+(?:found|present)\b",
    re.IGNORECASE,
)
# A negation of the conclusion or the limitations: something not attributed,
# known, tied, matched, identified, recovered, established, determined, named,
# resolved, read, shown, confirmed, exercised, watched or observed; unknown; or
# "no X is known". The body may state what it denies (T-562).
_CLOSING_NEGATION = re.compile(
    r"\b(?:not|never)\s+(?:been\s+|be\s+)?(?:\w+ly\s+)?(?:attributed|known|tied|matched|"
    r"linked|identified|recovered|established|determined|named|resolved|read|shown|"
    r"confirmed|exercised|watched|observed)\b"
    r"|\bunknown\b"
    r"|\bno\b" + _IN_CLAUSE + r"\b(?:is|are|was|were)\s+known\b",
    re.IGNORECASE,
)


# What a passage calls unsettled: "What the FNV routine hashes is not established",
# "the information-class values ... were not established" (haiku12, T-568), "The
# analysed sample is therefore not shown to use anti-debug or environment checks", "the
# exact flag test is not separately confirmed", "there is no evidence of" (haiku13,
# T-580); "unknown" or "unconfirmed" only as what is said of something ("is unknown",
# "unknown whether", "mechanism unknown" at a clause's end), never a noun's modifier.
# Such a sentence is held whether it is set in the code read or in what a run saw
# ("whether it passes in the sandbox is not established"); one set in a run is spoken of
# only by a sentence stating what a run saw (:func:`_body_speaking`). "Not observed"
# alone is an observation and no shape here.
_UNSETTLED_ABSENCE = re.compile(
    r"\b(?:is|are|was|were|be|been|has|have|had|remains?|remained)\s+"
    r"(?:(?:still|therefore|thus|hence|also|yet|so\s+far|as\s+yet|\w+ly)\s+){0,2}"
    r"(?:not|never)\s+(?:yet\s+)?(?:been\s+)?(?:\w+ly\s+)?"
    r"(?:established|recovered|determined|identified|known|resolved|shown|confirmed|"
    r"demonstrated|proven|evidenced)\b"
    r"|\b(?:is|are|was|were|remains?|remained)\s+(?:still\s+)?un(?:known|confirmed)\b"
    r"|\bun(?:known|confirmed)\s+(?:whether|how|what|which|why|who|where|when)\b"
    r"|\bun(?:known|confirmed)\s*(?:[.;:,()\[\]]|$)"
    r"|\bno\s+(?:\w+\s+){0,2}?evidence\s+(?:of|that|for)\b",
    re.IGNORECASE,
)


def whole_code_absences(
    text: str, *, unsettled: bool = False, by_clause: bool = False
) -> tuple[str, ...]:
    """The sentences of ``text`` that call something absent from the code read, naming
    no address (:data:`_WHOLE_CODE_ABSENCE`), in the order they stand; with
    ``unsettled`` (a section 5 passage), also those calling something not established
    (:data:`_UNSETTLED_ABSENCE`).

    With ``by_clause`` (a section 5 passage, the one written from the code), a sentence
    that names an address is held too where a clause stating the absence
    (:func:`_absence_clauses`) names none: "the code calls wrappers from 0x33ac, but
    the copy destination is not established" denies a destination, not anything of
    0x33ac (T-580). A clause that points back ("its body is not read", "…, which is
    not established", "…, though its write is not shown") names what the sentence
    names. In the passages written from the claims (key findings, identifier rows,
    procedures) such a clause is most often about the row's own code or about what a
    run saw, so there a sentence naming an address is read whole, as before."""
    out: list[str] = []
    for sentence in _sentences_of(text):
        # A sentence the one rule joined is held where any part of it would be (T-719).
        if any(
            _states_whole_code_absence(part, unsettled=unsettled, by_clause=by_clause)
            for part in dict.fromkeys([sentence, *pieces(sentence)])
        ):
            out.append(sentence)
    return tuple(out)


def _states_whole_code_absence(sentence: str, *, unsettled: bool, by_clause: bool) -> bool:
    """Whether ``sentence`` is one :func:`whole_code_absences` holds."""
    named = bool(_addresses_named(sentence))
    if not named and (
        _WHOLE_CODE_ABSENCE.search(sentence) or (unsettled and _UNSETTLED_ABSENCE.search(sentence))
    ):
        # Read whole, as before: naming no address, the sentence is held.
        return True
    return (
        by_clause
        and named
        and any(
            not back and not _addresses_named(clause)
            for clause, back in _absence_clauses(sentence, unsettled=unsettled)
        )
    )


def _absence_clauses(sentence: str, *, unsettled: bool) -> list[tuple[str, bool]]:
    """The clauses of ``sentence`` that state an absence, as :func:`whole_code_absences`
    reads them, each with whether it points back to what an earlier clause names: a
    word pointing back (:data:`_POINTS_BACK`), or a clause a relative, a concession
    or a reason opens (:data:`_BACK_JOINS`)."""
    out: list[tuple[str, bool]] = []
    start = 0
    opened_by = ""
    for end in [*_ABSENCE_CLAUSE_END.finditer(sentence), None]:
        clause = sentence[start : end.start() if end is not None else len(sentence)]
        if _WHOLE_CODE_ABSENCE.search(clause) or (unsettled and _UNSETTLED_ABSENCE.search(clause)):
            back = bool(_POINTS_BACK.search(clause)) or (
                _JOIN_WORD.sub(r"\1", opened_by.strip().lower()) in _BACK_JOINS
            )
            out.append((clause, back))
        if end is not None:
            start, opened_by = end.end(), end.group(0)
    return out


def body_absences(passage: Passage) -> tuple[str, ...]:
    """The sentences of a passage other than a closing one that state an absence the body
    or the ledger may say otherwise of, in the order they stand (T-580): its whole-code
    absences (:func:`whole_code_absences`, with what it calls unsettled), in section 5 and
    in every passage written without the code alike. One naming an address is held to the
    ledger by what it names (``validation.ledger_absence_contradictions``, the unread
    listing of :func:`unread_listed_sentences`), as before."""
    return passage.whole_code


def closing_negations(text: str) -> tuple[str, ...]:
    """The sentences of a closing passage that deny or call unknown something the body
    may state (:data:`_CLOSING_NEGATION`), in the order they stand."""
    return tuple(s for s in _sentences_of(text) if _CLOSING_NEGATION.search(s))


_NEGATION_WORD = r"\b(?:no|not|never|none)\b"
_NOT_DONE = r"(?:\b(?:does|do|did|can|could)\s+not\s+|\bcannot\s+|\b(?:doesn|don|didn)'t\s+)"
_READ_VERB = (
    r"\b(?:establish|show|settle|trace|list|read|identify|recover|decompile|disassemble|"
    r"examine|name|link|sustain)(?:e?s)?\b"
)
_CODE_READ = r"\b(?:(?:function\s+)?index|these\s+functions|code\s+reads?|traced\s+(?:path|code))\b"
_UNESTABLISHED = re.compile(
    "|".join(
        (
            _NEGATION_WORD
            + _IN_CLAUSE
            + r"\b(?:established|shown|read|listed|traced|identified|recovered|decompiled|"
            r"disassembled|examined|settled)\b",
            r"\bunread\b",
            r"\b(?:ledger|entries|this\s+record|this\s+run|listings?|decompiles?|"
            r"(?:function\s+)?index|code\s+reads?)\b" + _IN_CLAUSE + _NOT_DONE + _READ_VERB,
            r"\bwe\s+" + _NOT_DONE + _READ_VERB,
            _NEGATION_WORD + _IN_CLAUSE + _CODE_READ,
            _CODE_READ + _IN_CLAUSE + _NEGATION_WORD,
            r"\b(?:caller|callee|call\s+(?:site|path)|routine)s?\b"
            + _IN_CLAUSE
            + _NEGATION_WORD
            + r"\s+in\s+the\s+(?:ledger|listings?|index|entries)\b",
        )
    ),
    re.IGNORECASE,
)
# Where a negation's clause ends for :data:`_UNESTABLISHED`: a joined clause or a citation.
# A citation holds no bracket of its own and is read only where its bracket closes, so
# an unclosed "[ev_..." is read once.
_CLAUSE_JOIN = re.compile(
    r",\s*(?:so|but|and)\s|\b(?:while|though|although|which|because)\b"
    r"|\[(?=[^\[\]]*\])[^\[\]]*\bev_\w+[^\[\]]*\]",
    re.IGNORECASE,
)
# Where an absence's clause ends inside a sentence: a joined clause or a citation
# (:data:`_CLAUSE_JOIN`), a semicolon or a colon.
_ABSENCE_CLAUSE_END = re.compile(_CLAUSE_JOIN.pattern + r"|[;:]", re.IGNORECASE)
# The joins whose clause speaks of what the clause before it names: a relative
# "which", and a concession or a reason ("…, though its write is not shown").
_BACK_JOINS = frozenset({"which", "though", "although", "because", "while"})
_JOIN_WORD = re.compile(r"^\W*(\w+)\W*$")
# A clause that points back to what an earlier clause names.
_POINTS_BACK = re.compile(
    r"\b(?:it|its|they|them|their)\b|^\W*(?:this|that|these|those|the\s+(?:routine|function))\b",
    re.IGNORECASE,
)


def _unsettled_by_reading(sentence: str) -> bool:
    """Whether a clause of the sentence says the run's own reading left something
    unsettled (:data:`_UNESTABLISHED`), read clause by clause."""
    return any(_UNESTABLISHED.search(part) for part in _CLAUSE_JOIN.split(sentence))


# A word an absence may be stated of.
_A_WORD = re.compile(r"[A-Za-z][\w-]*")


def _states_an_absence(sentence: str) -> bool:
    """Whether the sentence names something to say it is absent: a word of it the absence
    question reads as named absent (``validation.states_absence``'s reading of a
    mention)."""
    reader = _NegationReader(_read_dashes(sentence))
    return any(reader.named_as_absent(m.start(), m.end()) for m in _A_WORD.finditer(sentence))


# The one clause of a sentence saying only that the routine it names was not read, or that no
# routine calls the API it names, without a word that joins it to another.
_ONLY_UNREAD = re.compile(
    r"(?:the )?(?:(?:code|body) (?:of|at) )?(?:the )?(?:(?:routine|function) )?(?:at )?"
    r"(?:offset )?\S+ (?:(?:is|was|has been) (?:not|never) read|(?:is|was) unread)"
    r"(?: (?:here|in this (?:run|analysis)))?"
)
_ONLY_UNCALLED = re.compile(
    r"no (?:routine|function) calls (\S+)|(\S+) (?:has no callers?|is (?:not|never) called)"
)
_JOINING = re.compile(r"^(?:and|but|so|while|whereas|although|though|because|since)\s+|[ .!?]+$")


def _gives_way(sentence: str, fact: Passage) -> bool:
    """Whether all ``sentence`` says is that the routine was not read whose code ``fact`` lists,
    or that the API is not called it lists a call to: one clause in a closed form, no other
    name, address, word or entry."""
    clause, *more = clauses_of(_CALL_MARKS.sub("", _uncited(sentence)).lower()) or [""]
    if more or not entry_ids_in(sentence) <= fact.cites:
        return False
    clause = _JOINING.sub("", clause)
    if fact.qualifier.startswith("the ledger lists the code of "):
        named = _addresses_named(sentence)
        return bool(named and _ONLY_UNREAD.fullmatch(clause)) and fact.addresses.issuperset(named)
    if not fact.qualifier.startswith("the function index lists a call to "):
        return False
    said = _ONLY_UNCALLED.fullmatch(clause)
    name = (said[1] or said[2]).strip("`'\"") if said else ""
    return name in {name.lower() for name in fact.names}


def _qualified(sentence: str, facts: Sequence[Passage]) -> str:
    """The sentence as written, whole, and after it, as a sentence of its own, each fact's own
    clause and the entries they cite ("The record says: the function index lists ...").

    The rewrite of a section 5 sentence on a fact is the platform's: the model decides that
    the sentence is qualified, and its words for it are not read. Whether the fact contradicts
    the sentence, agrees with it or adds to it is not read either: the opening is true of each.
    Only a sentence that says nothing but what the fact contradicts gives way to it
    (:func:`_gives_way`).
    """
    cites = "".join(f"[{c}]" for c in sorted(set().union(*(fact.cites for fact in facts))))
    clauses = f"{_joined_clauses(fact.qualifier for fact in facts)} {cites}"
    if any(_gives_way(sentence, fact) for fact in facts):
        return _sentence_start(clauses)
    whole = sentence.rstrip(" \t\n;:,")
    ended = re.search(r"[.!?\u2026][\"')\]*_`\u2019\u201d]*(?:\[ev_[^\[\]]*\])*$", whole)
    return f"{whole}{'' if ended else '.'}{FACT_AFTER}{clauses}."


def _as_one(rewrite: str) -> str:
    """A rewrite as the prose checks read it: a sentence and the platform's fact after it
    (:func:`_qualified`) as the one statement they make, borne by the entries of both. The
    sentence alone is the report's, and no answer's fault."""
    *before, last = rewrite.split(FACT_AFTER)
    return "; ".join([*(part.rstrip(".!?") for part in before), last])


class _PlacedFrom:
    """The key of a row placed by its sentence (:func:`_placed`) under which the passage it
    named is kept: an object, not a text, so no key an answer writes is ever this one, and a
    row is read the same wherever rows enter (T-736)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "<placed from>"


# What a row placed by its sentence carries (:func:`_placed`): the passage it named. Set by
# the round alone; an answer read from JSON holds text keys only, so it cannot carry it.
_PLACED_FROM: Any = _PlacedFrom()


def _fits_the_schema(row: Any) -> bool:
    """Whether the round's row schema (:class:`AgreementRow`) accepts ``row``."""
    try:
        AgreementRow.model_validate(row)
    except Exception:  # noqa: BLE001 — the schema check says why
        return False
    return True


def _holds_the_run(text: str, copy: str) -> bool:
    """Whether ``text`` holds ``copy`` as a run of whole words, whatever the white space, as
    copied or with the escapes a quoted value is shown with read back (T-736)."""
    held = f" {' '.join(text.split())} "
    return any(
        f" {words} " in held
        for words in (" ".join(form.split()) for form in (copy, *pack_reads(copy)))
        if words
    )


def _placed(
    payload: Any, by_id: dict[str, Passage], sentences_of: Callable[[Passage], _Sentences]
) -> Any:
    """``payload`` with each row naming a passage no list writes placed by the sentence it
    copies, where exactly one passage a row may answer (a passage written without the code or
    a section 5 passage, not one shown as a source only) holds any sentence of the copy, or the
    copy as a run of its words, the row answering it there and each sentence it answers there
    standing there exactly once and in no other such passage, as a sentence or as a run of its
    words; the passage it named kept under :data:`_PLACED_FROM`; every other row as it is. A
    copy of several sentences is so placed only where each sentence it answers there would be,
    so a whole copy placed ends as its sentences given one by one. A sentence standing in two
    passages, in none, or twice in one places nothing, nor does a row the round's row schema
    refuses (T-736). One pass over the rows."""
    rows = payload.get("sentences") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return payload
    answerable = [
        p for p in by_id.values() if p.kind in (CLAIM_LED, SECTION_5) and not p.source_only
    ]
    out: list[Any] = []
    for row in rows:
        named = row.get("passage") if isinstance(row, dict) else None
        sentence = str(row.get("sentence") or "") if isinstance(row, dict) else ""
        if (
            isinstance(row, dict)
            and isinstance(named, str)
            and named.strip()
            and (_form(named) not in by_id)
            and sentence.strip()
            and _fits_the_schema(row)
        ):
            # Each sentence of the copy, cut by the one sentence-end rule.
            pieces = list(_sentence_units(sentence)[0]) or [sentence.strip()]
            # Every passage holding any of them, once or more, or the copy as a run of its
            # words: a passage writing one twice holds it, and leaves the row unplaced.
            holding = [
                p
                for p in answerable
                if any(sentences_of(p).every(piece) for piece in pieces)
                or _holds_the_run(p.text, sentence)
                or _answered_span(sentences_of(p), sentence, row.get("decision")) is not None
            ]
            if len(holding) == 1:
                cut = sentences_of(holding[0])
                span = _answered_span(cut, sentence, row.get("decision"))
                # Each sentence the row answers there, as the round reads a whole copy
                # (:meth:`_Sentences.units`), stands there exactly once, and no other passage
                # holds it, as a sentence or as a run of its words.
                units = [unit[2] for unit in cut.units(span)] if span is not None else []
                if span is not None and all(
                    len(cut.every(unit)) == 1
                    and not any(
                        sentences_of(p).every(unit) or _holds_the_run(p.text, unit)
                        for p in answerable
                        if p is not holding[0]
                    )
                    for unit in units
                ):
                    row = {**row, "passage": holding[0].id, _PLACED_FROM: named}
        out.append(row)
    return {**payload, "sentences": out}


def _placed_records(payload: Any) -> list[Violation]:
    """The record of each row of ``payload`` the round placed by its sentence (:func:`_placed`):
    the passage it named, the one it was placed in, and its sentence (T-736)."""
    rows = payload.get("sentences") if isinstance(payload, dict) else None
    return [
        Violation(
            code=PLACED_BY_SENTENCE_CODE,
            message=(
                f"The agreement question places row {safe_finding_value(index + 1)}, which names "
                f"the passage {safe_finding_value(row[_PLACED_FROM])!r}, not one the question "
                "lists, by the sentence it copies, which stands whole in "
                f"{safe_finding_value(row.get('passage'))} alone: "
                f"{safe_finding_value(row.get('sentence'))!r}."
            ),
            path=f"sentences.{index}",
            answered=True,
        )
        for index, row in enumerate(rows if isinstance(rows, list) else [])
        if isinstance(row, dict) and _PLACED_FROM in row
    ]


def _platform_rewrites(payload: Any, by_id: dict[str, Passage]) -> Any:
    """The payload with each section 5 rewrite resting on a fact written by the platform:
    the sentence unchanged and the facts' clauses (``_qualified``). Every other row as the
    model wrote it. A rewrite naming a passage of the judge's decision is read without it,
    as every check and end reads it (:func:`_judge_less`, T-717). One resting on open
    questions alone says "was not established" for their label (:func:`_without_the_label`).
    One pass over the rows."""
    rows = payload.get("sentences") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return payload
    out: list[Any] = []
    for row in rows:
        passage = by_id.get(_form(row.get("passage"))) if isinstance(row, dict) else None
        named = row.get("sources") if isinstance(row, dict) else None
        sources = [
            by_id.get(_form(n))
            for n in _judge_less(
                named if isinstance(named, list) else [],
                row.get("decision") if isinstance(row, dict) else None,
                by_id,
            )
        ]
        if (
            passage is not None
            and passage.kind == SECTION_5
            and isinstance(row, dict)
            and row.get("decision") == "rewrite"
        ):
            standing = located(passage.text, str(row.get("sentence") or ""))
            if standing and _in_own_words(passage, standing, sources):
                # The model's words, read as any passage's rewrite is.
                out.append(row)
                continue
            reading = _Reading(standing or "", passage.text)
            facts = [
                fact
                for fact in sources
                if fact is not None and fact.kind == FACT and standing and _grounds(fact, reading)
            ]
            if standing and facts:
                row = {**row, "rewrite": _qualified(standing, facts)}
        elif (
            passage is not None
            and isinstance(row, dict)
            and row.get("decision") == "rewrite"
            and _on_open_questions(passage, sources)
        ):
            row = {**row, "rewrite": _without_the_label(str(row.get("rewrite") or ""))}
        out.append(row)
    return {**payload, "sentences": out}


# A bound value is named only whole and at least this long: a shorter one is
# part of too many words.
_VALUE_FLOOR = 3


def _about(fact: Passage, text: str, named: frozenset[int] | None = None) -> bool:
    """Whether a fact is about what the text names: an address it names, in any spelling
    the absence check reads, as a word of its own (:func:`_addresses_named`; ``named``
    when already read), or the value it binds or the call it is passed to, written
    whole."""
    for word in (fact.value, fact.call, *fact.names):
        if len(word) >= _VALUE_FLOOR and re.search(
            r"(?<!\w)" + re.escape(word) + r"(?!\w)", text, re.IGNORECASE
        ):
            return True
    if not fact.addresses:
        return False
    return not fact.addresses.isdisjoint(_addresses_named(text) if named is None else named)


def _grounding_violations(
    row: AgreementRow,
    index: int,
    passage: Passage,
    sources: list[Passage],
    span: tuple[int, int, str, int] | None,
    *,
    ungrounded: bool = True,
) -> list[Violation]:
    """What a rewrite cites against what its sources, its passage and its sentence cite.

    ``ungrounded`` off: the caller has said already why no source grounds it.
    """
    path = f"sentences.{index}.rewrite"
    number = safe_finding_value(index + 1)
    out: list[Violation] = []
    otherwise = _otherwise(passage, span[2] if span is not None else "")
    cited = entry_ids_in(row.rewrite)
    grounds = set().union(*(source.cites for source in sources))
    elsewhere = sorted(cited - grounds - set(passage.cites))
    if elsewhere:
        out.append(
            Violation(
                code=REWRITE_CITES_ELSEWHERE_CODE,
                message=(
                    f"row {number}: the rewrite cites "
                    f"{safe_finding_value(', '.join(elsewhere))}, which neither its sources "
                    f"nor {safe_finding_value(passage.id)} cite. {_CITE_ONLY}"
                ),
                path=path,
            )
        )
    dropped = sorted(entry_ids_in(span[2]) - cited) if span is not None else []
    if dropped:
        out.append(
            Violation(
                code=REWRITE_DROPS_CITATION_CODE,
                message=(
                    f"row {number}: the sentence cites "
                    f"{safe_finding_value(', '.join(dropped))}, which the rewrite does not. "
                    f"{_KEEP_EVERY_ID}, {otherwise}."
                ),
                path=path,
            )
        )
    if ungrounded and not cited & grounds:
        out.append(
            Violation(
                code=REWRITE_UNGROUNDED_CODE,
                message=(
                    f"row {number}: the rewrite cites none of the ids its sources cite"
                    + ("" if grounds else ", and sources that cite none ground no rewrite")
                    + f". {_CITE_A_SOURCE}, {otherwise}."
                ),
                path=path,
            )
        )
    return out


def agreement_violations(
    payload: Any,
    passages: Sequence[Passage],
    citable: Sequence[str] = (),
    items: Any = None,
    entries: EntryTexts | None = None,
    *,
    whole: bool = False,
    refuted: Refuted | None = None,
) -> list[Violation]:
    """What is structurally wrong with the answer's rows, as the retry turn shows it.

    Nothing for an answer that does not fit the schema: the schema check
    speaks for it. Each passage is cut into sentences once; a section 5
    rewrite on a fact is read as the platform writes it (``_platform_rewrites``).
    A refused row for a sentence another row answers passing every check, its
    rewrite read against ``citable``, ``items`` and ``entries`` (:func:`_checked_rows`),
    asks nothing more (T-600). With ``whole``, a held sentence no row lists is quoted whole, as
    the retry shows it; without, bounded, as its record keeps it (T-736). ``refuted`` is the
    round's own record of the rewrites the entries say otherwise of (:class:`Refuted`).
    """
    by_id = {passage.id: passage for passage in passages}
    cut: dict[str, _Sentences] = {}

    def _sentences(passage: Passage) -> _Sentences:
        if passage.id not in cut:
            cut[passage.id] = _cut(passage)
        return cut[passage.id]

    payload = _platform_rewrites(_placed(payload, by_id, _sentences), by_id)
    out: list[Violation] = []
    listed: set[tuple[str, int]] = set()
    rewritten: set[tuple[str, int]] = set()
    # The row answering each sentence, the last where more than one does, and the sentences
    # a row's own refusals name the listing for (T-600).
    answering: dict[tuple[str, int], AgreementRow] = {}
    unread_told: set[tuple[str, int]] = set()
    rows = _rows(payload)
    if refuted is None:
        refuted = Refuted.of(entries)
    checked, passed = _checked_rows(rows, by_id, _sentences, citable, items, entries, refuted)
    for _index, row, passage, found, rewritten_found, span, told in checked:
        if passage is not None and span is not None and (passage.id, span[0]) not in passed:
            # The row's last refusal is its rewrite's, where one is refused
            # (:func:`rewrites_violations`, asked after this check).
            out.extend(
                _told_the_end(
                    passage,
                    span[2],
                    [*told, *found],
                    beside=rewritten_found,
                    last=not rewritten_found,
                )
            )
        elif passage is None or span is None:
            out.extend([*told, *found])
        else:
            # Its twin passed: the refusal of the judge passages it names is told alone.
            out.extend(told)
        if passage is not None and span is not None:
            listed.add((passage.id, span[0]))
            answering[(passage.id, span[0])] = row
            if any(v.code == UNREAD_STANDING_CODE for v in found):
                unread_told.add((passage.id, span[0]))
            # A rewrite whose own finding names the listing is asked about once.
            if row.decision in ("rewrite", "drop") and (
                not found or any(v.code == UNREAD_STANDING_CODE for v in found)
            ):
                rewritten.add((passage.id, span[0]))
    if isinstance(payload, dict):
        out.extend(
            _held_unlisted(
                passages,
                listed,
                _sentences,
                rewritten,
                read=bool(rows),
                answering=answering,
                unread_told=unread_told,
                whole=whole,
            )
        )
    out.extend(_rows_questions(checked, by_id, refuted))
    return out


def _unread_standing(
    passage: Passage,
    sentence: str,
    facts: Sequence[Passage],
    end: str,
    rewrite: str = "",
    *,
    whole: bool = False,
) -> Violation:
    """The retry's question on a sentence calling listed code not read, or on its ``rewrite``
    still calling it so: the listing named, a drop offered where it passes (a closing
    passage, a sentence the ledger's lines hold), and ``end``, what becomes of it where the
    answer refused is its last (:func:`_unread_end`); located at its passage as the list writes
    it (:func:`_held_at`), the sentence quoted whole with ``whole`` (T-736)."""
    shown = "; ".join(fact.text for fact in facts)
    return Violation(
        code=UNREAD_STANDING_CODE,
        message=(
            f"{safe_finding_value(passage.id)}: "
            + (
                f"the rewrite {safe_finding_value(rewrite)!r} of "
                f"{safe_finding_value(sentence)!r} still calls"
                if rewrite
                else f"{safe_finding_value(sentence, whole=whole)!r} calls"
            )
            + " code not read that the ledger lists "
            f"({safe_finding_value(', '.join(f.id for f in facts))}: "
            f"{safe_finding_value(shown)}). {_STATE_THE_READING} and what the sentence can "
            "still say, citing an entry that fact cites"
            + (f", {_OR_DROP}" if passage.closing or _held_by_the_ledger(passage, sentence) else "")
            + (f"; {safe_finding_value(end)}." if end else ".")
            + _EVERY_ROW
        ),
        path=_held_at(passage),
    )


def _held_at(passage: Passage) -> str:
    """Where a finding on a held sentence of ``passage`` no row names stands: the passage, as
    the question's list writes its id, so no token the round would refuse as a passage id is
    shown (T-736)."""
    return f"[{passage.id}]"


def _held_unlisted(
    passages: Sequence[Passage],
    listed: set[tuple[str, int]],
    sentences_of: Callable[[Passage], _Sentences],
    rewritten: set[tuple[str, int]] | None = None,
    *,
    read: bool = True,
    answering: Mapping[tuple[str, int], AgreementRow] | None = None,
    unread_told: set[tuple[str, int]] | None = None,
    whole: bool = False,
) -> list[Violation]:
    """Each held sentence no row lists, in the passages' order, quoted whole with ``whole``
    (the retry's question; its record keeps the bounded copy, T-736); one whose own clause calls
    listed code not read and that no row rewrote is asked about with the listing named. One
    the passage writes more than once, which no row can name, is not asked about: a refusal
    the round cannot act on opens no retry, and one the ledger's own lines hold is left out
    each time it stands (:func:`apply_rows`, T-600). A sentence of a field answered whole
    is told what the field is, its ends and what an emptied one prints; where no row could
    be read (``read`` false), one nothing but its field's kind holds is not asked about:
    it prints as written then, with no record of its own (T-600). A closing sentence a row
    lists (``answering``) is asked about only where that row's own refusals do not name the
    listing already (``unread_told``), told the end that row's refusal brings it to
    (:func:`_unread_end`, T-600)."""
    by_id = {passage.id: passage for passage in passages}
    out: list[Violation] = []
    for passage in passages:
        unread = {sentence: ids for sentence, ids, _own in passage.unread_listed}
        for sentence in passage.held:
            span = sentences_of(passage).span(sentence)
            if span is None:
                continue
            if passage.whole and not read and not _held_by_the_ledger(passage, sentence):
                continue
            decisive = _decisive_unread(passage, sentence)
            if (
                decisive
                and passage.write is not None
                and (passage.id, span[0]) not in (rewritten or ())
                # A row answering a closing sentence whose own refusals name the listing has
                # been told its end by them.
                and not (passage.closing and (passage.id, span[0]) in (unread_told or ()))
            ):
                facts = [f for f in (by_id.get(i) for i in decisive) if f is not None]
                if facts:
                    row = (answering or {}).get((passage.id, span[0]))
                    asked = _unread_standing(
                        passage,
                        sentence,
                        facts,
                        _unread_end(passage, sentence, row, by_id),
                        whole=whole,
                    )
                    # A field answered whole, or a sentence the ledger's lines hold, is told its
                    # end, and what the field is.
                    out.extend(_told_the_end(passage, sentence, [asked]))
                    continue
            if (passage.id, span[0]) in listed:
                continue
            ids = unread.get(sentence)
            # A sentence held on a name or to a redone call, or one no keep passes for, is
            # told its own ends.
            ends = _closing_ends(passage, sentence) or _named_body_ends(passage, sentence)
            said = (
                f"calls code not read that {safe_finding_value(', '.join(ids))} "
                "states an entry lists"
                if ids
                else "calls something absent from the whole code read"
                if sentence in passage.whole_code
                else "states a branch or an argument of a routine a listing.N fact shows"
                if any(s == sentence for s, _ids in passage.branch_sense)
                else "names what a ledger.N fact shows"
                if any(s == sentence for s, _ids in passage.ledger_named)
                else "denies what a decoded value's fact may state"
                if sentence in passage.on_fact
                else "states an absence the body or the ledger may say otherwise of"
                if sentence in passage.absences and not passage.closing
                else f"is {passage.whole}"
                if passage.whole
                else "holds a sentence of a closing section, every one of which is answered"
                if passage.closing
                else "speaks of what a record.N fact counts"
                if sentence in dict(passage.recorded)
                else "gives failed calls a number the ledger's count may not"
                if count_disagrees(sentence, passage.counts)
                else "calls open what a section 5 passage or a fact may state"
            )
            out.append(
                Violation(
                    code=HELD_UNLISTED_CODE,
                    message=(
                        f"{safe_finding_value(passage.id)} {said}, and no row lists this "
                        f"sentence: {safe_finding_value(sentence, whole=whole)!r}. List it: "
                        + (
                            _whole_ends(passage, sentence)
                            if passage.whole
                            else ends
                            or _LIST_IT
                            + (
                                f", quoting its words, {_LIST_IT_LEAVING}"
                                if passage.closing
                                else f", quoting its words, {_LIST_IT_ABSENCE}"
                                if sentence in passage.absences
                                else ""
                            )
                            + "."
                        )
                        + _EVERY_ROW
                    ),
                    path=_held_at(passage),
                )
            )
    return out


def _rewrite_violations(
    text: str,
    citable: Sequence[str],
    items: Any,
    entries: EntryTexts | None,
) -> list[Violation]:
    """A rewrite read as the report rounds read their prose."""
    prose = {"rewrite": text}
    return [
        *citation_violations(prose, citable, prose=("rewrite",), items=items),
        *wrong_entry_citations(prose, entries, prose=("rewrite",)),
        *echoed_argument_citations(prose, entries, prose=("rewrite",)),
        *misstated_entry_contents(prose, entries, prose=("rewrite",)),
        *ledger_absence_contradictions(prose, entries),
    ]


def _asked_of_a_rewrite(
    text: str, citable: Sequence[str], items: Any, entries: EntryTexts | None
) -> list[Violation]:
    """:func:`_rewrite_violations` but those only recorded (``validation.RECORDED_ONLY_CODES``),
    which refuse no rewrite."""
    return [
        violation
        for violation in _rewrite_violations(text, citable, items, entries)
        if violation.code not in RECORDED_ONLY_CODES
    ]


def _in_row(statements: Sequence[str], index: int) -> tuple[str, ...]:
    """A rewrite finding's places, which name the rewrite alone, in the answer's row ``index``."""
    return tuple(
        f"sentences.{index}.{place}" if place.startswith("rewrite") else place
        for place in statements
    )


def rewrites_violations(
    payload: Any,
    citable: Sequence[str],
    items: Any,
    entries: EntryTexts | None,
    passages: Sequence[Passage] = (),
    refuted: Refuted | None = None,
) -> list[Violation]:
    """Each rewrite's prose findings, its row named in the path; a rewrite of a sentence
    the ledger's lines hold, among ``passages``, is told what becomes of it, and one of a
    sentence another row answers passing every check (:func:`_checked_rows`) asks nothing
    more (T-600). Of a rewrite no check refuses, a finding that is only recorded
    (``validation.RECORDED_ONLY_CODES``) follows, once, and asks nothing."""
    by_id = {passage.id: passage for passage in passages}
    cut: dict[str, _Sentences] = {}

    def _sentences(passage: Passage) -> _Sentences:
        if passage.id not in cut:
            cut[passage.id] = _cut(passage)
        return cut[passage.id]

    out: list[Violation] = []
    payload = _placed(payload, by_id, _sentences)
    checked, passed = _checked_rows(
        _rows(payload), by_id, _sentences, citable, items, entries, refuted
    )
    for index, _row, passage, own, rewritten, span, _told in checked:
        if passage is not None and span is not None and (passage.id, span[0]) in passed:
            continue
        found = [
            replace(
                violation,
                # A finding that says what to do is passed whole, each value in it
                # already bounded where it was written (``Violation.instructs``).
                message=(
                    f"row {safe_finding_value(index + 1)}: "
                    f"{safe_finding_value(violation.message, whole=violation.instructs)}"
                ),
                sentence="",
                path=f"sentences.{index}.rewrite",
                statements=_in_row(violation.statements, index),
            )
            for violation in rewritten
        ]
        out.extend(_told_the_end(passage, span[2] if span is not None else None, found, beside=own))
    refused = {
        index for index, _row, _of, own, rewritten, _span, _told in checked if own or rewritten
    }
    for index, row in _rows(payload):
        if row.decision != "rewrite" or index in refused:
            continue
        out.extend(
            replace(
                violation,
                path=f"sentences.{index}.rewrite",
                statements=_in_row(violation.statements, index),
            )
            for violation in _rewrite_violations(_as_one(row.rewrite), citable, items, entries)
            if violation.code in RECORDED_ONLY_CODES
        )
    return out


# ---------------------------------------------------------------------------
# Prompt
# ---------------------------------------------------------------------------

EXPECTED_OBJECT = """{
  "sentences": [
    {
      "passage": "execution_flow.3",
      "sentence": "The sentence exactly as the passage writes it.",
      "sources": ["persistence_detail"],
      "decision": "rewrite",
      "rewrite": "The sentence as it should read, stating what the sources state [ev_0007]."
    }
  ]
}"""

SYSTEM_PROMPT = (
    "You are a senior malware reverse engineer reading one analysis report for agreement "
    "between its parts. Its sections were written at the same time by separate calls: the "
    "passages under PASSAGES WRITTEN WITHOUT THE CODE from the analysts' claims, shown "
    "neither the code nor section 5; section 5's passages from the code and the tool "
    "answers. The facts were read from the evidence by code and outrank every model's "
    "words. A routine no entry lists means its code was not examined in the answers read as "
    "code, not that it does or does not do anything; it contradicts only a sentence that says "
    "that code was read, or that calls a behaviour absent from the sample on the grounds of the "
    "code read; it never contradicts what another entry (a rule match, an emulation, a call "
    "graph) states about that routine. A routine an entry lists was read: the listing "
    "contradicts a sentence that calls that routine's code or body not read, not shown or not "
    "in the evidence. "
    "A call a later call answered did not fail for good. "
    "A ledger.N fact states what the run's answers hold of a name: the routines calling an "
    "API (the call lines, each slot named), an export's address and callees, a decoded "
    "text's routines. "
    "An entry's rows stand above a section 5 passage: where the rows shown hold what a "
    "sentence says, no section 5 passage states otherwise. "
    "A debate round is the mediator's words: a line it closed counts as settled only "
    "with the entry it closed it on. " + QUOTED_VALUE_STATEMENT + "\n"
    "List each sentence of a passage written without the code that calls absent, unknown, "
    "open, unresolved, not shown or not established what a section 5 passage, a fact or a "
    "closed debate line states, or that states the opposite of what one of them states; and "
    "each sentence of a section 5 passage that a fact contradicts; and, where THE JUDGE'S "
    "DECISION is shown, each sentence the TASK says to list on it. "
    "For each, give the passage's id, the whole sentence copied exactly as it stands, the ids "
    "of the sources that state otherwise (a section 5 passage is answered by a fact alone, or "
    "left out on the judge's decision), and one decision:\n"
    "  - rewrite: the sentence as it should read, stating what the sources state with their "
    "certainty (what they assess, it assesses; what they say is not shown, it says is not "
    "shown), in the passage's style, keeping every ev_ id the sentence cites and citing in "
    "square brackets at least one ev_ id its sources cite, and no id that neither the "
    "sources nor the passage cite;\n"
    "  - keep: the sources do not state otherwise on reading (they speak of another routine, "
    "value or run), or the passage is marked (read only): a passage so marked is listed with "
    "keep and never rewritten. A section 5 sentence is rewritten only where a fact contradicts it, "
    "and then states what the fact states and nothing a passage written without the code or "
    "a debate round says. A section 5 sentence answered by a fact is not reworded: the "
    "decision rewrite only asks that it be qualified, and the platform adds the fact's own "
    "words and its ids to the sentence as it stands; it is qualified only where the "
    "sentence names the routine, the address, the value or the call the fact is about, or, "
    "for a fact about a routine or a bound value, where the sentence states that the run's own "
    "reading (the ledger, its entries, the listings or the function index) does not "
    "establish, show, settle, trace or list something, names no address and its passage "
    "names what the fact is about.\n"
    '  - drop: the sentence is left out, with "reason"; only where the TASK says so, and the '
    "one answer a passage of the judge's decision supports.\n"
    "List no sentence that no source states otherwise than, unless the TASK asks for every "
    "sentence of a passage. List each sentence once. "
    "Answer with exactly this JSON object, with an empty list when no sentence disagrees:\n"
    + EXPECTED_OBJECT
)

_HEADINGS = (
    (FACT, "FACTS THE PLATFORM STATES"),
    (JUDGE, "THE JUDGE'S DECISION"),
    (SECTION_5, "SECTION 5, WRITTEN FROM THE CODE AND THE TOOL ANSWERS"),
    (DEBATE, "THE DEBATE'S MEDIATIONS, IN ROUND ORDER"),
    (CLAIM_LED, "PASSAGES WRITTEN WITHOUT THE CODE"),
)


def prompt_text(passages: Sequence[Passage]) -> str:
    """The round's human turn: each kind of passage under its heading, then the task."""
    lines: list[str] = []
    for kind, heading in _HEADINGS:
        group = [passage for passage in passages if passage.kind == kind]
        if not group:
            continue
        lines.extend([heading, "-" * len(heading)])
        for passage in group:
            # A judge passage cites no list: a dropped technique's entries stand in its reason.
            cites = (
                f" (cites {', '.join(sorted(passage.cites))})"
                if passage.cites and passage.kind != JUDGE
                else ""
            )
            # Model-written text and the sample's own: one quoted value each.
            text = passage.text if passage.kind in (FACT, JUDGE) else quoted_value(passage.text)
            shown = (
                _SOURCE_MARK
                if passage.source_only
                else _VERBATIM_MARK
                if passage.verbatim
                else " (read only)"
                if passage.kind in (CLAIM_LED, SECTION_5) and passage.write is None
                else ""
            )
            lines.append(f"- [{passage.id}] {passage.label}{shown}{cites}: {text}")
            noted = passage.whole_code if passage.kind == SECTION_5 else ()
            denied = passage.on_fact if passage.kind == SECTION_5 else ()
            # A body absence written without the code, asked with how it is kept (T-580).
            absent = (
                tuple(a for a in passage.absences if a not in noted and a not in denied)
                if passage.kind == CLAIM_LED and not passage.closing
                else ()
            )
            branch = tuple(
                s for s, _ids in passage.branch_sense if s not in noted and s not in denied
            )
            # Read against what the ledger holds of a name (T-600): asked once, under it.
            named = dict(passage.ledger_named)
            absent = tuple(a for a in absent if a not in named)
            if passage.recorded:
                lines.append(
                    f"  [{passage.id}] the detonations were counted for what each of these "
                    "speaks of: keep it where it is true beside the fact named, else rewrite it "
                    "on that fact, citing an entry it cites: "
                    + "; ".join(
                        f"{quoted_value(sentence)} ({', '.join(ids)})"
                        for sentence, ids in passage.recorded
                    )
                )
            told_of = dict(passage.recorded)
            absent = tuple(a for a in absent if a not in told_of)
            held = [
                sentence
                for sentence in passage.held
                if sentence not in told_of
                and sentence not in noted
                and sentence not in denied
                and sentence not in absent
                and sentence not in branch
                and sentence not in named
            ]
            if passage.closing and _writable(passage):
                # Every sentence is held: the passage is shown once, not again. A field
                # answered whole is told so once, in the TASK, for every such field (T-600).
                count = len([s for s in _sentences_of(passage.text) if s not in passage.hedges])
                if count and not passage.whole:
                    lines.append(
                        f"  [{passage.id}] answer every sentence of this passage, one row each "
                        f"({count} {'sentence' if count == 1 else 'sentences'}), as the TASK asks."
                    )
                held = []
            if passage.hedges:
                # Read off the passage by code: section 5 tells none of these checks as made.
                lines.append(
                    f"  [{passage.id}] each of these denies only a check the analysis did not "
                    "make and needs no row, unless a source says otherwise of any part of it, the "
                    "check included: "
                    + "; ".join(quoted_value(sentence) for sentence in passage.hedges)
                )
            if held:
                # Read off the passage by code: each one is listed, as the model decides.
                lines.append(
                    f"  [{passage.id}] list each of these sentences: "
                    + "; ".join(quoted_value(sentence) for sentence in held)
                )
            if noted:
                # Read off the passage by code: no address names what they deny.
                lines.append(
                    f"  [{passage.id}] each of these calls something absent from the whole "
                    "code read; if a fact or another section 5 passage shows it, rewrite it in "
                    "your own words, citing an entry that source cites, else list it with "
                    f"keep{_ABSENCE_KEPT}: "
                    + "; ".join(quoted_value(sentence) for sentence in noted)
                )
            if absent:
                # Read off the passage by code: each states an absence (T-580).
                lines.append(
                    f"  [{passage.id}] each of these states an absence; if a source states "
                    "otherwise, rewrite it on that source, else list it with "
                    f"keep{_ABSENCE_KEPT}: "
                    + "; ".join(quoted_value(sentence) for sentence in absent)
                )
            if branch and not passage.closing:
                # Read off the passage by code: a listing.N fact shows the routine (T-580).
                lines.append(
                    f"  [{passage.id}] each of these states a branch (a condition and what "
                    "follows it) or an argument of a routine a listing.N fact shows; read it "
                    "against that listing: where the listing shows otherwise (the other branch, "
                    "another argument or local), rewrite it on the listing, citing an entry the "
                    "fact cites, else list it with keep: "
                    + "; ".join(quoted_value(sentence) for sentence in branch)
                )
            # Read off the passage by code: a ledger.N fact shows what each one names. A body
            # sentence no keep passes for is offered none (``Passage.unkept``, T-600).
            for ends, by_ends in (
                (
                    _held_name_ends(bool(passage.unredone_failed))
                    if passage.closing
                    else _HELD_NAME_BODY_ENDS,
                    {
                        s: ids
                        for s, ids in named.items()
                        if passage.closing or s not in passage.unkept
                    },
                ),
                (
                    _HELD_UNKEPT_BODY_ENDS,
                    {
                        s: ids
                        for s, ids in named.items()
                        if not passage.closing and s in passage.unkept
                    },
                ),
            ):
                if by_ends:
                    lines.append(
                        f"  [{passage.id}] each of these denies something and names what a "
                        f"ledger.N fact shows (an API's call lines, an export, a decoded text); "
                        f"{ends}; {_LEFT_OUT_END}: "
                        + "; ".join(
                            f"{quoted_value(sentence)} ({', '.join(ids)})"
                            for sentence, ids in by_ends.items()
                        )
                    )
            if passage.redone_named:
                # Read off the passage by code: the redone calls each one names (T-600),
                # in the number of the most any one names.
                most = max(len(ids) for _sentence, ids in passage.redone_named)
                lines.append(
                    f"  [{passage.id}] each of these names a call that failed and a later call "
                    "redid, and cites none of the calls that redid it: a keep of it as written "
                    "is refused, and the same words with a citation added are a keep; "
                    + _redone_rewrite(
                        "the call named here" if most == 1 else "the calls named here",
                        most,
                        unredone=bool(passage.unredone_failed),
                    )
                    + f"; {_LEFT_OUT_END}: "
                    + "; ".join(
                        f"{quoted_value(sentence)} (cite {' and '.join(ids)})"
                        for sentence, ids in passage.redone_named
                    )
                )
            redone = dict(passage.redone_named)
            unkept = [s for s in passage.unkept if s not in named and s not in redone]
            if passage.closing and unkept:
                # Read off the passage by code: the ledger says otherwise of each one whatever
                # a keep of it names (``Passage.unkept``), so each is told the ends that pass
                # for it and what becomes of it where none does, once for the sentences told
                # the same (T-600).
                told: dict[str, list[str]] = {}
                for sentence in unkept:
                    told.setdefault(_closing_ends(passage, sentence), []).append(sentence)
                lines.extend(
                    f"  [{passage.id}] {'; '.join(quoted_value(s) for s in alike)}: {ends}"
                    for ends, alike in told.items()
                )
            if denied:
                # Read off the passage by code: a decoded value's fact may contradict them.
                lines.append(
                    f"  [{passage.id}] each of these denies something; where a bound.N fact "
                    "states it, rewrite it in your own words, stating what the fact states and "
                    "keeping no clause the fact contradicts, citing an entry the fact cites, "
                    "else list it with keep: "
                    + "; ".join(quoted_value(sentence) for sentence in denied)
                )
        lines.append("")
    lines.extend(
        [
            "TASK",
            "----",
            "List each sentence that says otherwise than its sources, as the system prompt "
            f"asks. Return ONLY the JSON object shown there. {_QUOTE_FLOOR_SAID}",
        ]
    )
    answered = [
        p
        for p in passages
        if p.closing and _writable(p) and set(_sentences_of(p.text)) - set(p.hedges)
    ]
    closing = [p.id for p in answered]
    but = " but those said to need no row" if any(p.hedges for p in answered) else ""
    if closing:
        ids = ", ".join(f"[{pid}]" for pid in closing)
        lines.append(_CLOSING_TASK.format(ids=ids, but=but))
    if any(p.kind == JUDGE for p in passages):
        lines.append(_JUDGE_TASK)
        if any(
            p.kind == JUDGE and marker in p.text
            for p in passages
            for marker in (JUDGE_NOT_ANSWERED_MARKER, JUDGE_ANSWER_NOT_READ_MARKER)
        ):
            lines.append(_UNANSWERED_TASK)
        if any(p.kind == JUDGE and _names_no_row(p.text) for p in passages):
            lines.append(_NO_ROW_TASK)
    if any(p.verbatim and not p.source_only for p in passages):
        lines.append(_VERBATIM_TASK)
    if any(p.source_only for p in passages):
        lines.append(_SOURCE_TASK)
    whole = [p for p in answered if p.whole]
    if whole:
        # Said once for every field answered whole, not per passage (T-600).
        lines.append(
            f"Of these, {', '.join(f'[{p.id}]' for p in whole)} are value cells and capability "
            f"bullets: for each sentence of them{but}, {_LEFT_OUT_END}; "
            + "; ".join(dict.fromkeys(p.emptied for p in whole))
            + "."
        )
        alone = [p.id for p in whole if any(_values_alone(p, s) for s in _sentences_of(p.text))]
        if alone:
            lines.append(f"In {', '.join(f'[{pid}]' for pid in alone)} {_VALUES_STAND}.")
    return "\n".join(lines)


# How the question marks a passage printed in its writer's own words, and what the TASK says
# of every such passage once (T-613).
_VERBATIM_MARK = " (verbatim)"
# How the question marks an agent's words the analyst report does not print, a source only,
# and what the TASK says of every such passage once (T-613).
_SOURCE_MARK = " (verbatim, a source only)"
_SOURCE_TASK = (
    "A passage marked (verbatim, a source only) is not printed in the analyst report: name it "
    "as a source a sentence says otherwise than; never quote it for a keep, and list no "
    "sentence of it."
)
_VERBATIM_TASK = (
    "A passage marked (verbatim) prints an analyst's or the judge's own words: list a sentence "
    "of it only where a source states otherwise; it is no source of another passage: where it "
    "and a passage you may rewrite disagree, mend that passage only on a source that states "
    "otherwise. Never rewrite a verbatim sentence: "
    f"{_VERBATIM_ENDS}. " + _sentence_start(_VERBATIM_LEFT_OUT)
)
# What the TASK says of the judge's decision once, where the round shows it (T-717).
_JUDGE_TASK = (
    "THE JUDGE'S DECISION is the run's record of what the judge decided: its verdict and "
    "confidence band, its family or none, each technique it published and each it dropped, "
    "with the record's words. It supports one answer only, leaving a sentence out: "
    '"decision": "drop", naming the judge passage in "sources", with "reason". A row naming '
    "a judge passage is a drop whatever else it names; a keep or a rewrite names other "
    "sources only. It leaves a sentence out only of a section 5 passage you may rewrite or of "
    "a passage whose EVERY sentence the TASK asks you to answer, and supports no answer for a "
    "sentence of any other passage. List a sentence of those passages on it "
    "only where the sentence states, as the report's own finding, what the record decided "
    "otherwise: a technique the judge dropped as the sample's behaviour, another verdict, or "
    "another family. A sentence that reports a capability, a tool's or a rule's label, or an "
    "analyst's view as such is not one, and is not listed on the judge's decision."
)

# Added where the decision holds a technique the judge was asked about and did not answer.
_UNANSWERED_TASK = (
    "A technique the judge was asked about and gave no answer on is not published either: a "
    "sentence stating it as the sample's behaviour is listed as one on a dropped technique is."
)

# Added where the decision holds a technique no row that shows the act was named for.
_NO_ROW_TASK = (
    "A technique for which no row of an entry shows the act is not published either: a "
    "sentence stating it as the sample's behaviour is listed as one on a dropped technique is."
)


def _names_no_row(text: str) -> bool:
    """Whether a judge passage holds the record of a technique no row was named for."""
    return any(
        marker in text
        for marker in (
            JUDGE_KEPT_WITHOUT_A_ROW_MARKER,
            JUDGE_MAPPED_WITHOUT_A_ROW_MARKER,
            NO_ANSWER_AND_NO_ROW_REASON,
            UNREAD_ANSWER_AND_NO_ROW_REASON,
        )
    )


# What the round asks of the conclusion and the limitations, every sentence of which
# is answered (T-568): a closing section sums up the body, and a closing denial of
# what the body states from the code says otherwise even where it means "not seen".
_CLOSING_TASK = (
    "Besides, answer EVERY sentence of {ids}{but}, one row each, against section 5, the facts "
    "and the closed debate lines. A sentence calling something not established, not "
    "recovered, not known, not read, read only in part, failed or not passed says otherwise "
    "where section 5 states it from the code, or a fact shows the code listed or the call "
    "redone, even where it means that the run did not observe it: then rewrite it to say "
    "what was not observed and what the code shows, keeping no clause a source contradicts. "
    'Keep a sentence only naming the sources you read, with "quote": the words of one of '
    "them that state the same thing, copied exactly (an absence is kept only on words that "
    'state that absence); where no source speaks of it, keep it with "sources": [] and '
    '"reason". Where it cannot be stated truly, answer "decision": "drop" with "reason".'
)


# How a held absence of the body is kept (T-580): as a closing sentence is, never left out.
_ABSENCE_KEPT = (
    ', naming the source you read with "quote": its words that state the same absence, '
    'copied exactly, or with "sources": [] and "reason" where no source speaks of it'
)


def build_messages(passages: Sequence[Passage]) -> list[BaseMessage]:
    """The system turn and the human turn."""
    return [SystemMessage(content=SYSTEM_PROMPT), HumanMessage(content=prompt_text(passages))]


# ---------------------------------------------------------------------------
# The round
# ---------------------------------------------------------------------------


@dataclass
class AgreementRound:
    """What the round did: its counts, what it was told, and what it could not do."""

    summary: dict[str, Any] = field(default_factory=dict)
    tally: ValidationTally = field(default_factory=ValidationTally)
    degradations: list[str] = field(default_factory=list)


def _names_a_source(row: AgreementRow, by_id: dict[str, Passage]) -> bool:
    """Whether a row names at least one source a verbatim sentence is read against: a fact,
    a section 5 passage, a debate round, or a passage shown as a source only (T-613)."""
    return any(
        (source := by_id.get(_form(name))) is not None
        and (source.kind in (FACT, SECTION_5, DEBATE) or source.source_only)
        for name in row.sources
    )


def _rests_on_a_source(row: AgreementRow, by_id: dict[str, Passage]) -> bool:
    """Whether every source a row names is one a passage written without the code is
    answered by: a fact, a section 5 passage or a debate round it was shown; the judge's
    decision supports a drop alone (T-717)."""
    return bool(row.sources) and all(
        (source := by_id.get(_form(name))) is not None
        and (source.kind in (FACT, SECTION_5, DEBATE) or source.source_only)
        for name in row.sources
    )


def _held_sources(row: AgreementRow, by_id: dict[str, Passage]) -> list[str]:
    """The names a row gives that are sources the round holds (:func:`_names_a_source`), in
    the row's order, each once: what a record of its sentence names as its sources (T-895)."""
    return list(
        dict.fromkeys(
            source.id
            for name in row.sources
            if (source := by_id.get(_form(name))) is not None
            and (source.kind in (FACT, SECTION_5, DEBATE) or source.source_only)
        )
    )


def _unkept_closing_rewrite(
    passage: Passage,
    sentence: str,
    row: AgreementRow,
    found: Sequence[Violation],
    by_id: dict[str, Passage],
) -> bool:
    """Whether a closing sentence whose rewrite is still refused after the retry, on a row
    naming something the round holds no such source for, is left out as the same row naming
    only sources is: a refusal other than the unknown name stands and the row names a source
    the round holds, whatever else it names; or the round read the rewrite as keeping the
    sentence (:func:`repeats_sentence`) and refused that keep, whatever the row names. Never
    where the round told the sentence the platform's qualification instead
    (:func:`_unread_end`): that end stands (T-895)."""
    if not passage.closing or _unread_end(passage, sentence, row, by_id):
        return False
    refused = any(violation.code != UNKNOWN_SOURCE_CODE for violation in found)
    return (refused and _names_a_source(row, by_id)) or (
        _unbacked(found) and repeats_sentence(sentence, row.rewrite)
    )


def _stands(found: Sequence[Violation]) -> bool:
    """Whether a refusal says the sentence stands as written (:data:`_STANDS_CODES`) and none
    says the ledger itself holds otherwise."""
    return any(v.code in _STANDS_CODES for v in found) and not _ledger_says_otherwise(found)


def _given_names(report: MalwareReport | None) -> frozenset[str]:
    """The names the platform gave the sample: the submitted file's and its members'."""
    given = [
        str(getattr(getattr(report, "identity", None), "file_name", "") or ""),
        *(row.name for row in getattr(report, "platform_given_names", None) or ()),
    ]
    return frozenset(name for name in given if name)


@dataclass
class Refuted:
    """What the record of one round says of its rewrites, over both its answers.

    ``places`` are the sentences a rewrite was refused for because the judge's decision or an
    entry says otherwise of it, by passage and place: the first answer's row for one is not
    kept beside the retry's. ``offered`` are those the question beside an entry's rows offered
    a keep of. A keep of either is what the round itself told the model, so it is held to no
    quote."""

    held: HeldValues | None = None
    places: set[tuple[str, int]] = field(default_factory=set)
    offered: set[tuple[str, int]] = field(default_factory=set)
    # The characters of rows the last check's questions may still show, in all.
    room: int = 0
    # What the platform gave the sample, lowered: its launch arguments, each text of them and
    # whole, and the names it was submitted under.
    given: frozenset[str] = frozenset()

    @classmethod
    def of(cls, entries: EntryTexts | None, report: MalwareReport | None = None) -> Refuted:
        """The record of a round over ``entries``, the names the platform gave read off
        ``report``."""
        if entries is None or not entries.texts:
            return cls()
        names = _given_names(report)
        return cls(
            held=HeldValues(entries, names),
            given=frozenset(name.lower() for name in (*names, *_launch_texts(entries, report))),
        )

    def gave(self, value: str) -> bool:
        """Whether ``value`` is, or stands in, what the platform gave the sample: the entries
        that record a launch hold it whatever the sample did."""
        low = value.lower()
        return any(
            re.search(rf"(?<!\w){re.escape(low)}(?!\w)", given) is not None for given in self.given
        )


def _launch_texts(entries: EntryTexts, report: MalwareReport | None) -> set[str]:
    """The launch arguments a platform's detonation was made with, as its reads and the
    report's rows state them (``launched_with``)."""
    said = [
        structured.get("launched_with")
        for entry in entries.entries.values()
        if isinstance(structured := getattr(entry, "structured", None), Mapping)
    ]
    said.extend(
        getattr(mark, "launched_with", None)
        for row in getattr(report, "evidence_index", None) or ()
        for mark in getattr(row, "observed_in", None) or ()
    )
    return {text.strip() for text in said if isinstance(text, str) and text.strip()}


# The most ids a passage's record cites for them to stand for a sentence citing none: a
# record citing more says nothing of which one the sentence rests on.
_RECORD_CITES = 8
_FAMILY_WORD = re.compile(r"\b(?:family|attribution)\b", re.IGNORECASE)
# A word that says a name is, or is not, given to the sample.
_ATTRIBUTES = re.compile(
    r"\b(?:establish|confirm|support|attribut|identif|resolv|determin|assess|label|settl)\w*",
    re.IGNORECASE,
)
# What a clause speaks of when its subject is something of the family's: "how Greywren enters".
_OF_ITS_DOINGS = re.compile(r"\b(?:how|when|where|why|what|which)\b", re.IGNORECASE)


def _name_pattern(family: str) -> str:
    """The judge's name for the family as a pattern, an article before it left out."""
    return re.escape(re.sub(r"^(?:the|an?)\s+(?=\S)", "", family.strip(), flags=re.IGNORECASE))


def _names_the_family(text: str, family: str) -> bool:
    """Whether ``text`` speaks of the family: by the word or by the judge's name for it, as a
    whole word, which a rule named after the family does not hold."""
    if _FAMILY_WORD.search(text) is not None:
        return True
    name = _name_pattern(family)
    return re.search(rf"(?<!\w){name}(?!\w)", text, re.IGNORECASE) is not None


def _denies_the_family(clause: str, family: str) -> bool:
    """Whether a denied clause denies the family itself.

    It does where it holds the word "family" or "attribution", calls the sample not of that
    name, or holds the name beside a word of attribution ("not confirmed as Greywren"). What it
    denies of the family's doings or things is none of that: "Greywren was not seen to write
    its note", "how Greywren enters was not established", "Greywren's key was not identified".
    """
    if _FAMILY_WORD.search(clause) is not None:
        return True
    name = _name_pattern(family)
    if re.search(
        rf"(?:\bnot|n['’]t)\s+(?:(?:a|an|the)\s+)?{name}(?!\w|['’])", clause, re.IGNORECASE
    ):
        return True
    named = re.search(
        rf"(?<!\w){name}(?!\w)(?!['’]s?\s+(?!(?:label|name|identification)\b))",
        clause,
        re.IGNORECASE,
    )
    return (
        named is not None
        and _ATTRIBUTES.search(clause) is not None
        and _OF_ITS_DOINGS.search(clause, 0, named.start()) is None
    )


def _lowers_the_judge(
    row: AgreementRow, index: int, passage: Passage, by_id: dict[str, Passage]
) -> list[Violation]:
    """The refusal of a rewrite that turns a sentence giving the judge's family into a denial
    of it on a debate round: the judge decided after the debate, so an earlier round states
    nothing otherwise. A fact beside the round is the platform's to speak on, and a sentence
    that denies something of the family already is not read."""
    family = by_id[JUDGE_FAMILY_ID].family if JUDGE_FAMILY_ID in by_id else ""
    sources = [s for n in row.sources if (s := by_id.get(_form(n))) is not None]
    rounds = [s.id for s in sources if s.kind == DEBATE]
    facts = [s for s in sources if s.kind == FACT]
    if not family or not rounds or facts:
        return []

    if not _names_the_family(row.sentence, family):
        return []
    if any(_denies_the_family(c, family) for c in negated_clauses(row.sentence)):
        return []
    if not any(_denies_the_family(c, family) for c in new_denials(row.sentence, row.rewrite)):
        return []
    named = ", ".join(rounds)
    one = len(rounds) == 1
    return [
        Violation(
            code=REWRITE_DENIES_JUDGE_CODE,
            message=(
                f"row {safe_finding_value(index + 1)}: the judge decided the family "
                f"{safe_finding_value(family)} after the debate; {safe_finding_value(named)} "
                + ("is an earlier step and does" if one else "are earlier steps and do")
                + f" not state otherwise than {safe_finding_value(passage.id)}. Keep the sentence."
            ),
            path=f"sentences.{index}.rewrite",
        )
    ]


# The most values a refusal names; the rest are counted.
_VALUES_NAMED = 5


def _holders(values: Sequence[str], cited: Collection[str], held: HeldValues) -> dict[str, str]:
    """Each of ``values`` one of the ``cited`` entries holds, as text or as the bytes it
    writes, with the first that does; else any entry of the run that holds it so or as one of
    several strings stored one behind the other. None whose call failed."""
    texts = held.entries

    def _holds(entry_id: str, value: str) -> bool:
        return entry_id not in texts.failed and texts.holds(
            entry_id, value, fields=True, as_bytes=True
        )

    ids = [i for i in sorted(cited) if texts.has_text(i)]
    out: dict[str, str] = {}
    for value in values:
        holder = next((i for i in ids if _holds(i, value)), "")
        if not holder:
            low = value.lower()
            holding = (i for i in texts.holding(value, fields=True) if _holds(i, value))
            holder = next(holding, "") or next(
                (
                    i
                    for i, text in texts.texts.items()
                    if low in text
                    and i not in texts.failed
                    and _placed_inside(texts, i, value, joined=True) is not None
                ),
                "",
            )
        if holder:
            out[value] = holder
    return out


def _loses_a_held_value(
    row: AgreementRow, index: int, passage: Passage, refuted: Refuted
) -> list[Violation]:
    """The refusal of a rewrite that takes out a value its sentence states by calling it, or the
    noun it is an instance of, not shown (:func:`entry_denials.called_unshown`), while an entry
    holds it: one it or its passage cites, else any of the run's, as a denial that something is
    shown is one of the whole record.

    Any other denial a rewrite adds is applied, or asked about beside the entry's rows
    (:func:`_rows_questions`). A value too common to tell, one that says only where in the file
    something stands, and one the platform gave (:meth:`Refuted.gave`) is none."""
    held = refuted.held
    if held is None or passage.kind != CLAIM_LED:
        return []
    lost = [
        v
        for v in called_unshown(row.sentence, row.rewrite)
        if says_what(v) and not held.common(v) and not refuted.gave(v)
    ]
    found = _holders(lost, set(entry_ids_in(row.sentence)) | passage.cites, held)
    if not found:
        return []
    named = "; ".join(
        f"{safe_finding_value(value)!r} in {safe_finding_value(entry)}"
        for value, entry in list(found.items())[:_VALUES_NAMED]
    )
    more = len(found) - _VALUES_NAMED
    return [
        Violation(
            code=REWRITE_LOSES_HELD_VALUE_CODE,
            message=(
                f"row {safe_finding_value(index + 1)}: the rewrite of "
                f"{safe_finding_value(passage.id)} calls not shown what the entries hold: {named}"
                + (f"; and {safe_finding_value(more)} more" if more > 0 else "")
                + ". An entry that holds a value stands above a passage that calls it not "
                "shown. Rewrite the sentence with each value, saying what its entry shows of "
                "it, or keep the sentence."
            ),
            path=f"sentences.{index}.rewrite",
        )
    ]


# The refusals of a keep that speak of its quote and the source given for it alone.
_QUOTE_CODES = frozenset({KEEP_UNQUOTED_CODE, UNKNOWN_SOURCE_CODE})


def _values_alone(passage: Passage, sentence: str) -> bool:
    """Whether ``sentence`` is a value cell's, states values and no act
    (:func:`entry_denials.only_values`), and no line of the ledger's holds it."""
    return (
        passage.whole == _CELL_WHOLE
        and not passage.verbatim
        and only_values(sentence)
        and not _held_by_the_ledger(passage, sentence)
    )


def _cell_held(
    passage: Passage, sentence: str, found: Sequence[Violation], refuted: Refuted
) -> list[str]:
    """The cited entries that hold every value of a cell of values alone
    (:func:`_values_alone`) whose keep was refused for its quote alone (``found``), and write
    each of its plain words; ``[]`` for any other sentence, and where one value is held
    nowhere or only as the platform gave it."""
    held = refuted.held
    if (
        held is None
        or any(v.code not in _QUOTE_CODES for v in found)
        or not _values_alone(passage, sentence)
    ):
        return []
    ids = [i for i in sorted(entry_ids_in(sentence) | passage.cites) if held.entries.has_text(i)]
    values = checkable_values(sentence)
    out: list[str] = []
    for value in (*values, *sorted(content_words(sentence))):
        if value in values and refuted.gave(value):
            return []
        holder = next((i for i in ids if value_held(held.entries, i, value)), "")
        if not holder:
            return []
        out.append(holder)
    return list(dict.fromkeys(out))


# The most characters of rows one sentence's question shows, and one retry's in all.
_SENTENCE_ROWS_CHARS = 6_000
_RETRY_ROWS_CHARS = 24_000


def _rows_questions(
    checked: Sequence[_CheckedRow], by_id: dict[str, Passage], refuted: Refuted
) -> list[Violation]:
    """One question per rewrite of a passage written without the code that adds or loses a
    denial, or is less sure than its sentence, on another model's words, showing the rows of
    the entries cited on either side (else of its passage's record): the round is shown the
    ids alone, and which side the entry bears out is the model's to read. Not asked where no
    row of any of them is shown. A sentence it offers a keep of is remembered
    (:attr:`Refuted.offered`). Each a question and no finding (``Violation.question_only``)."""
    held = refuted.held
    if held is None:
        return []
    out: list[Violation] = []
    # The entries shown whole so far, each with the row it stands beside: shown once a retry.
    whole: dict[str, int] = {}
    for index, row, passage, own, rewritten, span, _told in checked:
        if (
            row.decision != "rewrite"
            or passage is None
            or span is None
            or passage.kind != CLAIM_LED
            or passage.verbatim
            or any(v.code == REWRITE_DENIES_JUDGE_CODE for v in own)
        ):
            continue
        sources = [s for n in row.sources if (s := by_id.get(_form(n))) is not None]
        words = [s.id for s in sources if s.kind in (SECTION_5, DEBATE, CLAIM_LED)]
        if not words or not (
            new_denials(span[2], row.rewrite)
            or new_denials(row.rewrite, span[2])
            or new_hedge(span[2], row.rewrite)
        ):
            continue
        cited = list(
            dict.fromkeys([*sorted(entry_ids_in(span[2])), *sorted(entry_ids_in(row.rewrite))])
        ) or (sorted(passage.cites) if len(passage.cites) <= _RECORD_CITES else [])
        cited = [i for i in cited if held.entries.has_text(i)]
        if not cited:
            continue
        values = [
            value
            for value in {
                **affirmed_values(span[2], denied=True),
                **affirmed_values(row.rewrite, denied=True),
            }
            if not held.common(value)
        ]
        room = min(_SENTENCE_ROWS_CHARS, refuted.room)
        parts: list[str] = []
        shown = False
        first: list[str] = []
        for entry in cited:
            part, rows_in_it = (
                (f"{safe_finding_value(entry)}, shown whole at row {whole[entry]} above", True)
                if entry in whole
                else entry_shown(entry, held.entries.entries.get(entry), values, room)
            )
            if len(part) > room:
                parts.append(f"{len(cited) - len(parts)} more entries cited, not shown")
                break
            room -= len(part)
            parts.append(part)
            shown = shown or rows_in_it
            if entry not in whole and part.startswith(f"{safe_finding_value(entry)}, whole: "):
                first.append(entry)
        if not shown:
            # Nothing the model could decide on.
            continue
        refuted.room -= sum(len(part) for part in parts)
        whole.update(dict.fromkeys(first, index + 1))
        keeps = not _keep_refused(passage, span[2])
        if keeps:
            refuted.offered.add((passage.id, span[0]))
        out.append(
            Violation(
                code=ENTRY_ROWS_CODE,
                message=(
                    f"row {safe_finding_value(index + 1)} changes what "
                    f"{safe_finding_value(passage.id)} says happened, on "
                    f"{safe_finding_value(', '.join(words))}."
                ),
                path=f"sentences.{index}.rewrite",
                shown=(
                    f"The entries cited: {'; '.join(parts)}. The entry decides, not the section. "
                    + "If the rows show what the sentence says, "
                    + (
                        f"keep it, naming {safe_finding_value(' or '.join(words))}; such a keep "
                        "needs no quote and no other source. "
                        if keeps
                        else "rewrite it in your own words on the rows shown, or drop it. "
                    )
                    + "If the rows show what your rewrite says, give the rewrite again"
                    + (", what else is refused of it mended. " if own or rewritten else ". ")
                    + "The sources a row may name stay those listed."
                ),
                question_only=True,
            )
        )
    return out


# A row as :func:`_checked_rows` reads it: its index, the row as it ends
# (:func:`_without_the_judge`), its passage, its own refusals, its rewrite's, the span of its
# sentence, and the refusal only told of the passages of the judge's decision it names.
_CheckedRow = tuple[
    int,
    AgreementRow,
    Passage | None,
    list[Violation],
    list[Violation],
    tuple[int, int, str, int] | None,
    list[Violation],
]


def _checked_rows(
    rows: Sequence[tuple[int, AgreementRow]],
    by_id: dict[str, Passage],
    sentences_of: Callable[[Passage], _Sentences],
    citable: Sequence[str],
    items: Any,
    entries: EntryTexts | None,
    refuted: Refuted | None = None,
) -> tuple[list[_CheckedRow], set[tuple[str, int]]]:
    """Each row with the passage and the sentence it names, its own refusals
    (:func:`_row_violations`) and its rewrite's (:func:`_asked_of_a_rewrite`); and the
    sentences a row that passed every check answers, read over every row first: such an
    answer stands, and a refused row for the same sentence, before or after it, ends
    nothing and asks nothing more, in a closing passage as in any other (T-600). A row
    naming a passage of the judge's decision that is no drop is checked and ended as the
    same row without it (:func:`_without_the_judge`); its refusal is only told (T-717).
    Each rewrite is then held to the run's record (:func:`_held_to_the_record`)."""
    checked: list[_CheckedRow] = []
    for index, named in rows:
        passage = by_id.get(_form(named.passage))
        row = _without_the_judge(named, by_id)
        told = (
            [
                _judge_refusal(
                    named,
                    index,
                    passage,
                    _judge_named([by_id.get(_form(n)) for n in named.sources]),
                )
            ]
            if row is not named and passage is not None
            else []
        )
        span = (
            _answered_span(sentences_of(passage), row.sentence, row.decision)
            if passage is not None
            else None
        )
        units = sentences_of(passage).units(span) if passage is not None and span else []
        # A keep or a drop copying the whole field answers each of its sentences as the same
        # row answering it alone would, on every path after this one (T-719).
        answers: list[tuple[AgreementRow, tuple[int, int, str, int] | None]] = [(row, span)]
        if passage is not None and len(units) > 1:
            cut = sentences_of(passage)
            answers = [
                (answer, _answered_span(cut, answer.sentence, answer.decision))
                for answer in (_with_sentence(row, unit[2]) for unit in units)
            ]
        rewritten = (
            _asked_of_a_rewrite(_as_one(row.rewrite), citable, items, entries)
            if row.decision == "rewrite"
            else []
        )
        for answer, at in answers:
            own = _row_violations(answer, index, by_id, sentences_of)
            # Each finding names the sentence its row answers, so a whole-field row's are
            # told and recorded sentence by sentence, as its rows apart would be (T-719).
            checked.append(
                (
                    index,
                    answer,
                    passage,
                    _naming(own, answer.sentence),
                    rewritten,
                    at,
                    _naming(told, answer.sentence),
                )
            )
    checked = _held_to_the_record(
        checked, by_id, refuted if refuted is not None else Refuted.of(entries)
    )
    passed = {
        (passage.id, at[0])
        for _index, _row, passage, own, rewritten, at, _told in checked
        if passage is not None and at is not None and not own and not rewritten
    }
    return checked, passed


def _held_to_the_record(
    checked: list[_CheckedRow], by_id: dict[str, Passage], refuted: Refuted
) -> list[_CheckedRow]:
    """``checked`` with each rewrite denying the judge's family on a debate round refused, and
    each that loses a value a cited entry holds (:func:`_loses_a_held_value`). A
    keep of a sentence such a rewrite was refused for, or of one the question beside an
    entry's rows offered a keep of, is the end the round itself named: it is asked for no
    source and no quote. Nor is a keep of a sentence nothing was asked of
    (``Passage.hedges``), or a rewrite in its own words; nor one of a sentence of the body
    read beside what the detonations recorded (``Passage.recorded``)."""
    found: dict[int, list[Violation]] = {}
    refuted.room = _RETRY_ROWS_CHARS
    for at, (index, row, passage, _own, _rewritten, span, _told) in enumerate(checked):
        if row.decision != "rewrite" or passage is None or span is None or passage.verbatim:
            continue
        stands = _with_sentence(row, span[2])
        said = _lowers_the_judge(stands, index, passage, by_id) or _loses_a_held_value(
            stands, index, passage, refuted
        )
        if said:
            found[at] = _naming(said, row.sentence)
            refuted.places.add((passage.id, span[0]))
    out: list[_CheckedRow] = []
    for at, (index, row, of, own, rewritten, span, told) in enumerate(checked):
        if (
            row.decision == "keep"
            and of is not None
            and span is not None
            and (
                (of.id, span[0]) in refuted.places | refuted.offered
                or span[2] in of.hedges
                or (not of.closing and span[2] in dict(of.recorded))
            )
        ):
            own = [v for v in own if v.code not in _QUOTE_CODES]
        elif of is not None and span is not None and span[2] in of.hedges:
            own = [v for v in own if v.code != KEEP_UNQUOTED_CODE]
        out.append((index, row, of, [*own, *found.get(at, [])], rewritten, span, told))
    return out


def apply_rows(
    payload: Any,
    passages: Sequence[Passage],
    *,
    citable: Sequence[str] = (),
    items: Any = None,
    entries: EntryTexts | None = None,
    asked: bool = True,
    refuted: Refuted | None = None,
) -> tuple[dict[str, int], list[Violation]]:
    """Put each rewrite that passes every check where its sentence stands; the counts.

    Every row is read against each passage as it was written, so a row never
    finds its sentence inside another row's rewrite; a row whose sentence
    overlaps one an earlier row already rewrites is not applied. The rewrites
    of one passage are put in together, from its end; a sentence found through
    its escapes read back has its rewrite read back the same way. Each rewrite
    put in is returned as a finding the model answered (``REWRITTEN_CODE``),
    with what stood; a sentence of a passage shown for reading is listed:
    kept, and returned the same way (``LISTED_CODE``). A section 5 rewrite
    resting on a routine whose code no entry lists is the platform's
    (``_platform_rewrites``). A sentence of a closing passage (the conclusion,
    the limitations) whose rewrite still fails, on a row every source of which it
    may rest on, is left out of the passage and returned with what stood
    (``DROPPED_CODE``); so is one on a row also naming what the round holds no source for,
    where :func:`_unkept_closing_rewrite` says so, its record naming only the sources the
    round holds (T-895). A sentence the ledger's own lines hold (:func:`_held_by_the_ledger`)
    that no answer passing the checks answers is left out the same way, of a closing passage
    or of the body, where it would otherwise print as written: one whose answer a check
    refuses, recorded with what holds it and every code refusing the answer, and one no row
    answers, recorded with what holds it; where this function already changes or leaves out
    the sentence, that end stands, with its own record, and the platform's qualification
    takes neither such a sentence nor, where a row was read, one of a field answered whole
    (:func:`_qualify_unread_left`). A drop of it is the round's answer, recorded with what
    holds it (T-600). A row that passes answers its sentence, whatever another row for it
    says. One the passage writes more than once, which no row can name, is left out each
    time it stands. Where
    no row at all can be read, or the question got no answer (``asked`` false: the call
    failed; nothing else is changed then), each such sentence is left out for that one
    reason. A sentence of a passage printed in its writer's own words whose answer does not
    pass is left out, but where its drop names no source such a sentence is read against
    (:func:`_names_a_source`): recorded as asked about and left standing, as the text its
    place stores holds it (T-613). A sentence whose rewrite the run's record says otherwise of
    (:data:`_STANDS_CODES`) stands as written in every passage, a closing one and one the
    ledger's lines hold among them. Every other answer ends by the rules above.
    """
    by_id = {passage.id: passage for passage in passages}
    if refuted is None:
        refuted = Refuted.of(entries)
    cut: dict[str, _Sentences] = {}

    def _sentences(passage: Passage) -> _Sentences:
        if passage.id not in cut:
            cut[passage.id] = _cut(passage)
        return cut[passage.id]

    payload = _platform_rewrites(_placed(payload, by_id, _sentences), by_id)
    counts = {
        "passages": sum(1 for passage in passages if _writable(passage)),
        "claim_led_passages": sum(
            1 for passage in passages if _writable(passage) and passage.kind == CLAIM_LED
        ),
        "sentences": 0,
        "rewritten": 0,
        "kept": 0,
        "listed": 0,
        "not_applied": 0,
        "dropped": 0,
        "qualified": 0,
        "held_kept": 0,
        # Closing sentences kept as written on a quote standing whole in one sentence of a
        # section 5 passage, refused only on the words of what they deny something of (T-736).
        "kept_on_quote": 0,
    }
    # Each row placed by its sentence, recorded so (T-736).
    listed: list[Violation] = _placed_records(payload) if asked else []
    written: list[Violation] = []
    spans: dict[str, list[tuple[int, int, str]]] = {}
    # Each closing sentence kept on a quote standing in one sentence of its source, with where
    # its span stands among the passage's: decided once every other end is in, as the round
    # may leave that source's sentence out or change it (T-736).
    moved: list[
        tuple[
            Passage,
            int,
            str,
            tuple[int, int, str, int],
            AgreementRow,
            Sequence[Violation],
            Passage,
            str,
        ]
    ] = []
    # Each sentence the ledger's own lines hold that would print as written though no answer
    # for it passed: left out once every other end is in (T-600), with the record of why.
    unpassed: list[tuple[Passage, tuple[int, int, str, int], str, Sequence[Violation], str]] = []
    answered: set[tuple[str, int]] = set()
    rows = _rows(payload) if asked else []
    checked, passed = _checked_rows(rows, by_id, _sentences, citable, items, entries, refuted)
    for index, row, passage, own, rewritten, span, _told in checked:
        found = [*own, *rewritten]
        if passage is not None and span is not None:
            answered.add((passage.id, span[0]))
        counts["sentences"] += 1
        if found and passage is not None and span is not None and (passage.id, span[0]) in passed:
            # Another row's answer passed: this refused one is not applied.
            counts["not_applied"] += 1
            continue
        if (
            passage is not None
            and span is not None
            and span[2] in dict(passage.recorded)
            and not _held_by_the_ledger(passage, span[2])
            and found
        ):
            # The recorded fact follows it below (:func:`_after_the_sentence`).
            counts["not_applied"] += 1
            continue
        held = _ends_on_answer(passage, span[2]) if passage and span else ""
        # Why such a sentence is left out where its answer is refused.
        refused = (
            ("the ledger says otherwise; " if _ledger_says_otherwise(found) else "")
            + (
                "no rewrite of it passed the checks"
                if row.decision == "rewrite"
                else f"its last answer, a {row.decision}, was refused"
            )
            + f"; {held}"
            if held and found
            else ""
        )
        if refused and passage is not None and span is not None:
            if passage.verbatim and row.decision == "drop" and not _names_a_source(row, by_id):
                # A verbatim sentence is left out only on a source it contradicts: a drop
                # naming none records it as asked about and left standing; one naming one
                # that another check refused leaves it out below (T-613).
                counts["not_applied"] += 1
                if passage.left_standing is not None:
                    passage.left_standing(span[2])
                continue
            if row.decision == "drop" or (
                row.decision == "keep"
                and not (passage.closing and (_ledger_says_otherwise(found) or _unbacked(found)))
            ):
                # A refused drop, or a refused keep this function would let stand: left out
                # below, unless the platform's qualification takes the sentence first.
                unpassed.append((passage, span, refused, found, f"sentences.{index}"))
                continue
        if row.decision == "keep":
            standing = span
            # A held absence of the body, kept: never left out, counted where its quote
            # passed every check on two or more of its words, else recorded (T-580).
            absent = (
                passage is not None
                and not passage.closing
                and standing is not None
                and standing[2] in passage.absences
            )
            # A section 5 sentence a fact was listed against is recorded as
            # listed, as it was before it could be rewritten.
            if passage is not None and _listed_when_kept(passage) and not found and not absent:
                counts["listed"] += 1
                listed.append(
                    Violation(
                        code=LISTED_CODE,
                        message=(
                            f"The agreement question lists a sentence of "
                            f"{safe_finding_value(passage.label)} as saying otherwise than "
                            f"{safe_finding_value(', '.join(_form(s) for s in row.sources))}; "
                            "the sentence stands as written."
                        ),
                        path=f"sentences.{index}",
                        answered=True,
                    )
                )
            elif (
                passage is not None
                and passage.closing
                and (_ledger_says_otherwise(found) or _unbacked(found))
            ):
                # A closing sentence the ledger itself says otherwise of (a failed
                # call a later call redid), or kept on no source or a quote the checks
                # refused, is never kept as written: the closing sections state only
                # what a source backs. Left out, and recorded with what stood and the
                # refused keep's sources, quote or reason (T-568).
                taken = spans.setdefault(passage.id, [])
                if span is None or any(
                    span[0] < end and start < span[1] for start, end, _ in taken
                ):
                    counts["not_applied"] += 1
                    continue
                in_words = _in_source_words(passage, span[2], row, found, by_id)
                if in_words is not None:
                    # Refused only on the words of what it denies something of, its quote
                    # standing in one sentence of its source: it stands as written where the
                    # round leaves that sentence as it is, decided once the round's every
                    # removal and qualification is in (T-736).
                    moved.append(
                        (passage, len(taken), f"sentences.{index}", span, row, found, *in_words)
                    )
                    taken.append((span[0], span[1], ""))
                    continue
                if holders := _cell_held(passage, span[2], found, refuted):
                    # A cell of values: its quote backs it not, and the entries it cites do.
                    counts["kept"] += 1
                    counts["held_kept"] += 1
                    listed.append(
                        _kept_without_its_quote(
                            passage,
                            f"sentences.{index}",
                            span[2],
                            found,
                            f"{', '.join(holders)} "
                            f"{'holds' if len(holders) == 1 else 'hold'} every value it states",
                        )
                    )
                    continue
                taken.append((*left_out_span(passage.text, span[0], span[1]), ""))
                counts["dropped"] += 1
                why = (
                    "the ledger says otherwise"
                    if _ledger_says_otherwise(found)
                    else "kept on no source a check accepts: "
                    + (
                        f"{', '.join(_form(s) for s in row.sources)}, quoting "
                        f"{_capped(row.quote)!r}"
                        if row.sources
                        else f"no source, because {_capped(row.reason)!r}"
                    )
                )
                written.append(_left_out(passage, f"sentences.{index}", span[2], why, found))
            else:
                counts["kept"] += 1
                if (
                    passage is not None
                    and (passage.closing or absent)
                    and standing is not None
                    and standing[2] in passage.held
                ):
                    counts["held_kept"] += 1
                    # A closing sentence kept on a source whose quote passed every
                    # check, on two or more words of what it denies something of, is
                    # counted; one kept on no source, on a source a check refused, or
                    # on fewer of those words, is recorded with what it rests on (T-568).
                    reason = (
                        entry_keep_reason(
                            standing[2], row.quote, [by_id.get(_form(n)) for n in row.sources]
                        )
                        or (
                            absence_keep_reason(
                                standing[2],
                                row.quote,
                                [by_id.get(_form(n)) for n in row.sources],
                                passage,
                            )
                            if absent
                            else ""
                        )
                        or keep_record_reason(standing[2], row.quote, generic_words(by_id))
                    )
                    if row.sources and not found and not reason:
                        continue
                    rests = (
                        f"{', '.join(_form(s) for s in row.sources)}, quoting "
                        f"{_capped(row.quote)!r}, "
                        + (f"a source the checks refused ({_codes_of(found)})" if found else reason)
                        if row.sources
                        else f"no source, because {_capped(row.reason)!r}"
                        + (f", which the checks refused ({_codes_of(found)})" if found else "")
                    )
                    listed.append(
                        Violation(
                            code=HELD_KEPT_CODE,
                            message=(
                                "The agreement question kept a held sentence of "
                                f"{safe_finding_value(passage.label)} on "
                                f"{safe_finding_value(rests)}: "
                                f"{safe_finding_value(standing[2])!r} stands as written."
                            ),
                            path=f"sentences.{index}",
                            answered=True,
                        )
                    )
            continue
        if row.decision == "drop":
            taken = spans.setdefault(passage.id, []) if passage is not None else []
            if (
                found
                or passage is None
                or span is None
                or any(span[0] < end and start < span[1] for start, end, _ in taken)
            ):
                counts["not_applied"] += 1
                continue
            # Left out on the model's reason, recorded with what stood (T-568), and, for a
            # sentence the ledger's lines hold, what holds it (T-600).
            taken.append((*left_out_span(passage.text, span[0], span[1]), ""))
            counts["dropped"] += 1
            sources = [by_id.get(_form(name)) for name in row.sources]
            if _judge_named(sources):
                # A sentence left out on the judge's decision, whatever else the row names:
                # recorded under its own code, with the sources, the reason and the sentence
                # whole (T-717).
                written.append(
                    Violation(
                        code=JUDGE_LEFT_OUT_CODE,
                        message=(
                            "The agreement question leaves a sentence of "
                            f"{safe_finding_value(passage.label)} out of the section on the "
                            "judge's decision ("
                            + safe_finding_value(", ".join(s.id for s in sources if s is not None))
                            + f"; its reason: {safe_finding_value(_capped(row.reason))}"
                            + (f"; {safe_finding_value(held)}" if held else "")
                            + f"): {safe_finding_value(span[2], whole=True)!r}."
                        ),
                        path=f"sentences.{index}",
                        subject=passage.id,
                        stood=safe_finding_value(span[2], whole=True),
                    )
                )
                continue
            written.append(
                _left_out(
                    passage,
                    f"sentences.{index}",
                    span[2],
                    f"the round dropped it; {held}; its reason: {row.reason}"
                    if held
                    else row.reason,
                    (),
                )
            )
            continue
        taken = spans.setdefault(passage.id, []) if passage is not None else []
        if (
            passage is None
            or span is None
            or any(span[0] < end and start < span[1] for start, end, _ in taken)
        ):
            counts["not_applied"] += 1
            continue
        if found:
            if _stands(found) or _decided_by_none(row, index, passage, span[2], by_id):
                # What decides the sentence is the entry it cites, or the judge's decision, and
                # both say what it says; an open question decides nothing: it is neither
                # rewritten nor left out.
                counts["not_applied"] += 1
                continue
            if passage.closing and (
                _rests_on_a_source(row, by_id)
                or (not refused and _unkept_closing_rewrite(passage, span[2], row, found, by_id))
            ):
                # A closing sentence a source says otherwise than is never kept
                # as written: left out, and recorded with what stood. A name the round holds
                # no source for decides no such end: the record names the sources it holds,
                # or says it holds none (T-895).
                taken.append((*left_out_span(passage.text, span[0], span[1]), ""))
                counts["dropped"] += 1
                held_names = ", ".join(_held_sources(row, by_id))
                written.append(
                    Violation(
                        code=DROPPED_CODE,
                        message=(
                            "The agreement question lists a sentence of "
                            f"{safe_finding_value(passage.label)}"
                            + (
                                f" as saying otherwise than {safe_finding_value(held_names)}"
                                if held_names
                                else ", its row naming no source the round holds"
                            )
                            + ", and no rewrite of it passed the checks: it is left out of the "
                            f"section: {safe_finding_value(span[2])!r}."
                        ),
                        path=f"sentences.{index}",
                        # The section it was left out of, which the analyst report counts.
                        subject=passage.id,
                        stood=safe_finding_value(span[2], whole=True),
                    )
                )
            elif (fallback := _fact_fallback(passage, span[2], row, by_id)) is not None:
                # A section 5 denial a bound value's fact contradicts, whose rewrite in
                # the model's words passed no check: the fact's clause is added, as
                # before the model's words were asked for, and recorded (T-568).
                taken.append((span[0], span[1], fallback))
                counts["qualified"] += 1
                written.append(
                    Violation(
                        code=QUALIFIED_CODE,
                        message=(
                            "A sentence of "
                            f"{safe_finding_value(passage.label)} denies what "
                            f"{safe_finding_value(', '.join(_form(s) for s in row.sources))} "
                            "states, and no rewrite of it in the model's words passed the "
                            f"checks ({safe_finding_value(_codes_of(found))}): "
                            f"the platform adds the fact: {safe_finding_value(span[2])!r} now "
                            f"reads {safe_finding_value(fallback)!r}."
                        ),
                        path=f"sentences.{index}",
                    )
                )
            elif refused:
                # A refused rewrite of a sentence the ledger's lines hold, which would print
                # as written: left out below, unless the platform's qualification takes it.
                unpassed.append((passage, span, refused, found, f"sentences.{index}"))
            else:
                counts["not_applied"] += 1
            continue
        # A section 5 rewrite is the platform's, built from the passage's own
        # text: put in as it stands, never read back.
        platform = passage.kind == SECTION_5 and not _in_own_words(
            passage, span[2], [by_id.get(_form(name)) for name in row.sources]
        )
        rewrite = row.rewrite if platform else " ".join(row.rewrite.split())
        if span[3] >= 0 and not platform:
            # Read back as the sentence was: the model copied both from quoted text.
            reads = pack_reads(rewrite)
            rewrite = reads[min(span[3], len(reads) - 1)] if reads else rewrite
        taken.append((span[0], span[1], rewrite))
        counts["rewritten"] += 1
        written.append(
            Violation(
                code=REWRITTEN_CODE,
                message=(
                    "The agreement question rewrote a sentence of "
                    f"{safe_finding_value(passage.label)} on "
                    f"{safe_finding_value(', '.join(_form(s) for s in row.sources))}: "
                    f"{safe_finding_value(span[2])!r} now reads "
                    f"{safe_finding_value(rewrite)!r}."
                ),
                path=f"sentences.{index}",
                answered=True,
            )
        )
    if asked:
        written.extend(
            _qualify_unread_left(passages, by_id, spans, _sentences, counts, whole=not rows)
        )
    written.extend(_after_the_sentence(passages, by_id, spans, _sentences, counts, passed))
    # Why a held sentence no row answers is left out: one reason for every such sentence
    # where the question got no answer at all.
    unanswered = (
        "no answer was given for it" if rows else "the agreement question got no answer at all"
    )
    for passage in passages:
        if not _writable(passage) or passage.write is None:
            continue
        ledger_held = [
            s for s, _ids in (*passage.ledger_named, *passage.redone_named, *passage.failure_said)
        ]
        # A field answered whole leaves out each sentence no answer reached, but not where
        # the question got no answer at all: a failed call blanks no table and no summary.
        whole = _sentences_of(passage.text) if passage.whole and rows else []
        whole = [sentence for sentence in whole if sentence not in passage.hedges]
        for sentence in dict.fromkeys([*ledger_held, *whole]):
            span = _sentences(passage).span(sentence)
            held = _ends_on_answer(passage, sentence)
            if span is not None and (passage.id, span[0]) not in answered:
                unpassed.append((passage, span, f"{unanswered}; {held}", (), _held_at(passage)))
            elif span is None:
                # Written more than once: no row can name it, so it is left out each time.
                copied = sentence.strip()
                for start in _sentences(passage).starts.get(copied, []):
                    unpassed.append(
                        (
                            passage,
                            (start, start + len(copied), copied, -1),
                            f"it stands more than once in the passage, so no answer could "
                            f"name it; {held}",
                            (),
                            _held_at(passage),
                        )
                    )
    for passage, span, why, refusals, path in unpassed:
        # A sentence the ledger's own lines hold that no answer passing the checks answers
        # never prints as it stood: left out, in a closing passage and in the body alike.
        # Where another end took it first (the platform's qualification), that end stands.
        taken = spans.setdefault(passage.id, [])
        if any(span[0] < end and start < span[1] for start, end, _ in taken):
            if refusals:
                counts["not_applied"] += 1
            continue
        taken.append((*left_out_span(passage.text, span[0], span[1]), ""))
        counts["dropped"] += 1
        written.append(_left_out(passage, path, span[2], why, refusals, every_code=True))
    for passage, at, path, span, row, refusals, source, said in moved:
        written.append(_moved(passage, at, path, span, row, refusals, source, said, spans, counts))
    for pid, rewrites in spans.items():
        if not rewrites:
            continue
        passage = by_id[pid]
        if passage.leave_out is not None:
            # A passage printed in its writer's own words keeps its text: each sentence left
            # out is recorded where the renderers read it (T-613).
            for start, end, rewrite in sorted(rewrites):
                if not rewrite:
                    passage.leave_out(passage.text[start:end].strip())
        text = passage.text
        for start, end, rewrite in sorted(rewrites, reverse=True):
            text = text[:start] + rewrite + text[end:]
        if passage.write is not None:
            passage.write(text)
    return counts, [*listed, *written]


def _moved(
    passage: Passage,
    at: int,
    path: str,
    span: tuple[int, int, str, int],
    row: AgreementRow,
    found: Sequence[Violation],
    source: Passage,
    said: str,
    spans: dict[str, list[tuple[int, int, str]]],
    counts: dict[str, int],
) -> Violation:
    """End a closing sentence kept on a quote standing in one sentence of its source, once every
    other end of the round is in, and its record (T-736).

    The sentence stands as written (``KEPT_ON_ITS_QUOTE_CODE``) unless the round left the
    source's sentence holding the quote out of its passage or changed it there: then it is left
    out, as any refused keep (``DROPPED_CODE``). ``at`` is where its span stands among the
    passage's in ``spans``."""
    taken = spans[passage.id]
    starts = _sentence_units(source.text)[0][said][0]
    ends = starts + len(said)
    if not any(start < ends and starts < end for start, end, _ in spans.get(source.id, [])):
        taken[at] = (span[0], span[1], passage.text[span[0] : span[1]])
        counts["kept_on_quote"] += 1
        return _kept_on_its_quote(passage, path, span[2], row, source)
    taken[at] = (*left_out_span(passage.text, span[0], span[1]), "")
    counts["dropped"] += 1
    why = f"the sentence of {source.id} holding its quote is left out or changed by this round"
    return _left_out(passage, path, span[2], why, found)


def _kept_without_its_quote(
    passage: Passage, path: str, sentence: str, found: Sequence[Violation], why: str
) -> Violation:
    """The record of a closing sentence that stands though the quote given for it was refused."""
    return Violation(
        code=HELD_KEPT_CODE,
        message=(
            "The agreement question kept a held sentence of "
            f"{safe_finding_value(passage.label)} on a quote the checks refused "
            f"({safe_finding_value(_codes_of(found))}), and {safe_finding_value(why)}: "
            f"{safe_finding_value(sentence)!r} stands as written."
        ),
        path=path,
        answered=True,
    )


def _codes_of(found: Sequence[Violation]) -> str:
    """The codes of the findings, each once, in order."""
    return ", ".join(dict.fromkeys(violation.code for violation in found))


def _fact_fallback(
    passage: Passage, sentence: str, row: AgreementRow, by_id: dict[str, Passage]
) -> str | None:
    """The platform's qualification of a section 5 denial a bound value's fact grounds
    (``_qualified``), or ``None`` where the sentence is no such denial or no fact the row
    names grounds it."""
    if passage.kind != SECTION_5 or sentence not in passage.on_fact:
        return None
    reading = _Reading(sentence, passage.text)
    facts = [
        fact
        for fact in (by_id.get(_form(name)) for name in row.sources)
        if fact is not None and fact.kind == FACT and _grounds(fact, reading)
    ]
    return _qualified(sentence, facts) if facts else None


# The codes by which the ledger itself, not a model's words, says a kept sentence
# is false: a failed call a later call redid, or code an entry lists called not read
# in a closing sentence. A count of failed calls the ledger's does not hold is read
# off the words and recorded, never a reason to leave a sentence out.
_LEDGER_CODES = frozenset({FAILURE_REDONE_CODE, UNREAD_STANDING_CODE})


def _ledger_says_otherwise(found: Sequence[Violation]) -> bool:
    """Whether a row's findings include one the ledger decides (:data:`_LEDGER_CODES`)."""
    return any(violation.code in _LEDGER_CODES for violation in found)


def _unbacked(found: Sequence[Violation]) -> bool:
    """Whether a closing keep's findings say no source backs it (``KEEP_UNQUOTED_CODE``)."""
    return any(violation.code == KEEP_UNQUOTED_CODE for violation in found)


def _keep_sources(sources: Sequence[Passage | None], *, body: bool) -> list[Passage]:
    """The named sources a keep's quote may stand in: a fact, a section 5 passage or a debate
    round, and for a body absence a passage written without the code too; never a passage
    shown as a source only (T-613), nor the judge's decision, which supports a drop alone
    (T-717)."""
    return [
        s
        for s in sources
        if s is not None
        and (s.kind in (FACT, SECTION_5, DEBATE) or (body and s.kind == CLAIM_LED))
        and not s.source_only
    ]


def _in_source_words(
    passage: Passage,
    sentence: str,
    row: AgreementRow,
    found: Sequence[Violation],
    by_id: dict[str, Passage],
) -> tuple[Passage, str] | None:
    """The source and its one sentence holding the quote of a closing sentence the row keeps,
    on which that sentence stands as written, or ``None`` (T-705, T-736).

    Only for a keep of a sentence of the conclusion, the limitations, a value cell or a
    capability bullet whose every finding is the quote's refusal (``KEEP_UNQUOTED_CODE``),
    where the checks refuse the quote on the words of what the sentence denies something of
    alone (:data:`_SUBJECT_REFUSALS`: too few of the words before its negation, or none of what
    a denied item is): read without those two tests, the quote passes every other. The words
    are the one sentence of a section 5 passage the row names, the body the code's reading
    backs, that holds the whole quote in whole words (:func:`_holding`), as it writes them. No
    word decides what the sentence refers to: it is not moved. A quote no one such sentence
    holds (one running across two, or standing in two) gives none, as a fact or a debate round
    does. A text printed in its writer's own words gives none either.
    """
    if (
        row.decision != "keep"
        or not passage.closing
        or passage.verbatim
        or not found
        or any(violation.code != KEEP_UNQUOTED_CODE for violation in found)
    ):
        return None
    named = _keep_sources([by_id.get(_form(name)) for name in row.sources], body=False)
    asked = partial(
        _quote_problem,
        sentence,
        row.quote,
        named,
        generic_words(by_id),
        by_id,
        place=passage.place_label,
    )
    if asked() not in _SUBJECT_REFUSALS or asked(subject=False):
        return None
    held = [
        (source, said)
        for source in named
        if source.kind == SECTION_5
        for said in _holding(source.text, row.quote)
    ]
    if len(held) != 1:
        return None
    return held[0]


def _holding(text: str, quote: str) -> list[str]:
    """Each sentence of ``text`` (:func:`_sentence_units`) that holds the whole quote, as
    :func:`absence_answers.quote_stands` reads it, beginning and ending at word boundaries;
    as written, in order, once for each place it stands."""
    from malspark.reporting.absence_answers import _quoted, _spaced

    said = _quoted(quote)
    if quote_too_short(quote):
        return []
    # The quote's first and last characters, where they are a word's, stand at its edges.
    whole = re.compile(
        (r"(?<!\w)" if re.match(r"\w", said) else "")
        + re.escape(said)
        + (r"(?!\w)" if re.search(r"\w$", said) else "")
    )
    starts, _ends = _sentence_units(text)
    return [
        unit
        for _at, unit in sorted((at, unit) for unit, ats in starts.items() for at in ats)
        if whole.search(_spaced(unit))
    ]


# The words of the mark beside a value cell kept as written on its quote
# (``KEPT_ON_ITS_QUOTE_CODE``), in the console, the run comparison and the single-file report the
# bundle prints. The analyst report says the same once at the end of the section
# (``analyst._stands_as_written``).
KEPT_ON_ITS_QUOTE_MARK = (
    "stands as the report model wrote it: the quote given for it names too little of what it "
    "denies; the bundle lists the quote"
)
# How the record of such a sentence opens, names its source and ends: the one writer of the
# record (:func:`_kept_on_its_quote`) and its one reader (:func:`kept_on_its_quote_named`).
_KEPT_HEAD = "The agreement question keeps a sentence of "
_KEPT_SOURCE = " as written on "
_KEPT_TAIL = " stands as written."


def _kept_on_its_quote(
    passage: Passage, path: str, sentence: str, row: AgreementRow, source: Passage
) -> Violation:
    """The record of a closing sentence kept as written on a quote standing whole in one
    sentence of ``source``, refused only on the words of what it denies something of (T-736)."""
    return Violation(
        code=KEPT_ON_ITS_QUOTE_CODE,
        message=(
            f"{_KEPT_HEAD}{safe_finding_value(passage.label)}"
            f"{_KEPT_SOURCE}{safe_finding_value(source.id)}, quoting "
            f"{safe_finding_value(row.quote)!r}, which stands whole in one sentence there, "
            "though the keep was refused only on the words of what the sentence denies "
            f"something of ({KEEP_UNQUOTED_CODE}): {safe_finding_value(sentence)!r}{_KEPT_TAIL}"
        ),
        path=path,
        answered=True,
    )


# What a backslash in a string literal ``repr`` writes stands for: one character, or the code
# point the hex digits after it write, by their count.
_LITERAL_ESCAPES = {"\\": "\\", "'": "'", '"': '"', "n": "\n", "r": "\r", "t": "\t"}
_LITERAL_WIDTHS = {"x": 2, "u": 4, "U": 8}
_HEX_DIGITS = re.compile(r"[0-9a-fA-F]+")


def _written_text(literal: str) -> str | None:
    """The text one string literal holds, written as ``repr`` writes one (in single or double
    quotes, each escape a backslash with one character or hex digits), or ``None`` where
    ``literal`` is anything else: two literals, or one with text after it (T-881)."""
    if len(literal) < 2 or literal[0] not in "'\"" or literal[-1] != literal[0]:
        return None
    quote, end, at = literal[0], len(literal) - 1, 1
    out: list[str] = []
    while at < end:
        char = literal[at]
        if char == quote:
            return None
        if char != "\\":
            out.append(char)
            at += 1
            continue
        mark = literal[at + 1] if at + 1 < end else ""
        if mark and mark in _LITERAL_ESCAPES:
            out.append(_LITERAL_ESCAPES[mark])
            at += 2
            continue
        width = _LITERAL_WIDTHS.get(mark, 0)
        digits = literal[at + 2 : at + 2 + width]
        if not width or at + 2 + width > end or not _HEX_DIGITS.fullmatch(digits):
            return None
        point = int(digits, 16)
        if point > 0x10FFFF:
            return None
        out.append(chr(point))
        at += 2 + width
    return "".join(out)


def kept_on_its_quote_named(message: str) -> tuple[str, str] | None:
    """The label of the passage and the sentence a record of a sentence kept as written on its
    quote names (:func:`_kept_on_its_quote`), as its message writes them: each one line and
    bounded, so either may end in the cut mark; ``None`` for a message that writer did not
    write. The sentence is the first literal after the refusal's code that reads whole to the
    record's last words (T-881)."""
    if not message.startswith(_KEPT_HEAD) or not message.endswith(_KEPT_TAIL):
        return None
    at = message.find(_KEPT_SOURCE, len(_KEPT_HEAD))
    if at < 0:
        return None
    body = message[: -len(_KEPT_TAIL)]
    refused = f" ({KEEP_UNQUOTED_CODE}): "
    start = body.find(refused, at)
    while start >= 0:
        said = _written_text(body[start + len(refused) :])
        if said is not None:
            return message[len(_KEPT_HEAD) : at], said
        start = body.find(refused, start + 1)
    return None


def _cut_head(words: str) -> str:
    """What stands before the cut mark of a text a record bounded, or ``""`` for one ending in
    no cut mark."""
    from malspark.utils.marked_cut import CUT_MARK

    return words[: -len(CUT_MARK)].rstrip() if words.endswith(CUT_MARK) else ""


def _label_names(written: str, label: str) -> bool:
    """Whether a record's bounded copy of a passage's label (``written``) is that label."""
    said = " ".join(label.split())
    head = _cut_head(written)
    return written == said or bool(head) and said.startswith(head) and len(said) > len(head)


def kept_on_its_quote_records(summary: Any) -> list[tuple[str, str]]:
    """The label and the sentence each record of a sentence kept as written on its quote in a
    run summary's validation names (:func:`kept_on_its_quote_named`), in order (T-881)."""
    validation = summary.get("validation") if isinstance(summary, Mapping) else None
    rows = validation.get("unresolved") if isinstance(validation, Mapping) else None
    return [
        found
        for row in rows or ()
        if isinstance(row, Mapping) and row.get("code") == KEPT_ON_ITS_QUOTE_CODE
        if (found := kept_on_its_quote_named(str(row.get("message") or ""))) is not None
    ]


def kept_under(named: Iterable[tuple[str, str]], label: str) -> tuple[str, ...]:
    """The sentences records (:func:`kept_on_its_quote_records`) name under the passage
    ``label``, once each (T-881)."""
    return tuple(
        dict.fromkeys(
            said for written, said in named if said.strip() and _label_names(written, label)
        )
    )


def kept_on_its_quote(report: MalwareReport) -> dict[str, tuple[str, ...]]:
    """By passage id, the sentences the round kept as written on their quote
    (``KEPT_ON_ITS_QUOTE_CODE``), each as its record writes it (one line, bounded: a long one
    ends in the cut mark), read off the run's own records (``run_summary.validation``) when
    the report is rendered: the report holds no field of them, and a stored report reads as a
    new one. Each record names one, so two sentences cut to the same words stand twice. A record
    naming a passage the report does not hold names none (T-881)."""
    named = kept_on_its_quote_records(report.run_summary)
    if not named:
        return {}
    places = _closing_places(report)
    out: dict[str, list[str]] = {}
    for label, said in named:
        passage = next((p for p in places if _label_names(label, p.label)), None)
        if passage is not None and said.strip():
            out.setdefault(passage.id, []).append(said)
    return {pid: tuple(said) for pid, said in out.items()}


def _bounded_from(unit: str, head: str) -> bool:
    """Whether a text of one line (``unit``) is one a record bounded to ``head`` and the cut
    mark: it opens with ``head`` and is longer than a record's bound, the only text a record
    cuts (``events.FINDING_VALUE_LIMIT``)."""
    from malspark.pipeline.events import FINDING_VALUE_LIMIT

    return bool(head) and unit.startswith(head) and len(unit) > FINDING_VALUE_LIMIT


def _as_recorded(unit: str, words: str) -> bool:
    """Whether a printed text of one line (``unit``) is the sentence a record names as
    ``words``: by its words, in the form the record stores it (the record's own value
    cleaning, ``events.safe_finding_value``, which may mask, drop or bound), or, for one the
    record bounded (ending in the cut mark), as a text the record bounded so
    (:func:`_bounded_from`)."""
    from malspark.pipeline.events import safe_finding_value

    return (
        unit == words or _bounded_from(unit, _cut_head(words)) or safe_finding_value(unit) == words
    )


def kept_printed(pieces: Sequence[str], words: str) -> set[str]:
    """The different sentences of ``pieces``, a passage's printed parts in order, that a record
    naming its sentence as ``words`` may mean (:func:`_sentence_units`, :func:`_as_recorded`):
    more than one only for a record that was cut; the whole passage where no sentence of it is
    one; none where another rule left the sentence out or its text changed."""
    units = {" ".join(unit.split()) for piece in pieces for unit in _sentence_units(piece)[0]}
    if found := {unit for unit in units if _as_recorded(unit, words)}:
        return found
    whole = " ".join(" ".join(pieces).split())
    return {whole} if whole and _as_recorded(whole, words) else set()


def holds_kept(text: str, said: Iterable[str]) -> bool:
    """Whether a value cell's printed ``text`` holds a sentence ``said`` names, by its words
    whatever the white space between them: one of them whole, or, for one a record bounded,
    what stands before its cut mark followed by enough of the cell for a text the record
    bounded so (:func:`_bounded_from`) (T-881)."""
    shown = " ".join(str(text or "").split())
    for words in said:
        head = _cut_head(words)
        if words and words in shown:
            return True
        at = shown.find(head) if head else -1
        while at >= 0:
            if _bounded_from(shown[at:], head):
                return True
            at = shown.find(head, at + 1)
    return False


def kept_cell_said(text: Any, said: Sequence[str]) -> str:
    """What a value cell printing ``text`` carries after it where records name sentences of it
    kept as written on their quote (``said``): the mark (``KEPT_ON_ITS_QUOTE_MARK``) where the
    cell holds one (:func:`holds_kept`, or a sentence of it in the form the record stores it,
    :func:`_as_recorded`); else ``""``: a cell that does not print the sentence carries
    nothing (T-881)."""
    shown = str(text or "")
    if not said or not shown.strip():
        return ""
    units = [" ".join(unit.split()) for unit in _sentence_units(shown)[0]]
    units.append(" ".join(shown.split()))
    if holds_kept(shown, said) or any(_as_recorded(u, w) for u in units for w in said):
        return KEPT_ON_ITS_QUOTE_MARK
    return ""


def _left_out(
    passage: Passage,
    path: str,
    sentence: str,
    why: str,
    found: Sequence[Violation],
    *,
    every_code: bool = False,
) -> Violation:
    """The record of a sentence left out: what stood, and why, with the codes of ``found``
    that leave a closing keep out, or with ``every_code``, each code refusing the answer."""
    codes = ", ".join(
        dict.fromkeys(
            v.code
            for v in found
            if every_code or v.code in _LEDGER_CODES or v.code == KEEP_UNQUOTED_CODE
        )
    )
    where = (
        f" ({safe_finding_value(passage.id)}) out of the analyst report, which the bundle "
        "prints whole "
        if passage.verbatim
        else " out of the section "
    )
    return Violation(
        code=DROPPED_CODE,
        message=(
            "The agreement question leaves a sentence of "
            f"{safe_finding_value(passage.label)}{where}"
            f"({safe_finding_value(_capped(why))}"
            + (f": {safe_finding_value(codes)}" if codes else "")
            + f"): {safe_finding_value(sentence)!r}."
        ),
        path=path,
        subject=passage.id,
        stood=safe_finding_value(sentence, whole=True),
    )


# A sentence that reports or refutes another's claim ("They say 0x8690 was not
# read", "The statement that ... were not read is also wrong", "claim 4 says",
# "the static analyst holds"): what it says not read is that claim's, and the
# platform adds no ledger clause to it; it stays held, the model's to answer.
_REPORTED = re.compile(
    r"\b(?:is|are|was|were)\s+(?:also\s+)?(?:wrong|incorrect|mistaken|refuted|false)\b"
    r"|\brefut\w*"
    r"|\b(?:is|are|was|were)\s+(?:said|claimed|reported)\b"
    r"|\bclaims?\s+\d+"
    r"|\b(?:they|analysts?|reports?|claims?|the\s+\w+\s+analyst)\s+(?:say|says|said|claim|"
    r"claims|claimed|state|states|stated|hold|holds|held|argue|argues|argued)\b"
    r"|\bthe\s+(?:statement|claim|reading|assertion|view)\s+that\b"
    r"|\baccording\s+to\b"
    r"|\b(?:noted|suggested|wrote|written|reported|believed|believes|thought|assumed|"
    r"argued|stated|claimed|asserted|concluded|said)\s+that\b",
    re.IGNORECASE,
)


def _reports_a_claim(sentence: str) -> bool:
    """Whether a sentence reports or refutes another's claim, by its shape (:data:`_REPORTED`)."""
    return _REPORTED.search(sentence) is not None


def _qualify_unread_left(
    passages: Sequence[Passage],
    by_id: dict[str, Passage],
    spans: dict[str, list[tuple[int, int, str]]],
    sentences_of: Callable[[Passage], _Sentences],
    counts: dict[str, int],
    *,
    whole: bool = True,
) -> list[Violation]:
    """Qualify each held sentence the ledger contradicts that the answer left standing.

    A sentence whose own clause calls code not read that an entry lists
    (:func:`unread_listed_sentences`) says the opposite of the ledger, in the
    body as much as in the closing sections: where no row rewrote or left it
    out, the platform sets the listing after it as it stands (``_qualified``),
    so every section that names the routine says the ledger lists it (T-562).
    A sentence reporting or refuting another's claim gets none. The model's
    words are never changed, only appended to; what stood is recorded. A sentence the
    ledger's own lines hold is never qualified, and one of a field answered whole only with
    ``whole``, where no row could be read: else each such sentence no answer passing the
    checks answers is left out, as its question says (:func:`apply_rows`, T-600).
    """
    out: list[Violation] = []
    for passage in passages:
        if not passage.unread_listed or passage.write is None or (passage.whole and not whole):
            continue
        taken = spans.setdefault(passage.id, [])
        for sentence, _ids, _own in passage.unread_listed:
            if _held_by_the_ledger(passage, sentence):
                # Held by the ledger's lines: left out where no answer passes, as its question
                # says (:func:`apply_rows`, T-600).
                continue
            decisive = _decisive_unread(passage, sentence)
            facts = [by_id[i] for i in decisive if i in by_id and by_id[i].qualifier]
            span = sentences_of(passage).span(sentence) if facts else None
            if span is None or not facts:
                continue
            if any(span[0] < end and start < span[1] for start, end, _ in taken):
                continue
            facts = [f for f in facts if not _carries_clause(span[2], f.qualifier)]
            if not facts:
                continue
            rewrite = _qualified(span[2], facts)
            taken.append((span[0], span[1], rewrite))
            counts["qualified"] += 1
            out.append(
                Violation(
                    code=QUALIFIED_CODE,
                    message=(
                        "A sentence of "
                        f"{safe_finding_value(passage.label)} calls code not read that "
                        f"{safe_finding_value(', '.join(f.id for f in facts))} states an entry "
                        "lists, and no row rewrote it: the platform adds what the ledger "
                        f"shows: {safe_finding_value(span[2])!r} now reads "
                        f"{safe_finding_value(rewrite)!r}."
                    ),
                    path=_held_at(passage),
                )
            )
    return out


def _after_the_sentence(
    passages: Sequence[Passage],
    by_id: dict[str, Passage],
    spans: dict[str, list[tuple[int, int, str]]],
    sentences_of: Callable[[Passage], _Sentences],
    counts: dict[str, int],
    passed: Collection[tuple[str, int]],
) -> list[Violation]:
    """Put the counted fact behind each sentence a ``record.N`` fact is about and no answer
    passed for, and behind a kept number of runs (:data:`RUNS_COUNTED`). The sentence stays as
    written; one the ledger's own lines hold has its own end.
    """
    out: list[Violation] = []
    for passage in passages:
        for sentence, ids in passage.recorded:
            span = sentences_of(passage).span(sentence)
            taken = spans.setdefault(passage.id, [])
            kept = span is not None and (passage.id, span[0]) in passed
            facts = [by_id[i] for i in ids if not kept or by_id[i].label == RUNS_COUNTED]
            if (
                span is None
                or not facts
                or _held_by_the_ledger(passage, sentence)
                or any(span[0] < end and start < span[1] for start, end, _ in taken)
            ):
                continue
            taken.append((span[0], span[1], _qualified(span[2], facts)))
            counts["qualified"] += 1
            out.append(
                Violation(
                    code=QUALIFIED_CODE,
                    message=(
                        f"No answer changed a sentence of {safe_finding_value(passage.label)} "
                        f"that speaks of what {safe_finding_value(', '.join(ids))} counts: the "
                        f"fact follows it. {safe_finding_value(span[2])!r} is followed by "
                        f"{safe_finding_value('; '.join(fact.qualifier for fact in facts))!r}."
                    ),
                    path=_held_at(passage),
                )
            )
    return out


def _rows_of(payload: Any) -> list[Any]:
    """The rows of an answer as it stands, fitting the schema or not."""
    raw = payload.get("sentences") if isinstance(payload, dict) else None
    return raw if isinstance(raw, list) else []


def _merged_rows(
    first: Any,
    last: Any,
    sound: Callable[[Any], bool] = bool,
    where: Callable[[Any], tuple[str, str]] | None = None,
    apart: Callable[[Any], list[Any]] | None = None,
) -> Any:
    """The retry's rows, with each sound row of the first answer the retry leaves out.

    A retry asked about one held sentence may answer that one alone: the first
    answer's rows ``sound`` keeps (the ones that passed every check, and the one
    answering a sentence the ledger's lines hold, :func:`apply_rows`) are kept, the retry's row
    winning for the same passage and sentence: where it stands in the passage
    (``where``, the place :class:`_Sentences` locates it at, so the same sentence
    copied with its escapes read back is one), else its words; a row copying a whole
    field answers each of its sentences (``apart``, T-719). Either answer that is no
    object stands for none.
    """

    def _key(row: Any) -> tuple[str, str]:
        if where is not None:
            return where(row)
        return (_form(_field(row, "passage")), " ".join(str(_field(row, "sentence") or "").split()))

    before = first.get("sentences") if isinstance(first, dict) else None
    after = last.get("sentences") if isinstance(last, dict) else None
    if not isinstance(before, list):
        return last
    if not isinstance(after, list):
        return first
    seen = {
        _key(one)
        for row in after
        if isinstance(row, dict)
        for one in (apart(row) if apart is not None else [row])
    }
    kept = [row for row in before if isinstance(row, dict) and _key(row) not in seen and sound(row)]
    return {**last, "sentences": [*after, *kept]}


async def ask_section_agreement(
    reporter: Any,
    report: MalwareReport,
    *,
    narrative_written: bool = True,
    discussion: Iterable[Any] = (),
    citable_ids: Iterable[str] = (),
    items: Any = None,
    evidence_texts: EntryTexts | None = None,
    call: str = AGREEMENT_CALL,
) -> AgreementRound:
    """Ask the reporter's model once whether a passage says otherwise than its sources.

    ``reporter`` is the narrative round's agent (``NarrativeAgent.ask``). No
    reporter, no passage written without the code or no source asks nothing.
    A round that fails, wherever it fails, leaves the report as written (or
    with the rewrites already put in), with the reason said, but for the sentences
    the ledger's own lines hold where the call itself got no answer: each is left
    out, as for an answer no row of which can be read (:func:`apply_rows`). Never raises.
    """
    tally = ValidationTally()
    mark = len(list(getattr(reporter, "degradations", None) or []))

    def _said() -> list[str]:
        return [str(r) for r in list(getattr(reporter, "degradations", None) or [])[mark:]]

    try:
        return await _ask(
            reporter,
            report,
            tally,
            _said,
            narrative_written=narrative_written,
            discussion=discussion,
            citable_ids=citable_ids,
            items=items,
            evidence_texts=evidence_texts,
            call=call,
        )
    except SpendCeilingStop as stop:
        said = f"The section agreement question was not asked: {stop}."
        logger.warning("section agreement: %s", said)
        return AgreementRound(summary=_shown_none(), tally=tally, degradations=[*_said(), said])
    except Exception as exc:  # noqa: BLE001 — a failed round leaves the report as written
        logger.error("section agreement: the round failed (%s).", fault_for_log(exc))
        said = f"The section agreement question was not answered ({type(exc).__name__})."
        return AgreementRound(summary=_shown_none(), tally=tally, degradations=[*_said(), said])


async def _ask(
    reporter: Any,
    report: MalwareReport,
    tally: ValidationTally,
    said: Callable[[], list[str]],
    *,
    narrative_written: bool,
    discussion: Iterable[Any],
    citable_ids: Iterable[str],
    items: Any,
    evidence_texts: EntryTexts | None,
    call: str,
) -> AgreementRound:
    """:func:`ask_section_agreement`'s body, which may raise."""
    from malspark.llm.answer_text import structured_answer_text
    from malspark.reporting.narrative_agent import _message_text
    from malspark.utils.json_cleaner import safe_parse_json

    if reporter is None:
        return AgreementRound(summary=_shown_none(), tally=tally)
    unread: list[str] = []
    passages = passages_of(
        report,
        narrative_written=narrative_written,
        discussion=discussion,
        entries=(evidence_texts.entries.values() if evidence_texts is not None else ()),
        degradations=unread,
    )
    left = next((p for p in passages if p.id == LISTINGS_LEFT_ID), None)
    held_by = getattr(reporter, "degradations", None)
    if isinstance(held_by, list):
        # Said where the report says what it is missing (``AgreementRound.degradations``).
        held_by.extend(reason for reason in unread if reason not in held_by)
    if left is not None and isinstance(held_by, list):
        # Said where the report says what it is missing (``AgreementRound.degradations``).
        held_by.append(f"The section agreement question: {left.text}.")
    claim_led = any(_writable(p) and p.kind == CLAIM_LED for p in passages)
    coded = any(_writable(p) and p.kind == SECTION_5 for p in passages)
    # A fact that rests on entries: the count of routines no passage names
    # grounds no rewrite, and asks nothing on its own.
    facts = any(p.kind == FACT and p.cites and not p.silent for p in passages)
    # A passage written without the code is asked against any source; a
    # section 5 passage against a fact alone.
    sourced = any(
        (p.kind == FACT and p.cites and not p.silent) or p.kind in (SECTION_5, DEBATE)
        for p in passages
    )
    if not (claim_led and sourced) and not (coded and facts):
        return AgreementRound(summary=_shown_none(), tally=tally)
    citable = list(dict.fromkeys(str(value) for value in citable_ids))
    by_id = {passage.id: passage for passage in passages}
    answer_read = [""]

    answered: list[Any] = [None]
    # Every answer of the round, first and retry, as parsed: the run's record keeps them.
    answers: list[Any] = []
    # For each kept answer, whether the masking rule changed it (:data:`ANSWERS_MASKED`).
    masked: list[bool] = []
    # What the entries and the judge's decision say otherwise of, over both answers.
    refuted = Refuted.of(evidence_texts, report)
    # The answer the checks last read, whose rows the findings shown name by their place.
    checked: list[Any] = [None]
    # Every finding the round was asked about, each row's named by the sentence the row
    # answers, as a retry's rows stand in another order (``_merged_rows``), so one the retry's
    # answer first raised is recorded as not asked, as the composer records one (T-719).
    shown: list[Violation] = []

    def _parse(answer: Any) -> Any:
        answer_read[0] = structured_answer_text(answer, _message_text)
        parsed = safe_parse_json(answer_read[0])
        # Kept whole for the run's record, as parsed, one that could not be read as its text,
        # masked as every stored model answer is (:func:`_masked_answer`, T-736).
        given = parsed if isinstance(parsed, (dict, list)) else answer_read[0]
        kept = _masked_answer(given)
        answers.append(kept)
        # Whether the mask changed it: such an answer is no longer the answer given.
        masked.append(kept != given)
        # Shape only: a bare list of rows is the object the schema names.
        if isinstance(parsed, list):
            parsed = {"sentences": parsed}
        if not isinstance(parsed, dict):
            return None
        # A row naming a passage no list writes is placed by its sentence (T-736).
        parsed = _placed(parsed, by_id, _located)
        # A retry answering only what it was asked keeps the first answer's rows
        # that passed every check; one that did not is the retry's to fix or leave,
        # but for a sentence the ledger's lines hold, whose refused row stays its last
        # answer: no answer for it passed, and it is left out as refused (T-600).
        parsed = _merged_rows(
            answered[0], parsed, lambda row: _sound(row) or _held(row), _where, _apart
        )
        # Kept for a retry, a whole-field keep or drop is its rows sentence by sentence, so a
        # retry answering one sentence leaves the others their first answer (T-719).
        answered[0] = {**parsed, "sentences": [r for row in _rows_of(parsed) for r in _apart(row)]}
        checked[0] = _platform_rewrites(parsed, by_id)
        return checked[0]

    def _apart(row: Any) -> list[Any]:
        found = _span(row) if isinstance(row, dict) else None
        if found is None:
            return [row]
        units = located_in[found[0].id].units(found[1])
        return [row] if len(units) < 2 else [{**row, "sentence": unit[2]} for unit in units]

    located_in: dict[str, _Sentences] = {}

    def _located(passage: Passage) -> _Sentences:
        if passage.id not in located_in:
            located_in[passage.id] = _cut(passage)
        return located_in[passage.id]

    def _span(row: Any) -> tuple[Passage, tuple[int, int, str, int]] | None:
        passage = by_id.get(_form(_field(row, "passage")))
        if passage is None:
            return None
        if passage.id not in located_in:
            located_in[passage.id] = _cut(passage)
        span = _answered_span(
            located_in[passage.id], str(_field(row, "sentence") or ""), _field(row, "decision")
        )
        return (passage, span) if span is not None else None

    def _where(row: Any) -> tuple[str, str]:
        found = _span(row)
        if found is not None:
            return (found[0].id, str(found[1][0]))
        return (_form(_field(row, "passage")), " ".join(str(_field(row, "sentence") or "").split()))

    def _places(row: Any) -> list[tuple[str, str]]:
        # The place of each sentence the row answers: its own, or each of a field it copied
        # whole, so a finding is asked where its sentence was asked about (T-719).
        found = _span(row)
        if found is None:
            return [_where(row)]
        passage, span = found
        return [(passage.id, str(unit[0])) for unit in located_in[passage.id].units(span)]

    def _held(row: Any) -> bool:
        # A row fitting the schema that answers a sentence the ledger's own lines hold, or
        # one of a field answered whole.
        try:
            AgreementRow.model_validate(row)
        except Exception:  # noqa: BLE001 — a row that fits no schema answers nothing
            return False
        found = _span(row)
        return found is not None and bool(_ends_on_answer(found[0], found[1][2]))

    def _sound(row: Any) -> bool:
        try:
            read = AgreementRow.model_validate(row)
        except Exception:  # noqa: BLE001 — a row that fits no schema is no sound row
            return False
        placed = _span(row)
        if (
            read.decision == "rewrite"
            and placed is not None
            and (placed[0].id, placed[1][0]) in refuted.places
        ):
            # Refused with the answer it stood in, which the row read alone does not show.
            return False
        payload = _platform_rewrites({"sentences": [row]}, by_id)
        cut: dict[str, _Sentences] = {}

        def _sentences(passage: Passage) -> _Sentences:
            if passage.id not in cut:
                cut[passage.id] = _cut(passage)
            return cut[passage.id]

        # As every check reads it: a row naming a judge passage that is no drop, without it.
        shown = _without_the_judge(AgreementRow.model_validate(payload["sentences"][0]), by_id)
        if _row_violations(shown, 0, by_id, _sentences):
            return False
        return read.decision != "rewrite" or not _asked_of_a_rewrite(
            _as_one(shown.rewrite), citable, items, evidence_texts
        )

    def _on_feedback(asked: Sequence[Violation]) -> None:
        shown.extend(k for v in asked for k in _by_place(v, checked[0], _places))
        tally.count([v for v in asked if not v.question_only])

    # The call failing, wherever it fails, is no answer at all: each sentence the ledger's
    # lines hold is left out for that reason, every other stands as written (T-600).
    failed = ""
    # Why the question's correction brought no answer, where it brought none.
    uncorrected: list[str] = []
    try:
        payload, violations, retries = await retry_with_feedback(
            lambda turns: reporter.ask(turns, call=call, what="section agreement question's"),
            build_messages(passages),
            [
                lambda p: schema_violations(
                    AgreementOutput, p, code=SCHEMA_CODE, answer=answer_read[0]
                ),
                lambda p: agreement_violations(
                    p, passages, citable, items, evidence_texts, whole=True, refuted=refuted
                ),
                lambda p: rewrites_violations(p, citable, items, evidence_texts, passages, refuted),
            ],
            parse=_parse,
            on_feedback=_on_feedback,
            on_uncorrected=uncorrected.append,
        )
    except SpendCeilingStop as stop:
        failed = f"The section agreement question was not asked: {stop}."
        logger.warning("section agreement: %s", failed)
        payload, violations, retries = None, [], 0
    except Exception as exc:  # noqa: BLE001 — a failed call answers nothing
        logger.error("section agreement: the round failed (%s).", fault_for_log(exc))
        failed = f"The section agreement question was not answered ({type(exc).__name__})."
        payload, violations, retries = None, [], 0
    stands = ""
    if uncorrected and payload is None:
        failed = f"The section agreement question's answer could not be read, and {uncorrected[0]}."
        logger.warning("section agreement: %s", failed)
    elif uncorrected:
        # The answer was made and charged; only its correction brought none.
        stands = f"The section agreement question's answer stands uncorrected, {uncorrected[0]}."
        logger.warning("section agreement: %s", stands)
    tally.retries += retries
    # The retry quoted each held sentence no row lists whole; its record keeps the bounded copy.
    violations = _bounded_held(
        violations,
        lambda whole: agreement_violations(
            payload, passages, citable, items, evidence_texts, whole=whole, refuted=refuted
        ),
    )
    # A question that is no finding (a judge refusal told beside a row's own, T-717) is
    # counted and recorded nowhere.
    violations = [v for v in violations if not v.question_only]
    # A refusal of the last answer had no turn left to answer it: its record names the
    # sentence the row was about and says so (T-717).
    violations = _no_turn_left(violations, payload, _sentence_of(uncorrected))
    tally.count(violations)
    # Only where every finding is asked: in ``record_only`` a finding is already marked not
    # asked by the loop (``validation.recorded_not_asked``).
    late = (
        [
            v
            for v in violations
            if retries
            and all(raised_only_in_retry(k, shown) for k in _by_place(v, payload, _places))
        ]
        if feeds_back()
        else []
    )
    tally.record_unresolved(AGREEMENT_PRODUCER, [v for v in violations if v not in late])
    tally.record_unresolved(
        AGREEMENT_PRODUCER,
        [replace(v, message=f"{v.message} {ONLY_IN_THE_RETRY}") for v in late],
        asked=False,
    )
    counts, listed = apply_rows(
        payload,
        passages,
        citable=citable,
        items=items,
        entries=evidence_texts,
        asked=not failed,
        refuted=refuted,
    )
    if listed:
        tally.count(listed)
        tally.record_unresolved(AGREEMENT_PRODUCER, listed)
    summary: dict[str, Any] = dict(counts)
    # Which texts printed in their writer's own words the round was shown, by passage, none
    # where the call failed: the final render counts those it prints outside them
    # (:func:`record_verbatim_unseen`, T-613).
    summary[VERBATIM_SHOWN] = (
        {}
        if failed
        else {p.id: text_digest(p.text) for p in passages if p.verbatim and not p.source_only}
    )
    summary[ANSWERS] = answers
    summary[ANSWERS_MASKED] = masked
    logger.info(
        "section agreement: %d passage(s) asked about; %d sentence(s) listed, %d rewritten, "
        "%d kept, %d listed for reading, %d not applied, %d left out, %d qualified on the "
        "ledger, %d kept on a quote standing in their source.",
        counts["passages"],
        counts["sentences"],
        counts["rewritten"],
        counts["kept"],
        counts["listed"],
        counts["not_applied"],
        counts["dropped"],
        counts["qualified"],
        counts["kept_on_quote"],
    )
    return AgreementRound(
        summary=summary, tally=tally, degradations=[*said(), *(s for s in (failed, stands) if s)]
    )


# What the record of a refusal of the round's last answer adds: no turn was left (T-717).
_NO_TURN_LEFT = "No turn was left to answer this refusal"
# What a finding first raised by the answer to the round's one retry says of itself: the
# retry was spent on the first answer's findings, all asked together, and none was left for
# this one (T-719).
ONLY_IN_THE_RETRY = (
    "Not asked: it first appeared in the answer to the agreement question's one retry, which "
    "had asked about the first answer's findings, and no retry was left."
)
_ROW_PATH = re.compile(r"sentences\.(\d+)(?:\.|$)")


def _by_place(
    violation: Violation, payload: Any, places: Callable[[Any], list[tuple[str, str]]]
) -> list[Violation]:
    """``violation`` once for each sentence the row its path names (``sentences.N``) answers,
    each named by its passage and its place (``places``), the place a sentence keeps whatever
    the row's number or shape in an answer: a finding is asked where any of its sentences was
    shown a finding of that code before (T-719). Any other finding as it is."""
    found = _ROW_PATH.match(violation.path)
    raw = payload.get("sentences") if isinstance(payload, dict) else None
    rows = raw if isinstance(raw, list) else []
    if found is None or int(found.group(1)) >= len(rows):
        return [violation]
    rest = violation.path[found.end(1) :]
    return [
        replace(violation, path=f"sentences[{passage}@{place}]{rest}")
        for passage, place in places(rows[int(found.group(1))])
    ]


def _bounded_held(
    violations: Sequence[Violation], checked: Callable[[bool], list[Violation]]
) -> list[Violation]:
    """``violations``, each finding on a held sentence no row lists that quotes the sentence
    whole as the retry showed it (``checked(True)``) given its bounded copy, the one the same
    check writes for the record (``checked(False)``, in the same order); any other as it is
    (T-736)."""
    if not any(v.path == f"[{_form(v.path)}]" for v in violations):
        return list(violations)
    bounded = {
        (shown.code, shown.path, shown.message): kept
        for shown, kept in zip(checked(True), checked(False), strict=True)
        if shown.message != kept.message
    }
    out: list[Violation] = []
    for violation in violations:
        kept = bounded.get((violation.code, violation.path, violation.message))
        # The record is the check's own bounded finding, asked or not as the loop marked it.
        out.append(violation if kept is None else replace(kept, asked=violation.asked))
    return out


def _sentence_of(uncorrected: Sequence[str]) -> str:
    """What the refusals say where the round's correction brought no answer: which reason."""
    return uncorrected[0][:1].upper() + uncorrected[0][1:] if uncorrected else _NO_TURN_LEFT


def _no_turn_left(
    violations: Sequence[Violation], payload: Any, said: str = _NO_TURN_LEFT
) -> list[Violation]:
    """``violations``, the refusals of the round's last answer, each refusing a row of
    ``payload`` saying that no turn was left to answer it (``said``) and naming the passage and the
    sentence the row was about, so a row the model raised that code refused is not lost
    without a record (T-717). Any other finding as it was, and one that is only
    recorded, which refuses nothing."""
    raw = payload.get("sentences") if isinstance(payload, dict) else None
    rows = raw if isinstance(raw, list) else []
    out: list[Violation] = []
    for violation in violations:
        if violation.code in RECORDED_ONLY_CODES:
            out.append(violation)
            continue
        found = _ROW_PATH.match(violation.path)
        row = rows[int(found.group(1))] if found and int(found.group(1)) < len(rows) else None
        sentence = str(_field(row, "sentence") or "").strip() if row is not None else ""
        # A whole-field row's finding names the one sentence it is about (T-719).
        about = [q for q in violation.quoted if isinstance(q, str) and q and q in sentence]
        sentence = about[0] if len(about) == 1 else sentence
        if not sentence or said in violation.message:
            out.append(violation)
            continue
        out.append(
            replace(
                violation,
                message=(
                    f"{safe_finding_value(violation.message.rstrip(), whole=True)} "
                    f"{safe_finding_value(said, whole=True)}; the row's sentence of "
                    f"{safe_finding_value(_form(_field(row, 'passage')))}: "
                    f"{safe_finding_value(sentence)!r}."
                ),
            )
        )
    return out


# The run summary's record of the round (``section_agreement``): the texts printed in their
# writer's own words it was shown, by passage, each as :func:`text_digest` reads it, none
# where the question failed or was not asked; and how many the final render prints outside
# them (T-613).
VERBATIM_SHOWN = "verbatim_shown"
VERBATIM_UNSEEN = "verbatim_unseen"
# Every answer of the round, the first and each retry, as parsed and whole: an object as read,
# one that could not be read as the text it was read from, each text masked as every stored
# model answer is (:func:`_masked_answer`). Shown to no model and printed in no report: the
# round's own code re-applies them (:class:`StoredAnswers`), exactly, and only where the mask
# left every answer of the round unchanged (T-736).
ANSWERS = "answers"
# For each answer of :data:`ANSWERS`, in order, whether the masking rule changed it: such an
# answer is kept as masked and is not the answer the round was given (T-736).
ANSWERS_MASKED = "answers_masked"


def without_stored_answers(run_summary: Any) -> Any:
    """``run_summary`` with the agreement round's stored answers (:data:`ANSWERS`) left out, the
    rest of it as it is: what a value check reads from the run summary as text the report
    holds never holds a model's answer to this round (T-736)."""
    if not isinstance(run_summary, Mapping):
        return run_summary
    record = run_summary.get("section_agreement")
    if not isinstance(record, Mapping) or ANSWERS not in record:
        return run_summary
    return {
        **run_summary,
        "section_agreement": {key: value for key, value in record.items() if key != ANSWERS},
    }


def _masked_answer(value: Any) -> Any:
    """An answer of the round as the run's record keeps it: each text it holds, a key as a
    value, masked by the one rule for a whole model answer (``events.safe_answer_text``), its
    shape as parsed (T-736)."""
    if isinstance(value, dict):
        return {safe_answer_text(key): _masked_answer(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_masked_answer(item) for item in value]
    if isinstance(value, str):
        return safe_answer_text(value)
    return value


class AnswerChangedByMask(ValueError):
    """A stored answer of the round the masking rule changed, or one without its flag, asked to
    be handed back: it is not known to be the answer the round was given, so no answer of the
    round is re-applied (T-736)."""


class StoredAnswers:
    """A reporter that answers the round with the answers a run's record keeps (:data:`ANSWERS`),
    in order, so the round's own code re-applies them with no model call; with none left, an
    answer of no rows. Each answer comes with its flag (:data:`ANSWERS_MASKED`), and answers are
    handed back only where the mask left every answer of the round unchanged: answers any of
    which the mask changed, or one without its flag, are refused before the round
    (:class:`AnswerChangedByMask`), so no round runs part of its way on stored answers.
    Re-application is exact. Says nothing it could not do (``degradations``)."""

    def __init__(self, answers: Sequence[Any], *, masked: Sequence[bool]) -> None:
        self.answers = list(answers)
        self.masked = [bool(flag) for flag in masked]
        for place in range(len(self.answers)):
            if place >= len(self.masked):
                raise AnswerChangedByMask(
                    f"stored answer {place + 1} of the agreement question carries no flag "
                    "saying whether the record's masking changed it: no answer of the round "
                    "is re-applied"
                )
            if self.masked[place]:
                raise AnswerChangedByMask(
                    f"stored answer {place + 1} of the agreement question was changed by the "
                    "record's masking: it is not the answer given, and no answer of the round "
                    "is re-applied"
                )
        self.given = 0
        self.degradations: list[str] = []

    @classmethod
    def of_record(cls, record: Mapping[str, Any]) -> StoredAnswers:
        """The answers of the round's record (``section_agreement``), each with its flag;
        refused before the round where any flag is set or missing."""
        return cls(record.get(ANSWERS) or [], masked=record.get(ANSWERS_MASKED) or [])

    async def ask(self, turns: list[BaseMessage], *, call: str, what: str) -> BaseMessage:
        import json

        from langchain_core.messages import AIMessage

        place = self.given
        self.given += 1
        answer = self.answers[place] if place < len(self.answers) else {"sentences": []}
        return AIMessage(content=answer if isinstance(answer, str) else json.dumps(answer))


def _shown_none() -> dict[str, Any]:
    """The round's record where the model read no passage: no verbatim text shown."""
    return {VERBATIM_SHOWN: {}}


def text_digest(text: str) -> str:
    """A text as the round's record names it: the first 16 hex digits of its SHA-256."""
    import hashlib

    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:16]


def record_verbatim_unseen(report: MalwareReport) -> None:
    """Count, on the round's record in the run summary, the texts the finished report's
    analyst render prints in their writer's own words that the round was not shown
    (:data:`VERBATIM_UNSEEN`): a text read only after the round's rewrites, the limitations
    recorded or the indicator table rebuilt; every one, where the round failed or was not
    asked. Nothing printed changes. A run whose round recorded no such set is left as it is.
    An error while counting is said on the report's degradation reasons. Never raises
    (T-613)."""
    from malspark.reporting.renderers.analyst import verbatim_texts

    summary = (report.run_summary or {}).get("section_agreement")
    if not isinstance(summary, dict) or not isinstance(summary.get(VERBATIM_SHOWN), dict):
        return
    try:
        printed = {text_digest(t.text) for t in verbatim_texts(report) if t.text.strip()}
    except Exception as exc:  # noqa: BLE001 — a count never costs the report
        logger.warning(
            "section agreement: the printed verbatim texts were not read (%s).", fault_for_log(exc)
        )
        said = (
            "The verbatim texts the analyst report prints were not counted against those the "
            f"section agreement question was shown ({type(exc).__name__})."
        )
        if said not in report.degradation_reasons:
            report.degradation_reasons.append(said)
        return
    shown = set(summary[VERBATIM_SHOWN].values())
    report.run_summary = {
        **(report.run_summary or {}),
        "section_agreement": {**summary, VERBATIM_UNSEEN: len(printed - shown)},
    }
