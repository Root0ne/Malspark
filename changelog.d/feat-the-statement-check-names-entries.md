### Added

- **A statement of the report that names no evidence can be given its entry.** With
  `core.reporting.statement_check` on `question`, the writer of the report is
  asked which evidence entry shows each statement that names none, and up to three
  may be named for one. An entry is written behind the statement only where a second
  reading gives a row that stands in it and finds no part of the statement missing. The
  entry of a failed call, or of another detonation than the one the statement names, is
  never written. On `reading`,
  every statement is first read against the entries of the run, one that rests on an
  entry it did not name gets it, and the writer is asked about those no row was found
  for. No statement is changed or left out: one for which no entry holds stands as
  written and is listed in the evidence bundle as one without evidence, with the reason.
  The check ships off and adds report calls to the cost of a run;
  `scripts/replay/statement_round.py` counts and prices them for a stored run.

### Fixed

- **The report counts every sentence it left out.** Sentences left out of the
  capabilities, the ransom note, the recovery section, the services a sample
  stops and the answered questions are counted under their section like those of
  every other section, and a key finding is counted once.
