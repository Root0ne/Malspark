### Added

- **Each statement of the report can be held to the evidence.** With
  `core.reporting.statement_check` on `question`, the writer of the report is
  asked about the statements that name no evidence entry; on `reading`, every
  statement is first read against the entries of the run, one that rests on an
  entry it did not name gets it, and the writer is asked about the rest. A
  statement that stays without evidence is left out of the report and listed in
  the evidence bundle with the reason. A sentence its writer corrects or cuts needs
  a row that shows the new one and keeps every name the evidence holds; a second
  reader is then shown both wordings, not told which is new, and says which one the
  evidence bears out; where it cannot tell, the first stands. Up to three entries may be named for one sentence. No sentence goes
  until a second reading, with the nearest rows of the whole evidence, finds nothing for
  it either; where that reading fails, the sentence stands and the report says so. The verdict, the severity, the family and the
  category are never left out, the limitations only where the evidence says
  otherwise. The check ships off and adds report calls to the cost of a run; `scripts/replay/statement_round.py` counts and prices them
  for a stored run.

### Fixed

- **The report counts every sentence it left out.** Sentences left out of the
  capabilities, the ransom note, the recovery section, the services a sample
  stops and the answered questions are counted under their section like those of
  every other section, and a key finding is counted once.
