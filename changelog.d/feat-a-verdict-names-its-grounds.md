### Added

- **The verdict names the entries it rests on.** The judge is asked once its verdict is settled
  which findings it rests on (`reporting.verdict_grounds`, on by default; one or two judge calls
  more a run, none once a spend ceiling is reached or where a job timeout leaves too little time).
  Each ground is one sentence with its evidence entries, the words copied from one of them that
  show it or the name none of them holds, and whether it points to harm, to a harmless program, or
  leaves the question open. Code looks the copied words and every value of the sentence up in the
  entries it names and in the platform's summary of them, and a name the judge calls absent must
  stand in none of them, each of which has to show all its rows, as for a sentence that says
  "only"; what does not hold goes back to the judge once and is then left out of the report and
  listed in the evidence bundle with the reason. Section 1 of the report prints the grounds that
  hold, those against the verdict included, each beside its copied words or the absent name, or
  says that none bears the verdict out, and counts those against the verdict that did not pass.
  The answer changes nothing of the verdict or of an export, and a run stopped while the question
  waits keeps its verdict. `scripts/replay/verdict_grounds.py` counts and prices the question over
  a stored run without sending it.
