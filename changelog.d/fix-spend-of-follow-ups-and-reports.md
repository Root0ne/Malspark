### Added

- **A follow-up question's cost is stored with it.** The follow-up's row states what it cost, and a later question on the same job counts it.

### Fixed

- **A follow-up question counts against the job's spend ceiling.** It starts from what the run and every earlier follow-up spent. When what is left does not pay for the question, nothing is sent and the request is refused (409) with what was spent, the ceiling and what the question needs. Questions on one job are answered one at a time while a ceiling is set, and one API process asks at most four at once; each holds a database connection of its own meanwhile, and a question whose connection cannot be opened is refused (503). Without a ceiling nothing changes.
- **A verdict or report call that does not fit its reserve is made on what is left.** Its answer is held to an even share of the money left for the calls still to come, and it is refused only when that does not pay for the smallest answer. A refused call no longer keeps its share from the sections after it, and one refused section no longer ends the rest.
- **The run summary names where the ceiling was met.** `run_summary.spend.exhausted_stage` and the degradation reason say so when only the verdict and the report were left to write.
- **An answer that was thrown away and asked again counts once against an agent's own ceiling.**
- **An answer whose correction cannot be had is kept.** Whenever its correction brings no answer (an empty reply is none), a report section, the narrative, the question round and the section agreement question keep the answer already paid for, with its findings, and the reason printed is the true one. Three things end the round instead: a cancellation, an error of the program outside the model call, and a request the provider calls malformed (HTTP 400 or 422 that names neither a full window, nor the account, nor a refusal of the content). An answer that breaks its schema is still not used, and the degradation reason says whether the correction was asked and why none came.
- **A verdict whose correction the spend ceiling stopped names the ceiling.** The judge's first answer stands, and the degradation reason says whether the correction was not made, was asked without an answer, or failed and was not repeated. Where the judge's first request failed and the ceiling refused its repeat, the reason names the ceiling after the failure.
- **The report says why it has no summary.** The reason names the spend ceiling, the failure of the round, or an answer that did not fit its schema; it used to name the schema for all three.
- **A model list moves on where a provider refuses the content with HTTP 422**, as it does for a refusal sent with 400.
- **A request asked again after a dropped connection or a rate limit is held to the ceiling again.** Several cut streams of one call could together cost more than was left. Where what is left does not pay for the repeat, the original error stands, and an agent's tool loop writes its answer from what it gathered.
- **A cancelled follow-up question leaves what it cost.** The calls it had made are recorded and counted by the next question.

### Upgrading

- The API's database gains three nullable columns, `job_follow_ups.spent_usd` (revision `20261223000000`), `evidence_entries.embedded_text` (revision `20261224000000`) and `evidence_entries.ran` (revision `20261112000000`): run the migrations as usual. Follow-ups answered before it state no cost; their spend is read from the job's usage events while those are kept.
