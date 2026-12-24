### Fixed

- **The report's text is checked against the judge's decision**: the verdict, the family, the published techniques and the dropped ones with their reasons are shown to the report model, which may leave out a sentence that states otherwise. Each one left out is recorded whole with the reason (`agreement.judge_left_out`).
- **An answer of that check that was still refused at its last turn is recorded** in `run_summary.validation.unresolved` with the sentence it was about.
