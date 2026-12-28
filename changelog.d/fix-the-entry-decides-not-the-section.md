### Fixed

- **A sentence of the report is not turned into a denial without a look at its
  evidence.** When the report's sections are read against each other, a rewrite that
  adds or takes back a denial is put to the model once more with the rows of the
  entries cited on either side (`agreement.entry_rows_shown`): the entry decides,
  not the other section. A sentence the model then keeps stands in every part of the
  report.
- **The family the judge decided is not taken back on an earlier debate round**
  (`agreement.rewrite_denies_judge`), and no sentence is rewritten on an open
  question alone. The run's own label for such a question ("filed as tool_failed")
  is printed as "was not established" where the sentence stays whole so.
- **A section that did not read a record is asked not to deny what it holds**
  (`section.denial_without_reading`). A wrong citation whose value stands in a
  process row of the sample is asked about a denial of that act as well.
- **The list of what limited the analysis counts dropped files and memory regions
  apart** ("1 file, 5 memory regions"), and the triage pack's section line does so
  for every sandbox.
- **A claim reaches a report section by the technique its analyst listed**, and by a
  word of its text as before. In a small context window such claims give way before
  the tool answers do, and a line says how many are not shown.
- **A technique labelled "not observed" names the cited search whose process rows show
  the act** for the models that write the report. The count is unchanged. An item of a
  further detonation states why it gives no evidence root.
