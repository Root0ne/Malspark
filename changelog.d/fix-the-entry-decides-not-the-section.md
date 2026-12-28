### Fixed

- **A true sentence is no longer turned into a denial of what its evidence shows.**
  When the report's sections are read against each other, a rewrite that says a
  command was not run, or a name is not shown, is refused if a row of an entry the
  sentence cites settles it, and so is the same denial in any other sentence. The
  original stands after a second refusal. A denial of any other act is left to the model. The findings name the passage, the value and the entry
  (`agreement.rewrite_denies_entry`). The retry also shows the rows of the cited
  entries beside every rewrite that adds or takes back a denial.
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
- **A section's denial of a run that another part states on an entry is asked about
  with that entry's rows** where a process of the sample shows the command, and left
  out after a second refusal.
- **A claim reaches a report section by the technique its analyst listed**, and by a
  word of its text as before. In a small context window such claims give way before
  the tool answers do, and a line says how many are not shown.
- **A technique labelled "not observed" names the cited search whose process rows show
  the act** for the models that write the report. The count is unchanged. An item of a
  further detonation states why it gives no evidence root.
