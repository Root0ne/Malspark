### Fixed

- **Fewer claims are asked whether they describe a technique they plainly describe.**
  The check now also reads the entry the claim cites, where a rule or a
  signature names that technique and the claim says what the row is called; the
  calls the API catalogue lists for the technique; what the shipped string rules
  match; and what other technique cards say of it. "Loads its modules with
  LoadLibrary" is no longer asked under Shared Modules. A claim that only repeats
  a rule's tag is still asked. The judge's technique question reads the same.
  For every technique the check also reads the words ATT&CK's own description and
  detection text use for how it is done, stored without a sentence of them in
  `data/attck_technique_words.json`: "vssadmin delete" is no longer asked under
  Inhibit System Recovery, nor "WMI" under Windows Management Instrumentation.
- **A claim asked whether it describes its technique is no doubt a reader is given.**
  The check matches terms, and a true claim may use none of them. Its findings are
  recorded and counted as before; the report, the run summary's text, the command
  line and the console say how many there are, and no longer list them or print
  them beside a published technique.
- **A technique claim may cite any entry the run issued.** An entry another
  agent's call produced is the run's evidence, and a technique claim citing it is
  no longer told that it cites none. An id cited in brackets in the claim's
  sentence counts too.
- **A sandbox item written without its detonation is read where only one can be meant.**
  `proc:84` is read as `d2/proc:84` where only the second detonation holds it, or
  where the claim names that detonation. Where it stays open the question names
  the item's id in each.
