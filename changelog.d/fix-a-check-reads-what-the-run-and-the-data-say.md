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
  Inhibit System Recovery, nor "a WMI query" under Windows Management
  Instrumentation. A short form such as "WMI" or "TLS" counts only beside one more
  word of its technique.
- **A claim asked whether it describes its technique is no doubt a reader is given.**
  The check matches terms, and a true claim may use none of them. Its findings are
  recorded and counted as before; the report, the run summary's text, the command
  line and the console say how many findings there are and that their full text is
  in the run summary JSON, and no longer list them or print them beside a
  published technique.
- **A technique claim may cite any entry the run issued.** An entry another
  agent's call produced is the run's evidence, and a technique claim citing it is
  no longer told that it cites none. An id cited in brackets in the claim's
  sentence counts too. An id issued to another agent only after the answer arrived
  is asked about.
- **A sandbox item written without its detonation is completed where only one can be meant.**
  `[proc:84]` in a claim becomes `[d2/proc:84]` where only the second detonation
  holds it, or where the claim names that detonation, so the item counts as the
  claim's source everywhere it is read. Where it stays open the question names
  the item's id in each.
