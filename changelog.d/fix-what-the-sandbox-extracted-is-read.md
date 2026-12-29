### Fixed

- **What the sandbox extracted by itself is read, printed and published.** A
  configuration, an address or a note's text a sandbox took out of a sample was
  only counted for the analysts, and reached the report where one of them asked
  for it and the report model copied it whole. The triage pack now reads each
  item, in every detonation, and says its addresses, its values and the head of
  each text on one line. The report prints a table of them beside the
  configuration and a note's text from the record; a note cut in the report names
  the addresses the cut part holds, and the evidence bundle prints it whole. An
  address the extraction states is an indicator row of its own source (`extracted`)
  under the one publish rule. A run whose sandbox extracted nothing is unchanged.
