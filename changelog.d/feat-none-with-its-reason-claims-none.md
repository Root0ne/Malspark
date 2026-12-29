### Changed

- **A TECHNIQUE line that opens with NONE claims no technique, whatever reason follows it.** `NONE (T1497 is not asserted: the code shows no timing check)` was sent back to the analyst, because the line names an id. It is now read as written, and the evidence bundle prints the analyst's reason beside the claim (`technique_reason` in the JSON report). A line that leaves an id open, or says that one applies, is still asked about.
