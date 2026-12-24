### Fixed

- **A run is called degraded only for what it lost.** A triage pack step or
  reputation lookup that failed and that a later equal call of the run made good
  no longer marks the run degraded or tells the judge to weigh its confidence;
  the failed call stays on the record among the redone ones. An answer of the
  judge that was no bundle but stated its assessment whole no longer marks the
  run either: what went wrong is listed with the run's limitations.
- **The degraded banner names a fault of the judge's answer as one.** Where
  the judge's retry failed, a part of its assessment could not be read, or its
  verdict was no word the platform knows, the banner says so instead of saying
  that the run had less evidence than a full analysis.
- **A verdict the judge wrote in an unusual form is read.** A bundle sent as a
  JSON string is read as the same bundle written plain. In a second answer, a
  verdict word written in a list with its confidence, in place of the
  assessment, is that word; a number written there is no word, and the run's
  record says that it was there.
- **A cut answer in the triage pack says that it was cut.** Where the
  tool-output limit cut the answer of the reputation lookup or of a tool
  server's step, or left no room for it, the evidence entry records it and the
  pack's line says how many characters are missing.
