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
