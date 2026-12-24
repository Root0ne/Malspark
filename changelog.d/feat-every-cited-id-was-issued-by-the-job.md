### Added

- **Every cited evidence id is checked against the ids the job issued**, in an analyst's claim, its sentence and its sandbox item ids included (`isr.unissued_evidence`), in a report section and in the verdict (`verdict.unissued_evidence`). One the job never issued is asked about once.
- **A technique id written in a claim's sentence is checked against the ATT&CK catalogue** and the sample's platform, as the claim's own technique is.
