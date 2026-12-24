### Changed

- **A similar case shows how similar it is.** The judge reads the similarity beside each prior case, and the report's similar samples state their distance. No case is hidden by a threshold.

### Fixed

- **A sample's function hashes follow its newest verdict.** When a completed run files the sample under another family, or its own verdict is no longer Malware, what an earlier run filed is removed, so no later sample is matched to a family the sample is no longer said to belong to. Only a verdict the judge stated in a known word, and that the run published as stated, removes anything: a run whose judge returned nothing, whose verdict could not be read, that analysed nothing or that fell back removes nothing, and neither does one that names no family. What another run filed meanwhile stays.
- **A failed load of the embedding model is tried again.** It stood for the life of the process and left long-term memory off; it now stands for ten minutes.
- **A long case is remembered whole.** A case longer than the embedding model reads at once was found by its opening alone; it is now embedded in pieces.
- **A technique only a newer ATT&CK bundle has is no candidate.** `resolve_technique` names it under `not_in_catalogue` with the release the ids are checked against, instead of suggesting an id the other checks refuse. A claimed id the index does not hold gets no alignment score instead of 0.0.
- **An ATT&CK domain MITRE's index stops listing no longer keeps the automatic update due.** It is checked once per interval like the others.
