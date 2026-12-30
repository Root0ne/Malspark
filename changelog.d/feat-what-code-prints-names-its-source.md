### Added

- **A row the platform prints from the record names its entry.** Process tree, commands,
  requests, dropped files, file and registry operations, mutexes, signatures, sections,
  imports, exports, permissions, the file's own facts and the text of a ransom note say
  which ledger entry they were read in: one line where a whole table has one source, a
  column only where its rows differ.

### Changed

- **A step of the execution flow says that its entries cover the whole step.** The mark
  reads "assessed; whole step: …"; a sentence that cites entries itself
  keeps them.
- **A finding that names nothing of the run is in no export.** A technique, an indicator or
  a family with no ledger entry and no sandbox item behind it is left out of the STIX
  bundle, MISP, the ATT&CK layer, the published rows of the indicator feed and the drafted
  rules alike, and the report keeps it with the reason. Its entry is looked for first:
  for a technique, the ids written anywhere in what was said of it and the sandbox
  signatures that tag it; for a URL, also a request that states its host, with its port,
  and its path apart. The name of a family left out does not leave through the malware
  category, a text of the judge's or the summary either. The sample's own digests and the
  verdict are never withheld.
