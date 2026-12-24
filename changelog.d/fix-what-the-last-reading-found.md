### Fixed

- **The report names every part its sandbox did not give**, whether or not an
  analyst asked for that list, and says "no persistence observed" only where the
  run was given both the registry and the files, not where nothing asked for them
  or one was read only in part.
- **A revision that cites another item of a sandbox report is a changed claim**, so
  the debate goes on to weigh it.
- **A number too large for any machine costs no other value.** Where a tool, a
  sandbox or a model writes one, that field is read as not stated and the rest of
  the answer is kept.
- **A part or a field of a sandbox report with the wrong kind of value is named as
  not read**, not counted as none, and the parts beside it are read. Where the
  calls of some processes cannot be read, the API counts are "at least" and the
  registry, mutex and service views say so; a channel of a mapped report read only
  in part says in its own view how many of its rows were not read, and the section
  index marks it.
- **A file whose signature could not be looked for is "not checked", with the
  reason**, not "not signed": a PE whose header does not parse and an APK whose
  archive does not open, in the report, the triage pack and the console. A stage
  condition on `triage.has_signature` then holds neither for "signed" nor for "not
  signed".
- **Deleting a sample or a report while an enrichment or a follow-up question of it
  is stored waits for it.** The database could end one of the two with an error.

### Upgrading

- **A stage condition `not triage.has_signature` no longer holds where the signing
  check gave no answer, is switched off or could not read the file.** Write
  `triage.has_signature != True` to run the stage there too.
