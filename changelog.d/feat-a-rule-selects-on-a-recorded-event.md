### Changed

- **Sigma and Suricata drafts say what was read of each value from a run.** A value
  read from its records only in another act (a key opened, a file renamed) or only of a
  process outside the sample's tree is left out, with the reason. Any other
  stays and is marked "with no matching sandbox event read" in the rule and the report,
  or as standing in the output of a sandbox or another tool where one holds its name;
  where no sandbox event was read at all the draft says so. A name or an address
  that the file's own code is cited for stays also where only another process asked
  for it, and is marked as that.

### Fixed

- **A drafted registry rule matches the value it names.** A value is selected by
  its end and a key with its closing separator, so `\Run\r` no longer matches
  `\Run\reader`.
- **No HTTP or TLS rule is drafted for a `.onion` host.** Such a request travels
  inside the anonymity network, so the draft matches the look-up of the name, unless
  the sandbox recorded the request in the clear.
