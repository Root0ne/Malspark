### Changed

- **Sigma and Suricata drafts say what a run recorded of each value.** A value the
  run recorded only in another act (a key opened, a file renamed) or only of a
  process outside the sample's tree is left out, with the reason. One that only
  the file's text or code holds stays and is marked "not seen in a run" in the
  rule and the report, or "named in a run's records" where a record holds its name;
  without a recorded run the draft says so. A name or an address
  that the file's own code is cited for stays also where only another process asked
  for it, and is marked as that.

### Fixed

- **A drafted registry rule matches the value it names.** A value is selected by
  its end and a key with its closing separator, so `\Run\r` no longer matches
  `\Run\reader`.
- **No HTTP or TLS rule is drafted for a `.onion` host.** Such a request travels
  inside the anonymity network, so the draft matches the look-up of the name, unless
  the sandbox recorded the request in the clear.
