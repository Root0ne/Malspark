### Fixed

- **A dot inside a name ends no part of a sentence.** "Nothing in loader.dll restores the
  embedded bytes at start." was read as if it stated the behaviour it denies.
- **An entry cited for an absence is no evidence root.** The place read by an entry an analyst
  cites under `NOT IN:` no longer counts as an evidence root of the technique, in the report,
  in the corroboration record or in the judge's question. The row counts it apart, as "1
  source cited for an absence".
- **A corrected finding on a `WITHDRAW` line is asked about.** An answer that only withdrew
  claims, with the finding in their place on the same line ("wrong host. Corrected finding: …")
  or with one field under it, was taken as whole and the finding was lost.
