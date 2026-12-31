### Fixed

- **A dot inside a name ends no part of a sentence.** "Nothing in loader.dll restores the
  embedded bytes at start." was read as if it stated the behaviour it denies.
- **An entry cited for an absence is no evidence root.** The place read by an entry an analyst
  cites under `NOT IN:` no longer counts as an evidence root of the technique, in the report,
  in the corroboration record or in the judge's question. The row counts it apart, as "1
  source cited for an absence".
