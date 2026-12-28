### Fixed

- **The triage pack says how far each first look went.** A code signature is "not
  verified" where nothing checked it, a packer list that names none is no proof of
  none, a YARA hit carries its rule's own description, a catalogue behaviour the share
  of benign files whose imports hold it, a technique the share its rule fires on, and
  processes and flows are counted for each sandbox task the rows name. A two-byte
  `INT 3` right after a call is no longer an anti-analysis finding.
- **The report's sections are told whose each fact is.** What the judge decided or
  rated, what analysts listed or matched rules tagged, and what the run's record holds
  stand apart from what parsers and tools read. A family only the sandbox named, and a
  verdict no judge assessed, are said to be so.

### Changed

- **The capa answer's `meta.rule_count` is now `meta.rules_matched`.** It always
  counted the rules that matched, never the rules that were run.
