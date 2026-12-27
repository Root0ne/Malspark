### Added

- **The dropped files' appended endings are counted.** Where files a sandbox run left behind carry an ending behind a complete file name, the `sandbox_dropped_files` answer and the evidence pack's line say how many do, how many different endings there are and how often the most frequent occurs, or that one ending is common to all of them.

### Fixed

- **A drafted Sigma rule over new files selects only files recorded as created.** A file or folder the sandbox recorded only as opened, changed or renamed, or listed as dropped under another file's whole name with an ending appended, is no longer selected in `file_event`; the rule's description counts what was left out, with why. A name read in the sample itself, which no detonation shows, is still selected.
- **A name that identifies no other machine's file is in no drafted rule.** A file name the platform's launcher gave the sample, whatever folder stands before it, and one that carries one of several different endings are left out of the Sigma selections and the YARA strings. A YARA string of a file only a detonation showed is left out when the rule's check does not find it in the sample. The YARA rule's closing comment counts them.
- **A sandbox answer moved out of the evidence record keeps its detonation.** It is read as the further detonation its call asked for, no longer as the job's own, so a file name the platform gave the sample is not published as the sample's because of it.
- **An analyst's table is read by the words of its kind.** A table whose kind says it lists indicators, such as `c2_domains` or `contact addresses`, or what a ransom note says, now has its typed addresses, names and URLs read as listed and put to the publish rule; a copy of observed traffic is still not read. A table that types such values and is not read is named in the report's limitations with its kind and row count.
