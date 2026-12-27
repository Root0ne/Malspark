### Fixed

- **A registry value taken from a `reg add` command is published as its key and name.** A value stated as `<key> /v <name>` is written `<key>\<name>` in the report, the indicator list, STIX, MISP and the drafted Sigma and YARA rules when the sandbox recorded that write. Without such a record, or when only a process outside the sample's process tree made the write, it is not published, and the row says so, unless an entry it cites lists that very text as a key or value. A value stated as `<key>\<name>` is now published too when the entries it cites hold it only as that command.
