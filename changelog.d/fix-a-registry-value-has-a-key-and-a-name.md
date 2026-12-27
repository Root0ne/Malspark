### Fixed

- **A registry value taken from a `reg add` command is published as its key and name.** A value stated as `<key> /v <name>` is written `<key>\<name>` in the report, the indicator list, STIX, MISP and the drafted Sigma and YARA rules when the sandbox recorded that write. Without such a record it is not published, and the row says so.
- **A piece of a command line is no longer published as a file, folder, task or mutex.** `a.exe /y` or `schtasks /create /tn x` is refused with the reason; a value the command holds as one argument is published as before.
