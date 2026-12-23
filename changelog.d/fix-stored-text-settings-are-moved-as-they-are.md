### Fixed

- **A stored text value is moved as it is on either database.** The upgrade steps that carry a stored setting to its new key (the generic server's command, the Sigma and YARA rule directories, the active team, the Qdrant collection, the radare2 work directory) take the text as the operator wrote it on PostgreSQL and on SQLite, also where the text reads as a number, a list or `true`.
