### Changed

- **A report section is told which ledger entry each row it is shown came from.** A captured tool answer, a packer check, a capability count and each listed technique end with the entries they were read from, and a row whose entry the report cannot name says so. A citation the report cannot accept is asked about with a way out that fits: cite the entry the sentence was read from where one was shown, or leave the citation out where the source is not named.

### Fixed

- **A file name such as `src/main.rs` is no longer handed to the agents as a domain.** A name whose two-letter ending is both a country's and a file's extension is read by the text around it. One that stands only at the end of a file path is left out of the domains and given in `file_names_left_out`; one that stands alone stays a domain, and `may_be_file_names` says that it may be a file's name. A name behind a scheme, or one outside a file path that has a port or a path of its own, is a domain as before; a number after a name at the end of a file path is read as a line of that file, not as a port. This is what `iocs_from_text` and `iocs_from_file` answer; the report's own readers of hosts, which defang and check them, read as before.
- **Only a network value a sandbox or a capture recorded is called observed** in what the summary's writer is shown; a value read from text, or listed by an analyst alone, says that.
- **A sentence about a function nobody calls says how much was read.** Where the function index lists only a part of the routines, the clause added to the sentence speaks for those; where no index was read, it says that instead of stating that no call is listed.
