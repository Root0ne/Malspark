### Fixed

- **The triage pack names each ATT&CK id behind the capability rule that asserts
  it**, not in a list after all rules. Rules left out for room are counted with
  the ids they assert, and the line says over how many functions the rules were
  matched, so "0 capabilities" over one function reads as what it is.
- **The built-in YARA rules find a file extension only where it ends.** `.locked`
  and `.crypt` no longer match the start of a longer name in a program's symbols;
  as extensions they match in any case, as ASCII and as UTF-16LE.
- **A name that ordinary programs carry no longer asserts a technique alone.**
  Process injection and process hollowing ask for two names of a set, and a
  thread-context write beside a memory write, which every debugger has, is not
  hollowing; the rules for script hosts, `mshta`, `regsvr32`, download tools,
  macros, scheduled tasks, side-loading, virtual machines, credentials, tunnelling
  and ransom notes ask for the use itself or for two of their names. Four notes
  still tell a single API, tool or product name or a word of an attack, with no
  technique.
- **The packing rules match MPRESS by its section names**, not by the end of
  zlib's `compress2`.
- **Where a capability rule names a PEB read that an x64 file's code does not
  write, the anti-analysis line says so beside it.**
- **The example in the analysts' findings instruction rests on what code does**,
  not on an import.

### Upgrading

- **A YARA rule file of your own can use `several_of` and `word_end`** beside
  `patterns` and `all_of`; a file that uses neither works as before. A rule whose
  `several_of` has a string that is part of another of them is skipped with a
  warning.
