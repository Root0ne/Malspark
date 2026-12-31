### Fixed

- **A value a tool was only asked about is no record of it.** A mutex, a path, a registry
  key or a file name the analysis states is published where an entry it cites holds the
  value. An answer in plain text that only repeats the question ("No strings matching
  'X' found.") and the text of a call that failed counted as holding it. Now a plain
  answer holds a value its call asked for only on a line where the value stands alone,
  beside an address, an offset or a file's name and line number, or in a statement of code,
  and a failed call holds nothing; the refusal says what was read. The questions about a
  table row's value and the second source of an indicator read an answer the same way, and
  no question offers such an entry as the one to cite. A tool's sentence that
  says a value was found has the same form as one that says it was not, so it is not
  counted either: such a value needs an entry that lists it.
- **A rewrite that calls a value not shown is no longer refused over a failed call.** A search
  that ran into its limit names the value it looked for, and counted as an entry that shows it.
- **A value supplied by a launch is also looked for in the bytes an entry writes.** A
  registry key the file itself holds, read as bytes, is no longer refused as one that
  only the arguments of a further detonation brought in.
- **A letter of any alphabet with capitals goes on through a value.** `égate.example` no
  longer counts as holding `gate.example`. Text in a script without capitals, which is
  often written without spaces, still ends a value as a space does.
- **A table row says in words what a check found in it.** The marks beside a row's
  evidence, an execution step and a technique's status were the names of the checks
  ("report.value_not_in_cited_entry"), in the report and in the console.
- **The note under a table with a cut value no longer says that no code is cut.** A long
  line of code in a cell is cut like any other value.
