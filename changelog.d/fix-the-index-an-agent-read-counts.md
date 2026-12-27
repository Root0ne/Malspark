### Fixed

- **The report is told which function index was read, by whom and in what form.**
  Where the triage pack's own index entry keeps no rows (the evidence byte
  budget), an index an agent read itself, as a table or one routine at a time,
  now counts: the run state, the report writer's facts and the check of a denied
  name say its entries, its reader, whether it covers the index and what that
  form lacks. "No function index was read" is said only where none was. It
  holds for every server that declares a `function_index` tool.
- **A call one function index answer lists is no longer denied from another.**
  Where several answers list different routines or calls, all are read and each
  call is cited to its own answer. An answer that marks itself a page or a cut
  (`truncated`, a next page, another count of rows) is never called the whole
  index.
- **An answer about one routine no longer takes the place of the whole index.**
  The report's coverage line and the facts it cites name the entry that lists
  the rows.
