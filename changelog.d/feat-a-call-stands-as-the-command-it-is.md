### Changed

- **A call that is handed texts reads as one line, in the order the code hands them over.** The note
  beside a code listing wrote such a call as a list of quoted texts, and a part made at run time as
  "not read here". It now writes `` `tool /in "a name" <made at run time>` `` under the function that
  is called.
- **The note beside a code listing names what it leaves out.** Each function listed has its own room
  for its calls, and a call, a text or a function that does not fit, or was said beside an earlier
  answer, is named by its address instead of only counted.

### Added

- **The note beside a code listing reads the numbers that are texts** (a compiler stores a short text
  as a number, which no list of strings holds), and says a called function with neither a name nor
  a text by the imports it calls.
