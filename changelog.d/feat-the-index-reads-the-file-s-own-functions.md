### Added

- **The function index reads the function table a Go program carries.** The names, starts and
  ends of its functions are read from the table the program itself uses, also when the program was
  stripped or the table's magic number was altered. The index says which functions are the
  program's own code, with their sizes, and how many functions have an owner the file does not
  state. A row's line names its function and says when it is own code. The table and the build
  information of another program carried inside the file are not taken for its own.

### Fixed

- **A program that states none of its functions is no longer one function to the index.** Where a
  file has neither an exception directory nor a function table, the index finds functions after
  the padding between them and names these starts as a source apart.
- **A function without a stated range is read past its first conditional branch.** The index read
  only the side a taken branch goes to, so calls and texts on the other side were missing.
