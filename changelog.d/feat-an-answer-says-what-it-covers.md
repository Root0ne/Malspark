### Added

- **A code listing says which of its calls never return.** The function index reads from
  the program's code which functions never return to their caller, and which imports it
  calls never do, and the note beside a listing names those calls: what stands directly
  behind one of them in the same block is not reached from it. Where the code leaves a
  doubt, or an exception handler of the listed function may go on behind the call, nothing
  is said.
