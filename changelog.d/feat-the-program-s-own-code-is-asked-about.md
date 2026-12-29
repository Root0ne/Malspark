### Changed

- **An analyst that reads code is told which of the program's own functions nobody
  has read.** Where the file's own function table says which functions are the
  program's, the question about unread functions names those of them that no analyst
  of the run has listed, called by a routine it read or not: the twelve that hold the
  most first, with what they hold, then up to a hundred more by address, the rest
  counted. Functions of the runtime and of libraries are left out and counted.
  Where no call is known at all, the functions of the function index are listed
  instead of nothing. A function counts as listed only where the answers the run keeps show
  its code from the start to the end. One that was asked for and is not shown so (a page, a listing
  cut for length, a form Malspark does not know) is said to be not listed whole, with the
  entries to look at, and is asked about too. The analyst still decides what to read.
- **Code that no known call reaches is listed too.** Where the file does not say which
  functions are the program's, the question also lists functions that call others and
  that nothing is known to call, since they may be called through a register, a table
  or a pointer: those that hold or lead to the most artefacts first. Where none of them
  has a place in the list, it says how many there are and which holds the most.
- **The run says how much of the program's own code was read.** The run state every
  agent reads, the report's limitations and the console's call map say how many of
  the program's own functions have no listed code or are not listed whole, and name the
  first ones; the run summary keeps the count before and after the question.
