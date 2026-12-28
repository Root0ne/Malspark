### Changed

- **An analyst that reads code is told which of the program's own functions nobody
  has read.** Where the file's own function table says which functions are the
  program's, the question about unread functions lists every one of them that no
  analyst of the run has listed, called by a routine it read or not, those that hold
  the most first. Functions of the runtime and of libraries are left out and counted.
  Where no call is known at all, the functions of the function index are listed
  instead of nothing. The analyst still decides what to read.
- **The run says how much of the program's own code was read.** The run state every
  agent reads, the report's limitations and the console's call map say how many of
  the program's own functions have no listed code and name the first ones; the run
  summary keeps the count before and after the question.
