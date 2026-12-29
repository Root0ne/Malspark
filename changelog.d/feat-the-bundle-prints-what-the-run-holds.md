### Added

- **The report prints what a further detonation ran.** The evidence bundle lists each further
  detonation's processes by image, the sample's process tree first, with every different command line
  and how often it was recorded, and the files, registry entries, mutexes and digests its signatures
  name. More than eight lines that differ only in numbers or paths are one line with a count. Tasks
  the sandbox ran without the requested launch arguments stand apart from those it ran with them. The
  analyst report shows one line per kind of command, on about a page. A report of one detonation is
  unchanged.
- **The evidence bundle lists the program's own functions.** Where the function index of a file states
  them, each stands with its address, name, size, the number of calls it makes and its texts, read from
  the file by the platform, and the report says how many there are.
