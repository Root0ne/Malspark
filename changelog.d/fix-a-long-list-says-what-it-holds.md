### Fixed

- **A page of a long process list says what the whole list ran.** An answer of the sandbox's process
  view that does not show every row now names, before its rows, each kind of command line in the
  sample's process tree, with how often it ran, where its first row is and whether this answer shows
  any of its rows. Lines that differ only in a number, or in a name or path of which there are many,
  are one kind, which says the first of those names and how many there are.
- **A list of the triage pack that is not whole says so at its head.** "21 of 64 listed" stands before
  a signature's indicators, a rule's places, a list of names and every other list cut for room; a count
  behind the last item read as the next list's.
- **The report names what it counts from the sandbox.** The sentence on what was held from the sandbox
  counts domains, IP addresses and URLs by their kind instead of calling them network rows.
- **The triage pack says what each process was started with.** The sandbox's processes line gives each
  image its count and its first command lines, up to twelve kinds of them, the sample's own tree
  first, instead of every process's name, and says what it left out and which call lists every row;
  the report's writers also read which entries hold searches of the processes. In a run with
  thousands of processes the pack is much shorter.
