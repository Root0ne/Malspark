### Added

- **The function index states the lists of texts a function hands to a call.** Code that
  starts another program or puts a line together builds such a list in its stack frame.
  Each is given with the call's address, what is called and its entries in order
  (`text_lists`), for x86 and x64, for texts ended by a zero and for texts the program
  counts. An entry made by an earlier call is said by the texts that call was given, and
  one that is not certain on every path is said as not read.
- **An analyst reads those lists beside a code listing.** The note under a decompiled or
  disassembled function begins with the lists its code hands on, whole and in order, in a
  room of their own. An index larger than its evidence budget leaves out lists before
  anything else, and says how many.
