### Fixed

- **A row the judge shortened is found in its entry.** For a technique the judge decides after its verdict it copies the row that shows the act, and it may write "..." for a part of it: "reg.exe (process 43, pid 531): Set value (data) ... \Parameters\Shares = 1". Such a row was told as missing, and a technique the record shows was not published. The mark is now read as what it is: something left out there. What is written still has to be one record's, and a value told in part has to be told by enough of it to say which one is meant.
- **A call listed in the function index is found as the analysts are told it.** "0x401080 calls 0x402000 with "netsh" ... "enable=Yes"" is a row of the index, and the technique is published on that entry and without a remark.
- **The report no longer says that a row is not in an entry.** It says what the check knows: "the row it copied was not found in ev_0012".
