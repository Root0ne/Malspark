### Fixed

- **A program a tool server started does not outlive its call.** The one-program servers end the program, and what it left running in its process group, when the call ends or its caller goes away; a child that holds the output open no longer keeps a finished answer back, and the answer says when one outside the group did. The analysis server ends the child of a reading nobody waits for, one that was about to start included, and it and the network server answer other calls while a long reading runs.
- **Old staged files are swept where samples are mounted.** The analysis and network servers sweep past the staging time limit when a reading runs or a job ends, not only when a sample is uploaded, and leave the directory of a job that is calling. A sample is put in place whole, and one already there is not written again.
- **Containers that start programs reap them.** The analysis server, the API, the worker and the one-program servers run with an init process.

### Added

- **`TOOL_TIMEOUT_SECONDS` for the one-program servers.** The compose file passes it on; unset, a run has no limit of the server's own. It is what ends a run whose caller's host or network vanished without closing the connection.
