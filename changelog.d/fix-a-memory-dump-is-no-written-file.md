### Fixed

- **A memory region the sandbox dumped is no longer a file the sample wrote.** A sandbox's list of dropped files can hold memory regions beside files, from any process of the guest. A region now says it is a memory dump, names the process whose memory it was, and stands in a table of its own in the report, outside "Files written", the payloads and the dropped files. The agents still read every row.
- **Each dropped file says whose it is.** Where the report settles it, a row states whether its process is in the sample's process tree or outside it, for the agents and in the report's tables. Where it settles that another process wrote a path, the path is no longer described as written by the sample.
- **The triage pack counts a detonation's dropped files one way.** Where the platform's launcher left files, the dropped-files line, the section index and the directed-text step now give the same split, for example "0 files, and 13 more rows left by the platform's own launcher". Every item keeps its id.
- **The sandbox tools say what their lists are.** The dropped files, registry keys and mutexes are described as recorded from any process, and a dropped file's `kind` and `origin` as the sandbox's own unexplained labels.
- **A Triage signature without a score has no severity.** It was shown as severity 0.
