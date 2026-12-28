### Fixed

- **A process is known by the id its sandbox writes, under either name.** For a report that writes
  `process_id` and `parent_id`, as CAPE's does, the process view, the neutral report, and the
  registry and mutex views now state each process's id and its parent's, which read as none. A
  registry row names the processes that did what it says; for the rows that only read or open a key,
  the answer also says once how many each process is behind (`read_by`, `rows_read_only`), and where
  one process is behind them all, only there. An answer over the limit of the agent's tool answers
  goes without those rows' process ids, so they never push another row out, and says so
  (`read_row_pids`); the call's ledger entry and the report keep them. The console says "wrote to
  the registry" of a process behind a write, no longer of one that only read.
- **A stored report of a launched run states the side of each process its listing settles.** The
  launch record marked the sample's processes alone, so the others read as not said; they now read as not
  the sample's (`sample_process_tree: false`), but for a script host whose attribution to the
  launcher was not established: of it nothing is said.
- **A command line the listing does not settle is said as such.** The line under the sample's
  commands counted a process whose parent's id several processes carry as "not attributed to the
  sample"; it now says that the listing does not say whether it is the sample's.
- **A sample whose submission lost its connection is looked up, or said to be there twice.** CAPE is
  asked for its tasks of the file before the file is sent again, and the one the submission made is
  gone on with: each submission sends a random text in CAPE's `custom` field, by which its task is
  known, and where a task gives no text back, only one whose whole form agrees with the sent one is
  taken for it, and the run's record says that it may be another submission's. A generic REST
  sandbox names no such call: the file is sent once more. Whenever a
  file is sent once more after a submission that was sent, to any sandbox, Triage included, the
  run's record says that a second task may exist (`submission_note`); a job cancelled meanwhile
  sends nothing again. A submission no connection was made for sent nothing: it is waited for and
  made again, and Triage's samples are no longer searched for it, where another process's sample of
  the same file could be taken for this run's.
- **A renamed copy of the submitted file runs the sample.** A process whose whole image path is one the
  report lists a dropped file with the submitted digest at is the sample's, and so is what it
  started, also where a service or a scheduled task started it. A file name alone says nothing, and
  where only such copies are known, nothing is said of the other processes.
- **An address a sandbox lists as contacted without a flow is shown as one.** It is a host row with its
  country and AS number that says no flow, of any protocol, reaches it. The pack's capture line says
  once that a missing flow row does not mean there was no contact, and the report's indicator table
  says once on such a row that no flow row reaches it.
- **What a sandbox's fields leave open is said.** Times written as bare numbers say that their unit is
  not stated, a family taken from the sandbox names the task it comes from, and an answer that lists
  a value whose source tells written from opened only in a description, and gives none, says so once
  (`indicators_statement`).
- **Launch arguments are read task by task.** Where a sandbox opened several tasks for one submission
  and some ran the sample without the arguments, the run's record names them (`launch_by_task`, with
  how many more there are where a list is cut, `launch_by_task_cut`), and what such a task observed
  is no longer refused as a value the launch text supplied.
- **A technique tag that names no process is offered as that.** A sandbox signature that tags a
  technique and names no process says that whose act it describes is not stated, on its row, in the
  pack's line and in the judge's summary; the technique stays offered.
- **An id several processes carry names none of them in a launched run too.** What such an id started is
  not settled, and the report says that the attribution was not established, where the first process
  listed under the id was taken for all of them.
- **A later detonation's request keeps its user agent.** The platform's read of a later detonation states
  the reader that built its report (`normalised_by`), and the report reads the request's user agent where
  that reader declares it, as it does for the job's own detonation.
- **A mapped sandbox channel cut at its limit says so.** A path of a REST mapping that matches more than the
  report holds is cut there; the run's record and the channel's view say so, where only the log did.
- **Without the triage pack, whether the file is signed is unknown.** `triage.has_signature` read as "not
  signed" in a stage's condition where the pack is off, had not run or had failed; it is now `None`
  there, so `not triage.has_signature` does not hold and `triage.has_signature != True` does.
