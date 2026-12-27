### Fixed

- **A process is known by the id its sandbox writes, under either name.** For a report that writes
  `process_id` and `parent_id`, as CAPE's does, the process view, the neutral report, and the
  registry and mutex views now state each process's id and its parent's, which read as none. A
  registry row that changes a key names the processes that did; for the rows that only read or open
  one, the answer says once how many each process is behind (`read_by`, `rows_read_only`).
- **A command line the listing does not settle is said as such.** The line under the sample's
  commands counted a process whose parent's id several processes carry as "not attributed to the
  sample"; it now says that the listing does not say whether it is the sample's.
- **A sample whose submission lost its connection is looked up, or said to be there twice.** CAPE is
  asked for its tasks of the file before the file is sent again, and the one the submission made is
  gone on with. A generic REST sandbox names no such call: the file is sent once more, and the run's
  record says that a second task may exist (`submission_note`). A submission no connection was made
  for sent nothing: it is waited for and made again, and Triage's samples are no longer searched for
  it, where another process's sample of the same file could be taken for this run's.
- **A renamed copy of the submitted file runs the sample.** A process whose whole image path is one the
  report lists a dropped file with the submitted digest at is the sample's, and so is what it
  started, also where a service or a scheduled task started it. A file name alone says nothing.
- **An address a sandbox lists as contacted without a flow is shown as one.** It is a host row with its
  country and AS number that says no flow reaches it, and the words for an address without a flow
  row say that a missing row does not mean there was no contact.
- **What a sandbox's fields leave open is said.** Times written as bare numbers say that their unit is
  not stated, a family taken from the sandbox names the task it comes from, and a signature's value
  without a description says that it does not tell written from opened.
- **Launch arguments are read task by task.** Where a sandbox opened several tasks for one submission
  and some ran the sample without the arguments, the run's record names them (`launch_by_task`), and
  what such a task observed is no longer refused as a value the launch text supplied.
- **A technique tag that names no process is offered as that.** A sandbox signature that tags a
  technique and names no process says that whose act it describes is not stated, on its row, in the
  pack's line and in the judge's summary; the technique stays offered.
- **An id several processes carry names none of them in a launched run too.** What such an id started is
  not settled, and the report says that the attribution was not established, where the first process
  listed under the id was taken for all of them.
