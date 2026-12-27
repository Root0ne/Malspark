### Fixed

- **A process is known by the id its sandbox writes, under either name.** For a report that writes
  `process_id` and `parent_id`, as CAPE's does, the process view, the neutral report, and the
  registry and mutex views now state each process's id and its parent's, which read as none. A
  registry row that changes a key names the processes that did; for the rows that only read or open
  one, the answer says once how many each process is behind (`read_by`, `rows_read_only`).
- **A command line the listing does not settle is said as such.** The line under the sample's
  commands counted a process whose parent's id several processes carry as "not attributed to the
  sample"; it now says that the listing does not say whether it is the sample's.
- **A renamed copy of the submitted file runs the sample.** A process whose whole image path is one the
  report lists a dropped file with the submitted digest at is the sample's, and so is what it
  started, also where a service or a scheduled task started it. A file name alone says nothing.
