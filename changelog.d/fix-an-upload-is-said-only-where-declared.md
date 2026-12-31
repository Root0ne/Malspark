### Fixed

- **A sample upload is said only where a declaration says a tool sends the sample.** A
  tool of a server whose listing does not say that it stays local is read as one that
  sends the sample, which every gate still goes by. The disclosure printed each call
  of such a tool as an upload that had happened. It now says that the server was given
  the sample's path so many times, what is known of where that went, that no
  declaration says whether the tools send it on, and that an upload cannot be ruled
  out, in the report's limitations line and in the evidence bundle; "nothing left this
  machine" is still not said beside such a call. The run summary keeps these calls
  under `possible_uploads`. A stored report prints as it did.
- **A persistence row says what was installed.** Every service a sandbox listed and
  every command that names the task tool became a persistence row with its technique,
  the services Windows starts in every run included. A service is a row now where the
  sandbox says it was created, and a command where it creates a scheduled task or gives
  one what to run, read as the arguments of the program that is run. The others stay in
  the table of services, tasks and commands, and the analysts' tool says which services
  were created and which were started; a call to create one that the sandbox says failed
  created none. "No persistence observed" is said only where the sandbox's answers list
  nothing that may have arranged it: not beside a service said neither created nor
  started, a command that may arrange a service, a task or a Run key's value by any
  program of the system, an autostart key without what was done to it, or a signature or
  an event rule that speaks of persistence. The console says there that the record leaves
  it open, where it said "Not found". A tool declared with the kind `sandbox_services`
  names the created ones under `created_services`; without that part none of its services
  is a row and the absence is not said.
- **A technique with an observed act behind it is not marked "rule match only".** The
  mark stood on every technique a rule asserted and no analyst claimed, also where the
  row's statement cites a recorded act of the sample's own processes. The row now names
  those entries (`observed_entries`) and carries no mark; one that rests on the rule's
  own entry, on another process, on the launch itself, on a record that does not say
  whose act it was or on a name found only inside a longer one keeps it.
