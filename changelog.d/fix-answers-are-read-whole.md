### Fixed

- **An answer that says its work still runs is asked for again, wherever it says so.**
  A later chunk, a revision or a question after the loop judged an earlier call
  by the part of its answer the ledger holds; it is now judged by the whole
  answer as the tool gave it. A structure that says "running" beside a text that
  is JSON itself is read too, and a number under `phase` or `stage` leaves an
  answer open as one under `status` does.
- **A verdict bundle sent as a string inside an object is read.** Where the
  string is all the judge's answer holds (`{"answer": "<bundle>"}`), it is taken
  as the bundle. Beside any other property the judge is still asked again, so a
  draft beside the final answer is never taken for it.
- **A retry may add claims without a number.** A claim block without its number
  that states only values of its own is added, where every claim the question
  was about is answered. It no longer costs a second question for the whole answer.
  Where a claim of the answer may be the one it says in other words, the
  question is still asked again.
- **The evidence index marks an answer whose structure the byte budget dropped.**
- **A citation in the prose is no longer taken for the answer** where the JSON
  after it is cut (`As [1] says: {"verdict": …`), and reading a judge's answer
  with many unfinished assessments takes time in step with its length.
- **The `openai` adapter reads the proxy of the environment**, as the other three
  do. It used to need `LANGCHAIN_OPENAI_TCP_KEEPALIVE=0` for that.
- **A model server on this machine is asked directly by every adapter**, past the
  proxy of the environment: `localhost`, a name under `.localhost` or a loopback
  address. The `openai` adapter asks a server on the local network directly too (a
  private or link-local address, a single-label name, a container host name). For
  every other address the environment's proxy and `NO_PROXY` hold.
- **A repeat inside a loop is admitted by the spend ceiling on every model**, also
  on one that takes no output cap for a single call.
- **A mediation the spend ceiling ended says which turn was refused and why** in
  its budget record, where the running cost alone did not end it.
- **The log line of a failed report round, mediation or verdict repeats no text of
  a provider or a gateway.** It names the error's classes and the HTTP status.
- **A lost connection of the platform's own store or tool server is no longer
  taken for the model's**, and an error code such as `invalid_safety_settings` is
  read as a malformed request, not as a refusal of the content.
- **A model call's deadline says whether the pace it was sized at includes the
  prompt read.**
- **A server name the captured segment ended in is no name of the capture.** The
  capture summary and the evidence pack count it apart as read in part, and it
  is no longer published as a domain.
- **A report of several sandbox tasks places each task's processes on their own in
  every rendering**, since a process id belongs to its task, and the job
  package's Markdown and evidence bundle are rendered from the report as it is
  served. A stored process tree that cannot be read costs the other trees
  nothing.
- **A technique only negating statements point away from the sample is not
  questioned** where a tool's tagged row names a process the listing does not
  hold, and the question names the entry that tags the row.
- **Counting the independent statements behind a technique takes time in step
  with their number** where their words differ.
- **What a server lists is kept under the settings block that names it**, also
  where the platform completed the launch (radare2's program found where its
  installer puts it, a sandbox server started in the project's folder). An entry
  of radare2 now carries what its tool is, as one of Ghidra does: its import and
  string listings are read as such by the report's sections and the citations,
  and what each call does beyond answering is stated.
- **A function listing whose kind only the platform read, from what its server
  lists, is one line of the report**, as a declared one is. Where no function can
  be read out of the answer, the answer is drawn whole. An output of such a tool
  still reaches the sections whose claims cite it.
- **An image build asks again for a pinned file whose download is refused.** Up to
  five attempts with growing pauses; the digest check still decides.

### Security

- **A credential its written form marks is masked in every shown text**, wherever
  it was written: `password=<value>`, `Bearer <value>`, `host:port:user:<value>`
  and a URL whose password holds an unescaped `/`, `?` or `#`. The settings read,
  the export, the run snapshot and the error texts share the one reading. A
  password that starts as a port number does (`user:12/x@host`) still reads as an
  address and a path. A tool's `file:line:word:text`, a time stamp, an image
  digest, a public key and its token stay readable.
- **A host whose dots a rule writes as `\.` or `|2e|` is defanged in the published
  evidence**, and so is an IPv4 address written so. The blank a pattern writes as
  `\s` before such a host (`GET\shost\.example`) is not taken for a folder.
- **Only what the platform's own provider modules register is built in.** A class
  set on such a module, or registered under a built-in id before the built-ins
  are loaded, no longer passes as the platform's, and a tool that cannot be
  marked with its source and states one itself is not offered.

### Changed

- **A drive named in quotes stays readable** in a JSON text whose host paths are
  masked (`"drive \"C:\" is full"`); every path is masked as before.
