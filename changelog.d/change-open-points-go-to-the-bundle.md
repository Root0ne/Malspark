### Changed

- **What the analysis left open stands in the evidence bundle, not in the report's sections.** A
  sentence that only says that code, a listing or a file's content was not read, or that a
  question such as how the file was obtained or what a routine is for has no answer, is no finding
  on the file. Once every check is done, code takes it out of the sections, or the clause at the
  end of a sentence that says so; the finding before it stays with its citations. The bundle
  lists each under "What the analysis left open", with its place, what stayed of its sentence and
  its entries, and the JSON report holds them under `open_points`. A caveat on a finding, who
  wrote the file, its family, a behaviour that is not established, what happened in a run, and a
  value or a behaviour named nowhere else stay where they are, as do the limitations, the
  recommendations and the answers to the analyst's questions. A report stored before prints as it
  did.
