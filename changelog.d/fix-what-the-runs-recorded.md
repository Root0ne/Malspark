### Fixed

- **What a detonation recorded is counted once, and the report is asked about what says otherwise.**
  The agents and the report's writers read one line with the number of processes, dropped files,
  memory regions, DNS queries, network flows, signatures and registry writes of each detonation, with
  the entry of each; a list the sandbox does not give, or that was not read whole, is said to be not
  known or not counted, which is not "did not happen". A program that ran several commands is listed
  with a count for each command. A sentence of the report that denies all file, registry or network
  records where the sandbox holds some, or gives one command the number of all its program's runs, is
  asked about with the counted fact; where no answer passes, or the number is kept, the fact stands
  behind the sentence, which stays as written.
