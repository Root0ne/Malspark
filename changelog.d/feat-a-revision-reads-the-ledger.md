### Changed

- **A revising analyst can read any ledger entry from its first turn.** The
  revision request names entries by id, many of them filed by other agents, but
  the tool that reads one (`read_evidence`) was offered only once the loop had
  shortened or cleared an answer. Every debate revision, and a task another
  agent hands over that names an entry, now offers it from the start; the
  questions asked after such a loop carry the same tool list. An analyst's first
  pass sends the requests it sent before.
