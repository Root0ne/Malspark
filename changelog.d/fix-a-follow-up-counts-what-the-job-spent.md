### Fixed

- **The report writer's own spend ceiling holds over a job and all its follow-up
  questions.** Each question began at nothing, so any number of them could spend
  the ceiling again. A question now starts from what the reporter spent in the
  run and in the questions before it, and is refused with the ceiling's sentence
  once that has reached it.
- **A follow-up on an old job is asked for the reporter's mean answer, not its
  whole output cap.** Once the job's usage events are past their retention, the
  mean is read from the run summary, so a question the rest of the ceiling pays
  for is no longer refused.
- **A database that does not answer no longer holds a question's place.** Opening
  the connection, asking for the job's place and closing it are each held to 15
  seconds; the question is refused with 503 and can be asked again.
