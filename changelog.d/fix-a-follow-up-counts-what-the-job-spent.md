### Fixed

- **The report writer's own spend ceiling holds over a job and all its follow-up
  questions.** A question starts from what the reporter spent in the run and in
  the questions before it, and is refused with the ceiling's sentence once that
  has reached it. Tokens of a model with no price are counted the same way for
  every question whose usage events are still stored.
- **A follow-up on an old job is asked for the reporter's mean answer, not its
  whole output cap.** Once the job's usage events are past their retention, the
  mean is read from the run summary, so a question the rest of the ceiling pays
  for is asked.
- **A database that does not answer holds no question's place.** Opening
  the connection, asking for the job's place and closing it are each held to 15
  seconds; the question is refused with 503 and can be asked again.
