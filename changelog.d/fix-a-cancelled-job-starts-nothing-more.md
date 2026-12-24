### Fixed

- **A cancelled job stops sooner.** The triage pack starts no further step after the cancel, and a step waiting for a detonation another step carries out stops with the job. A detonation whose step failed before starting it is carried out by a later step, and is recorded as not run where the job was cancelled, instead of running for ever.
