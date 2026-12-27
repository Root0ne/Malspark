### Fixed

- **A run stopped while its judge was at work gives that one reason.** Its report
  and run summary say it was stopped while its verdict stage was running, so no
  verdict was reached; "before its verdict stage ran" is said only of a run
  whose judge never began.
- **`MALSPARK_STAGING_TTL_HOURS` can be set for the containers.** The compose file
  hands it from `docker/.env` to the worker and to the analysis and network
  servers; unset, it stays 24 hours.
- **The enrichment worker is given the time its shutdown may take.** Publishing
  the event that says an enrichment is done is held to 10 seconds and counted,
  as is storing it: the container's stop period is 70 seconds.
- **The tool servers of an enrichment are closed side by side**, so one that is
  slow to close leaves the others their time.
