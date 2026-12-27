### Fixed

- **A run stopped while its judge was at work says so.** Its report said both
  that the run was stopped before its verdict stage and that the judge was
  running. It now gives one reason: the run was stopped while its verdict stage
  was running, so no verdict was reached.
- **`MALSPARK_STAGING_TTL_HOURS` can be set for the containers.** The compose file
  hands it from `docker/.env` to the worker and to the analysis and network
  servers; unset, it stays 24 hours.
- **The enrichment worker is given the time its shutdown may take.** Storing the
  event that says an enrichment is done was not counted, and publishing it had
  no limit: the publishing is held to 10 seconds and the container's stop period
  is 70 seconds.
- **A tool server that is slow to close no longer keeps the others open** at the
  end of an enrichment: they are closed side by side.
