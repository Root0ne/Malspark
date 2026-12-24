### Fixed

- **A finished analysis is stored through a worker shutdown and a short database outage.** Once
  the pipeline has returned, a shutdown waits up to 10 s for its report to be stored, and a
  database that cannot be reached is tried again for about five minutes, after reading whether
  the lost attempt was stored after all. A shutdown before the pipeline has started marks the job
  failed with that reason. The answers of an enrichment are kept the same way, and
  one that is stopped part-way keeps the answers it had received. The compose file gives the
  enrichment worker 50 s to stop.
- **A run that an error stops keeps what it had produced.** Its run summary and a partial report,
  marked incomplete with the error's class and id and the step it happened in, are stored as a
  cancelled run's are. The job stays failed with its reason.
- **A worker restarting for its memory leaves the next job in the queue.** Past
  `WORKER_RSS_RESTART_MB` it takes no further job before it ends, so the job behind the last one
  waits for the new worker.
- **A job whose sample cannot be read fails and says so.** An object store that is out of reach or
  busy is asked four times, each request giving up after 15 s of silence; then, or at once when the
  sample is not there, the job fails before any model is called.
- **The live conversation keeps its numbering through a Redis interruption.** An event's number is
  never given twice and never goes back, and events whose number is already stored no longer take
  the rest of their batch with them.
- **Sample copies a killed worker left are removed within minutes.** The worker's periodic sweep
  removes them once no worker holds their job.
- **A sample is not deleted while a worker is still finishing one of its analyses.** The delete is
  refused until the worker has let go, which after a cancel takes a moment.
- **A job's `max_iterations` holds for every debate of its team**, also for a debate stage with a
  round limit of its own.
- **Enrichment finds similar samples again once long-term memory is back.** A store that could not
  be built is tried again by the next enrichment, and changed memory settings are read without a
  restart.
