### Fixed

- **`malspark analyze --max-iterations` and `--provider` hold for the whole run.** The round limit reaches every debate stage of the team, and the provider everything that reads the settings.
- **`malspark analyze` does not lose a report quietly.** A path for `--output` or `--report` that cannot be written is refused before the run starts, the evidence bundle's two files beside the report included, and a file that was asked for and not written ends the command with code 1.
- **A LangSmith key or project changed or removed in the settings holds from the next job.** A worker traces each job with that job's own; what an earlier job still had to send goes out under the earlier key.
