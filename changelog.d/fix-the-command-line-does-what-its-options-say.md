### Fixed

- **`malspark analyze --max-iterations` and `--provider` hold for the whole run.** The round limit reaches every debate stage of the team, and the provider everything that reads the settings.
- **`malspark analyze` does not lose a report quietly.** A path for `--output` or `--report` that cannot be written is refused before the run starts, and a file that was asked for and not written ends the command with code 1.
- **A LangSmith key or project removed in the settings is no longer used.** A worker went on tracing with the earlier job's.
