### Added

- **A finished run records each detonation's sandbox run.** One row per detonation says who asked for it, with which launch text and whether the sandbox passed it on, the provider and task id, what the sandbox states of the run, and whether a report came back or why not. The rows are `detonations` in the run summary's `environment` block. Each holds the SHA-256 and size of every raw report part, so two runs can be shown to rest on the same sandbox report. A fact the provider did not state reads "not reported".
