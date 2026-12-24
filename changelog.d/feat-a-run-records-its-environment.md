### Added

- **A finished run records the environment it ran in.** The run summary's `environment` block holds the worker's host and, per agent, each model with the sampling and thinking settings really sent. It also holds the tool servers the job attached, with their versions and what their tools need on the host. What a server or a provider did not state reads "not reported".
- **An answer of the analysis server's YARA, Sigma and capa tools names the rule set it ran with**, with its file count and digest.

### Changed

- **A Sigma rule corpus given as a single file is loaded**, and Sigma rules are loaded in name order.

### Fixed

- **The log line for a model states the sampling actually sent**, not a temperature the model's API drops.
