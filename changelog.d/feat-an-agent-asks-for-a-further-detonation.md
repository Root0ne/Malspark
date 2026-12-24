### Added

- **An agent may ask for a further detonation with launch arguments it found.** Where the job's sandbox can pass them, `request_detonation` accepts the request, joins it to an identical one or refuses it with the reason. `sandbox.max_detonations_per_job` bounds how many a job makes.

### Changed

- **Every sandbox reader tool takes an optional `detonation` argument** that names which detonation to read.

### Fixed

- **The report says what the sandbox judged when it names a family in a run started through the launcher.**
