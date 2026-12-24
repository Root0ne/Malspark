### Added

- **An agent may ask for a further detonation with launch arguments it found.** Where the job's sandbox can pass them, `request_detonation` accepts the request, joins it to an identical one or refuses it with the reason. `sandbox.max_detonations_per_job` (default 4, the job's own detonation included) bounds how many a job makes; each one submits the sample to the sandbox again. The report shows each later detonation in tables of its own, and its item ids carry its name (`d2/proc:84`).

### Changed

- **Every sandbox reader tool takes an optional `detonation` argument** that names which detonation to read.

### Fixed

- **The report says what the sandbox judged when it names a family in a run started through the launcher.**

### Upgrading

- **On a sandbox that can pass launch arguments, a job may now submit its sample up to four times.** Set `sandbox.max_detonations_per_job` to 1 to keep one.
