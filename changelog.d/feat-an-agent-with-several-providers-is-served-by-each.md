### Fixed

- **An agent that holds several static providers can use all of them.** Each provider opens its own copy of the sample and is given that copy's path.

### Added

- **The run and the agent probe name every static provider an agent holds**: `environment.agents.<agent>.static_providers` in the run summary for an agent that holds several, and `details.static_providers` in the probe's answer, with the names each provider's tools are offered under and whether it opened.
