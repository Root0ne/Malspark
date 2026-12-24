### Fixed

- **An agent that holds several static providers can use all of them.** Each provider opens its own copy of the sample and is given that copy's path, where the paths of all pointed at the first provider's copy.

### Added

- **The run and the agent probe name every static provider an agent holds**, with the names its tools are offered under.
