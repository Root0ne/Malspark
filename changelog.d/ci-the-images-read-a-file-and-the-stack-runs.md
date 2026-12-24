### Added

- **CI proves that a tool sidecar reads a file, not only that its image builds.** After its build, each sidecar image the native image job covers is started as it ships and asked over MCP to read one small file made during the run; the answer must name something only that file holds. The DIE image is now built and checked there as well.
