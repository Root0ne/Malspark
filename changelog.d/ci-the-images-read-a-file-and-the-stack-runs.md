### Added

- **CI proves that a tool sidecar reads a file, not only that its image builds.** After its build, each sidecar image the native image job covers is started as it ships and asked over MCP to read one small file made during the run; the answer must name something only that file holds. The DIE image is now built and checked there as well.
- **CI runs one analysis through the whole compose stack.** A new job builds the images, brings up the documented stack, creates the first account, uploads a harmless file and follows it to a report in JSON and STIX, with a model server of its own and no outside connection. It runs on pull requests that touch the images, the sidecars or the lockfiles, and every night on `dev`.
