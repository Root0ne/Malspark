### Changed

- **CI tests the libraries the images ship.** The Linux test jobs install the `yara`, `tools` and `capa` extras the backend image installs, and fail if one of those libraries does not import; the macOS and Windows jobs run without them. A new job runs the PostgreSQL tests against the image the compose file pins. A push to `dev` or `main` no longer cancels the checks of the push before it.
- **A release checks its commit before it builds.** The release workflow goes on only for a tag on `main` whose required checks have succeeded, and waits up to two hours for checks that are still running. A published image version is never overwritten, and the `<major>.<minor>` and `latest` tags move only for the highest version.
- **Fuzzing covers the packet capture reader and the UPX reader**, and the nightly run fuzzes `dev` as well as `main`.

### Fixed

- **Dependabot's weekly Python and compose updates run to their end again.** The top-level-domain lists are now `data/tlds-alpha-by-domain.list` and `scripts/benchmark/tlds.list`: as `.txt` files they were read as lists of Python packages. The images built in this repository are left out of the compose updates, and the base images of the tool sidecars and of the fuzz build are now watched.

### Security

- **Known advisories in the Python and console dependencies are audited daily on `dev`**, and the dependency graph now lists the packages of every extra, so an advisory on one of the shipped file parsers raises an alert.
- **The released sdist and wheel are built in a job that cannot sign**, with the build backend held to its hashes.
- **`filelock` moves to 4.7.0**, past the release that fixes its known advisories.
