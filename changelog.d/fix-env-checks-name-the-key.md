### Fixed

- **`env init` and `doctor` name an empty secret and a value that no longer matches the one it is derived from**, and point to `env init --force`. An env file that cannot be read ends the command with one line that names it.
