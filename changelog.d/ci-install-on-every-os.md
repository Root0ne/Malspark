### Added

- **CI installs a fresh checkout on Linux, macOS and Windows.** The Platforms workflow runs the setup, `env init`, `doctor` and the stack commands' `--dry-run` on each, on Windows in PowerShell, and runs the host-side unit suites on Windows. Neither job is a required check.

### Fixed

- **The pinned third-party trees are the same bytes on every host.** `malspark_dev.py setup` and `external` switch off Git for Windows' line-ending conversion, which turned files built into the Linux images into CRLF files.
- **`malspark_dev.py` prints any path on any console.** A character the console's encoding lacks is written escaped instead of stopping the command with `UnicodeEncodeError`.
- **Generated files are written with LF on every host**: the validation-code page and the family fingerprint catalogue, whose digest now matches the file on Windows.
- **A path in Windows form is masked in error texts on any host.** In a lost tool's reason or a rule file's load error, a drive path, a UNC or device path and a `file:` URL are shown as "a path outside the project", as a POSIX path is, however the text escapes its backslashes. Some text that only looks like such a path (`\\d+\\s`, a guest's own `C:\Windows\...`) is masked with them. A path inside the checkout is shown from the project root.
- **The rule replay runs on Windows**, and reaches no network there either.

### Documentation

- **Supported systems** in the README and the quick start: Windows (native PowerShell with Docker Desktop), macOS and Linux, with the CI matrix that installs on each.
