### Added

- **A job may give the sandbox launch arguments.** One command line of at most 1024 characters, set by the job option `sandbox_launch_arguments`, by `--sandbox-launch-arguments` or in the console's submit dialog, is handed verbatim to a sandbox that can pass it. CAPE gets it as the `arguments` entry of its `options`, in place of one set in `submit_options`; the REST provider sends it in the form field named by `sandbox.rest.submit.launch_arguments_field`, and cannot pass it while that is empty, the default. Where the sandbox cannot pass it, the detonation goes ahead without it, the report says so and the run is marked degraded.

### Fixed

- **A dialog taller than the window scrolls inside it and keeps its actions in reach.**
