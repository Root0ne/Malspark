### Fixed

- **A tool server's `env` survives a wrong settings key.** While the stored
  variables cannot be opened with `SETTINGS_ENCRYPTION_KEY`, the settings page
  says they are there and unreadable, a save that leaves them alone keeps them,
  and one that would replace them is refused by server name. `"env": null`
  clears them on purpose.
- **An import names the server variables it could not set.** A masked `env`
  value with nothing stored behind it is still left out, and the answer's
  `warnings` now name each such variable.
