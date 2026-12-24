### Fixed

- **A sandbox signature's evidence entry carries its indicators**, each with the process it names. Where an answer has no room for all of them, the count is stated and no signature is left out. `indicators_left_out` counts the rest per signature; the same view called with `signature`, `process` or `contains` lists them, 20 per call.
