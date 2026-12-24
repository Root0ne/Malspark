### Fixed

- **A debate revision keeps every claim it does not write again.** A claim no objection speaks to is replaced only by one that restates it with every address, host, path, file name, hash and quoted name it states, or that corrects one of these other than a code address; otherwise it stays in force, marked carried forward, unless it is withdrawn.

### Added

- **`scripts/replay/remerge_revisions.py` merges a stored run's revisions again** and prints per analyst and round what was restated, carried and withdrawn. It calls no model.
