### Fixed

- **A debate revision keeps every claim it does not write again.** A claim is replaced only by one that restates it, its addresses included; otherwise it stays in force and is marked carried forward.

### Added

- **`scripts/replay/remerge_revisions.py` merges a stored run's revisions again** and prints per analyst and round what was restated, carried and withdrawn. It calls no model.
