### Fixed

- **An upgrade no longer stops at the step that moves analyst profiles to stages** when `llm.parallel_analysts` was stored as text in PostgreSQL. A stored `false` is now read as off and `auto` as the default, instead of failing or being taken for on.
