### Added

- **`validation.feedback = record_only` records every finding without asking the agent to correct it.** Every check still runs and each answer stands as written. The default, `feed_back`, is unchanged.

### Fixed

- **A finding nobody was shown is marked not asked**, in the run summary and in what the judge is told. It could read as one the analyst had been asked about and kept.
- **The STIX export says only that the judge was not asked about an object**, without a reason the run's record does not hold.
