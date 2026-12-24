### Added

- **`GET /reports/{id}/misp-event` serves a report as one MISP event**, with its TLP and verdict tags, the ATT&CK galaxy clusters of its techniques and a `file` object for the sample. Its ids are stable per report.
- **Every export carries the report's TLP level**: STIX as the TLP 2.0 marking on every object, `/iocs` as `tlp` on each row, MISP as a tag on each attribute.
- **An IOC row, its STIX indicator and its MISP attribute name the ledger entries behind it.**

### Changed

- **A report's STIX ids and timestamps are the same on every download**, so importing the bundle again creates no second copy of an object. Another run of the same sample yields other ids.

### Fixed

- **A rule download loads as its kind.** Sigma and Suricata downloads used comments and separators only YARA reads. The default serves the drafts the report prints; `?include=all` serves every draft with its standing.
