### Added

- **`GET /reports/{id}/misp-event` serves a report as one MISP event**, with its TLP and verdict tags, the ATT&CK galaxy clusters of its techniques and a `file` object for the sample. Its ids are stable per report. The event has distribution `0`, so the receiver decides how far it is shared. The signed job package carries it as `export/misp-event.json`, and the console's Export menu offers it.
- **Every export carries the report's TLP level**: STIX as the TLP 2.0 marking on every object, `/iocs` as `tlp` on each row, MISP as a tag on each attribute.
- **An IOC row, its STIX indicator and its MISP attribute name the ledger entries behind it**: `evidence_ids` on `/iocs`, `x_malspark_evidence_refs` in STIX and the comment in MISP.

### Changed

- **A report's STIX ids and timestamps are the same on every download**, so importing the bundle again creates no second copy of an object. Another run of the same sample yields other ids. A bundle stored earlier is served as stored.

### Fixed

- **A rule download loads as its kind.** A Sigma or Suricata download carries its own format's comments and separators. The default serves the drafts the report prints; `?include=all` serves every draft with its standing.
