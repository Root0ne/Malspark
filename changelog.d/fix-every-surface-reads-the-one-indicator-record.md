### Fixed

- **The report, `/iocs`, MISP, STIX and the drafted rules publish the same indicators.** Each row is decided once, with its role and type, and what each verdict publishes is declared in one table.
- **Under a Benign verdict only the sample's own digests are published, typed `benign`.** Every other value, its similarity digests included, stays listed with the reason in the report's table and in `/iocs?include=all`, and no ATT&CK technique is published. `mitre.json` lists the published techniques only, under every verdict.
