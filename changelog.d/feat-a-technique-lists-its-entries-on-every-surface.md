### Added

- **A published technique lists the same ledger entries everywhere.** The report's ATT&CK table, the STIX and MISP exports, the Navigator layer and `/reports/{id}/mitre` (`evidence_ids`) print one set: the entries the statements naming the technique cite. Sandbox items are named apart, and a technique with no entry says so.
- **A command's id in a report table is checked against the entries the row cites.** Where another entry holds the id and the cited ones do not, the report model is asked once (`report.id_not_in_cited_entry`); a row it keeps is marked beside its evidence.
