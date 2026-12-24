### Added

- **What a run could not do is measured from its record and stored on the report** (`limitation_inventory`): failed calls and what redid them, called routines with no listed code, tools not offered, missing sandbox sections, the capture window and the open questions.

### Changed

- **Section 11 of the analyst report prints that measured list, then the paragraph.** At most seven lines, each citing the entries it rests on where it has any; the evidence bundle lists every row under "Measured limitations". A report stored without the list renders as before. The report model is shown the list and asked to write only what it does not state, and the paragraph is checked against it.

### Security

- **The replay scripts escape every unprintable character of a stored run's text**, so a sample's text cannot steer the terminal. The `--json` and `--golden` files keep the raw text.
