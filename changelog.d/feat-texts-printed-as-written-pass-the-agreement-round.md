### Changed

- **Statements the analyst report quotes from an analyst or the judge are checked against the rest of the report too.** Such a sentence is never rewritten: it stands on a source that supports it, or is left out of the analyst report and recorded (`left_out` on the flagged statement, with the places). One the report model disputes without naming a source it contradicts stays printed and is recorded as asked about (`agreement.listed`). The stored report, the evidence bundle and the API keep the text whole.
- **The run summary records which quoted texts the check was shown, and counts those it was not** (`verbatim_shown` and `verbatim_unseen` under `section_agreement`).
