### Fixed

- **The STIX bundle holds no `spec_version` beside its objects**, as STIX 2.1 defines it; each object keeps its own.
- **The run record keeps an answer that was replaced before all its claims were read** (`run_summary.validation.claims_unread_replaced`).
- **An entry cited to say that something is absent is listed apart from a technique's evidence**, as "cited for an absence", in the report and every export. The API lists them in the technique's `absence_sources`.
