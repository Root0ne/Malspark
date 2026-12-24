### Fixed

- **`make dev-up` keeps a host-only audit anchor address out of the containers.** An `AUDIT_ANCHOR_DATABASE_URL` in `bootstrap.env` that names this machine's loopback overrode the one in `docker/.env`, and no container can reach it. It is left out and named in a warning; set the address the containers use in `docker/.env`.
- **The enrichment worker reloads on a source edit in the development stack**, as the API and the analysis worker do.

### Security

- **A pinned tool or rule set is held to the commit its tag named.** `malspark_dev.py setup` and `external` stop when the Ghidra server's or the Sigma rules' tag names another commit, and check nothing of it out.
