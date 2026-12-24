### Fixed

- **`make dev-up` keeps a host-only audit anchor address out of the containers.** An `AUDIT_ANCHOR_DATABASE_URL` in `bootstrap.env`, or in a shell that sourced it, that names this machine's loopback is left out, and `docker/.env`'s own is used. Where that file gives none, `AUDIT_ANCHOR=database` is left out with it: the stack starts, the audit chain is kept, and a warning says that nothing is anchored outside the database. Set the address the containers use in `docker/.env`. `make docker-up` treats such an address of the shell the same way.
- **The enrichment worker reloads on a source edit in the development stack**, as the API and the analysis worker do.

### Security

- **A pinned tool or rule set is held to the commit its tag named.** `malspark_dev.py setup` and `external` stop when the Ghidra server's or the Sigma rules' tag names another commit, and check nothing of it out.
