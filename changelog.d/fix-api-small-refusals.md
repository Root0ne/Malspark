### Changed

- **`POST /api/v1/system/ltm/purge` takes a signed-in admin session** and refuses
  an API key, as the other deletions of memory do.

### Fixed

- **A name, a job config or an API key's name PostgreSQL cannot store is a 422**,
  and a sandbox report whose JSON cannot be read is a 400; each was a 500.
- **A request that is refused for a broken character is told so.** Half of a
  surrogate pair in a password or any other value is a 4xx; it was a 500.
- **An audit row names the client behind a trusted proxy**, not the proxy. Where
  the address cannot be resolved, the row is written without one and the log says so.
- **Signing in takes as long for an account that does not exist as for one that
  does**, and password hashing no longer blocks the API.
- **A credential assigned inside a command-line argument is masked** in the
  console, the export and the run's settings snapshot
  (`sh -c "export API_KEY=...; run"`).

### Upgrading

- **A scheduled `POST /api/v1/system/ltm/purge` that sends an API key is refused (403).**
  Sign in as an admin and send the access token instead.
