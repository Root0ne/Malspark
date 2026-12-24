### Changed

- **`GET /health?deep=true` answers 503 while Postgres or Redis is unreachable**,
  or the sample bucket is open to anyone, and names the component in
  `unavailable`. The plain form is unchanged. A memory backend's failure is named
  by its kind; its text is in the API's log.

### Fixed

- **An object store that does not answer no longer holds up the API.** Its calls
  have connect and read limits and threads of their own.
- **Migrations run at start no longer silence the API's log.**
- **A follow-up question may cite a sandbox item the stored report cites** in a
  claim, a technique's or a capability's sources, or its prose; it was refused as
  an id the run did not issue.
- **A character a reader cannot see is written out in the report.** A direction
  override or a zero-width or blank character in a file name shows as `\x202e` in
  the Markdown, the HTML and the PDF. Persian and Hindi words, the variant characters
  of a Japanese name, joined emoji and regional flags stay as they are written.

### Upgrading

- **Point liveness probes at `/healthz`.** `GET /health?deep=true` is for readiness: it now
  answers 503 while Postgres or Redis is unreachable, and a liveness probe on it would
  restart the API for that.
