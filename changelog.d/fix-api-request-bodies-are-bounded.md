### Fixed

- **Every request body has a bound, held while it is read.** A body over it is
  answered with a 413 that names the setting, before anything is parsed and
  before the caller is authenticated. The default is the new setting
  `request_body_max_bytes` (1 MiB); the routes that carry settings documents take
  at least 8 MiB. Uploads keep their own bounds.

### Upgrading

- **The API container has a 4 GB memory limit in the compose file.** Raise
  `mem_limit` and `memswap_limit` of `backend-api` together if yours needs more.
