### Fixed

- **A settings import no longer replaces a value saved while its preview was
  open.** The console sends the versions the preview was made from, and the
  import answers 409 with the keys saved or reset since, as a save does; nothing
  is imported and the preview is made again.
- **The job queue signs in to Redis with every login `REDIS_URL` may hold.** A
  user or password in the URL's query and a percent-encoded password are read
  for the queue as every other Redis connection of the platform reads them, and
  so are the certificate options of a `rediss://` address.
- **An unreadable `REDIS_URL` is refused at the start without quoting it.** The
  API and the workers name the setting and what to correct; no part of the
  password reaches the log.
- **`env init` keeps the user of a `REDIS_URL`** it derives again
  from `docker/.env`.
- **A 404, a 409 or an unreadable request is no longer logged as a database
  session error.** The session is rolled back as before; a real failure is still
  logged with its traceback.
