### Fixed

- **A Redis outage or restart no longer signs people out for good.** A refresh
  cookie is set only when Redis stored the token's id, so a sign-in during an
  outage lasts for its access token and the log says so. A refresh token Redis
  has no record of is answered with a 401 and revokes nothing; only the record of
  an earlier use, kept for the token's lifetime, proves a replay and revokes the
  account's sessions and keys.
