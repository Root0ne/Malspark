### Changed

- **The login lock counts attempts per account and client address, before the
  password is checked.** Somebody failing on your account from elsewhere no longer
  locks you out, attempts sent at once get no more than the maximum, and password
  confirmations have a count of their own, one per account. An IPv6 client counts as
  its /64, for the rate limiter too, so the hosts of one IPv6 LAN share a count.
  While Redis is down the lock is off, as before, and each uncounted attempt is now
  logged. The security page says what the lock does not stop.

### Fixed

- **The rate limiter runs a failing route once** and reads every
  `X-Forwarded-For` line, from the right past the trusted proxies, with or without a
  port behind their address.
- **A live feed that lost Redis closes its sockets** (code 1013), so the console
  connects again and is sent what it missed, where it used to stay open and silent.
- **A connection test runs on the stored values behind the masks**, never sends a
  mask as a credential, and shows no credential in its error text. A key a save would
  refuse as unknown is refused before anything starts. Its audit row is written whatever
  was staged, and names every address and command the staged values hold that is not the
  stored one, and every environment variable a server was given another value for: by
  name, and by its host where the value is one.
- **A connection test refuses an address HTTP clients may read differently** (one that
  cannot be parsed, or holds a backslash, white space or a control character) before
  it sends the stored credential.
- **A path of the REST sandbox no longer changes the host.** A status, report or
  capture path that is a whole address with another scheme, host or port than the base
  URL's, as written or once the task id is filled in, is refused by the connection test
  and the job, with the setting's name. A submit path may be a whole address of its own,
  without the task id in its scheme or host. The test now asks the address a job
  polls where the path has no leading `/`.
- **The job, sample and report lists read only the columns they show.**

### Upgrading

- **A REST sandbox whose status, report or capture path is an address on another host than
  `sandbox.rest.base_url` is refused.** Put both behind one host before upgrading;
  `submit.path` may still name its own.
