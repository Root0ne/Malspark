### Fixed

- **`env init` never replaces a secret either file holds.** A secret missing
  from `docker/.env` is taken from `bootstrap.env` when that file has it, on its
  own or inside `DATABASE_URL` or `REDIS_URL`, and generated only where neither
  file does. What the two files give of one login (a user, its password, its
  database) is joined. Where they contradict each other, or a value stands only
  on an earlier line of its key, nothing is written and the keys are named;
  setting the whole login in `docker/.env` settles it. Without `--force` the
  command names the `bootstrap.env` values a forced run derives again. Lines
  written as `export KEY=value` are kept as written by `--force`. A file that would lose
  a value or a comment is first copied beside itself
  (`<file>.before-env-init-<time>`, readable by its owner only), and `doctor`
  says when a missing secret can be taken from `bootstrap.env`. Both commands
  warn when `DATABASE_URL` has the password of `docker/.env` but another user or
  database, and when `bootstrap.env` sets a login or secret of `docker/.env` to
  another value, which `make dev-up` would use. A login in the query of a URL
  counts, and a `bootstrap.env` value of a login that is still the example's is
  derived again by `--force`.

### Security

- **`env init` prints no part of a `DATABASE_URL` you wrote.** It names the host
  and port only of a URL it derived in the same run.
- **Copies of the environment files stay out of git.** `.gitignore` covers every
  `.env.*` and `bootstrap.env.*` except the examples.
