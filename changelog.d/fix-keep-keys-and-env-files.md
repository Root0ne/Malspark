### Fixed

- **`env init` never replaces a secret either file holds.** A secret missing
  from `docker/.env` is taken from `bootstrap.env` when that file has it, on its
  own or inside `DATABASE_URL` or `REDIS_URL`, and generated only where neither
  file does. A login is taken as one, user and database with the password. Where
  the files hold parts of different logins, or a value stands only on an earlier
  line of its key, nothing is written and the keys are named. Lines written as
  `export KEY=value` are kept as written by `--force`. A file that would lose
  a value or a comment is first copied beside itself
  (`<file>.before-env-init-<time>`, readable by its owner only), and `doctor`
  says when a missing secret can be taken from `bootstrap.env`.

### Security

- **Copies of the environment files stay out of git.** `.gitignore` covers every
  `.env.*` and `bootstrap.env.*` except the examples.
