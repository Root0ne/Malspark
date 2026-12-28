### Added

- **Each file's licence can be read by a program.** `REUSE.toml` and `LICENSES/` name the copyright holder and the licence of every file after the REUSE specification, and `THIRD-PARTY-NOTICES.md` now lists the starter files of Next.js and Alembic too.
- **The console's tab icon is Malspark's own mark** in browsers that ask for `/favicon.ico`.

### Changed

- **The stack runs Redis 8** (`redis:8-alpine`), whose licences include the AGPL, in place of Redis 7. It reads the existing `redis_data` volume; once it has rewritten its files, Redis 7 no longer starts on them. See [Upgrades](https://malspark.com/docs/upgrades/#a-stack-that-runs-redis-7).
