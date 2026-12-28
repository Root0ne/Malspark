### Added

- **Each file's licence can be read by a program.** `REUSE.toml` and `LICENSES/` name the copyright holder and the licence of every file after the REUSE specification, and `THIRD-PARTY-NOTICES.md` now lists the starter files of Next.js and Alembic and the excerpts of VirusTotal's results too, with the copyright holder of each part.
- **The console's tab icon is Malspark's own mark** in browsers that ask for `/favicon.ico`.

### Changed

- **The stack runs Redis 8** (`redis:8-alpine`), whose licences include the AGPL, in place of Redis 7.

### Upgrading

- **The step to Redis 8 goes one way.** It reads the existing `redis_data` volume; once it has rewritten its files, Redis 7 no longer starts on them. Going back needs a copy of the volume from before the upgrade, or an empty volume, which loses queued jobs, live events and counters; reports are in PostgreSQL and stay. See [Upgrades](https://malspark.com/docs/upgrades/#a-stack-that-runs-redis-7).
