### Documentation

- **Backups and Upgrades give one sequence that works on the shipped stack.**
  The backup covers the database, its roles, the object store with its versions
  and locks, the release and `docker/.env`; the restore recreates the database,
  loads the dump in one transaction and says how to check the result. A dump
  that was cut short is found before anything is deleted. The upgrade lets
  running jobs finish and stops the API and the workers before the source
  changes.
