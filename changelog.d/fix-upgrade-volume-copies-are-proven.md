### Fixed

- **The upgrade script proves each volume copy before it says the old volume can
  go.** `scripts/upgrade/rename-volumes-and-env.sh` fetches its image first,
  compares every copy with its source (entries, sizes, modes, owners and
  content) and removes a copy of its own that failed, was interrupted or does
  not match. An existing target is recognised as complete by the record an
  earlier run left or by comparison; otherwise the script stops, leaves it
  untouched and says what to do. `--keep-target` goes on past a target you want
  to keep.
