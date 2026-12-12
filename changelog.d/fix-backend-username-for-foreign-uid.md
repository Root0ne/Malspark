### Fixed

- **capa and FLOSS run when the containers use the host user's id.** With
  `MALSPARK_UID` set to an id the backend image has no account for (what
  `make dev-up` does on a Linux host), capa stopped with "No username set in
  the environment" and the FLOSS binary with "getpwuid(): uid not found". The
  image now sets `USER` and `LOGNAME`, which `getpass.getuser()` reads first,
  and a tool server's child (capa's) and the FLOSS run are handed them; no
  other variable of the worker's reaches them, and the image's own 10001
  account is unchanged.
