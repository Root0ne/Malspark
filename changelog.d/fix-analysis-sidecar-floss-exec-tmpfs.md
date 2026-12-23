### Fixed

- **FLOSS runs in the analysis sidecar.** The `analysis-mcp` container's
  `/tmp` tmpfs is mounted `exec`: FLOSS's standalone build unpacks its shared
  libraries there and maps them executable, and on Docker's default `noexec`
  tmpfs it stopped with "failed to map segment from shared object". The root
  stays read-only and the tmpfs keeps its size.
