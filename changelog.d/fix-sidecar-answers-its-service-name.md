### Fixed

- **The analysis and network sidecars answer the worker.** A sidecar served
  over streamable HTTP refused every request to its service name
  (`http://analysis-mcp:8098/mcp`) with 421 "Invalid Host header": the MCP
  SDK's DNS rebinding guard allowed loopback names only. Bound beyond loopback,
  where the bearer token is already required, a sidecar now leaves the Host
  check off; on loopback the SDK's guard stays.
