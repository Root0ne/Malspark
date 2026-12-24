### Fixed

- **The console says why a debate closed on repeated answers.** A debate that ended because every revision repeated the answer in force was described as one whose confidence had stopped moving.

### Documentation

- **Local model servers.** A worker in the compose stack needs `compat = llama_cpp` for a llama.cpp server at `host.docker.internal`, and the server has to listen on an address a container reaches.
- **radare2.** The backend image does not hold radare2 or r2mcp; the pages say where to install them.
- **Running outside Compose** starts with the install command for the API package and the tool libraries.
- **The analysis and network servers in containers** also need `trusts_served_declaration` on in their settings block.
- **Operations.** The bucket is private without a policy, the job package holds the MISP event, and the troubleshooting table names what the worker really waits on.
- **Debate endings.** Every reason a debate can end is listed, with whether consensus is claimed.
- **The console page** describes the header, the run quality card and the technical analysis where they are drawn.
