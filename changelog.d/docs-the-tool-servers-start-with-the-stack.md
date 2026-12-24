### Fixed

- **The tool servers' pages start them with the stack.** The identification, rule, document, container and Android servers are started with `make docker-up` (or `make dev-up`), which runs each under the user id that owns the sample copies it reads. The command the pages gave started them under another id on most Linux hosts, where they could not open a sample.
