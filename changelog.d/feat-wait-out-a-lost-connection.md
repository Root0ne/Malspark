### Added

- **A run outlives a connection that is gone for some minutes.** After its usual attempts a model call goes on asking at growing pauses until the connection is back, for `core.llm.connection_wait_seconds` in all (1800 by default, 0 for the short retry alone), and so do the sandbox's status poll, report and downloads, whose own time limit does not run meanwhile. The wait never outlasts the time limit of the loop or call it is in, and a cancel ends it at once. The job's progress says when it begins and how it ended, and the run summary lists it. A model list first asks every model on it, so one that can be reached answers at once. A server on this machine, and one on the local network that is not running, is not waited for; an HTTP status, a refusal and a server that stays silent are treated as before.

### Fixed

- **A connection that is dead while a request is under way is noticed in two minutes.** Every provider's client now sets `TCP_USER_TIMEOUT` beside keepalive for a hosted address, where the system offers it: keepalive alone is silent while sent data waits to be acknowledged, which the system retries for about a quarter of an hour. A model that is only slow is not cut off. An address on this machine or the local network has keepalive alone, since a busy server there may leave a request unread for longer.
- **A connection to a provider that is not made in time is tried again**, as one that is refused is, and is no longer taken for a server that went silent. The Gemini adapter's calls follow the same rule for a failed connection.
