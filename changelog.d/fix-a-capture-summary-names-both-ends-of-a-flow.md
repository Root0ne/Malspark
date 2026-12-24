### Fixed

- **A capture's conversation names both ends of the flow and what each sent**, in packets and bytes, wherever the capture is summarised. The record's keys are `internal`, `packets_to_peer`/`bytes_to_peer` and `packets_from_peer`/`bytes_from_peer`, with `internal_to_peer`/`internal_from_peer` and `public_senders` where they apply; records with the earlier keys still print. A capture summary in the report is at most 40,000 characters and says what it leaves out.
