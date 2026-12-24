### Changed

- **An agent can run an identical tool call again.** An answer served from an earlier entry now says so, and asking once more with the same arguments runs the tool, once per tool loop.
- **The evidence record says whether a call's tool ran.** `evidence_entries` gains a nullable `ran` column (migration `20261112000000`), served by the evidence endpoint and covered by the seal; earlier rows read as before.
