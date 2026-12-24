### Fixed

- **The GoReSym tools say which Go releases they read.** GoReSym 3.4.1 finds no function table in a program built with Go 1.27 or later. The tools' descriptions now state that they read programs up to Go 1.26, and the answer for a file they cannot read names what can be behind it: not Go, packed or altered, or a later Go release.
