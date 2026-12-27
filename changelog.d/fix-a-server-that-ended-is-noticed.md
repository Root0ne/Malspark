### Fixed

- **A tool server whose process ended is noticed at once.** A process the server had started could keep its output open, and every call then waited out its time limit. The server's own process is watched now: calls in flight are answered with the failure, and the next call attaches the server again.
- **A server that is attached again is asked again what it offers.** Its tool list, its declarations and its capabilities are read again, and a sample it stores at another path than before is used at that path.
