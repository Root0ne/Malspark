### Fixed

- **A tool server whose process ended is noticed within seconds.** A process the server had started could keep its output open, and every call then waited out its time limit. The server's own process is watched now: once it ended and a ping gets no answer, calls in flight are answered with the failure, and the next call attaches the server again. A server that goes on after the launcher it was started with has ended stays in use.
- **A server that is attached again is asked again what it offers.** Its tool list, its declarations and its capabilities are read again, and a sample it stores at another path than before is used at that path.
- **An agent that waits for a task is told how long such tasks took.** When a call gives the same pending answer several times in a row, the line that says so adds how long earlier calls of that tool in the same run took to their finished answer, where any did, and how long this one has waited. No call is refused for it.
