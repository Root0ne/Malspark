### Fixed

- **A technique id that ATT&CK replaced is answered with its successor.** The question to the analyst named the techniques closest to the claim's words, which could leave the successor out. It now names the successor, and beside it only techniques of the same family.
- **Fewer needless questions about a claim's technique.** A negation in brackets, or one that denies another technique ("the list does not show injection" beside a claim about native calls), no longer makes the claim read as an absence. A claim that writes its technique's name in the plural, or two words of one line of its card, now describes it.
- **A technique the judge maps and a check refuses is listed with the reason.** It left no trace in the report. It now stands among the techniques that are not published, with what the check found.
- **A row the judge copied is found when a backslash and a yes or no are in it.** A record copied with a path's backslashes written once was marked "not found there as quoted" as soon as it held a field such as `"started": true` or a zero.
