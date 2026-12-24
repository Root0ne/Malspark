### Added

- **A benchmark key can declare its own scoring words.** `--rules` on the benchmark `score` and `gate` commands and on blind `prepare` and `agreement` reads a table that names the verdict words from worst to best, the lowest one that counts, the states that leave the denominator and the annotations a verdict may carry. A word the table does not hold is refused, naming the row. Without a table nothing changes.
- **Agreement between scorers can be computed over such a declared scale.**
