### Fixed

- **The same evidence gives the same choice of what a report section is shown.** Where a section's evidence was longer than the room its request has and two claims or rows were worth the same, the one shown could differ from one start of the program to the next. The choice no longer depends on the order Python keeps a set in.
- **A text in Cyrillic, Chinese or another script is known by its own letters.** Texts were compared by their Latin letters and digits, so every long text without any counted as the same one, and a report section could be told that a note it was not shown stands elsewhere in its request because another note did. A quotation in such a script is now looked for in the evidence as well.
