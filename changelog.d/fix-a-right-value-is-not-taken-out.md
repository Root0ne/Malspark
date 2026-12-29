### Fixed

- **A table row that joins several values is read value by value**, by one reading for
  the configuration and the host identifiers: "A and B", "A / B", "A with B" and a list.
  A row is left to the bundle only where the entries it cites hold none of its values;
  where they hold some, it stays in the report and the others are named beside it ("not
  borne out by the entries this row cites"). Short names listed together are found in a
  run of joined strings.
- **A value an entry holds is not taken out because another section calls it not shown**
  (`agreement.rewrite_loses_held_value`). When the report's sections are read against each
  other, such a rewrite is refused and the sentence stands; a correction that puts another
  value in its place is applied as before.
- **A sentence whose supporting quote is refused stays where the entries it cites hold
  what it states.** It was left out of the summary, the conclusion or a table cell. A value
  no cited entry holds is named at its end, and a sentence the technical analysis
  contradicts is still left out.
- **A rewrite less sure than its sentence is shown the rows of the cited entries** before
  it is given again, as one that adds a denial is.
