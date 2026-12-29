### Fixed

- **A table row that joins several values is read value by value**, by one reading for
  the configuration and the host identifiers: "A and B", "A / B", "A with B" and a list.
  A row is left to the bundle only where the entries it cites hold none of its values, a
  port or an algorithm's name alone not counted;
  where they hold some, it stays in the report and the others are named beside it ("not
  borne out by the entries this row cites"). Short names listed together are found in a
  run of joined strings.
- **A value an entry holds is not taken out because another section calls it not shown**
  (`agreement.rewrite_loses_held_value`). When the report's sections are read against each
  other, a rewrite that says of the value, or of the name it stands under, that it is not
  shown is refused and the sentence stands. A denial of what was done with the value, and a
  correction that puts another value in its place, are handled as before.
- **A sentence whose supporting quote is refused stays where a statement of the technical
  analysis says the same**, and a table cell of values alone where the entries it cites hold
  each of them. Any other such sentence is left out, as before.
- **A rewrite less sure than its sentence is shown the rows of the cited entries** before
  it is given again, as one that adds a denial is.
