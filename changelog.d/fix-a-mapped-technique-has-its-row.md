### Fixed

- **A technique only the judge names is published on a row that is there.** After its verdict the judge may name a technique no analyst claimed, with one entry and the row of it that shows the act. A row that was not in an entry of code was let stand with a remark, and the technique was published on an entry that did not show it. The row is now looked for in the other entries the judge was shown for the technique and in the code of the same routine, and the entry it stands in is cited; for a line of code found nowhere the technique is not published, and the report says why. A technique an analyst claimed stays with the remark, as before, and so does one named on a record of the run or on the answer of a tool nobody declared.
- **A line of code is found with the judge's words around it.** "FUN_x(a, b); (runs it for each host)" was told as not found, though the line stands in the code. The words are left aside and prove nothing: another argument, or a second call or a value that is not in the code, and the row is not found. Neither is a line that says nothing by itself, such as "return 0;" with words around it.

### Added

- **The row the judge copied is kept.** The evidence bundle prints it beside the technique, as the judge's copy and cut to its cell, so what a kept or mapped technique stands on can be checked afterwards.
