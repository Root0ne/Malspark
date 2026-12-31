### Fixed

- **A statement is read whole.** A sentence with "..." inside a quoted text or a code span is
  one sentence, and a reason printed shortened keeps the evidence entries its cut end names.
  Both used to count as statements without evidence.
- **A part of a ransom note rests on the entry its text was found in.** A part that stands in
  the note's text no longer counts as a statement without evidence.
- **Bytes are compared by value.** `4d 5a 90 00` in a statement is held by `4d5a9000` in the
  evidence, and the other way round.
