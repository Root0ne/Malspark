### Fixed

- **The function index reads the texts a program appends to a list while it runs.** Go code stores
  such a text's length through an operand with an index register, and its address behind a skipped
  call; both kept the length from counting. Command line options compared or appended that way were
  missing from the index, and so from the triage pack and the notes beside a listing.
