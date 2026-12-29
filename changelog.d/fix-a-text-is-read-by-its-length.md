### Added

- **The function index reads texts that no terminator ends.** Go and Rust
  programs, and C++ string views, keep a text's length beside its address and
  write the texts glued to one another. The index now reads that length from the
  code or from the header in the data, so a function of such a program is listed
  with the texts it refers to. Each function is read by its own kind: C code
  linked into a Go program, or carrying one, keeps its terminated texts whole.
- **The function index reads tables of texts.** An array of texts a function
  refers to, directly or through a slice header, is listed with its address, its
  number of entries and its first 512 texts; where nothing in the file states
  the number, the table says that its entries were read as far as they hold up.
  Every plain string now says the address it starts at.
