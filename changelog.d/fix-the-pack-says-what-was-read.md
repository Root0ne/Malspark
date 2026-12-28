### Fixed

- **The pack no longer suggests encoded text it did not find.** The line about
  decoded data says which texts its schemes cannot read and not that some may
  remain; strings an emulated routine wrote are not called decoded; and a list
  such as `output/error/progress` no longer yields a file path.
- **Command-line options are listed once.** The commands section leaves them to
  the flags section.
