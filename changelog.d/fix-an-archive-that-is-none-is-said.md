### Fixed

- **`archive_list` lists a plain bzip2 or xz file as it lists a gzip one.** Both were refused as an unknown format unless they held a tar.
- **A piece that only begins like an archive is said to be one.** Where a file's first bytes name a format and nothing of that format follows, as in a piece cut out of a larger file, the reader answers with the code `broken_format` and says that the first bytes are no evidence of such a file, instead of an unexplained read error or an unsupported format.
