### Fixed

- **Fewer true statements are sent back to the report's writer.** An entry id with a
  note in its brackets, `[ev_0081 (function 0x4012a0)]`, counts as a citation of that
  entry, and an operand of quoted code such as `[R14+0x20]` or `[var_70h]` as none. A
  value that a sentence plainly says is not in the record ("no `x.dll` entry in the
  import table") is no longer looked for in the entry it cites. In a configuration cell
  of several parts only the literals are looked up, not the writer's own words. A path
  that the cited code joins from a root, a key and a name is not asked about. An id the
  run never issued, a mistyped id, a prompt block's name and a value no cited entry
  holds are asked about as before.
- **A file's name is an indicator whatever its extension.** A name such as `ReadMe.txt`
  that ends a path in the evidence was refused as having no file extension, while the
  whole path passed.
