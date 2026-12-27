### Fixed

- **A part of a sandbox report the platform moved rows out of says so.** Signatures seen only in the
  generated launcher's processes stand in the channel `launcher.signatures`; the signatures view,
  the item reader, the section read by its name, the section index, the pack's lines and the
  report's limitations inventory now say how many were moved and where, instead of a bare count
  of 0. Where none is left, the console and the report model read that none is listed for the
  sample, not that none fired.
- **A network kind is named absent only where no row states it.** Where the sandbox keeps no list of
  its own for a kind (TLS, for one) and rows of another list state it, the network view, the pack's
  line and the report no longer call it not given: the view and the line say in which rows it stands.
