### Changed

- **A drafted YARA rule rests on the file itself.** The draft declares only
  strings the scan finds in the sample, and a string that stands inside another
  counts once; what is left out is counted in a comment. Where the run knows
  which functions are the program's own, the draft also matches on texts only
  those functions refer to, with a count of their own. Texts written like a
  credential, an address, a private host, a handle, an account or a user's folder,
  and texts with a launch argument or a recorded user's, host's or signer's name,
  are left out and counted by reason, never quoted. Read the rest before you share a
  rule: a name inside a sentence is not recognised. A file whose own functions are
  not known, or whose index was cut, gets no such group.
- **YARA drafts of two samples of one family load together.** The rule name ends
  in the first eight digits of the sample's SHA-256.
