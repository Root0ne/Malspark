### Fixed

- **An agent that may ask for a further detonation is told what the platform knows of one.** The
  description of `request_detonation` now says that the operator's settings allow further
  detonations and up to how many, that an accepted request waits for no other approval, that the
  sandbox is where a sample's harmful paths are meant to run, and which network the provider's
  settings state, or that they state none. It also says under which name and in which folder the
  sample stands in the guest: the launcher's own `sample.exe`, which a relative name reaches, the
  path the job's own detonation showed where the provider hands the arguments over itself, or that
  it is not known. The agent decides as before.
