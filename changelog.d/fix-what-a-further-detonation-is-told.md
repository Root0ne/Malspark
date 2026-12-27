### Fixed

- **An agent that may ask for a further detonation is told what the platform knows of one.** The
  description of `request_detonation` now says that the operator's settings allow further
  detonations and up to how many, that the platform carries an accepted request out itself with no
  further approval step, that the sandbox is where a sample's harmful paths are meant to run, and
  which network the provider's settings state (a credential in a URL is masked), or that it is not
  known. It also says under which name and in which folder the sample stands in the guest: the
  launcher's own `sample.exe`, which a relative name reaches, where the sample is a Windows program
  and not a DLL; the path the job's own detonation showed where the provider hands the arguments
  over itself; or that it is not known. The agent decides as before.
