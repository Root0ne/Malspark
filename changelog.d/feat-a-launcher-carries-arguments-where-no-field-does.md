### Added

- **Launch arguments reach a sandbox that has no field for them.** For such a provider the platform submits an archive with the sample and a small PowerShell launcher that starts it with the arguments.

### Changed

- **Every process and flow row of a sandbox that reports tasks names its task.**
- **CAPE is sent the arguments also for a package whose documentation does not say that it reads them**, and the record notes that.

### Security

- **A sandbox's failure text is logged and kept without the job's launch arguments**, as sent, JSON-escaped or percent-encoded. A value under four characters is not masked, nor is one in another encoding.
