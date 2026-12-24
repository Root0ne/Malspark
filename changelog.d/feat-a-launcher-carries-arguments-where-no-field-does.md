### Added

- **Launch arguments reach Triage, whose submission has no field for them.** The platform submits an archive with the sample and a small PowerShell launcher that starts it with the arguments; on a public sandbox that archive is public. Only a Windows program that is not a DLL is launched this way; for any other sample the request is recorded as not honoured. `sandbox.triage.launcher_for_arguments` (default on) turns it off, and a plug-in provider can declare the same through `SandboxCapabilities.launcher`.

### Changed

- **Every process and flow row of a sandbox that reports tasks names its task** (`task` on a process the sandbox tools list, `platform_task` in the stored report).
- **CAPE is sent the arguments also for a package whose documentation does not say that it reads them**, and the record notes that.

### Security

- **A sandbox's failure text is logged and kept without the job's launch arguments**, as sent, JSON-escaped or percent-encoded. A value under four characters is not masked, nor is one in another encoding.
