### Changed

- **Every workflow job has a time limit.** A hung step no longer holds a pull request for GitHub's default six hours, and a test fails when a job is added without a limit. The end-to-end job tries a slow browser install a second time before it fails.
