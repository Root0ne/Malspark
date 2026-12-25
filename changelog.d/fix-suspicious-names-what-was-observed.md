### Changed

- **The judge is told what each verdict says.** Suspicious needs something observed of the sample that points to malicious behaviour and is not settled, such as a packed layer that could not be read. A check nobody made, a path that was not run, an origin nobody confirmed, activity the record does not tie to the sample, or an act the program's own function explains is stated as a limit and lowers the confidence instead.

### Fixed

- **A run whose recorded answers did not read the sample is not published as Benign.** Where a run recorded answers, and every tool behind them declares that it says only which file it is, how it is laid out, who signed it or what a catalogue or a service holds, the run has not examined the sample, whatever its analysts wrote. The judge is asked once about a Benign verdict over such a run, and one it keeps is published as Suspicious with the reason "inconclusive: nothing read the sample's code, its text or its behaviour". A tool that declares nothing counts as one that read the sample.
- **An inconclusive verdict carries no confidence.** Where the platform publishes Suspicious in place of a Benign over a run that examined nothing, the report no longer prints the confidence the judge gave to Benign.
