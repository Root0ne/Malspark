### Fixed

- **A call nobody made is no longer called failed beside a claim.** A claim citing only calls that were not made, such as a lookup the team withholds, is noted "the claim cites only tool calls that were not made", and one citing both kinds "…that failed or were not made"; a claim citing only failed calls reads as before, and so does a stored run.
- **A reputation lookup that was not made is said to say nothing about the sample**, on the triage pack's line that gives the reason. A lookup that was made and failed keeps its words.

### Changed

- **The built-in prompts say that a hash no source knows, or that was not looked up, says nothing either way**, in place of "an unknown hash is not a clean sample". A stored built-in agent holding the former prompt is read as the built-in and runs the new text.
