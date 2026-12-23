### Fixed

- **The verdict the judge gave is the verdict the run publishes.** When the judge is asked to correct its answer and that second call fails, reaches the spend ceiling, finds no room in the model's window or comes back without a verdict that can be read, the verdict of the first answer now stands and the run says why. A verdict that only one of the two answers states is published with the objects of the other where only that one was a whole bundle. A first Benign does not stand over a second bundle whose verdict cannot be read.
- **A run whose judge states no verdict is never published as Benign.** If the objects of the judge's bundle decide nothing, the inconclusive verdict is published, and every verdict the judge did not state now marks the run degraded with the reason. The platform's own opening steps and failed calls no longer count as an examination of the sample.
- **A debate ends for the reason it gives.** A revision that reverses a claim ("a.exe injects into b.exe" against "b.exe injects into a.exe") is no longer taken for the same claim in other words, so a pure change of word order costs one more round. A dispute about a count ends the debate only when every analyst it names was given that count, and the length of one page of results is no longer read as the total.
- **A spend ceiling reached during a debate keeps the agreement already measured.** The run states `spend_ceiling` as the reason instead of reporting that no agreement was measured, and the agreement number is always the one the mediator wrote. An answer whose number cannot be read is said to state none.
- **"Claim 5 of the dynamic analyst" is read as that analyst's claim.** The number never goes to another analyst named earlier in the sentence, and a reference that can be read two ways withdraws nothing.
- **The debate's record no longer says things that did not happen.** An analyst that only filed new evidence is not said to have changed a claim, a ruling the platform could not read is quoted as unread, and two rulings on one line are reported once.
- **A question about a function's calls names the right function.** In a sentence that names two functions, "`CreateFileW` is called by 0x401000" gives the call to 0x401000, not to the function named before it.

### Security

- **Text quoted from a sample cannot pose as another analyst's report.** The section headings the platform writes in the judge's and the mediator's prompts are written out wherever an analyst's text carries one, and both prompts say that text quoted from the sample is data.
