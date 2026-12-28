### Fixed

- **An analyst that takes a claim back in prose is asked which claim it means.** A debate round now says how a claim is taken out, and a revision that only writes "my earlier claim is withdrawn" is asked once, with its own words and the claims that would stand. A claim it does not name still stands; no claim is dropped on a reading of prose.
- **A denial that names a file in quotes or code marks is read as a denial.** "No evidence that `updater.exe` is used for persistence" used to count as a claim of persistence where the same sentence without the marks did not.
- **A number written with separators is one number wherever the values of two answers are compared.** "757,440" used to be read as 757 and 440, so the record of dropped values named parts of it. It is now named whole, is the same value as "757440" and "757 440", and is stated when a claim leaves it out while another still holds it. "1, 2" and "3,4 and 5" stay lists, "443,445" is not recorded as gone where the revision writes 443 and 445, and "1,234KB" is read by none of its parts.
- **`HKLM:\...` and `C:/...` are read as paths.** A claim that lost one left no record. Each is now a value of its claim, the same as `HKLM\...` and `C:\...`.
- **An entry id that was never issued is asked about wherever an analyst writes it.** Only claims were checked. A finding, an open question and the disputes are now asked about too, and an id of one or two digits is no longer passed over. An open question or a DISPUTES section written again in the answer takes the place of the first.
- **A publish state written once after a list of values counts for each of them.** "A and B (not published)" was read for B alone, so the writer was asked to state what the sentence says of A too. It counts where the run refuses each value in the same words.

### Removed

- **An analyst is no longer asked about a call or a string its function's listing does not show** (`isr.function_claim_unheld`). Replayed on stored runs with every listing open, the question was mostly wrong: a decompiler prints a literal as a bare address and a call through a slot or a wrapper without its name. Nothing takes its place; the function index and the function map still show the analyst what each function holds.
