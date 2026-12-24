### Fixed

- **A gateway error on a Triage submission no longer costs the detonation.** After an HTTP 502, 503 or 504, as after a dropped connection, the account's own samples are looked up: the sample Triage took is gone on with, and where there is none the file is submitted once more. Any other HTTP error still ends the submission at once.
- **A lookup of the account's samples that failed is not read as "no such sample".** It is asked again after a transient failure; where it still fails, the file is not submitted a second time and the failure says that whether Triage took it is unknown. A file that no connection was made for was not sent, and is still submitted once more.
- **Signatures and extracted items a Triage report holds in a form that cannot be read are stated**, with the number of rows not read, instead of reading as none.
