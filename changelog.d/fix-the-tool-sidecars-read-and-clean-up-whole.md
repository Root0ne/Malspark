### Fixed

- **JavaScript, HTA and Windows Script Files saved as UTF-16 are deobfuscated.** The webcrack server read them as UTF-8 and refused them.
- **The unblob server removes an extraction that holds read-only directories**, so a firmware image no longer keeps its space until the container restarts.
- **An address lookup declares the time of every reputation service it asks**, so a slow first service does not cost the second one's answer.
