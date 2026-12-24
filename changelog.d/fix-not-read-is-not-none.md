### Fixed

- **A value that was not read says so, and why.** The triage pack and the tool
  answers print zero and "none" only where the whole was read. A sandbox report
  without a part (processes, dropped files, a kind of network row) reads "not
  given by the sandbox report"; a capture says how many packets' addresses it
  did not read before it speaks of endpoints; an ELF without a symbol count, a
  PE for a processor whose references are not followed, a PDF's compressed
  parts and an archive listing that stopped each say so.
- **Rule strings are found in both encodings.** The built-in YARA strings are
  searched as ASCII and as UTF-16LE, by the engine and by the fallback. A string
  that stands in very many places is listed at its first 64, and `strings_cut`
  gives the total.
- **A Sigma rule the engine cannot evaluate is named, not passed over.** More
  modifiers are evaluated as the Sigma specification says. A rule left undecided
  by a part the engine does not evaluate is counted and named under
  `not_evaluated`: it is neither "no match" nor a hit inside a `not`.
- **IPv6 conversations are listed**, and the names in TLS handshakes with them.
- **More written forms of an indicator are read.** Names with a closing full
  stop, names of five labels where the text writes a host (behind `://` or
  `Host:`, or before a port or a path), punycode suffixes, schemes in capitals,
  URLs with a user part or an IPv6 host, and registry keys under the long hive
  names. A URL whose text goes on after a comma or a semicolon is listed both
  ways, the longer one with a note; counts hold the shorter one, and so do the
  network block and the recovered values unless a decoded string is that URL as
  a whole. Dotted numbers that begin with 1 to 5, or that are part of a longer
  dotted number, are not listed as addresses, and `addresses_left_out` counts
  them and names the first 64 of each reason.
- **Mach-O answers are read per slice**, so a universal file's processors, types
  and entitlements reach the triage pack.
- **A signature that is present is called "present, not verified"** until a
  check verified it, in the report and in the console, and a PE's certificate
  table is no longer its overlay: the triage line gives its size by itself, and
  a file carved out of it says that it came from there. "Not signed" is said
  only where a signing check looked; elsewhere the signature is "not checked".
- **A constant several algorithms share is printed as "one of" them**, and one
  loose string no longer names a compiler; a format's own stamp still does.
- **A failed Ghidra call graph or function hash page is an unavailable step**,
  not an empty answer.
- **A URL's password is hidden whole in an event** when it holds a comma, a
  bracket or a single quote, and an ordinary sentence with the word "token" in
  it is no longer masked. An agent's report is cut in an event without leaving
  the head of a secret at the cut.
