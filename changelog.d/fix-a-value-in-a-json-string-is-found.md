### Fixed

- **A value alone on a line inside a string of a JSON answer is found there.** An answer that is JSON
  writes a line break inside a string as an escape, whose letter touched the value, so a citation of
  an entry that holds the value whole was asked about, and a value in JSON carried as a string of
  another JSON answer was not published. Such an answer is now also read decoded, once for each level
  it really has. A text that is not JSON is read as before, a path written from its drive on keeps
  its backslashes, and a value inside a longer run is still held by no entry. What an answer repeats
  of its own call is told apart at each level too.
- **A search that only repeats its own pattern no longer counts as holding the word.** A section is
  told which entries hold what a claim quotes. A search that found no such word, and repeats it in the
  field it was asked in, was named as an entry that holds it. A sentence that says a search for one
  word or another (`this|that`) did not find one of them is no longer asked about either.
