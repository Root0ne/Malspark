### Fixed

- **The static decoder tells a recovered text from one chance gives.** It counts the
  positions, keys and lengths it tried over the file and lists a text as recovered
  only where random bytes would give fewer than 0.01 texts of its length, or where
  a second text under the same key or another decoder confirms it. For a header with
  its own seed or key that code refers to, the number counts the places code refers
  to, so a short text under one is still recovered. Any other reading that code
  refers to is listed as a candidate with that number.
