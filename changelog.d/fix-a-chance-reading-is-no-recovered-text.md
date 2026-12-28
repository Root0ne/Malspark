### Fixed

- **The static decoder tells a recovered text from one chance gives.** It counts the
  positions, keys and lengths it tried over the file and lists a text as recovered
  only where random bytes would give fewer than 0.01 texts of its length, or where
  a second text under the same key or another decoder confirms it. Any other
  reading that code refers to is listed as a candidate with that number.
