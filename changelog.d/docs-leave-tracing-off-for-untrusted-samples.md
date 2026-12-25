### Documentation

- **The security page says to leave tracing off while untrusted samples are analysed.** The tracing library writes the sample's own strings as JSON inside the worker with `orjson`, which has open advisories and no fixed release. Tracing is off by default, and with it off nothing of an analysis reaches that package.
