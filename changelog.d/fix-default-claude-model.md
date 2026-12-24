### Changed

- **The default Claude model is Claude Sonnet 5.6 (`claude-sonnet-5-6`).** The earlier default, `claude-sonnet-4-20250514`, was retired by Anthropic on 2026-06-15, so a new installation on the `anthropic` provider could not run. The vendored model table carries its window (1,000,000 tokens), output limit (128,000), prices and thinking rules, each with the page that documents it.

### Upgrading

- An installation on the `anthropic` provider that never named a model now uses `claude-sonnet-5-6` for the analysts and the judge. A model named in the settings, for the provider or for an agent, stays as it is; if it is `claude-sonnet-4-20250514`, name another, because the API no longer serves it. Prices and windows set by hand stay in force and apply to the model they name.
