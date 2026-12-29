### Added

- **Report sections can aim below the length at which their model costs more.** Some models bill every token of a request higher once its prompt passes a length. With `core.reporting.sections_aim_at_price_step` on, a section whose request would pass it is given a selection of its material that stays below. The setting is off by default, and a model without such a step or without a price is asked as before.
