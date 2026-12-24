### Fixed

- **A run comparison does not count a draft's missing objects.** Where either run holds only the judge's unpublished STIX draft, the section says that the draft is not compared and lists no object as added or removed. The console heads a section without rows "No rows to compare".
- **A run comparison lists what each job spent.** The amount the job's spend meter counted (`run_summary.spend.spent_usd`) stands beside the cost the provider reported, each named as what it is, with what the amount leaves out: the models without a price and the number of calls that reported no usage.
