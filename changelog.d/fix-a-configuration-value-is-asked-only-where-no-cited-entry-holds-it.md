### Fixed

- **A configuration value is questioned only where no cited entry holds it.** A value written as a C string, a sign-extended constant and a registry path under another name of its hive are recognised. A value a cited entry holds only inside a longer run of letters or digits is asked about once (`report.value_inside_a_longer_token`), and a row kept after that is printed with a mark.
