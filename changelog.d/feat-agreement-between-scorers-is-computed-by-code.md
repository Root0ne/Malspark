### Added

- **The agreement between blind scorers is computed by code.** `python scripts/blind/run.py agreement SHEET SHEET ...` prints the percentage agreement, Cohen's, weighted and Fleiss' kappa, Krippendorff's alpha, and each pair's confusion matrix and disagreements; `--json` prints them as data.
