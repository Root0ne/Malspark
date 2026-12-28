### Changed

- **A report calls TA0005 "Stealth", as the ATT&CK release it uses does.** The
  tables, the figures, the exports and the console take a tactic's name from the
  ATT&CK data Malspark ships, where they printed "Defense Evasion" before, and the
  techniques of "Defense Impairment" stand beside it. A stored report keeps the
  name it was written with, everywhere it is shown.
- **A Sigma draft joins the words of a tactic's tag with hyphens,** as Sigma 2
  does: `attack.command-and-control`. TA0005 is tagged `attack.stealth`.
