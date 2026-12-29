### Fixed

- **The evidence bundle prints every claim the analysts stand by**, whole and analyst
  by analyst, with its evidence, confidence and techniques and what the report's body
  lacks of it. Claims a revision carried forward were only counted, and claims the body
  touched on were not listed. An earlier wording of a listed claim is counted; the JSON
  report holds each claim (`claims_in_force`).
- **Every section of the report is written with the claims of the whole run in view.**
  A list of them, each by its opening and its entries, stands in the part of the prompt
  the sections share, so that a section does not deny what an analyst established. In a
  small context window it gives way first, and a line says how many are not listed. A
  claim that an objection of the debate names is marked with it there and in the evidence
  bundle, and where the mediator upheld the objection the list gives the reason. The mark
  does not say which side of the objection the claim is on. The ATT&CK table, the
  transcript and the judge's summary use the same words.
- **A section is shown a claim once**, not in each wording it had.
- **A section that comes back empty beside claims of its own subject is asked once
  more** (`section.empty_beside_claims`); an empty answer given again stands.
  An answer that was cut before its end or does not fit the form is not used, and the
  report says so.
