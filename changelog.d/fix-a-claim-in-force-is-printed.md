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
  claim the mediator's ruling went against, or one contested and not answered, is marked
  in doubt there and in the evidence bundle.
- **A section is shown a claim once**, not in each wording it had.
- **A section that comes back empty beside claims of its own subject is asked once
  more** (`section.empty_beside_claims`); an empty answer given again stands.
