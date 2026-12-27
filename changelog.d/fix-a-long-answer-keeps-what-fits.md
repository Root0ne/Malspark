### Fixed

- **A tool answer that is too long keeps as much as fits.** Shortening one long string, or a list whose rows are large, could leave a small part of the room used and most of the answer out. Whatever its shape, an answer now fills the room it is given, the next row of a list is kept in part, and what was left out is still counted beside the place it was taken from.
- **An agent can read the rest of an answer that was cut.** `read_evidence`, which pages through the whole answer, is offered from the turn after an answer was shortened, not only once older answers were cleared from the conversation.
- **A routine whose code was read only in part is said to be.** A listing that was cut to fit no longer counts as the whole routine in the call map, in the question about listed routines and in the report's account of what was not looked at; each says how much of the code was kept.
