# Contributing

Thank you for helping with Malspark. This page is the short version; the
development guide in [Development](https://malspark.com/docs/development/) has the
details.

## Before you start

- Discuss a substantial change in an issue first, so the design is agreed
  before the work is done.
- Security problems go through
  [private vulnerability reporting](SECURITY.md), never a public issue.
- Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Workflow

1. Branch from `dev` and open the pull request against `dev`. Only a
   promotion PR targets `main`.
2. Keep the change focused; a refactor and a feature are two PRs.
3. Run the gates locally before pushing: `make lint format-check typecheck`,
   `uv run pytest tests/`, and in `apps/web` the type-check, lint and unit
   tests. Run the named Playwright spec for any console area you touched.
4. Add or update tests for the behaviour you change, and a changelog entry when
   a user would notice: a fragment file under `changelog.d/`, not an edit to
   `CHANGELOG.md` (see `changelog.d/README.md`). Promotion folds the fragments
   into Unreleased with `python scripts/changelog/fold.py`.
5. Fill in the pull request template. `main` and `dev` take changes only
   through a pull request whose required checks are green: lint and types, the
   Python suite, the Qdrant tests, the console's build and end-to-end tests,
   Semgrep, CodeQL and the dependency review. The other jobs are not required,
   but a red one needs an explanation. A maintainer reads and merges every
   change; an approving review is not enforced, since a sole maintainer cannot
   approve their own pull request.

## Conventions

Comments explain why, never a ticket number or a date. Commit messages follow
`type(scope): summary` (`feat`, `fix`, `refactor`, `chore`, `docs`, `test`).
No headings or comments phrased as questions. No secrets, API keys or sample
hashes in the tree.

## Licence

By contributing you agree that your contribution is licensed under the
repository's terms ([LICENSE](LICENSE), and [LICENSE-docs](LICENSE-docs) for
documentation and images), and that the copyright holder may also license it on
other terms.
