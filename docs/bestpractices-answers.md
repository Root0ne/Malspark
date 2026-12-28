# OpenSSF Best Practices: passing-level answers

The answers to the passing form at <https://www.bestpractices.dev/>: what is true
of the repository today, the justification and the evidence URL. Nothing here
claims a practice the repository does not follow; an answer that is not met says
what is missing.

`.bestpractices.json` at the repository's root holds the same answers, and the
site proposes them in the form. It is written from this page:
`uv run python scripts/bestpractices/run.py`. *Owner's answer* marks what only the
owner can state or see; the file leaves it open (`?`), so it is given in the form.

- Project name: Malspark
- Description: multi-agent malware analysis platform: LLM analyst agents drive
  static, dynamic and threat-intelligence tools and write an evidence-backed
  report.
- Project URL: <https://malspark.com>
- Repository URL: <https://github.com/Root0ne/Malspark>
- Licence: AGPL-3.0-only

The evidence URLs point at `main`.

## Basics

### `description_good` — Met
The README states what the platform does, what it analyses and how it is run.
Evidence: https://github.com/Root0ne/Malspark#readme

### `interact` — Met
The README and CONTRIBUTING.md say how to obtain the software, give feedback
(GitHub issues) and contribute (pull requests against `dev`).
Evidence: https://github.com/Root0ne/Malspark/blob/main/CONTRIBUTING.md

### `contribution` — Met
CONTRIBUTING.md describes the contribution process: branch from `dev`, focused
pull requests, local gates, tests and a changelog fragment.
Evidence: https://github.com/Root0ne/Malspark/blob/main/CONTRIBUTING.md

### `contribution_requirements` (should) — Met
CONTRIBUTING.md states the coding and commit conventions and the checks a pull
request must pass; the pull request template lists them.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/pull_request_template.md

### `floss_license` — Met
The project is released under the GNU Affero General Public License, version 3.
Evidence: https://github.com/Root0ne/Malspark/blob/main/LICENSE

### `floss_license_osi` (suggested) — Met
The Open Source Initiative approves the GNU AGPL, version 3.
Evidence: https://github.com/Root0ne/Malspark/blob/main/LICENSE

### `license_location` — Met
The licence is in the standard location, `LICENSE` at the repository root.
`REUSE.toml` and `LICENSES/` give the licence of each file.
Evidence: https://github.com/Root0ne/Malspark/blob/main/LICENSE

### `documentation_basics` — Met
The documentation (getting started, deployment, configuration, usage,
operations) is published at https://malspark.com/docs/ from the repository.
Evidence: https://github.com/Root0ne/Malspark/tree/main/apps/docs/content/docs

### `documentation_interface` — Met
The REST API, the WebSocket, the CLI and the configuration are documented; the
API page lists every router group and the OpenAPI schema is generated from the
code.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/docs/content/docs/api.mdx

### `sites_https` — Met
The repository (github.com), the documentation site (malspark.com) and the
image registry (ghcr.io) are served over HTTPS only.
Evidence: https://github.com/Root0ne/Malspark

### `discussion` — Met
GitHub issues and pull requests: searchable, addressable by URL, open to new
participants, and usable without proprietary client software.
Evidence: https://github.com/Root0ne/Malspark/issues

### `english` (should) — Met
Documentation, issues and code review are in English.
Evidence: https://github.com/Root0ne/Malspark/blob/main/CONTRIBUTING.md

### `maintained` — Met
The project is actively maintained: changes merge to `dev` weekly and
Dependabot updates are handled continuously.
Evidence: https://github.com/Root0ne/Malspark/commits/dev

## Change control

### `repo_public` — Met
Public Git repository on GitHub.
Evidence: https://github.com/Root0ne/Malspark

### `repo_track` — Met
Git records every change, its author and its date.
Evidence: https://github.com/Root0ne/Malspark/commits/main

### `repo_interim` — Met
Interim work is public: every change lands on `dev` through a public pull
request before it is promoted to `main`.
Evidence: https://github.com/Root0ne/Malspark/pulls?q=is%3Apr

### `repo_distributed` (suggested) — Met
Git, a distributed version control system.
Evidence: https://github.com/Root0ne/Malspark

### `version_unique` — Met
The version is declared once, in `pyproject.toml`. A release is a `v*` tag, and
the release workflow refuses a tag that does not name that version. Every commit
on `main` has its Git commit id.
Evidence: https://github.com/Root0ne/Malspark/blob/main/RELEASING.md

### `version_semver` (suggested) — Met
Releases are numbered `MAJOR.MINOR.PATCH`.
Evidence: https://github.com/Root0ne/Malspark/blob/main/CHANGELOG.md

### `version_tags` (suggested) — Met
Each release is a `v*` Git tag.
Evidence: https://github.com/Root0ne/Malspark/tags

### `release_notes` — Met
CHANGELOG.md has a section for each version that says in words what changed and
what to do before upgrading; it is not a list of commits.
Evidence: https://github.com/Root0ne/Malspark/blob/main/CHANGELOG.md

### `release_notes_vulns` — N/A
No publicly known vulnerability with a CVE or similar identifier has been
assigned to the project itself; the criterion leaves dependencies out.
Evidence: https://github.com/Root0ne/Malspark/blob/main/CHANGELOG.md

## Reporting

### `report_process` — Met
Bugs are reported through GitHub issues with a bug-report form.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/ISSUE_TEMPLATE/bug_report.yml

### `report_tracker` (should) — Met
GitHub issues are the tracker.
Evidence: https://github.com/Root0ne/Malspark/issues

### `report_responses` — Owner's answer
Read the issues of the last twelve months first. If nobody outside the project
filed a bug report: *Met*, "No bug report was filed in the last 2-12 months."
Evidence: https://github.com/Root0ne/Malspark/issues?q=is%3Aissue

### `enhancement_responses` (should) — Owner's answer
Read the issues of the last twelve months first. If nobody outside the project
filed a request: *Met*, "No enhancement request was filed in the last 2-12 months."
Evidence: https://github.com/Root0ne/Malspark/issues?q=is%3Aissue

### `report_archive` — Met
Issues and pull requests are a public, searchable archive.
Evidence: https://github.com/Root0ne/Malspark/issues?q=

### `vulnerability_report_process` — Met
SECURITY.md describes how to report a vulnerability and what to expect.
Evidence: https://github.com/Root0ne/Malspark/blob/main/SECURITY.md

### `vulnerability_report_private` — Met
Private vulnerability reporting is enabled on the repository; SECURITY.md
links its form and asks reporters not to open public issues.
Evidence: https://github.com/Root0ne/Malspark/security/advisories/new

### `vulnerability_report_response` — Owner's answer
Private reports are visible to the owner alone. If none came in the last six
months: *N/A*, "No vulnerability was reported in the last 6 months." SECURITY.md
commits to an acknowledgement within 3 business days.
Evidence: https://github.com/Root0ne/Malspark/blob/main/SECURITY.md

## Quality

### `build` — Met
`uv sync` installs the locked environment, `make` runs the gates, and the
compose files build the images.
Evidence: https://github.com/Root0ne/Malspark/blob/main/Makefile

### `build_common_tools` (suggested) — Met
uv, make, npm and Docker.
Evidence: https://github.com/Root0ne/Malspark/blob/main/Makefile

### `build_floss_tools` (should) — Met
Every build tool is free and open source (uv, hatchling, make, npm, Docker
Engine/Buildx).
Evidence: https://github.com/Root0ne/Malspark/blob/main/pyproject.toml

### `test` — Met
An automated suite: pytest for the Python packages, Vitest and Playwright for
the console; CONTRIBUTING.md says how to run it.
Evidence: https://github.com/Root0ne/Malspark/tree/main/tests

### `test_invocation` (should) — Met
`uv run pytest tests/` (or `make test`), and `npm run test:unit` and
`npm run test:e2e` in `apps/web`.
Evidence: https://github.com/Root0ne/Malspark/blob/main/CONTRIBUTING.md

### `test_most` (suggested) — Unmet
The coverage of the test suite is not measured, so no figure supports a claim.
Missing: a measured branch coverage.
Evidence: https://github.com/Root0ne/Malspark/tree/main/tests

### `test_continuous_integration` (suggested) — Met
Every pull request into `dev` or `main`, and every push to them, runs the suite in
GitHub Actions; the jobs are required checks.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/workflows/ci.yml

### `test_policy` — Met
CONTRIBUTING.md requires tests for the behaviour a change adds or alters.
Evidence: https://github.com/Root0ne/Malspark/blob/main/CONTRIBUTING.md

### `tests_are_added` — Met
Recent changes add or update tests alongside the code (see the merged pull
requests).
Evidence: https://github.com/Root0ne/Malspark/pulls?q=is%3Apr+is%3Amerged

### `tests_documented_added` (suggested) — Met
CONTRIBUTING.md and the pull request template state the test requirement.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/pull_request_template.md

### `warnings` — Met
Ruff (lint and format), mypy, tsc and ESLint run on every change.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/workflows/ci.yml

### `warnings_fixed` — Met
An error of any of these tools fails its job, and the jobs are required checks.
Two ESLint rules for React are set to warn, with the reason beside them.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/web/eslint.config.mjs

### `warnings_strict` (suggested) — Met
mypy runs with `disallow_untyped_defs`, TypeScript with `strict: true`.
Evidence: https://github.com/Root0ne/Malspark/blob/main/pyproject.toml

## Security

### `know_secure_design` — Owner's answer
This criterion is about the primary developer's knowledge and cannot be shown
by the repository. If true, describe the design principles the platform
applies (least privilege for every container and workflow, deny by default,
input treated as hostile, sandboxed execution), pointing at the security page.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/docs/content/docs/security.mdx

### `know_common_errors` — Owner's answer
As above: the developer's own knowledge of common vulnerability classes and
their mitigations (injection, XSS, SSRF, deserialisation, path traversal),
which the code applies (raw HTML disabled in report rendering, defused XML,
RE2 for operator-supplied patterns, bounded archive reads).
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/docs/content/docs/security.mdx

### `crypto_published` — Met
Only published algorithms: Argon2id for passwords, HMAC-SHA256 for tokens and the
evidence chain, HKDF-SHA256 for derived keys, Fernet (AES-128-CBC with
HMAC-SHA256) for stored settings, and TLS from the deployment's proxy.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/docs/content/docs/security.mdx

### `crypto_call` (should) — Met
Cryptography comes from argon2-cffi, PyJWT, cryptography and Python's standard
library; the project implements none itself.
Evidence: https://github.com/Root0ne/Malspark/blob/main/pyproject.toml

### `crypto_floss` — Met
Those libraries are free and open source.
Evidence: https://github.com/Root0ne/Malspark/blob/main/uv.lock

### `crypto_keylength` — Met
The API refuses to start with a JWT secret that is a known placeholder or shorter
than 32 characters, or with a settings key that is not a Fernet key (a 128-bit AES
key and a 128-bit HMAC key).
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/api/app/bootstrap.py

### `crypto_working` — Met
No broken algorithm protects anything. MD5 and SHA-1 are computed as sample
identifiers, which analysts and threat-intelligence services exchange, and RC4 is
only undone, to read data a sample hides.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/api/app/api/v1/samples.py

### `crypto_weaknesses` (should) — Met
No algorithm or mode with known serious weaknesses is used for security.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/api/app/auth/password.py

### `crypto_pfs` (should) — N/A
The platform does not terminate TLS itself; every port binds to loopback by
default and an operator's reverse proxy provides TLS.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/docs/content/docs/security.mdx

### `crypto_password_storage` — Met
User passwords are stored as Argon2 hashes (argon2-cffi `PasswordHasher`).
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/api/app/auth/password.py

### `crypto_random` — Met
Keys, tokens and nonces come from Python's `secrets` module, `uuid4` and the key
generation of the `cryptography` library, all on the operating system's generator.
Evidence: https://github.com/Root0ne/Malspark/blob/main/apps/api/app/api/v1/audit.py

### `delivery_mitm` — Met
Source, releases and images are delivered over HTTPS (GitHub, ghcr.io);
release artefacts carry Sigstore signatures and SLSA provenance.
Evidence: https://github.com/Root0ne/Malspark/blob/main/RELEASING.md

### `delivery_unsigned` — Met
No hash is fetched over HTTP. A program the Dockerfiles download is checked against
a SHA-256 or a commit id held in the repository, base images are pinned by digest
and Actions by commit SHA.
Evidence: https://github.com/Root0ne/Malspark/blob/main/docker/Dockerfile.backend

### `vulnerabilities_fixed_60_days` — Met
No vulnerability is known in the project itself. The Python and console lock files
are audited every day, and an advisory with a fixed release is closed by upgrading.
Those without one (diskcache, orjson, pillow) are listed in `osv-scanner.toml`,
each with why it does not apply here and a date to look again.
Evidence: https://github.com/Root0ne/Malspark/blob/main/osv-scanner.toml

### `vulnerabilities_critical_fixed` (should) — Met
Dependabot opens an update as soon as an advisory matches a locked package, and a
daily job audits the lock files.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/workflows/dependency-audit.yml

### `no_leaked_credentials` — Met
No valid credential is in the repository. GitHub secret scanning and push
protection are on, and credential-shaped test values are built at run time.
Evidence: https://github.com/Root0ne/Malspark/blob/main/tests/credential_shapes.py

## Analysis

### `static_analysis` — Met
CodeQL (Python, JavaScript/TypeScript, Actions; security-extended) and Semgrep run
on every pull request into `dev` or `main` and on every push to them.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/workflows/codeql.yml

### `static_analysis_common_vulnerabilities` (suggested) — Met
CodeQL's security-extended suite and Semgrep's security-audit ruleset look
for common vulnerability classes.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/workflows/ci.yml

### `static_analysis_fixed` — Met
CodeQL and Semgrep are required checks; a finding is fixed, or dismissed with
a stated reason, before merge.
Evidence: https://github.com/Root0ne/Malspark/security/code-scanning

### `static_analysis_often` (suggested) — Met
On every commit to a pull request, `dev` and `main`, and weekly.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/workflows/codeql.yml

### `dynamic_analysis` (suggested) — Met
Atheris fuzz harnesses for the readers of untrusted input run under
ClusterFuzzLite on the pull requests that touch the code they read, and every
night on `main` and `dev`.
Evidence: https://github.com/Root0ne/Malspark/blob/main/.github/workflows/cflite.yml

### `dynamic_analysis_unsafe` (suggested) — N/A
The project is written in Python and TypeScript, memory-safe languages.
Evidence: https://github.com/Root0ne/Malspark

### `dynamic_analysis_enable_assertions` (suggested) — Met
The fuzz harnesses and the test suite run with Python assertions enabled, and
each harness fails on any exception outside its reader's stated contract.
Evidence: https://github.com/Root0ne/Malspark/tree/main/fuzz

### `dynamic_analysis_fixed` — Met
No vulnerability of medium or higher severity found by fuzzing is open. A crash
fails the pull request's job, and a vulnerability is handled as SECURITY.md says.
Evidence: https://github.com/Root0ne/Malspark/blob/main/SECURITY.md
