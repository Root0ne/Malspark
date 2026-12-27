# Changelog

Notable changes to Malspark. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); dates are the day a
change landed on `main`.

## Unreleased

## [2.0.0] - 2026-12-28

Malspark 2.0.0 is published under the GNU Affero General Public License. Agents
can ask for further sandbox runs with launch arguments they found, the exports
name the evidence behind each indicator as the report does, and one script sets up
and runs the stack on Windows, macOS and Linux. Read *Upgrading* before you pull:
some settings, addresses and calls are refused now.

### Licence

Malspark moves from the MIT licence to the
[GNU Affero General Public License, version 3](https://github.com/Root0ne/Malspark/blob/main/LICENSE).
It stays open source: anyone may use, study, change and share it. Whoever passes
on a copy passes on its source code under the same licence, and whoever changes
it and lets others use it over a network offers them the source code of that
version. The licence covers the documentation and the images; third-party parts
keep the terms listed in `THIRD-PARTY-NOTICES.md`. Version 1.0.0 stays under the
MIT licence it came with.

### Added

#### Analysis

- **Launch arguments.** A job can start the sample with a command line
  (`sandbox_launch_arguments`, `--sandbox-launch-arguments`, the submit dialog),
  and an agent can request a further detonation with arguments it found. The run
  states which sandbox tasks ran with them, where the sandbox's report settles it.
- **More reaches the judge:** a technique an agent looked up or a tool named, and
  nobody claimed, is put to the judge to map to evidence or to decline.
- **`validation.feedback = record_only`** runs every check and records what it
  finds without asking the agent for a correction.
- **Network captures:** each conversation names the TLS server names and HTTP/1
  requests its own packets carried, as the client's own text; such a name alone
  publishes no value.

#### Evidence

- **Cited ids are checked** against those the job issued, in claims, report
  sections and the verdict. `NOT IN:` cites an entry for what it does not hold.
- **The run's environment is recorded:** the host, each agent's models and
  settings, the tool servers, the rule sets, and each detonation with the digests
  of the sandbox's raw report.

#### Tools and sandboxes

- **Launch arguments** reach CAPE as its `arguments` option, a REST sandbox in the
  field `sandbox.rest.submit.launch_arguments_field` names, and Triage, for a
  Windows program that is not a DLL, through a small launcher in an archive with
  the sample, which is public on a public sandbox
  (`sandbox.triage.launcher_for_arguments`, on by default).
- **`TOOL_TIMEOUT_SECONDS` in `docker/.env`** bounds one program run in the
  one-program tool servers; unset, they set no limit of their own.
- **Your own YARA rule files** can use `several_of` (two different strings of a
  set) and `word_end` (a string counts only where the name ends).

#### Reports

- **MISP export:** `GET /reports/{id}/misp-event`, the console's Export menu and
  the job package give a report as one MISP event with stable ids.
- **The STIX, MISP and `/iocs` exports** carry the report's TLP level and name, for
  each indicator, its ledger entries and the further detonation that observed it.
  MISP names them for each technique as well, and STIX does where the bundle holds
  a `malware` object.
- **Host indicators:** a file, folder, registry key or value, mutex, scheduled task,
  pipe or stream the analysis says the sample creates or writes is exported when a
  cited entry holds the whole value and not every Windows host has it. STIX has no
  object for tasks, pipes and streams; `/iocs` and MISP carry them.
- **Section 11 lists, from the run's record,** what the run could not do and what
  left the machine: who received what, and how many times.

#### Verification

- **Scorer agreement** (`scripts/blind/run.py agreement`), scoring words declared
  by a reference key (`--rules`), and replay of one stored run from Python
  (`scripts.replay.run.replay_run`).
- **A series of runs as one folder:** `python -m scripts.benchmark.publish_series`
  writes the public copies of the runs a plan names, with an index and digests,
  and refuses a folder in which it finds a credential or a server id.

#### Deployment

- **One setup script,** `scripts/dev/malspark_dev.py`, on Windows (PowerShell),
  macOS and Linux: `setup`, `external`, `env init` (both environment files, with
  generated secrets), `doctor` and the stack commands. The make targets call it.
- **On macOS and Windows** samples and uploads are kept on named volumes, and the
  development stack reloads by polling.
- **`docker/.env` takes** the console's addresses (`NEXT_PUBLIC_API_URL`,
  `NEXT_PUBLIC_WS_URL`, then `make fe-rebuild`) and a rotation of the JWT secret.

### Changed

#### Analysis

- **Debate:** a revision replaces only the claims it restates, corrects or
  withdraws; the others stay in force, the judge reads the claims in force, and
  each change is recorded.
- **The verdict the judge gave is published.** Where the judge states none, the
  run is inconclusive and marked degraded, never Benign.
- **Each verdict word is defined.** Suspicious needs something observed of the
  sample that points to malicious behaviour and is not settled; a check nobody
  made or a path that was not run lowers the confidence instead. A run in which
  nothing read the sample's code, text or behaviour is not published as Benign.
- **A model's JSON answer that can be read in one way only is read,** such as a
  report section with an unescaped line break or a quoted name in a string. One
  with two readings is asked for again, and the question names the cure.
- **A finished run is kept** through a worker shutdown and a short database
  outage; one that an error stops keeps its summary and a partial report.
- **Long-term memory** follows a sample's newest verdict and states how similar
  each prior case is.

#### Tools and sandboxes

- **unblob 26.11.26** also unpacks RPM, LVM2, LZFSE and universal Mach-O files.
- **Tool answers reach the model whole,** and where one does not fit, the cut is
  stated; a tool server that ended is attached again, and an agent can run an
  identical call again.
- **Whose process it was** is read from the submitted file, not from the sandbox's
  flag: the report, the console and the agents see which processes, dropped files
  and signatures are the sample's, and memory dumps stand apart from written files.
- **The built-in YARA rules** name a technique only on specific strings; a name
  that ordinary programs carry is a note.
- **"None" means that the whole was read.** A part that was not read, or a sandbox
  or reputation source that did not answer, is named with the reason.

#### Reports

- **One publish decision** holds for the report, `/iocs`, STIX, MISP and the
  drafted rules. A value read only from the file's strings needs an independent
  second source, unless it is a valid Tor address or a host value the analysis
  states (*Host indicators*, above). The name of a host every system contacts waits
  for the judge, and so does a URL on it unless a record ties the request to the
  sample's processes. A Benign verdict publishes only the sample's own digests.
- **The judge is asked about what a record only mentions.** Where the judge names a
  file, digest, registry key, mutex or mailbox that the run's records mention but do
  not confirm, it is asked once with that fact, and the value is published when the
  judge keeps it.
- **What the sandbox ties only to other processes** is not published on the
  analysis's statement alone: a technique needs the judge to keep it, a value the
  judge's keep or another source.
- **Requests the sandbox observed** are listed with who made them, where the
  records settle it, and the sample's own come first.
- **Report text is checked** against the ledger, the rest of the report and the
  judge's decision; what is left out is recorded.
- **Detection drafts** select only specific values, one Sigma draft per log
  source; `?include=all` on a rule download serves every draft.
- **STIX ids and timestamps are stable,** so a second import adds no copies.
- **The STIX export states no malware the run does not state:** where the judge
  wrote no malware object, one is added only under a Malware verdict or for a
  family the run states.

#### Console

- **The live view** asks for events it missed and names those it could not get.
- **Settings** ask before unsaved edits are left, signing out in one tab signs out
  the others, and the navigation links the source code and the licence.

#### Models

- **The default Claude model is `claude-sonnet-5-6`.** A model list moves on when an
  account has no credit or a provider refuses the content, and the spend ceiling
  also covers follow-up questions.

### Upgrading

Follow the [upgrade steps](https://malspark.com/docs/upgrades/), and at these points:

1. **Licence.** If you ship Malspark in a product or run a changed copy as a
   service, whoever receives the copy or uses the service must be able to get
   its source code.
2. **REST sandbox, before you upgrade.** A status, report or capture path on
   another scheme, host or port than `sandbox.rest.base_url` is refused. Put them
   behind one host; `submit.path` may still name its own.
3. **Fetch scripts.** `scripts/dev/fetch_external.sh` and
   `scripts/dev/fetch_capa_data.sh` are gone: run `make external`, or
   `uv run --no-project python scripts/dev/malspark_dev.py external`. It fetches
   `ik_llama.cpp` only when you add that name.
4. **Postgres port.** `docker-up` publishes Postgres on 5432 instead of 5433, and
   `bootstrap.env.example` names 5432. To keep 5433, set `POSTGRES_PORT=5433` in
   `docker/.env` and the same port in `DATABASE_URL`; to move, change the port in
   the `DATABASE_URL` of your `bootstrap.env`, and in its
   `AUDIT_ANCHOR_DATABASE_URL` if you set one.
5. **macOS and Windows: samples and uploads.** The stack starts with a `samples`
   volume that holds only the image's fixtures and an empty `uploads` volume.
   What `data/samples` and `data/uploads` held stays there, unseen by the
   containers; a sample is copied in again from the object store when a job needs
   it. `MALSPARK_DATA_VOLUMES=0` keeps the bind mounts. `docker compose down -v`
   deletes the two volumes with the others.
6. **Start order on those volumes.** Start the stack, or `volume-init`, before any
   container with `--no-deps`: otherwise a fresh `samples` volume belongs to root
   and the API and the worker cannot write it until `volume-init` runs.
7. **Windows: `COMPOSE_FILE_EXTRA`** is split on `;`, no longer on white space.
8. **API memory.** The compose file limits the API container to 4 GB. If yours
   needs more, raise `mem_limit` and `memswap_limit` of `backend-api` together.
9. **Database.** Run the migrations as usual (`migrate` does so on the next `up`).
   They add three nullable columns: `evidence_entries.ran` (`20261112000000`),
   `job_follow_ups.spent_usd` (`20261223000000`) and
   `evidence_entries.embedded_text` (`20261224000000`). Follow-ups answered
   earlier state no cost; their spend is read from the job's usage events while
   those are kept.
10. **Probes.** Point liveness probes at `/healthz`. `GET /health?deep=true` is for
    readiness: it answers 503 while Postgres or Redis is unreachable or the sample
    bucket is open to anyone, and a liveness probe on it would restart the API.
11. **Scheduled memory purge.** `POST /api/v1/system/ltm/purge` refuses an API key
    (403). Sign in as an admin and send the access token.
12. **Claude model.** An installation on the `anthropic` provider that never named
    a model now uses `claude-sonnet-5-6` for the analysts and the judge. If your
    settings name `claude-sonnet-4-20250514`, name another: Anthropic's API
    no longer serves it. Prices and windows set by hand stay in force for their model.
13. **Sandbox submissions.** Where the sandbox can pass launch arguments, a job may
    submit its sample up to four times. Set `sandbox.max_detonations_per_job` to 1
    to keep one.
14. **Stage conditions.** `not triage.has_signature` no longer holds where the
    signing check gave no answer, is switched off or could not read the file.
    Write `triage.has_signature != True` to run the stage there too.
15. **Process tree in the report's JSON.** A process carries `sample_process_tree`
    in place of `marked`: `true` in the sample's process tree, `false` outside it,
    absent where the sandbox's report does not settle it.
16. **STIX consumers.** The bundle of a Suspicious report can hold no `malware`
    object. Its techniques and indicators then stand without one, and the evidence
    of each technique is in the report and in `/reports/{id}/mitre`.
17. **Large API requests.** A request body over 1 MiB is refused with 413. If a
    client of yours sends more, raise `request_body_max_bytes` in the settings (API
    group, 256 MiB at most). Uploads and the routes that take settings documents
    have limits of their own.

### Security

- **Sign-in:** the lock counts attempts per account and client address before the
  password is checked, an IPv6 client counts as its /64, and signing in takes as
  long for an account that does not exist. A Redis outage revokes no session.
- **Request bodies are bounded** by `request_body_max_bytes` (1 MiB by default)
  before the caller is authenticated; a larger one is answered with 413. Uploads
  and the routes that take settings documents have limits of their own.
- **Stored credentials stay with their host:** a connection test refuses an
  address clients may read differently and shows no credential in its errors.
- **Hostile files:** what a header declares is held to what the file can contain,
  7z listing runs in a child process with limits, and a program a tool server
  starts ends with its call.
- **Hostile text:** invisible and direction-changing characters of a sample are
  written out in the report and the console, replay output escapes them, and the
  judge's and the mediator's prompts neutralise the platform's own headings in
  text quoted from a sample and call that text data.
- **Tracing:** leave it off, as it is by default, while untrusted samples are
  analysed. With it on, text of the sample reaches `orjson`, which has open
  advisories and no fixed release.
- **Secrets:** launch arguments are masked in a sandbox's failure text,
  `env init` prints no part of a `DATABASE_URL` you wrote, and `.gitignore` covers
  copies of the environment files.
- **Supply chain:** third-party trees are held to the commit their tag named, the
  released sdist and wheel are built in a job that cannot sign, a release is built
  only from a commit on `main` whose required checks passed, dependencies are
  audited daily, and es-toolkit, semver, vite, cross-spawn and filelock are at
  releases that close their published advisories.

## [1.0.0] - 2026-11-08

The first public release of Malspark: AI agents analyse a malware sample from
start to finish, and every claim in the report cites the tool call that proves
it.

### Added

#### Analysis

- **Autonomous multi-agent analysis.** A team of agents analyses a sample with
  no human in the loop; each agent decides which tools to call, in what order
  and when to stop.
- **Agents and teams are configuration.** An agent is a model, a prompt, a
  role and a set of tools; a team is an ordered list of stages, each running
  every agent it names, with an optional condition. Teams are written in the
  console and exported or imported as JSON.
- **Five teams ship:** `default`, `mobile`, `deep_static`, `team_lead` and
  `measurement`, built from nine agent definitions, plus an importable
  all-tools team.
- **Delegation.** An agent can hand a task to another through an
  `ask_<agent>` tool, so a lead agent can plan an analysis and ask the
  specialists.
- **Format-agnostic routing.** The sample's own bytes decide its route: PE,
  ELF, Mach-O, APK, DEX, documents, scripts and archives. A format nothing
  recognises still gets an analysis, and the report says so.
- **The triage pack.** Before any agent starts, code runs a fixed list of
  tools — identity, hashes, signature, structure, strings, YARA, capa, FLOSS,
  the sandbox record, reputation — with no model. Its steps are data, and a
  step can call any tool server's tool.
- **Debate, mediator and judge.** A mediator lists every contradiction still
  standing and names the analysts who must revise; the judge states the
  verdict, the family and the ATT&CK techniques, and drops what the evidence
  does not support.
- **Validation codes.** When a claim breaks a rule the code tells the agent
  why and gives it a turn to fix it; nothing rewrites a claim behind an
  agent's back. Every code is listed on a page generated from the source.
- **Long-term memory.** Cases, similar samples and function-hash families are
  kept in Qdrant; a job can ignore other runs of its sample or keep a memory
  of its own.

#### Evidence

- **The evidence ledger.** Every tool call is an entry with an `ev_` id, its
  arguments and its whole answer, and is sealed with a digest and an HMAC
  chain when the run is stored.
- **Claims cite the ledger.** A claim that cites no entry, or an entry that
  does not hold what the claim says, is flagged, and every report section
  names the entries it rests on.
- **Job package.** One signed file carries a job's evidence and can be
  verified on its own.

#### Tools and sandboxes

- **Tools plug in with no code change:** any MCP server over stdio or HTTP,
  shipped sidecars, static providers, sandboxes, and provider plugins
  installed as packages.
- **Undeclared tools at full strength.** A server Malspark has never seen gets
  every tool it advertises, its own descriptions uncut and no call limits; a
  declaration only lets the platform read its answers as facts.
- **Sidecars:** Detect It Easy, ILSpy, GoReSym, YARA-X, oletools, webcrack,
  unblob and JADX, and the platform's own analysis and network servers, each
  in a container of its own.
- **Static providers:** Ghidra, radare2, capa and YARA, or any MCP server.
- **Sandboxes:** CAPEv2, Hatching Triage, any REST sandbox, a sandbox served
  over MCP, and an uploaded report, all read into one neutral report; the
  mock sandbox, the default, executes nothing.
- **VirusTotal** through VirusTotal's own MCP server, switched off until an
  operator registers an agent token.

#### Reports

- **The analyst report** as Markdown, HTML and PDF, with an executive summary,
  the execution flow, configuration, commands and C2 channels, each section
  citing the ledger.
- **ATT&CK:** every technique is checked against the vendored catalogue and
  the sample's platform before it is published, and an ATT&CK Navigator layer
  is exported.
- **STIX 2.1 bundle and IOC feed,** with a publish decision on every indicator
  row; one publish rule decides what the bundle, the table and the feed carry.
- **Detection drafts** for YARA, Sigma and Suricata, matching only what
  the run publishes.
- **The evidence bundle** beside the report, and a section-by-section
  comparison of two runs.
- **What left this machine:** the report states where the sample was read and
  what each tool did beyond answering, and marks an undeclared tool as such.
- **Enrichment:** threat-intelligence lookups for a report's indicators run as
  a job of their own and never delay a verdict.

#### Console

- **A live view of every run:** the agents' conversation as it happens, the
  evidence, the relationship graph of the STIX bundle, and run comparison.
- **Settings in the console:** every setting is editable in exactly one group,
  with setup guides for a model, a static analyser, a sandbox and a team, and
  a team editor that checks each team as it is typed.

#### Models

- **LLM providers:** OpenAI-compatible endpoints (OpenAI's API, DeepSeek, a
  local llama.cpp server), Anthropic, Gemini and Ollama.
- **Per-agent models:** each agent can have its own provider, model,
  temperature, effort and endpoint, with fallback models; a model is probed
  before a job may name it.
- **Spend ceiling:** an optional per-job ceiling priced from configured model
  prices.

#### Security

- **Authentication and roles:** JWT sessions with single-use refresh tokens
  and replay detection, hashed API keys, and `admin` and `analyst` roles.
- **Secrets encrypted at rest** under a settings key; no tool server's
  environment carries the platform's own secrets.
- **Isolated tool servers:** the containers that open the sample run
  unprivileged, with no Linux capability, on internal networks with no route
  to the platform's stores.
- **A private object store:** the bucket is checked for anonymous access, and
  samples and reports are not stored or served while it is readable by
  anyone.
- **Audit chain:** security-relevant actions are written to a keyed,
  chained audit log, whose head can be anchored outside the database.
- **Rate limits and login protection** on the API.

#### Verification

- **Replay** re-runs the platform's rules over a stored run's recorded
  answers, and compares two code revisions over the same runs.
- **The known-answer gate** scores runs against a reference key and fails a
  change that drops a credited item; blind A/B scoring and a calibration set
  sit beside it.
- **Rehearsal** proves a configuration offline against a stub model before
  any paid run.

#### Deployment

- **A Compose stack** with the API, workers, console, PostgreSQL, Redis,
  MinIO, Qdrant and optional sidecar profiles; the CLI runs an analysis
  outside it.
- **Native amd64 and arm64 images:** the release publishes every image for
  both but Detect It Easy's, which is amd64 only. On an Apple Silicon Mac, the
  locally built Ghidra image and Detect It Easy run emulated under Rosetta.
- **Signed and attested releases:** every image and Python artefact is signed
  with cosign keyless and carries SLSA build provenance.
- **macOS:** the stack runs on an Apple Silicon Mac, and the tests, API and
  worker run natively on macOS.
