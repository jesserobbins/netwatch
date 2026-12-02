# Delivery checklist

Tracks implementation and verification for Ubuntu, Arch/CachyOS, conda/mamba, uv, npm, Homebrew, and the uv-tool and pipx tool venvs, plus filesystem scanning and repo tickets. Development history is recorded in the worklog.

## Required workflow

- [x] Explicit local/SSH environment list, including OS, prefix or project path.
- [x] Collection and update discovery for Ubuntu, Arch, CachyOS, conda, mamba, uv and npm; test each adapter.
- [x] Cached Canonical USN, Arch tracker and OSV evidence. Exact package/source matching where supported; explicit conda-native, CachyOS, pre-patch and other coverage gaps.
- [x] Readable and JSON status, first/last-seen findings, changes and cursor history; failures retain prior evidence and remain queryable.
- [x] Saved human-reviewed preview, explicit approval, fixed environment-wide package-manager commands, no replay after interruption, post-update collection and runtime caveats.
- [x] SQLite storage for inventories, observations, previews, outcomes, evidence cache and event history. Reject incompatible old state without deleting it.

## Removal and verification

- [x] Remove obsolete runtime, fixtures, tests, policy examples and documents; retain only reusable version comparison and worklog tooling/history.
- [x] Replace README, design and repository guidance with actual implemented behavior. No claim of exact-transaction authorization or comprehensive vulnerability coverage.
- [x] Run deterministic tests, ordinary CLI demo, packaging/installed demo, worklog checks and whitespace check. Verify every adapter's command and matching boundary; report application LOC. **47 tests pass; 905 application lines, including demo and version comparator.** Public-source smoke checks and README registration/query checks also pass.
- [x] Self-review parsing, SSH quoting, approval, interrupted operations and failed-source handling. No independent review: the user explicitly prohibited subagents.
- [x] Record results/limitations in an append-only worklog entry; stage exact files, commit, inspect final status. No push, deployment, private inventory collection or real package changes.

## Project rename and licensing

- [x] Rename the package, module, CLI, metadata, documentation and test references to `netwatch`; keep Git/worklog history unchanged.
- [x] Use `~/.local/state/netwatch/state.db` by default without moving or deleting existing databases. Existing schema-10 state remains usable through `--db`; keep the previous local-data ignore rule for safety.
- [x] Add the unmodified Apache License 2.0 text and SPDX `Apache-2.0` metadata. Include the license in wheel/source distributions and link it from README.
- [x] Run 47 tests, renamed module/demo and installed packaging checks, including license bytes and metadata. Record the worklog and commit; no publication or remote-repository change.

## Public publication

- [x] Audit all reachable history before publication: 16 commits, 116 historical paths and 241 unique file versions, plus commit metadata. Gitleaks and targeted manual checks found no credential, private-key, database, private-inventory or harness-state exposure. Ordinary authorship and development history are intentionally retained; scans are not a guarantee.
- [x] Recheck 47 tests, installed packaging/demo, Apache 2.0 artifacts and worklog integrity.
- [x] Create public [`lhl/netwatch`](https://github.com/lhl/netwatch), publish main only, and verify visibility, Apache-2.0 recognition and remote/local commit equality. Preserve history; no force push.

## End-user documentation

- [x] Rewrite README with a short description, concrete feature bullets, quick start and usage examples; place License last.
- [x] Move command/reference details into `docs/USAGE.md`; remove defensive boilerplate and obsolete implementation history from active prose.
- [x] Apply clear-writing and anti-slop passes using the supplied writing guidance. Verify 12 shell blocks, 23 CLI examples and 8 local links/anchors, plus the simulated workflow and installed package demo.

## Output improvements from the local check

- [x] Compare Arch/CachyOS fixed versions with target `vercmp`; batch remote comparisons and keep uncertain/foreign-package coverage visible.
- [x] Summarize affected packages, review notices and update versions; provide `--all` and complete JSON output.
- [x] Record matching-rule changes as reassessment, preserve old scans, and avoid duplicate finding events on unchanged checks.
- [x] Pass 56 tests, module/installed demos, packaging and synthetic native-version comparisons. Rerun the authorized local check without applying updates; keep private inventory outside Git.

## Terminal output and operating manual

- [x] Add Rich terminal styling with text labels for affected/review/update status; preserve plain pipes, `NO_COLOR`, dumb-terminal and JSON output.
- [x] Show source severity separately from applicability and label updates that overlap findings without claiming they fix them.
- [x] Pin runtime dependencies with hashes; verify dependency installation and include the lock in source distributions.
- [x] Link the operating manual from AGENTS and make it cover installation, registration, checks, queries, updates and recovery.
- [x] Pass 61 tests, package/dependency checks and a cached local pseudo-terminal check. No new inventory or update operations.

- [x] Improve wide-terminal hierarchy with a summary panel, finding/update tables and a separate reported-severity column; retain stacked narrow output. All 62 tests and package checks pass; cached local output inspected through a pseudo-terminal.

## Optional security context

- [x] Add opt-in `check --context` with cve.now lookup for existing CVE references and pwn.watch live incident leads matched locally. Keep context separate from package applicability, fixed-version evidence and update commands.
- [x] Cache bounded public requests, preserve source/model/license attribution and observation times, retain failed/skipped context, and record changes separately. Allow only the same-CVE HTTPS storage redirect used by cve.now.
- [x] Document privacy, lookup caps, tag-matching limits, incomplete exit status and unchanged conda/CachyOS coverage. Pass 23 context tests, all 85 tests, module/installed demos, packaging checks and public-only smoke requests using synthetic package names. No registered-target checks or real updates.

## Cloudflare Zero Wire briefings

- [x] Add Zero Wire's public RSS feed to `check --context` as review leads matched locally by exact CVE `<category>` tags against finding references; topic tags never match packages.
- [x] Cache only identities, dates, priority labels and tags; drop briefing prose and upgrade advice. Reject DTD/entity declarations, bound size/time, retain prior briefings on failure and record changes as context events.
- [x] Document coverage, matching and license limits. Pass context, transport and full test suites plus a public-feed parse smoke check; no registered-target checks or real updates.

## Scan, repo tickets and tool venvs

- [x] `scan <root>` walks a filesystem, classifies user-lane venvs against repo-lane checkouts, stops at each repo root, skips noise directories, follows no symlinked directory, and keeps the operator's path spelling so alias-written launchers are recognised. `--depth` and `--exclude` bound it.
- [x] `scan --list` classifies from directory structure only: no `git`, no `gh`, no package-tool enumeration, and it never opens the database, so it cannot create or migrate a state file. Covered by a test that asserts the store and the runner are untouched.
- [x] Scans persist as runs plus per-lane records with 1-based ordinals; `scan --register` indexes into that stored run, batches are all-or-nothing and capped at five, and each item is re-verified on disk (realpath, device and inode, manager metadata, distribution) before anything is written. A name held by a different live target is suffixed rather than rebound.
- [x] Repo lane findings: unpinned manifest, uncommitted lockfile, drifted lockfile, and OSV advisories for lockfile-resolved versions; staleness is a lead. Tickets are written only into repos whose github origin is the authenticated account or an explicit `--handle`, with `report` as the explicit override, and publish by temp file plus rename after a pre-rename header re-check. Symlinked, directory and foreign `.netwatch` files are refused; interrupted temps are cleaned.
- [x] `uvtool`/`pipx` kinds: inventory through the venv's own interpreter, candidates from `uv pip list --outdated`, OSV per installed distribution, and launcher verification against what the manager records as exposed — including the as-written path tolerance and an explicit "not entry-point-verifiable" note for native binaries.
- [x] Lifecycle state machine as pure functions over synthetic events (one pairing rule, one-shot facts, superseded and unfinished observations writing nothing), with flags in columns and every write guarded by generation and `state_seq`. States: live, not_bindable, identity_mismatch, unresolved_path, removed; `status` prints the state with the action that clears it.
- [x] Schema 11: lifecycle columns plus `scan_runs`/`scan_records`. Version 10 migrates in one transaction; 11 is accepted; anything else is refused rather than migrated. Lazy expiry stales expired proposals and deletes their constraints files.
- [x] Probe-bound approvals: one token per venv created by `os.link` only after identity passes and never rewritten; apply refuses on a changed token. The constraints artifact carries the retained bounds as well as the pins, with markers evaluated against the venv's interpreter.
- [x] Apply verifies, in order: plan state and expiry, recorded path, runtime identity, probe token, inventory digest covering metadata and origin bytes, interpreter marker values, requested extras, index-option digest, constraints digest, and a verified copy that is what runs. `applied` further requires the approved pins installed, no new consistency entry, preserved origins and no held distribution removed; a failure that changed nothing returns the plan to `proposed`, anything else is `needs_attention`.
- [x] Documented in `docs/USAGE.md` (lanes, tickets, registration, tool-venv lifecycle with a state-and-recovery table, the exact install command and the apply conditions), `docs/DESIGN.md` (seven modules and the behavior to preserve) and `README.md`.
- [x] Verification: 419 deterministic tests, worklog checks, packaging check and demo. Live on the development machine in throwaway tool homes: uv-tool ruff 0.8.0 → 0.17.6 and pipx upgrades, each read back from the venv's own interpreter; a probe replaced after preview refused the approval; malformed-probe, recovery and unresolved_path transitions reproduced through the CLI. OS package-manager updates were not run. The work was put through repeated independent audit passes, which found and drove fixes for a shadowing bug, unredacted index credentials, a verified copy that never ran, and launcher verification by label.

## Host guides and the host-first manual

- [x] Add `docs/MACOS.md`: what netwatch covers on a Mac, host setup, a first run over the tool-venv roots, the Homebrew coverage contract per formula, the three apply commands, a symptom table and the macOS limits. Casks, MacPorts, the App Store and Xcode content are named as uncovered.
- [x] Reorder `docs/USAGE.md` host first: hosts, then the kind table, then projects and tool venvs, then discovery, then a reference part. Every published anchor keeps its name; the Homebrew paragraph and its two keg-cleanup bullets move to the guide, which owns them.
- [x] Split the README usage section into a Mac walkthrough, a Linux host walkthrough, and project examples that work on any host.
- [x] State Homebrew's scanner requirement as a capability test (`brew commands` lists `vulns`) in place of the version claim, and keep every claim in the guide tied to the function that enforces it.
- [x] Name the guide in `netwatch`'s overview, in `docs/DESIGN.md` as the owner of the Homebrew contract, and in `AGENTS.md`'s reading list.
- [x] Verify: every relative link and anchor resolves, every fenced bash block parses, the public paths carry no local or private path, and 449 tests pass.

## The fork's additions and their evidence

This repository is a maintained fork. These additions came after upstream publication, and each one records what was exercised and what was not.

Exercised on a real host:

- The `brew` kind: inventory, update discovery and Homebrew's own scan. The per-formula accounting kept a finding for a skipped formula. An account with `id -u` 0 was refused.
- The `uvtool` and `pipx` kinds: a uv-tool upgrade from 0.8.0 to 0.17.6, and pipx upgrades, in throwaway tool homes. Each result was read back from the venv's own interpreter. A replaced probe refused the approval. A malformed probe, a recovery and an `unresolved_path` transition reproduced through the CLI.
- `scan`: a walk of a real tree, the two lanes, stored runs and registration from a run. The batched screen was timed on about 1,700 locked packages.
- `netwatch-run.sh`: a warm start of about a quarter of a second after the one-time build.

Not exercised:

- OS package-manager updates through `apply` on Ubuntu, Arch or CachyOS. These paths have deterministic tests only.
- A cask upgrade end to end. Casks produce inventory and updates, and no advisory.
- MacPorts. There is no `macports` kind.
- A live `check` against a Mac reached over SSH.

A `scan` writes a ticket into every owned checkout it walks, so a temporary `--db` does not sandbox it. Exercise a scan against a synthetic root.

## In-use observations

- [x] `check --in-use` reads `ps -Ao pid,lstart,comm` and `launchctl list` on the target, opt-in like `--context`, so a check that does not ask pays for no extra command.
- [x] A process under a keg is that keg, and its pid names the launchd job that owns it. A process under a tool venv is that venv, joined on the realpath, with the probe token deciding `bound` or `unmatched`.
- [x] Three coverage states and no clean one. The "not evidence that nothing is running" clause lives in the renderer, so a JSON report stays a data structure.
- [x] A restart line is printed for a named job and never run. It is not in the plan body, so an approved plan cannot carry it.
- [x] A changed observation set writes one `in_use_changed` event per report; an unchanged one writes nothing. The observation never touches `advisory_check_ok` or the exit status.
- [x] Verification: 490 deterministic tests, worklog checked, links and anchors resolved, every fenced bash block parsed, no private path in tracked files.
- [ ] Not exercised: the tool-venv join is not wired into `check` yet, so a venv target reports no process evidence. No live `check --in-use` has run against a Mac with a launchd job.

## Flagging unowned checkouts

- [x] `scan --flag-unowned` reads the checkouts the account does not own, reports their findings, and writes nothing into them. Without the flag an unowned checkout is still listed as skipped and is not read.
- [x] The per-repo result names the path, the finding count and the advisory ids; the run records carry `flagged` and the count, so a later query can find them.
- [x] Verification: 499 deterministic tests, plus a synthetic root with an unowned checkout that produced a flagged row and no `.netwatch` file. The manual page, `--help` and the usage table list the flag, and the help-surface test fails if one of them stops.

## The loop by default

- [x] Bare `netwatch` checks every registered environment, prints the report, and names the next step. It never previews and never applies.
- [x] With nothing registered it prints how to start, and offers a read-only `scan --list` of the home directory when stdin and stdout are terminals. It does not create a database to find that out.
- [x] `netwatch overview` keeps the overview reachable, and the manual page, the usage guide and the README say what the bare command now does.
- [x] Verification: 505 deterministic tests, including that a bare run with no database creates none, that a bare run with a registered target writes one report, and that no prompt appears when stdin is not a terminal.

## Before using live updates

Test package-manager commands, credentials, project layouts and recovery on disposable targets before enabling updates on working systems. Tool-venv upgrades have been exercised end to end in throwaway tool homes; OS package-manager updates have not been run live and remain unverified. Conda-native vulnerability matching and authoritative CachyOS matching remain unimplemented; inventory and update discovery are supported.
