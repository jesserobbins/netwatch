# Agent playbook

Instructions for an agent that sets up netwatch, runs it on a schedule, and brings the
result to a person or a reviewer for a decision. Read this with the [usage guide](USAGE.md).

## Setup once

Install and register what is on the machine:

```
uv tool install git+https://github.com/jesserobbins/netwatch
netwatch demo                              # a simulated run, no network, no changes
netwatch scan ~/code --list                # what a scan would touch; reads directory structure only
netwatch scan ~/code                       # store the run and write tickets into repos the account owns
netwatch scan ~/code --register 1 3        # register chosen rows as targets
netwatch add laptop brew                   # a Homebrew host, by hand
netwatch list                              # what is registered now
```

Two rules for setup:

- Point `scan` at a code root, not at a home directory, and run `--list` first. A real
  scan runs `git` inside every checkout it classifies, and it writes a ticket into every
  checkout the account owns.
- In tests, use a temporary `--db`. A temporary database does not sandbox a scan's writes
  into repositories.

## The read-only loop

```
netwatch --json check > report.json        # contacts every registered target
netwatch status                            # saved results, no connections
netwatch --json status NAME --all          # complete records for one target
netwatch history --name NAME               # changes and attempts
```

A bare `netwatch` prints what it is about to do, then runs `check` for every target. Progress and timings go to stderr, so a silent terminal is a slow target and not a hung one. An agent that only needs to read
should call `list` and `status`, because they never contact a target.

`check` exits 1 when a check is incomplete. Retained findings are not a clean result.

## The scheduled run

```
scripts/netwatch-daily.sh
```

It runs `--json check`, keeps the report under `~/.local/state/netwatch/digest/`, links
`latest.json`, and prints a digest with counts per target and the plan command to use. It
passes the check status through, and it never previews and never applies.

Schedule it with cron on Linux, or a launchd job on macOS:

```
# crontab, 07:10 every day
10 7 * * *  /path/to/scripts/netwatch-daily.sh >> ~/.local/state/netwatch/digest/cron.log 2>&1
```

A launchd job is a plist in `~/Library/LaunchAgents` with `StartCalendarInterval`, a
`ProgramArguments` entry that runs the script, and `StandardOutPath` in the digest
directory. Load it with `launchctl bootstrap gui/$(id -u) <plist>`. Do not run either one
as root: a `brew` target refuses an account with `id -u` 0.

## The decision packet

Bring the result to a person or a reviewer as one message, not as raw JSON. Build it
from `netwatch --json status NAME --all` and, when a preview exists, from the preview
output. Include:

1. What is affected, by package, with the advisory ids and the fixed versions.
2. Whether the code is in use. `check --in-use` names the launchd job still running a keg,
   and the process in a tool venv.
3. What the update would change: the plan id, the exact commands, and whether more than
   the affected packages move (repository candidates change resolutions).
4. What is unknown: an incomplete advisory check, a skipped formula, a held package.
5. The risky part in one sentence, then the question. For example: "This upgrades 14
   formulae, including a major version of postgresql, and restarts nothing. Apply it, or
   hold until after the deploy?"

Ask for one decision per target. Do not bundle several targets into one yes.

## The apply gate

An agent must not run `apply`. That step needs the operator, from these commands:

```
netwatch preview NAME                      # saves the plan, prints the commands
netwatch apply PLAN_ID --yes               # after an explicit yes
netwatch status NAME                       # confirm the result
```

An approval is bound to the inventory, the probe token and the environment variables
that shaped the plan, and it expires after one hour. A changed inventory needs a new
preview. After a failure, `netwatch resolve PLAN_ID --note '...'` records what the
operator did before another attempt.

## Who decides

Two shapes, and pick one per machine:

- A person. The daily digest arrives, an agent turns it into a decision packet, and the
  person answers yes or no. Nothing else runs.
- A reviewer agent plus a person. The reviewer reads the packet, checks that the
  findings and the plan body agree, and answers with one of `apply`, `hold: <reason>` or
  `investigate: <question>`. A person still runs `apply`. The reviewer never does.

A reviewer is useful for one thing: catching a packet that describes a different plan
than the one `preview` saved. Ask it to compare the plan id, the commands and the
inventory digest, and to say so when they disagree.

## Guardrails

- Never run `apply`, `resolve` or a package manager directly unless the operator asked
  for that exact action.
- Never scan a real root to prove a scan works. Use a temporary directory.
- Never treat an incomplete check as clean. It exits 1 for a reason.
- Keep inventory and reports local. `status` and `history` never contact a target, so
  prefer them when only reading is needed.
- Report what ran and what did not. A digest line that says "incomplete" is useful. A
  quiet run that hid it is not.
