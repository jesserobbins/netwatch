"""Check, report and apply. Human approval covers an environment-wide update."""
import json
import os
import shlex
import time

from . import adapters, inuse, lifecycle, sources
from .core import Error, canonical, digest


def same_venv(a, b):
    """Are these two recorded paths the same installation?

    One predicate, used identically at registration, apply step (2), recovery and the busy
    query: a venv reached by two spellings is one venv, and a lock or a claim travels with
    the installation, not with a name.
    """
    if not a or not b:
        return False
    try:
        left, right = os.path.realpath(str(a)), os.path.realpath(str(b))
    except OSError:
        return False
    if os.path.normcase(left) == os.path.normcase(right):
        return True
    try:
        one, two = os.stat(left), os.stat(right)
    except OSError:
        return False
    return (one.st_dev, one.st_ino) == (two.st_dev, two.st_ino)


def busy_plan(store, t):
    """The plan blocking this target: its own, or any plan on the same venv."""
    rows = store.db.execute(
        "SELECT id, target FROM plans WHERE status IN ('running','needs_attention') ORDER BY id")
    path = t.get("path")
    for row in rows:
        if row["target"] == t["name"]:
            return row["id"]
        if not path:
            continue
        try:
            other = store.target(row["target"])
        except Exception:
            continue
        if same_venv(other.get("path"), path):
            return row["id"]
    return None



def _in_use_counts(section):
    """What a history event compares: the state and the set of identities in use."""
    return (section.get("state"), sorted(str(item.get("identity")) for item in section.get("items") or []))


def check(store, t, *, offline=False, refresh=False, refreshed=None, context=False, in_use=False, runner=adapters.run, request=sources.fetch):
    if t["kind"] not in adapters.KINDS:
        # A stage-2 build can hold targets whose kind lands in a later stage. Say so for
        # that target only: a registered environment netwatch cannot observe yet is a
        # coverage gap to report, not a reason to fail the whole run.
        store.event(t["name"], "collection_failed", {"error": "kind not yet supported in this build"})
        raise Error("kind not yet supported in this build")
    try:
        packages = adapters.inventory(t, runner)
    except (Error, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, Error) else "Invalid inventory output"
        store.event(t["name"], "collection_failed", {"error": reason})
        raise coached_error(f"Inventory collection failed: {reason}; previous report retained (see history)",
                            exc, t) from exc
    findings, warnings, complete, evidence = sources.assess(t, packages, store, offline=offline, refresh=refresh, refreshed=refreshed, request=request, runner=runner)
    coverage = next((e["coverage"] for e in evidence if "coverage" in e), None)
    if coverage is not None and coverage.get("scanner") is True and not coverage.get("deferred"):
        # The scan is a second observation of the same host. Cask changes say nothing about
        # formula advisories, so reconciliation compares formulae only. If they moved while
        # the scan ran, its version claims cannot be tied to this report: retain the earlier
        # findings and publish none of the new ones.
        formulae = [((p.get("tap") or p["name"]), p["version"], bool(p.get("unloadable")))
                    for p in packages if p["ecosystem"] == "Homebrew"]
        try:
            after = [((p.get("tap") or p["name"]), p["version"], bool(p.get("unloadable")))
                     for p in adapters.brew_formula_inventory(t, runner)]
        except Error as exc:
            if str(exc).startswith(adapters.HOST_STATE_ERRORS) \
                    or "requires a macOS host" in str(exc):
                # The host can no longer be probed as the invoking user (or is no longer
                # a macOS host): no further Homebrew command runs, the refusal or
                # rejection is recorded, and the check fails as it happened.
                store.event(t["name"], "collection_failed", {"error": str(exc)})
                raise Error(f"Inventory collection failed: {exc}; previous report retained (see history)") from exc
            after = None
        except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
            after = None
        if after is None or sorted(after) != sorted(formulae):
            findings = []
            # The scan's evidence cannot be tied to this host, so nothing is covered. The
            # retention metadata describes the inventory this report saves (the pre-scan
            # read); the store keeps every prior finding as unknown on an incomplete
            # check regardless, and the next complete check re-assesses against the then
            # current tap-qualified identities.
            coverage.update(scanned=[], retained=sorted({name for name, _, _ in formulae}),
                            retained_versions=sorted([name, version] for name, version, _ in formulae),
                            complete=False, changed_during_scan=True)
            # The scan's evidence cannot be tied to this host, so the advisory check is
            # incomplete rather than clean, and check exits 1.
            complete = False
            warnings.append("Coverage: installed formulae changed or could not be re-read while Homebrew's "
                            "scan ran; earlier findings are retained and no scan result is used — re-run the check")
    available, update_error = [], None
    if offline:
        update_error = "Update availability not refreshed in offline mode"
    else:
        try:
            available = adapters.updates(t, runner, identities={p["tap"]: p["name"] for p in packages
                                                                if p["ecosystem"] == "Homebrew" and p.get("tap")})
        except (Error, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as exc:
            update_error = str(exc) if isinstance(exc, Error) else "Invalid package-manager update output"
    if update_error:
        warnings.append(update_error)
    if t["kind"] == "ubuntu":
        warnings.append("APT candidates use current local indexes; apply refreshes them, so its transaction can change")
    if t["kind"] == "uv":
        warnings.append("Outdated versions may be excluded by project constraints; apply updates the lock and syncs the project default environment")
    if t["kind"] in ("conda", "mamba"):
        warnings.append("Environment updates do not update separately pip-installed packages")
    report = {"target": t, "packages": packages, "findings": findings,
              "updates": available, "warnings": warnings, "advisory_check_ok": complete,
              "evidence": evidence, "update_error": update_error,
              "coverage": next((e["coverage"] for e in evidence if "coverage" in e), None),
              "matcher_revision": 2 if t["kind"] in ("arch", "cachyos") else 1}
    if context:
        previous = store.latest(t["name"])
        coverage = next((e["coverage"] for e in evidence if "coverage" in e), None)
        prior = previous["findings"] if previous else []
        if not complete:
            carried = prior  # the store keeps every prior finding on incomplete evidence
        else:
            pairs = {tuple(pair) for pair in (coverage or {}).get("retained_versions") or []}
            unloadable = {pair[:2] for pair in pairs if len(pair) == 3 and pair[2] == "unloadable"}
            carried = [row for row in prior
                       if (row.get("tap") or row["package"], row["installed"]) in pairs
                       or (row["package"], row["installed"]) in unloadable]
        linked = [*carried, *findings] if carried else findings
        report["context"] = sources.context(packages, linked, store, offline=offline, refresh=refresh,
                                            refreshed=refreshed, request=request)
    if in_use:
        section = inuse.observe(t, packages, findings, runner=runner)
        if section is not None:
            previous_report = store.latest(t["name"])
            report["in_use"] = section
            before = (previous_report or {}).get("in_use") or {}
            if _in_use_counts(before) != _in_use_counts(section):
                store.event(t["name"], "in_use_changed", {"state": section["state"],
                                                          "items": len(section["items"]),
                                                          "before": len(before.get("items") or [])})
    return store.save_scan(t["name"], report)


def preview(store, t, runner=adapters.run):
    try:
        packages = adapters.inventory(t, runner)
    except Error as exc:
        raise coach_in_place(exc, t) from exc
    try:
        available = adapters.updates(t, runner, identities={p["tap"]: p["name"] for p in packages
                                                            if p["ecosystem"] == "Homebrew" and p.get("tap")})
    except Error as exc:
        raise coach_in_place(exc, t) from exc
    body = {"target": t, "inventory_digest": digest(packages), "commands": adapters.commands(t),
            "observed_updates": available,
            "scope": "Update the ENTIRE selected environment using configured repositories and project constraints. "
                     "This is not an exact-version transaction: repository changes can change what is installed. "
                     "Dependencies, scripts and services may be affected. Back up first."
                     + (" Cask upgrades may need privileges, quit running applications or run installers;"
                        " formulae and casks run as separate commands. Cleanup may remove superseded"
                        " kegs, so an earlier version cannot be relied on for rollback"
                        " (HOMEBREW_NO_CLEANUP_FORMULAE keeps a formula's old kegs)."
                        if t["kind"] == "brew" else ""),
            "expires_at": int(time.time()) + 3600}
    with store.transaction():
        row = store.db.execute("INSERT INTO plans(target,at,status,body) VALUES(?,?,?,?)",
                               (t["name"], int(time.time()), "proposed", canonical(body)))
        id_ = row.lastrowid
        store.event(t["name"], "proposed", {"plan": id_, **body})
    return {"id": id_, "status": "proposed", **body}


def apply(store, id_, *, yes=False, runner=adapters.run, request=sources.fetch):
    if not yes:
        raise Error("Read preview first; apply requires --yes to approve the whole environment update")
    row = store.db.execute("SELECT * FROM plans WHERE id=?", (id_,)).fetchone()
    if not row or row["status"] != "proposed":
        raise Error("Plan missing or already attempted; never replay an interrupted update")
    body = json.loads(row["body"])
    t = store.target(row["target"])
    if body["target"] != t or body["commands"] != adapters.commands(t):
        raise Error("Target or adapter changed; create a new preview")
    try:
        before = adapters.inventory(t, runner)
    except Error as exc:
        # The plan has not started: nothing ran, so this is a refusal, not an
        # interruption. The SSH/sudo coaching still names the fix.
        raise coach_in_place(exc, t) from exc
    if body["inventory_digest"] != digest(before) or int(time.time()) >= body["expires_at"]:
        raise Error("Inventory changed or preview expired; create a new preview")
    if t.get("path") and t.get("kind") in ("uvtool", "pipx"):
        # Only the venv-bound kinds claim a whole installation: a conda/uv/npm project may
        # legitimately share a directory with another target.
        for other in store.target_rows():
            if other["name"] != t["name"] and other["removed"] == 0 \
                    and other.get("kind") in ("uvtool", "pipx") \
                    and other.get("path") and same_venv(other.get("path"), t["path"]):
                raise Error("%s already tracks this venv; remove that target first" % other["name"])
    with store.transaction():
        busy = busy_plan(store, t)
        if busy:
            raise Error("Previous update is running or needs attention; inspect history and resolve it first")
        updated = store.db.execute("UPDATE plans SET status='running' WHERE id=? AND status='proposed'", (id_,))
        if updated.rowcount != 1:
            raise Error("Plan was already claimed")
        store.event(t["name"], "approved_and_started", {"plan": id_, "operator_uid": os.getuid(), "commands": body["commands"]})
    try:
        last_argv = None
        for argv in body["commands"]:
            last_argv = argv  # approved command in flight; cleared after the loop
            try:
                runner(t, argv, timeout=1800)
            except Error as exc:
                raise apply_coached_error(f"Update step failed: {adapters.step_label(argv)}; {exc}",
                                          exc, t, argv=argv) from exc
            store.event(t["name"], "command_completed", {"plan": id_, "argv": argv})
        last_argv = None  # later failures belong to verification, not an approved step
        report = check(store, t, runner=runner, request=request)
        changed = digest(before) != digest(report["packages"])
        result = {"plan": id_, "status": "applied", "package_state_changed": changed,
                  "remaining_findings": report["findings"], "advisory_check_ok": report["advisory_check_ok"],
                  "coverage": report.get("coverage"),
                  "runtime": "Not verified. Check running services and restart/reboot requirements before declaring remediation complete."}
        if t["kind"] == "ubuntu":
            try:
                result["reboot_required"] = runner(t, ["sh", "-c", "if test -f /var/run/reboot-required; then echo yes; else echo no; fi"]).strip() == "yes"
            except Error:
                result["reboot_required"] = "unknown"
        with store.transaction():
            store.db.execute("UPDATE plans SET status='applied',result=? WHERE id=?", (canonical(result), id_))
            store.event(t["name"], "applied", result)
        return result
    except BaseException as exc:
        if isinstance(exc, Error):
            # Everything that reaches here runs after the plan was approved, so
            # the plan lands in needs_attention: recovery is next whatever the
            # cause, hinted or not. Preflight refusals never reach this block.
            exc.apply_recovery = True
        detail = {"error": "Update interrupted/failed or verification unavailable; inspect the system before retrying"}
        if isinstance(exc, Error):
            step = str(exc).split(";")[0]
            if step.startswith("Update step failed:"):
                detail["failed_step"] = step.split(":", 1)[1].strip()
        elif isinstance(exc, UnicodeDecodeError):
            # A command ran and produced output that is not valid UTF-8; the step is
            # known even though its output cannot be decoded.
            detail["failed_step"] = adapters.step_label(last_argv) if last_argv else "unknown step"
        with store.transaction():
            store.db.execute("UPDATE plans SET status='needs_attention',result=? WHERE id=?",
                             (canonical(detail), id_))
            store.event(t["name"], "needs_attention",
                        {"plan": id_, "error": type(exc).__name__, **({"failed_step": detail["failed_step"]}
                                                                       if "failed_step" in detail else {})})
        raise


def resolve(store, id_, note):
    with store.transaction():
        row = store.db.execute("SELECT * FROM plans WHERE id=?", (id_,)).fetchone()
        if not row or row["status"] not in ("running", "needs_attention"):
            raise Error("Only interrupted or uncertain updates can be resolved")
        store.db.execute("UPDATE plans SET status='resolved' WHERE id=?", (id_,))
        # A crashed install may have changed a venv another target's plan observed, so the
        # staling is venv-scoped for the venv-bound kinds (and name-scoped as before for
        # the rest).
        try:
            target = store.target(row["target"])
        except Error:
            target = {}
        store.stale_siblings(row["target"], path=target.get("path"),
                             venv_match=same_venv if target.get("kind") in ("uvtool", "pipx") else None)
        store.event(row["target"], "operator_resolved", {"plan": id_, "note": note,
                    "warning": "Operator attests no process still runs and recovery is complete; not a verified remediation"})
    return {"plan": id_, "status": "resolved"}


SUDO_COACHING = ("OS updates need passwordless sudo (sudo -n). Give this account "
                 "sudo -n access, or run the update yourself. See docs/USAGE.md#updates.")


def ssh_coaching(t, message):
    """One sentence for both exit-255 causes, naming the configured destination and
    never the remote text."""
    # The target record carries the alias/user@host the operator configured; a
    # target without one falls back to its label.
    destination = t.get("host") or t["name"]
    if t.get("kind") == "brew":
        # Remote Login is the macOS name for the SSH server setting.
        advice = "On the Mac enable Remote Login (System Settings, General, Sharing)"
    else:
        advice = "check the SSH alias and that the host allows SSH"
    return ("Could not reach %s over SSH (unreachable or auth denied). "
            "%s. See docs/USAGE.md." % (destination, advice))


def sudo_step(argv):
    """Does this approved argv run under passwordless sudo?

    Classification happens on the argv, not on the error text: `adapters.run`
    reports failures through `step_label`, which strips the sudo wrapper, so a
    refused `sudo -n apt-get update` reads as `Command failed: apt-get update
    (exit 1)`. The argv arrives here exactly as the plan approved it; an SSH
    transport wrapper is unwrapped defensively in case a caller ever passes one.
    """
    args = list(argv)
    if args and args[0] == "ssh":
        try:
            args = shlex.split(args[-1])
        except ValueError:
            return False
        if args[:2] == ["cd", "--"] and "&&" in args:
            args = args[args.index("&&") + 1:]
    if args and args[0] == "env":
        args = args[1:]
        while args and ("=" in args[0] or (args[0] == "-u" and len(args) > 1)):
            args = args[2:] if args[0] == "-u" else args[1:]
    return args[:2] == ["sudo", "-n"]


def coach(exc, t, argv=None):
    """The fix an update-path failure names, or None when the raw error stands.

    Classification happens on the existing Error surface: no new exception type,
    because every caller already routes Error the same way.
    """
    message = str(exc)
    if "exit 255" in message and (t.get("host") or "local") != "local":
        return ssh_coaching(t, message)
    # An approved update step failing under `sudo -n` is the account's access, not
    # the package manager, only when sudo itself refused: sudo exits 1 when it
    # needs a password it cannot read, while a wrapped apt-get exits 100 for lock
    # contention or a failed fetch. Without a status the raw error stands.
    if argv and sudo_step(argv) and getattr(exc, "exit_status", None) == 1 \
            and t.get("kind") in ("ubuntu", "arch", "cachyos"):
        return SUDO_COACHING
    return None


def coached_error(message, exc, t, argv=None):
    """An Error that carries the coaching beside its unchanged message."""
    error = Error(message)
    error.coached = coach(exc, t, argv=argv)
    return error


def apply_coached_error(message, exc, t, argv):
    """A coached error from an approved step: recovery is next, whatever the cause."""
    error = coached_error(message, exc, t, argv=argv)
    error.apply_recovery = True
    return error


def coach_in_place(exc, t):
    """Attach the coaching to the original error and hand it back unchanged.

    The preflight reads happen before anything runs, so the refusal is the same
    error it has always been: its text (and therefore the --json body) stays
    byte-identical, and the coaching rides beside it for the human path.
    """
    exc.coached = coach(exc, t)
    return exc
