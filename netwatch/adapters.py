"""Environment adapters: ordinary functions and fixed package-manager commands."""
import json
import os
import re
import shlex
import signal
import subprocess
from pathlib import PurePosixPath

from .core import Error, name, text


KINDS = ("ubuntu", "arch", "cachyos", "conda", "mamba", "uv", "npm", "brew")
# The venv-bound kinds are addable but do not speak this module's adapter protocol: their
# check/preview/apply live in venvflow, driven by a manager receipt inside the venv.
VENV_KINDS = ("uvtool", "pipx")

# Homebrew and MacPorts are not on the PATH of a BatchMode SSH command. The
# prefix travels inside the argv rather than being resolved at registration,
# because `add` must not connect and `commands(t)` is compared against the
# approved plan body.
MAC_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


def brew_env(*args, cleanup=True):
    """Fixed PATH and Homebrew's non-interactive settings, carried in argv.

    `cleanup=False` unsets HOMEBREW_NO_INSTALL_CLEANUP so an approved upgrade may
    remove the superseded keg; read-only commands keep it set. `env -u` is needed
    because a locally exported variable would otherwise be inherited.
    """
    pairs = {"PATH": MAC_PATH, "HOMEBREW_NO_AUTO_UPDATE": "1", "NONINTERACTIVE": "1"}
    if cleanup:
        pairs["HOMEBREW_NO_INSTALL_CLEANUP"] = "1"
    head = ["env"] + [f"{key}={value}" for key, value in pairs.items()]
    if not cleanup:
        # Unset an inherited value; `env` applies -u before any assignments, and none
        # of the assignments may re-set the variable.
        head = ["env", "-u", "HOMEBREW_NO_INSTALL_CLEANUP"] + head[1:]
    return [*head, *args]


def target(name_, kind, host="local", path=None):
    name(name_)
    if kind not in KINDS and kind not in VENV_KINDS:
        raise Error("Unsupported environment kind")
    text(host, "SSH alias")
    if host.startswith("-") or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@" for c in host):
        raise Error("Host must be local or an explicit SSH alias/user@host")
    if kind in ("conda", "mamba", "uv", "npm") or kind in VENV_KINDS:
        text(path, "absolute environment/project path")
        if not PurePosixPath(path).is_absolute():
            raise Error("Environment/project path must be absolute")
    elif path is not None:
        raise Error("OS environments do not take a project path")
    return {"name": name_, "kind": kind, "host": host, "path": path}


def step_label(argv):
    """The tool and its subcommand, ignoring an `env K=V` prefix or SSH wrapper."""
    args = list(argv)
    if args and args[0] == "ssh":
        try:
            args = shlex.split(args[-1])
        except ValueError:
            return args[0]
        # A project target is wrapped as `cd -- PATH && <command>`.
        if args[:2] == ["cd", "--"] and "&&" in args:
            args = args[args.index("&&") + 1:]
    if args and args[0] == "env":
        args = args[1:]
        while args and ("=" in args[0] or (args[0] == "-u" and len(args) > 1)):
            args = args[2:] if args[0] == "-u" else args[1:]
    if args and args[0] == "sudo":
        args = args[1:]
        while args and args[0].startswith("-"):
            args = args[1:]
    return " ".join(args[:3]) if args else str(argv[0])


def run(t, argv, *, ok=(0,), timeout=120):
    """SSH needs one quoted remote command; no advisory text enters it."""
    cwd = t.get("path") if t["kind"] in ("uv", "npm") else None
    if t["host"] != "local":
        command = shlex.join(argv)
        if cwd:
            command = "cd -- " + shlex.quote(cwd) + " && " + command
        argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", t["host"], command]
        cwd = None
    env = {**os.environ, "LC_ALL": "C", "LANG": "C", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    try:
        process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            out, err = process.communicate(timeout=timeout)
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Error(f"Command unavailable or timed out: {step_label(argv)}") from exc
    if len(out) + len(err) > 20 * 1024 * 1024:
        raise Error("Command output exceeds 20 MiB")
    if process.returncode not in ok:
        # Avoid storing tool output that can include credentials or private URLs.
        error = Error(f"Command failed: {step_label(argv)} (exit {process.returncode})")
        # The status alone separates sudo's own password refusal (exit 1) from a
        # failing wrapped command (apt-get exits 100); the message keeps it for
        # readers, the attribute lets the coach classify without re-parsing text.
        error.exit_status = process.returncode
        raise error
    return out.decode("utf-8")


def package(n, v, ecosystem, **extra):
    return {"name": text(n, "package name"), "version": text(v, "version"), "ecosystem": ecosystem, **extra}


def os_info(t, runner):
    if t["kind"] == "brew":
        if runner(t, ["uname", "-s"]).strip() != "Darwin":
            raise Error("Homebrew adapter requires a macOS host")
        return {"ID": "macos", "PLATFORM": runner(t, ["uname", "-m"]).strip(),
                "VERSION": runner(t, ["sw_vers", "-productVersion"]).strip(),
                "UID": runner(t, ["id", "-u"]).strip()}
    data = {}
    for line in runner(t, ["cat", "/etc/os-release"]).splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            data[key] = value.strip('"\'')
    if t["kind"] == "ubuntu" and (data.get("ID"), data.get("VERSION_CODENAME")) != ("ubuntu", "noble"):
        raise Error("Ubuntu adapter currently matches only Ubuntu 24.04 noble")
    if t["kind"] in ("arch", "cachyos") and data.get("ID") != t["kind"]:
        raise Error("Configured OS differs from collected OS")
    return data


def ubuntu_inventory(t, runner):
    os_info(t, runner)
    if runner(t, ["dpkg", "--print-architecture"]).strip() != "amd64":
        raise Error("Ubuntu advisory support currently requires amd64")
    fmt = "${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\t${Architecture}\t${db:Status-Status}\\n"
    result = []
    for line in runner(t, ["dpkg-query", "-W", "-f=" + fmt]).splitlines():
        n, v, source, sv, arch, status = line.split("\t")
        if status == "installed":
            result.append(package(n.split(":")[0], v, "Ubuntu", source=source, source_version=sv, architecture=arch))
        elif status not in ("not-installed", "config-files"):
            raise Error("Package database has unfinished operations; repair it before checking")
    return result


def arch_inventory(t, runner):
    os_info(t, runner)
    foreign = {line.split()[0] for line in runner(t, ["pacman", "-Qm"], ok=(0, 1)).splitlines()}
    return [package(*line.split(), "Arch", foreign=line.split()[0] in foreign)
            for line in runner(t, ["pacman", "-Q"]).splitlines()]


def valid_arch_version(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_:~\-]{0,255}", value) is not None


def arch_compare(t, pairs, runner=run):
    """Use the target's vercmp in bounded batches, including over SSH."""
    if any(not valid_arch_version(v) for pair in pairs for v in pair):
        raise Error("Unsupported Arch version syntax")
    result = {}
    script = 'while [ "$#" -ge 2 ]; do vercmp "$1" "$2" || exit; shift 2; done'
    for start in range(0, len(pairs), 64):
        batch = pairs[start:start + 64]
        try:
            output = runner(t, ["sh", "-c", script, "netwatch-vercmp", *[v for pair in batch for v in pair]])
            values = [int(line) for line in output.splitlines()]
            if len(values) != len(batch):
                raise ValueError()
        except (Error, ValueError) as exc:
            raise Error("Arch version comparison failed; check vercmp is available on the target") from exc
        result.update((pair, (value > 0) - (value < 0)) for pair, value in zip(batch, values))
    return result


def conda_inventory(t, runner):
    rows = json.loads(runner(t, [t["kind"], "list", "--json", "--prefix", t["path"]]))
    return [package(r["name"], r["version"], "PyPI" if r.get("channel") == "pypi" else "Conda",
                    build=r.get("build_string", r.get("build", ""))) for r in rows]


def uv_inventory(t, runner):
    python = t["path"].rstrip("/") + "/.venv/bin/python"
    rows = json.loads(runner(t, ["uv", "pip", "list", "--format", "json", "--python", python]))
    return [package(r["name"], r["version"], "PyPI") for r in rows]


def npm_inventory(t, runner):
    # Fail incomplete/broken dependency trees, rather than resolving old findings.
    tree = json.loads(runner(t, ["npm", "ls", "--all", "--json"]))
    result = {}
    def visit(node):
        for n, row in node.get("dependencies", {}).items():
            if row.get("missing") or row.get("invalid") or not row.get("version"):
                raise Error("npm dependency tree is incomplete")
            p = package(n, row["version"], "npm")
            result[(n, row["version"])] = p
            visit(row)
    visit(tree)
    return list(result.values())


# Homebrew writes a revision into the keg name (`ffmpeg 9.0.2_1`), so `_` is legal;
# 21 formulae on the reference host carry one.
BREW_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~,-]{0,127}")


def brew_base(version):
    """`9.0.2_1` -> `9.0.2`: `brew vulns` reports the upstream version.

    Only a trailing `_<digits>` is a revision, matching Homebrew's own parse; an
    underscore inside the version itself is part of the version.
    """
    return re.sub(r"_\d+$", "", version)


def brew_formula_rows(t, runner):
    """One (name, full_name, version, unloadable) tuple per installed formula keg.

    `brew info --installed --json=v2` is the shared parse: the tap-qualified full_name
    makes a same-name same-version formula from a different tap a different row, which
    the plain `brew list --versions` cannot express. `brew list --formula --versions`
    reads the Cellar racks directly, so a keg whose formula can no longer be loaded
    (its tap was untapped, or the formula left core) appears there but not in `brew
    info --installed` — Homebrew's `Formula.installed` silently skips unloadable racks.
    Such a keg is yielded with `unloadable` set: it is installed and must not be
    treated as removed, but no advisory assessment can reach it.
    """
    try:
        data = json.loads(runner(t, brew_env("brew", "info", "--installed", "--json=v2"), timeout=300))
        formulae = data["formulae"]
        if not isinstance(formulae, list):
            raise TypeError("formulae must be a list")
    except (ValueError, KeyError, TypeError) as exc:
        raise Error("Unrecognized Homebrew installed formulae output") from exc
    known = {}
    for entry in formulae:
        name = text(entry["name"], "formula name")
        if not entry.get("full_name"):
            raise Error("Unrecognized Homebrew installed formulae output")
        full = text(entry["full_name"], "formula full name")
        known[name] = {keg.get("version") for keg in (entry.get("installed") or [])
                       if isinstance(keg, dict) and isinstance(keg.get("version"), str)}
        installed = entry.get("installed")
        if not isinstance(installed, list) or not installed:
            raise Error("Unrecognized Homebrew installed formulae output")
        for keg in installed:
            version = keg.get("version") if isinstance(keg, dict) else None
            if not isinstance(version, str) or BREW_VERSION.fullmatch(version) is None:
                raise Error("Unrecognized Homebrew inventory line")
            yield name, full, version, False
    cellar = {}
    for line in runner(t, brew_env("brew", "list", "--formula", "--versions")).splitlines():
        parts = line.split()
        if len(parts) < 2 or any(BREW_VERSION.fullmatch(value) is None for value in parts[1:]):
            raise Error("Unrecognized Homebrew inventory line")
        cellar.setdefault(parts[0], []).extend(parts[1:])
        for version in parts[1:]:
            if version not in known.get(parts[0], ()):
                # The Cellar has a keg the metadata read does not describe: keep it, but
                # no advisory assessment can reach it and it carries no tap identity.
                yield parts[0], None, version, True
    gone = sorted(f"{name} {version}" for name in known for version in known[name]
                  if version not in cellar.get(name, []))
    if gone:
        # The Cellar listing ran after the metadata read; a keg it no longer shows was
        # removed in between, so the two observations cannot be combined.
        raise Error("Homebrew inventory disagreement: " + ", ".join(gone))


def brew_formula_package(name, full, version, stale):
    extra = ({"tap": full} if full else {}) | ({"unloadable": True} if stale else {})
    return package(name, version, "Homebrew", **extra)


def brew_formula_inventory(t, runner):
    """Formulae only. Advisory reconciliation must not pay for a cask listing."""
    try:
        brew_refuse_root(t, runner, prefix=True)
    except Error as exc:
        if "requires a macOS host" in str(exc):
            # A successful probe earlier in this check makes this a mid-check change.
            raise Error(HOST_STATE_ERRORS + ": the host is no longer macOS") from exc
        raise
    return [brew_formula_package(*row) for row in brew_formula_rows(t, runner)]


HOST_STATE_ERRORS = "Homebrew host state changed"


def brew_refuse_root(t, runner, prefix=False):
    """Homebrew must not run as root and needs a macOS host; every check or apply path
    collects inventory first, so refusing here covers all of them. `prefix` marks a read
    that happens after a successful probe in the same check, where a failure really is a
    mid-check host-state change rather than a misconfigured target."""
    probe = os_info(t, runner)
    if probe["UID"] == "0":
        raise Error((HOST_STATE_ERRORS + ": " if prefix else "")
                    + "Homebrew must not run as root; re-run as the invoking user")
    if probe["ID"] != "macos":
        raise Error((HOST_STATE_ERRORS + ": " if prefix else "")
                    + "Homebrew adapter requires a macOS host")


def brew_inventory(t, runner):
    """One row per installed keg version, formulae then casks."""
    brew_refuse_root(t, runner)
    result = [brew_formula_package(*row) for row in brew_formula_rows(t, runner)]
    for line in runner(t, brew_env("brew", "list", "--cask", "--versions")).splitlines():
        parts = line.split()
        if len(parts) < 2 or any(BREW_VERSION.fullmatch(value) is None for value in parts[1:]):
            raise Error("Unrecognized Homebrew inventory line")
        result.extend(package(parts[0], version, "Homebrew-cask") for version in parts[1:])
    return result


INVENTORIES = {"ubuntu": ubuntu_inventory, "arch": arch_inventory, "cachyos": arch_inventory,
               "conda": conda_inventory, "mamba": conda_inventory, "uv": uv_inventory, "npm": npm_inventory,
               "brew": brew_inventory}


def inventory(t, runner=run):
    rows = INVENTORIES[t["kind"]](t, runner)
    if len(rows) > 50000:
        raise Error("Inventory exceeds 50,000 packages")
    return sorted(rows, key=lambda p: (p["name"], p["version"], p.get("architecture", "")))


def updates(t, runner=run, identities=None):
    kind = t["kind"]
    if kind == "ubuntu":
        output = runner(t, ["apt", "list", "--upgradable"])
        return [{"package": line.split("/")[0], "candidate": line.split()[1]}
                for line in output.splitlines() if "/" in line and len(line.split()) >= 2]
    if kind in ("arch", "cachyos"):
        # checkupdates refreshes an isolated sync database, not the live one.
        output = runner(t, ["checkupdates"], ok=(0, 2))
        return [{"package": line.split()[0], "candidate": line.split()[-1]} for line in output.splitlines()]
    if kind in ("conda", "mamba"):
        data = json.loads(runner(t, [kind, "update", "--all", "--dry-run", "--json", "--prefix", t["path"]], timeout=300))
        if data.get("success") is False or data.get("error"):
            raise Error("Environment solver could not determine updates")
        return [{"package": r["name"], "candidate": r["version"]} for r in data.get("actions", {}).get("LINK", [])]
    if kind == "brew":
        return brew_outdated(t, runner, identities=identities)
    if kind == "uv":
        data = json.loads(runner(t, ["uv", "pip", "list", "--outdated", "--format", "json", "--python",
                                    t["path"].rstrip("/") + "/.venv/bin/python"]))
        return [{"package": r["name"], "candidate": r["latest_version"]} for r in data]
    data = json.loads(runner(t, ["npm", "outdated", "--json"], ok=(0, 1)) or "{}")
    return [{"package": n, "candidate": r.get("wanted"), "latest": r.get("latest")} for n, r in sorted(data.items())]



def brew_outdated(t, runner, identities=None):
    """Pending updates, with held and greedy-only entries marked honestly.

    `brew outdated --json=v2` reports formulae by their full name, which is
    tap-qualified for third-party taps, while the inventory and findings use the short
    name. `identities` (full name -> short name, from the collected inventory) maps the
    row back so every join in the report works, and the tap-qualified name is kept in
    `tap`."""
    identities = identities or {}
    def rows(*extra):
        data = json.loads(runner(t, brew_env("brew", "outdated", "--json=v2", *extra), timeout=300))
        # A formula and a cask can share a name, so the identity is the pair. An empty
        # object where an array belongs is malformed, not an empty update list.
        for field in ("formulae", "casks"):
            value = data.get(field)
            if not isinstance(value, list):
                raise Error("Unrecognized Homebrew update output")
        def short(row, ecosystem):
            raw = row["name"]
            if ecosystem == "Homebrew":
                mapped = identities.get(raw)
                if mapped is not None:
                    row = {**row, "name": mapped, "tap": raw}
                return row
            return row
        found = {("Homebrew", short(r, "Homebrew")["name"]): short(r, "Homebrew") for r in data.get("formulae", [])}
        found.update({("Homebrew-cask", r["name"]): r for r in data.get("casks", [])})
        for row in found.values():
            if not isinstance(row.get("name"), str) or not row["name"]:
                raise Error("Unrecognized Homebrew update name")
            for field in ("current_version", "pinned_version"):
                value = row.get(field)
                if value is not None and not isinstance(value, str):
                    raise Error("Unrecognized Homebrew update version")
        return found
    plain, greedy = rows(), rows("--greedy")
    result = []
    for (ecosystem, name), row in sorted(greedy.items(), key=lambda item: (item[0][1], item[0][0])):
        entry = {"package": name, "candidate": row.get("current_version"), "ecosystem": ecosystem}
        if row.get("tap"):
            entry["tap"] = row["tap"]
        if row.get("pinned"):
            entry.update(held=True, held_version=row.get("pinned_version"))
        # Only a cask is honestly greedy-only: `brew upgrade --cask` without --greedy
        # leaves auto-updating casks alone. A formula the plain call missed became
        # outdated between the two calls (a concurrent `brew update`), and the approved
        # upgrade will take it, so it is listed as an ordinary update.
        if (ecosystem, name) not in plain and ecosystem != "Homebrew":
            entry.update(greedy_only=True, reason="Not in the default outdated list: excluded by "
                                                  "Homebrew, or it became outdated between the two calls")
        result.append(entry)
    return result

PS_ROW = re.compile(r"^\s*(\d+)\s+(\w{3}\s+\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(\S.*)$")


def process_rows(t, runner):
    """One row per process: pid, the start time `ps` prints, and the full command path.

    The start time keeps the spacing `ps` uses, so parsing is anchored rather than split
    and re-joined. The path is whatever follows it, spaces included. A row that does not
    parse is skipped: an invented process is worse than a missing one, and the caller
    reports coverage either way.
    """
    rows = []
    for line in runner(t, ["ps", "-Ao", "pid,lstart,comm"]).splitlines():
        match = PS_ROW.match(line)
        if match:
            rows.append({"pid": int(match.group(1)), "started": match.group(2), "exe": match.group(3)})
    return rows


def launchd_rows(t, runner):
    """Loaded launchd jobs: label, status and pid. A job with no pid reads `-`."""
    rows = []
    for line in runner(t, ["launchctl", "list"]).splitlines():
        parts = [part.strip() for part in line.split("\t")]
        if len(parts) != 3 or parts[2] in ("", "Label"):
            continue
        rows.append({"pid": int(parts[0]) if parts[0].isdigit() else None,
                     "status": parts[1], "label": parts[2]})
    return rows


def commands(t):
    """Operator-approved environment-wide updates, not arbitrary feed commands."""
    return {
        "ubuntu": [["sudo", "-n", "apt-get", "update"], ["sudo", "-n", "apt-get", "upgrade", "-y"]],
        "arch": [["sudo", "-n", "pacman", "-Syu", "--noconfirm"]],
        "cachyos": [["sudo", "-n", "pacman", "-Syu", "--noconfirm"]],
        "conda": [["conda", "update", "--all", "--yes", "--prefix", t.get("path")]],
        "mamba": [["mamba", "update", "--all", "--yes", "--prefix", t.get("path")]],
        "uv": [["uv", "lock", "--upgrade"], ["uv", "sync", "--locked"]],
        "npm": [["npm", "update", "--ignore-scripts"]],
        # HOMEBREW_NO_AUTO_UPDATE=1 suppresses Homebrew's implicit refresh, so the
        # plan refreshes first, the way apt-get update and pacman -Syu do. The upgrades
        # run without HOMEBREW_NO_INSTALL_CLEANUP so the superseded keg is removed and a
        # later scan can cover the formula; cleanup stays on for read-only commands.
        "brew": [brew_env("brew", "update"),
                 brew_env("brew", "upgrade", "--formula", cleanup=False),
                 brew_env("brew", "upgrade", "--cask", cleanup=False)],
    }[t["kind"]]
