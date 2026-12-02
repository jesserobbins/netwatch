"""In-use observations: join what is installed against what is running.

The reads are two commands on the target. Everything else is a comparison of paths
that netwatch already stores, so nothing here needs privilege, and no reported value
becomes part of a command.
"""

import time

from . import adapters
from .core import Error

DEFAULT_PREFIX = "/opt/homebrew"

UNAVAILABLE_CLAUSE = "not evidence that nothing is running"


def _inside(path, root):
    """True when `path` is `root` or sits under it. A sibling with the same prefix is not."""
    root = root.rstrip("/")
    return path == root or path.startswith(root + "/")


def homebrew_items(packages, launchd, processes, *, prefix=DEFAULT_PREFIX):
    """A process running out of a keg, joined to the launchd job that owns its pid.

    A keg the formula read could not describe is left out: the inventory already refused
    to assess it, and an observation about it would be about a name rather than a keg.
    """
    label_for_pid = {row["pid"]: row["label"] for row in launchd if row.get("pid")}
    items = []
    for package in packages:
        if package.get("ecosystem") != "Homebrew" or package.get("unloadable"):
            continue
        keg = "%s/Cellar/%s/%s" % (prefix.rstrip("/"), package["name"], package["version"])
        for process in processes:
            if not _inside(process["exe"], keg):
                continue
            items.append({
                "kind": "process",
                "identity": package.get("tap") or package["name"],
                "package": {"name": package["name"], "version": package["version"]},
                "match": "bound",
                "detail": {"pid": process["pid"], "exe": process["exe"], "started": process["started"],
                           "label": label_for_pid.get(process["pid"])},
                "observed_at": process.get("observed_at"),
            })
    return items


def venv_items(targets, processes):
    """A process executing out of a registered tool venv.

    `bound` says the probe token still matches the assessment, so the process belongs to
    the installation the findings describe. A moved token is `unmatched` and is reported
    that way rather than dropped, because it still tells the operator what is running.
    """
    items = []
    for target in targets:
        realpath = target["realpath"]
        for process in processes:
            if not _inside(process["exe"], realpath + "/bin"):
                continue
            items.append({
                "kind": "process",
                "identity": realpath,
                "match": "bound" if target.get("bound") else "unmatched",
                "detail": {"pid": process["pid"], "exe": process["exe"], "started": process["started"],
                           "label": None},
                "observed_at": process.get("observed_at"),
            })
    return items


def observe(t, packages, findings, *, targets=(), prefix=DEFAULT_PREFIX, runner=None):
    """Read the two sources and return the envelope, or None when nothing is affected.

    A report with no affected package needs no process table, and paying for one would
    make a clean check slower than the check it already is. A read that fails is recorded
    and never raised: the caller's coverage line carries it.
    """
    runner = runner or adapters.run
    if not any(row.get("state") == "affected" for row in findings):
        return None
    errors, launchd, processes = [], None, None
    try:
        launchd = adapters.launchd_rows(t, runner)
    except Error as exc:
        errors.append("launchctl: " + str(exc))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        errors.append("launchctl: unreadable output")
    try:
        processes = adapters.process_rows(t, runner)
    except Error as exc:
        errors.append("ps: " + str(exc))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
        errors.append("ps: unreadable output")
    answered = sum(value is not None for value in (launchd, processes))
    state = "observed" if answered == 2 else ("partial" if answered == 1 else "unavailable")
    items = []
    if processes:
        items.extend(homebrew_items(packages, launchd or [], processes, prefix=prefix))
        items.extend(venv_items(targets, processes))
    return {"state": state, "source": "ps+launchctl", "items": items, "errors": errors,
            "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def render_lines(section):
    """The one-line coverage summary for a report, or nothing when nothing was observed."""
    if not section:
        return []
    state = section.get("state")
    errors = "; ".join(section.get("errors") or [])
    if state == "observed":
        count = len(section.get("items") or [])
        return ["in use: %d process%s observed %s"
                % (count, "" if count == 1 else "es", section.get("observed_at", ""))]
    detail = " (%s)" % errors if errors else ""
    return ["in use: %s%s; %s" % (state, detail, UNAVAILABLE_CLAUSE)]


def lines_for(section, package_name, version):
    """What to print under one finding group: the process in use, and what to restart."""
    lines = []
    if not section:
        return lines
    for item in section.get("items") or []:
        if item.get("package") != {"name": package_name, "version": version}:
            continue
        detail = item["detail"]
        label = detail.get("label")
        if label:
            lines.append("  in use: job %s, pid %s, started %s"
                         % (label, detail["pid"], detail["started"]))
            lines.append("  after upgrade: restart %s" % label)
        else:
            lines.append("  in use: pid %s, no launchd job, started %s"
                         % (detail["pid"], detail["started"]))
    return lines
