"""In-use observations: join what is installed against what is running.

The reads are two commands on the target. Everything else is a comparison of paths
that netwatch already stores, so nothing here needs privilege, and no reported value
becomes part of a command.
"""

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
