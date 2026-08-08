"""Addressing the running laboratory.

`environment.py` records *what produced* a run - kernel, image digest, FRR
version. This module answers a different question: given a node name in the
plan, what is the container actually called?

Containerlab prefixes every container with the lab name, but the prefix it
actually used is recorded in the lab's own state file rather than assumed, since
a lab deployed under a different name would otherwise be addressed by names that
do not exist. Stage 2 and preflight both need this, and both had their own copy;
preflight's was the better of the two and is what is kept here.
"""

import json
from pathlib import Path


def lab_prefix(name, state_dir):
    """The container-name prefix containerlab gives this lab's nodes.

    Args:
        name: the lab name, as declared in the topology.
        state_dir: the directory holding `clab-<name>/topology-data.json` -
            normally the directory the topology file sits in.

    Reads the prefix out of the deployed lab's state file when it is there, and
    falls back to containerlab's default pattern when it is not. Never raises: a
    caller that cannot reach the state file still gets a usable guess, and a
    wrong guess surfaces immediately as "no such container" rather than as a
    silent mis-capture.
    """
    state = Path(state_dir) / ("clab-" + str(name)) / "topology-data.json"
    if state.exists():
        try:
            data = json.loads(state.read_text(encoding="utf-8"))
            nodes = data.get("nodes") or {}
            # Any node answers the question; scan until one does, rather than
            # trusting the first entry, which may lack either field.
            for node in nodes.values():
                longname = node.get("longname", "")
                shortname = node.get("shortname", "")
                if longname and shortname and longname.endswith(shortname):
                    return longname[: len(longname) - len(shortname)]
        except (OSError, ValueError):
            # A truncated or unreadable state file is not worth failing on; the
            # default pattern below is what containerlab would have used.
            pass
    return "clab-" + str(name) + "-"
