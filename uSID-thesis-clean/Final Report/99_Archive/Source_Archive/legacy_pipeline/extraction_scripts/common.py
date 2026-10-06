"""Shared helpers for the SRv6 raw-evidence extraction.

Reads only; never writes into the evidence tree.
"""
from __future__ import annotations

import csv
import json
import os
import re
import yaml

# Repository root, resolved from this file's own location rather than hardcoded,
# so the extraction reproduces wherever the repository is checked out.
REPO = os.environ.get(
    "SRV6_REPO",
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)
# `source_file` columns are written relative to the parent of the repository,
# so that a path in the workbook reads `uSID-thesis-clean/runs/...`.
OUT_ROOT = os.environ.get("SRV6_OUT_ROOT", REPO)
# Derived datasets are written inside the repository, next to the evidence they
# summarise.
DATA_ROOT = os.environ.get("SRV6_DATA_ROOT", REPO)
RUNS = os.path.join(REPO, "runs")

#: Where a run stores its FRR configuration and deployment scripts depends on
#: which representation it installed. Extracting only the classic paths silently
#: removed every NEXT-CSID control-plane record, which made one arm of the
#: comparison look unobservable when it was merely unread.
CONFIG_DIRS = {"classic": "SRv6", "usid": "uSID"}
DEPLOY_DIRS = {"classic": "srv6_bash", "usid": "usid"}

NA = "NOT_AVAILABLE"
NC = "NOT_CAPTURED"
ND = "NOT_DECODED"
NAP = "NOT_APPLICABLE"
NE = "NOT_ESTABLISHABLE"

# representation normalisation: source token -> thesis-facing name
REP_MAP = {"classic": "Classic", "usid": "NEXT-CSID"}


def rel(path: str) -> str:
    """Path relative to the repository root, for source_file columns."""
    return os.path.join(
        os.path.basename(REPO), os.path.relpath(path, REPO)
    )


def active_run_dirs():
    out = []
    for name in sorted(os.listdir(RUNS)):
        p = os.path.join(RUNS, name)
        if os.path.isdir(p) and os.path.exists(os.path.join(p, "run.yaml")) and not name.startswith("_"):
            out.append(p)
    return out


def load_yaml(p):
    with open(p) as fh:
        return yaml.safe_load(fh)


def load_json(p):
    with open(p) as fh:
        return json.load(fh)


def load_jsonl(p):
    with open(p) as fh:
        for i, line in enumerate(fh, 1):
            line = line.strip()
            if line:
                yield i, json.loads(line)


class Run:
    """One run directory, with the declared context it was produced under."""

    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        self.meta = load_yaml(os.path.join(path, "run.yaml"))
        self.run_id = self.meta["run_id"]
        self.policy_id = self.meta["program"]
        self.rep_original = self.meta["representation"]
        self.rep = REP_MAP[self.rep_original]
        self.fault = self.meta.get("fault_condition", "none")

    def f(self, *parts):
        return os.path.join(self.path, *parts)

    def has(self, *parts):
        return os.path.exists(self.f(*parts))


def write_csv(path, fieldnames, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="raise")
        w.writeheader()
        for r in rows:
            w.writerow(r)
    return len(rows)


def joinlist(values, sep=" "):
    return sep.join(str(v) for v in values)


# ---------------------------------------------------------------------------
# interface MAC map, used only to establish a frame's direction at its own
# observation point. The MAC of the capturing interface is read back from the
# node itself (raw/node_state/post/<node>/ip_link_show.txt).
# ---------------------------------------------------------------------------
_LINK_IFACE = re.compile(r"^\d+:\s+([A-Za-z0-9_.-]+)(?:@[^:]*)?:")
_LINK_MAC = re.compile(r"link/ether\s+([0-9a-f:]{17})")


def iface_macs(run: Run):
    """{(node, iface): mac} from the node's own `ip -d link show` output."""
    out = {}
    base = run.f("raw", "node_state", "post")
    if not os.path.isdir(base):
        return out
    for node in sorted(os.listdir(base)):
        p = os.path.join(base, node, "ip_link_show.txt")
        if not os.path.exists(p):
            continue
        cur = None
        for line in open(p):
            m = _LINK_IFACE.match(line)
            if m:
                cur = m.group(1)
                continue
            m = _LINK_MAC.search(line)
            if m and cur:
                out[(node, cur)] = m.group(1)
                cur = None
    return out


def frame_direction(frame, macs):
    """egress / ingress at the capturing interface, or NOT_ESTABLISHABLE.

    The capture runs inside the observed node's network namespace on one
    interface, so a frame either left that interface or arrived on it. The
    interface's own MAC decides which; nothing else is inferred.
    """
    op = frame["observation_point"]
    mac = macs.get((op["node"], op["interface"]))
    ll = frame.get("link_layer") or {}
    src, dst = ll.get("src_mac"), ll.get("dst_mac")
    if mac is None:
        return NE, "capturing interface MAC not present in raw/node_state"
    if src == mac:
        return "egress", "frame source MAC equals the capturing interface MAC"
    if dst == mac:
        return "ingress", "frame destination MAC equals the capturing interface MAC"
    if dst and src != mac:
        try:
            group = bool(int(dst.split(":")[0], 16) & 0x01)
        except ValueError:
            group = False
        if group:
            return ("ingress",
                    "frame destination is an Ethernet group address and the capturing "
                    "interface did not source it")
    if src is None and dst is None:
        return NE, "frame carries no Ethernet addresses (non-Ethernet link layer)"
    return NE, "neither Ethernet address matches the capturing interface MAC"


# ---------------------------------------------------------------------------
# declared topology adjacency, used to name the node a pair of consecutive
# observation points brackets. Declared data only (catalogue/observation_points).
# ---------------------------------------------------------------------------
def adjacency(run: Run):
    p = run.f("inputs", "catalogue", "observation_points.yaml")
    if not os.path.exists(p):
        p = os.path.join(REPO, "catalogue", "observation_points.yaml")
    doc = load_yaml(p)
    out = {}
    for node, spec in (doc.get("points") or {}).items():
        for iface in spec.get("interfaces") or []:
            out[(node, iface["name"])] = iface.get("connects_to")
    return out, p


def link_endpoints(adj, node, iface):
    peer = adj.get((node, iface))
    return {node} | ({peer} if peer else set())


def bracketed_node(adj, a, b):
    """The single node two observation points bracket, or NOT_ESTABLISHABLE."""
    ea = link_endpoints(adj, a[0], a[1])
    eb = link_endpoints(adj, b[0], b[1])
    shared = ea & eb
    if len(shared) == 1:
        return next(iter(shared))
    return NE
