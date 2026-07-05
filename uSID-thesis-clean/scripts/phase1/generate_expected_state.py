#!/usr/bin/env python3
"""Generate expected_state.json — the experiment specification.

The file is derived exclusively from the three declarative sources:

    topology/uSID.yml          containers, links, sysctls, host addressing
    configs/uSID/*.conf        FRR: interfaces, IS-IS, SRv6 locators
    deployment/usid/*.sh       iproute2: LocalSIDs and SR-TE encap policies

It never queries the running network. Everything invariant across repeated
deployments belongs here; everything runtime-volatile belongs in the
validator/observer outputs.

Usage:  python3 generate_expected_state.py [-o expected_state.json]
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_FILE = REPO_ROOT / "topology" / "uSID.yml"

# ── Design inputs (not derivable from configs) ───────────────────────────────
# Experiment identity: labels every dataset produced by validator/observer.
EXPERIMENT = {
    "study": "Study1",
    "scenario": "uSID Basic",
    "routing_protocol": "ISIS",
    "srv6_mode": "uSID",
    "locator_block": "fcbb:3000::/32",
    "traffic_profile": "ICMPv6",
    "capture_enabled": True,
}

# Node roles, per the platform chapter's inventory
# (4 PE, 6 leaf, 3 spine, 3 IDS + 1 firewall, 4 CE, 12 hosts, 4 bridges).
SPINES = {"R2", "R3", "R7"}

# Phase 4 canary: the BASIC client→webserver path. Capture points are chosen
# at deterministic locations (unaffected by leaf/spine ECMP): post-encap at
# the ingress PE, mid-chain at the firewall, pre- and post-decap at the
# egress PE.
OBSERVATION = {
    "canary_path": {
        "name": "BASIC client1 -> webserver",
        "src_host": "client1",
        "dst_host": "webserver",
        "dst_prefix": "fc00:1000:1213::10/128",
        "segments": ["fcbb:3000:7:6:77:10:300::"],
        "node_sequence": ["edge1", "R7", "R6", "firewall", "edge4"],
    },
    "capture_points": [
        "edge1:eth2",
        "firewall:eth3",
        "edge4:eth1",
        "edge4:eth2",
    ],
    "expected_behavior": {
        "edge1": "H.Encaps",
        "R7": "uN",
        "R6": "uN",
        "firewall": "uN",
        "edge4": "End.DX6",
    },
}


def role_of(name: str) -> str:
    if name.startswith("edge"):
        return "provider_edge"
    if name.startswith("ce"):
        return "customer_edge"
    if name.startswith("ids"):
        return "ids"
    if name == "firewall":
        return "firewall"
    if name.startswith("sw"):
        return "bridge"
    if re.fullmatch(r"R\d+", name):
        return "spine" if name in SPINES else "leaf"
    return "host"


# ── FRR config parsing ───────────────────────────────────────────────────────

def parse_frr_conf(path: Path) -> dict:
    """Extract hostname, interfaces, IS-IS NET, and SRv6 locator."""
    out = {"hostname": None, "net": None, "interfaces": {}, "locator": None}
    iface = None
    in_locator = False
    for raw in path.read_text().splitlines():
        line = raw.strip()
        m = re.match(r"hostname (\S+)", line)
        if m:
            out["hostname"] = m.group(1)
            continue
        m = re.match(r"interface (\S+)", line)
        if m:
            iface = {"isis": False, "isis_passive": False}
            out["interfaces"][m.group(1)] = iface
            continue
        if line in ("exit", "!"):
            iface = None
            continue
        if iface is not None:
            m = re.match(r"ipv6 address (\S+)", line)
            if m:
                iface["ipv6"] = m.group(1)
            elif re.match(r"ipv6 router isis", line):
                iface["isis"] = True
            elif line == "isis passive":
                iface["isis_passive"] = True
            continue
        m = re.match(r"net (\S+)", line)
        if m:
            out["net"] = m.group(1)
            continue
        m = re.match(r"locator (\S+)", line)
        if m and "prefix" not in line:
            in_locator = True
            continue
        if in_locator:
            m = re.match(r"prefix (\S+) block-len (\d+) node-len (\d+)", line)
            if m:
                out["locator"] = {
                    "prefix": m.group(1),
                    "block_len": int(m.group(2)),
                    "node_len": int(m.group(3)),
                }
            elif re.match(r"behavior (\S+)", line) and out["locator"]:
                out["locator"]["behavior"] = line.split()[1]
                in_locator = False
    return out


# ── Provisioning script parsing ──────────────────────────────────────────────

def _joined_lines(path: Path):
    """Yield logical lines with backslash continuations folded in."""
    buf = ""
    for raw in path.read_text().splitlines():
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        yield buf + raw
        buf = ""


SEG6LOCAL_RE = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6local action (End\.DX6|End flavors next-csid)"
    r"(?:\s+lblen (\d+))?(?:\s+nflen (\d+))?"
    r"(?:\s+nh6 (\S+))?\s+dev (\S+)(?:\s+metric (\d+))?"
)
SEG6_ENCAP_RE = re.compile(
    r"ip -6 route add (\S+)\s+encap seg6 mode (\S+)\s+segs (\S+)\s+dev (\S+)"
)
POLICY_TAG_RE = re.compile(r"#.*\[([A-Z]+-?\d*)\]\s*$|#\s*\[.*\]\[([A-Z]+-?\d*)\]")


def parse_provisioning(path: Path) -> tuple[list, list]:
    """Extract LocalSIDs and SR-TE encap policies from a bash script."""
    localsids, policies = [], []
    tag = None
    for line in _joined_lines(path):
        stripped = line.strip()
        if stripped.startswith("#"):
            # Remember the last policy tag seen in comments, e.g.
            # "# [BASIC] ..." or "# [LOW-LATENCY][LL-1] ...".
            tags = re.findall(r"\[([A-Za-z]+-?\d*)\]", stripped)
            if tags:
                tag = tags[-1]
            continue
        if "ip -6 route add" not in line or "route del" in line:
            continue
        conditional = stripped.startswith("if ") or stripped.endswith("|| true")

        m = SEG6LOCAL_RE.search(line)
        if m:
            sid, action, lblen, nflen, nh6, dev, metric = m.groups()
            entry = {
                "sid": sid,
                "behavior": "uN" if action.startswith("End flavors") else "End.DX6",
                "interface": dev,
                "install": "conditional" if conditional else "required",
            }
            if action.startswith("End flavors"):
                entry["lblen"] = int(lblen) if lblen else 32
                entry["nflen"] = int(nflen) if nflen else 16
            if nh6:
                entry["nh6"] = nh6
            if metric:
                entry["metric"] = int(metric)
            localsids.append(entry)
            continue

        m = SEG6_ENCAP_RE.search(line)
        if m:
            prefix, mode, segs, dev = m.groups()
            policies.append({
                "name": tag or "UNTAGGED",
                "prefix": prefix,
                "mode": mode,
                "segments": segs.split(","),
                "dev": dev,
            })
    return localsids, policies


# ── Topology parsing ─────────────────────────────────────────────────────────

def parse_host_exec(exec_lines: list) -> dict:
    host = {}
    for cmd in exec_lines:
        m = re.match(r"ip -6 addr add (\S+) dev (\S+)", cmd)
        if m:
            host["ipv6"], host["interface"] = m.group(1), m.group(2)
        m = re.match(r"ip -6 route replace default via (\S+)", cmd)
        if m:
            host["gateway"] = m.group(1)
    return host


def git_revision() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True
        ).strip()
    except Exception:
        return "unknown"


def build() -> dict:
    with TOPOLOGY_FILE.open() as f:
        topo = next(yaml.safe_load_all(f))
    nodes = topo["topology"]["nodes"]
    links = [l["endpoints"] for l in topo["topology"]["links"]]
    default_sysctls = topo["topology"]["defaults"].get("sysctls", {})

    # interfaces attached to each node, from link endpoints
    node_ifaces: dict[str, list] = {}
    for a, b in links:
        for ep in (a, b):
            name, iface = ep.split(":")
            node_ifaces.setdefault(name, []).append(iface)

    routers, hosts, bridges, topo_nodes = {}, {}, {}, {}

    for name, spec in nodes.items():
        role = role_of(name)
        topo_nodes[name] = {
            "kind": spec.get("kind", "linux"),
            "image": spec["image"],
            "role": role,
            "interfaces": sorted(node_ifaces.get(name, [])),
        }
        binds = spec.get("binds", [])
        conf_bind = next((b for b in binds if b.endswith(":/etc/frr/frr.conf")), None)

        if conf_bind:  # FRR node → router
            conf_path = (TOPOLOGY_FILE.parent / conf_bind.split(":")[0]).resolve()
            frr = parse_frr_conf(conf_path)
            script_bind = next(
                (b for b in binds if "/deployment/usid/" in b.split(":")[1]), None)
            localsids, policies = [], []
            script_rel = None
            if script_bind:
                script_path = (TOPOLOGY_FILE.parent / script_bind.split(":")[0]).resolve()
                script_rel = str(script_path.relative_to(REPO_ROOT))
                localsids, policies = parse_provisioning(script_path)
            sysctls = {**default_sysctls, **spec.get("sysctls", {})}
            routers[name] = {
                "role": role,
                "hostname": frr["hostname"],
                "config_file": str(conf_path.relative_to(REPO_ROOT)),
                "provisioning_script": script_rel,
                "isis_net": frr["net"],
                "loopback": frr["interfaces"].get("lo", {}).get("ipv6"),
                "interfaces": {
                    i: v for i, v in frr["interfaces"].items() if i != "lo"
                },
                "locator": frr["locator"],
                "isis_neighbors": [],  # filled below from links × configs
                "localsids": localsids,
                "sr_policies": policies,
                "sysctls": {k: str(v) for k, v in sysctls.items()},
            }
        elif role == "bridge":
            members = [
                m.group(1)
                for cmd in spec.get("exec", [])
                if (m := re.match(r"ip link set (eth\d+) master br0", cmd))
            ]
            bridges[name] = {"bridge": "br0", "members": members}
        else:
            hosts[name] = parse_host_exec(spec.get("exec", []))

    # IS-IS adjacencies: a link is an adjacency iff both endpoint interfaces
    # run IS-IS non-passively in their FRR configs (derived, never hand-kept).
    def isis_active(node, iface):
        r = routers.get(node)
        if not r:
            return False
        i = r["interfaces"].get(iface)
        return bool(i and i["isis"] and not i["isis_passive"])

    for a, b in links:
        an, ai = a.split(":")
        bn, bi = b.split(":")
        if isis_active(an, ai) and isis_active(bn, bi):
            routers[an]["isis_neighbors"].append(
                {"neighbor": bn, "local_interface": ai, "neighbor_interface": bi})
            routers[bn]["isis_neighbors"].append(
                {"neighbor": an, "local_interface": bi, "neighbor_interface": ai})
    for r in routers.values():
        r["isis_neighbors"].sort(key=lambda n: (n["neighbor"], n["local_interface"]))

    return {
        "experiment": EXPERIMENT,
        "sources": {
            "topology": str(TOPOLOGY_FILE.relative_to(REPO_ROOT)),
            "git_revision": git_revision(),
        },
        "topology": {
            "name": topo["name"],
            "node_count": len(nodes),
            "link_count": len(links),
            "nodes": topo_nodes,
            "links": links,
        },
        "routers": routers,
        "hosts": hosts,
        "bridges": bridges,
        "observation": OBSERVATION,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-o", "--output",
                    default=str(Path(__file__).parent / "expected_state.json"))
    args = ap.parse_args()

    state = build()
    Path(args.output).write_text(json.dumps(state, indent=2, sort_keys=False) + "\n")

    r = state["routers"]
    n_sids = sum(len(v["localsids"]) for v in r.values())
    n_pol = sum(len(v["sr_policies"]) for v in r.values())
    n_adj = sum(len(v["isis_neighbors"]) for v in r.values()) // 2
    print(f"expected_state.json written to {args.output}")
    print(f"  nodes: {state['topology']['node_count']} "
          f"(routers {len(r)}, hosts {len(state['hosts'])}, "
          f"bridges {len(state['bridges'])})")
    print(f"  links: {state['topology']['link_count']}")
    print(f"  IS-IS adjacencies: {n_adj}")
    print(f"  locators: {sum(1 for v in r.values() if v['locator'])}")
    print(f"  LocalSIDs: {n_sids}   SR-TE policies: {n_pol}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
