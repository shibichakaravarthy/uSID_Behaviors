"""observation/observers.py — all run-time evidence collection.

One module, one observation layer: packet capture, routing state,
interface counters, system context, topology state, and the shared
observation file convention.

Every observer output is a JSON file in <run_dir>/state/ shaped as

    {"observer": ..., "phase": "pre"|"post", "stamp": {utc, monotonic,
     node}, "data": {...}}

Timestamps are metadata carried by every observation, not an observer of
their own. Observers collect evidence only — they never interpret it and
never see expected.json.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import SIDECAR_IMAGE, run, stamp, try_run, vtysh, write_json, node_sh

SIDECAR_PREFIX = "bve-cap-"


def save_observation(run_dir: Path, observer: str, phase: str,
                     node: str | None, data) -> Path:
    return write_json(
        run_dir / "state" / f"{observer}_{phase}.json",
        {"observer": observer, "phase": phase,
         "stamp": stamp(node), "data": data})


def interfaces(lab_prefix: str, node: str) -> dict:
    """iface -> {mac, up, rx_packets, tx_packets, rx_bytes, tx_bytes}"""
    _, out = node_sh(lab_prefix, node, "ip -json -s link show")
    result = {}
    try:
        links = json.loads(out)
    except (json.JSONDecodeError, ValueError):
        return {"_error": out.strip()}
    for link in links:
        name = link.get("ifname", "?").split("@")[0]
        stats64 = link.get("stats64", {})
        result[name] = {
            "mac": link.get("address"),
            "up": "UP" in link.get("flags", []),
            "rx_packets": stats64.get("rx", {}).get("packets"),
            "tx_packets": stats64.get("tx", {}).get("packets"),
            "rx_bytes": stats64.get("rx", {}).get("bytes"),
            "tx_bytes": stats64.get("tx", {}).get("bytes"),
        }
    return result


def observe_interfaces(run_dir: Path, lab_prefix: str, nodes: list[str],
                       phase: str) -> dict:
    data = {node: interfaces(lab_prefix, node) for node in nodes}
    save_observation(run_dir, "interfaces", phase, None, data)
    return data


def _maybe_json(text: str):
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return {"unparsed": text.strip()}


def observe_routing(run_dir: Path, lab_prefix: str, node: str, phase: str,
                    route_get_targets: list[str] | None = None) -> dict:
    data = {}
    _, text = node_sh(lab_prefix, node, "ip -6 route show")
    data["routes_text"] = text.strip().splitlines()
    _, js = node_sh(lab_prefix, node, "ip -6 -json route show")
    data["routes_json"] = _maybe_json(js)
    data["seg6local"] = [l for l in data["routes_text"] if "seg6local" in l]

    data["route_get"] = {}
    for target in route_get_targets or []:
        _, out = node_sh(lab_prefix, node, f"ip -6 route get {target}")
        data["route_get"][target] = out.strip()

    _, neigh = node_sh(lab_prefix, node, "ip -6 neigh show")
    data["neighbors"] = neigh.strip().splitlines()

    rc, frr_routes = vtysh(lab_prefix, node, "show ipv6 route json")
    data["frr_ipv6_route"] = _maybe_json(frr_routes) if rc == 0 else \
        {"error": frr_routes.strip()}
    rc, frr_loc = vtysh(lab_prefix, node,
                        "show segment-routing srv6 locator json")
    data["frr_srv6_locator"] = _maybe_json(frr_loc) if rc == 0 else \
        {"error": frr_loc.strip()}

    save_observation(run_dir, "routing", phase, node, data)
    return data


def vtysh_version(lab_prefix: str, node: str):
    rc, out = node_sh(lab_prefix, node, "vtysh -c 'show version' | head -1")
    return rc, out.strip()


def observe_system(run_dir: Path, lab_prefix: str, node: str,
                   phase: str) -> dict:
    data = {}
    _, out = node_sh(lab_prefix, node, "uname -r")
    data["kernel"] = out.strip()
    _, out = node_sh(lab_prefix, node, "cat /etc/os-release | head -2")
    data["os_release"] = out.strip()

    data["sysctl"] = {}
    for key in [
        "net.ipv6.conf.all.forwarding",
        "net.ipv6.conf.all.seg6_enabled",
        "net.ipv6.conf.default.seg6_enabled",
        "net.ipv6.conf.eth1.seg6_enabled",
        "net.ipv6.conf.eth2.seg6_enabled",
        "net.ipv6.conf.all.seg6_require_hmac",
    ]:
        rc, out = node_sh(lab_prefix, node, f"sysctl -n {key}")
        data["sysctl"][key] = out.strip() if rc == 0 else None

    rc, out = try_run(["docker", "inspect", "-f",
                       "{{.Config.Image}} {{.Image}}", lab_prefix + node])
    data["image"] = out.strip() if rc == 0 else None

    rc, out = vtysh_version(lab_prefix, node)
    data["frr_version"] = out

    save_observation(run_dir, "system", phase, node, data)
    return data


def observe_topology(run_dir: Path, lab_prefix: str, nodes: list[str],
                     phase: str) -> dict:
    data = {"nodes": {}, "all_running": True}
    for node in nodes:
        rc, out = try_run(["docker", "inspect", "-f",
                           "{{.State.Status}}", lab_prefix + node])
        status = out.strip() if rc == 0 else f"<{out.strip()}>"
        data["nodes"][node] = status
        if status != "running":
            data["all_running"] = False
    rc, out = try_run(["containerlab", "version"])
    data["containerlab_version"] = next(
        (l.strip() for l in out.splitlines() if "version" in l.lower()),
        out.strip().splitlines()[0] if out.strip() else "unknown")
    save_observation(run_dir, "topology", phase, None, data)
    return data


class CaptureError(RuntimeError):
    pass


def preflight_capture():
    """Fail fast, before the experiment starts, if the capture sidecar
    image cannot provide tcpdump (third-party image drift — the same
    failure class as the netshoot tcpreplay removal)."""
    p = subprocess.run(["docker", "run", "--rm", SIDECAR_IMAGE,
                        "which", "tcpdump"],
                       capture_output=True, text=True, timeout=120)
    if p.returncode != 0 or "tcpdump" not in p.stdout:
        raise CaptureError(
            f"capture preflight failed: {SIDECAR_IMAGE} does not provide "
            f"tcpdump (rc={p.returncode}, out={p.stdout.strip()!r}, "
            f"err={p.stderr.strip()!r}); pull/repair the sidecar image "
            f"before running experiments")


class PacketObserver:
    """Dual-point capture at the DUT.

    netshoot tcpdump sidecars attached to the DUT's network namespace, one per
    capture point (the FRR images carry no tcpdump; the sidecar pattern is
    inherited from the Phase 1 observer). Full snap length: no field may be
    lost to truncation. Produces <run_dir>/pcaps/<node>_<iface>.pcap.
    """

    def __init__(self, lab_prefix: str, capture_points: list[str]):
        self.lab_prefix = lab_prefix
        self.points = capture_points
        self.names = {}
        self.meta = {"points": capture_points, "captures": {}}

    def start(self):
        for point in self.points:
            node, iface = point.split(":")
            name = f"{SIDECAR_PREFIX}{node}-{iface}"
            subprocess.run(["docker", "rm", "-f", name],
                           capture_output=True)  # clear stale sidecar
            run(["docker", "run", "-d", "--name", name,
                 "--network", f"container:{self.lab_prefix}{node}",
                 SIDECAR_IMAGE,
                 "tcpdump", "-i", iface, "-s", "0", "--immediate-mode",
                 "-w", "/cap.pcap", "ip6"])
            self.names[point] = name
            self.meta["captures"][point] = {"started": stamp(node)}
        time.sleep(2)  # let tcpdump attach before traffic flows

    def stop_and_collect(self, run_dir: Path) -> dict:
        time.sleep(2)  # drain in-flight packets
        out_dir = run_dir / "pcaps"
        out_dir.mkdir(parents=True, exist_ok=True)
        for name in self.names.values():
            run(["docker", "kill", "-s", "INT", name])  # flush + exit
        pcaps = {}
        for point, name in self.names.items():
            for _ in range(20):
                state = run(["docker", "inspect", "-f",
                             "{{.State.Running}}", name]).strip()
                if state == "false":
                    break
                time.sleep(0.5)
            node, iface = point.split(":")
            dest = out_dir / f"{node}_{iface}.pcap"
            run(["docker", "cp", f"{name}:/cap.pcap", str(dest)])
            run(["docker", "rm", name])
            pcaps[point] = str(dest)
            self.meta["captures"][point]["stopped"] = stamp(node)
            self.meta["captures"][point]["file"] = dest.name
        write_json(run_dir / "state" / "packet_capture_meta.json", self.meta)
        return pcaps
