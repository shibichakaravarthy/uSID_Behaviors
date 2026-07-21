"""traffic.py — OBSERVE stage.

Captures the packet at the DUT ingress and egress while a known probe is
sent through it. The two pcaps (ingress.pcap, egress.pcap) are the
PRIMARY EVIDENCE of Phase 2 — everything downstream is interpretation of
these files.

Toolchain:
  - crafting uses Scapy (native SRv6: IPv6ExtHdrSegmentRouting);
  - transmission uses the stdlib raw-socket shim (_send.py) copied into
    the tester, so the lab nodes need no extra software;
  - capture uses tcpdump in netshoot sidecars sharing the DUT netns
    (the frr-usid image carries no tcpdump).

Each probe gets a unique ICMPv6 Echo identifier (BASE + index) so the two
captures can be split back into per-probe pairs by characterize.py.
Only echo *requests* are our probes; echo replies are a different Scapy
layer and are ignored downstream automatically.
"""

import ipaddress
import json
import time
from pathlib import Path

# pyrefly: ignore [missing-import]
from scapy.layers.l2 import Ether
# pyrefly: ignore [missing-import]
from scapy.layers.inet6 import (IPv6, ICMPv6EchoRequest,
                                IPv6ExtHdrSegmentRouting)
# pyrefly: ignore [missing-import]
from scapy.utils import wrpcap

from .lab import sh, dexec

SIDECAR = "nicolaka/netshoot"
PAYLOAD = b"BVE-SRv6-EVOLUTION-PROBE--------"   # 32 bytes, recognisable
ICMP_ID_BASE = 0xBE00
PPS = 20
SEND_SHIM = Path(__file__).resolve().parent / "_send.py"
CONTAINER_DIR = "/tmp/bve"


def _v6(addr, where) -> str:
    """Validate an IPv6 literal from the behavior file, failing with a
    clear message that names the field rather than a raw Scapy traceback."""
    try:
        ipaddress.IPv6Address(addr)
    except (ipaddress.AddressValueError, ValueError):
        raise ValueError(f"{where}: {addr!r} is not a valid IPv6 address")
    return addr


def _mac(lab, node, iface) -> str:
    _, out = dexec(lab, node, ["ip", "-json", "link", "show", iface])
    return json.loads(out)[0]["address"]


def _build(spec, src_mac, dst_mac, icmp_id, seq) -> Ether:
    """Craft one Ethernet/IPv6[/SRH]/IPv6/ICMPv6-echo frame from a probe
    packet spec (the behavior file's `packet:` block)."""
    o, i = spec["outer"], spec["inner"]
    inner = IPv6(src=_v6(i["src"], "inner.src"),
                 dst=_v6(i["dst"], "inner.dst")) / \
        ICMPv6EchoRequest(id=icmp_id, seq=seq, data=PAYLOAD)
    srh = spec.get("srh")
    if srh and srh != "none":
        segs = srh["segments"]
        num_segments = len(segs)
        last_entry = num_segments - 1
        seg_left = srh["segments_left"]
        
        if not segs:
            raise ValueError("srh.segments is empty")
        if not (0 <= seg_left <= num_segments):
            raise ValueError(
                f"srh.segments_left={seg_left} out of range "
                f"[0, {num_segments}] for {num_segments} segment(s)")

        segs = [_v6(s, f"srh.segments[{n}]") for n, s in enumerate(segs)]
        payload = IPv6ExtHdrSegmentRouting(
            addresses=segs, segleft=seg_left,
            lastentry=last_entry) / inner
    else:
        payload = inner
    outer = IPv6(src=_v6(o["src"], "outer.src"),
                 dst=_v6(o["dst"], "outer.dst"),
                 hlim=o.get("hop_limit", 64)) / payload
    return Ether(src=src_mac, dst=dst_mac) / outer


def _start_capture(lab, point) -> str:
    node, iface = point.split(":")
    name = f"bve-cap-{node}-{iface}"
    sh(["docker", "rm", "-f", name])
    sh(["docker", "run", "-d", "--name", name, "--network",
        f"container:{lab['lab_prefix']}{node}", SIDECAR,
        "tcpdump", "-i", iface, "-s", "0", "--immediate-mode",
        "-w", "/cap.pcap", "ip6"], check=True)
    time.sleep(0.5)
    _, st = sh(["docker", "inspect", "-f", "{{.State.Running}}", name])
    if st.strip() != "true":
        _, logs = sh(["docker", "logs", name])
        sh(["docker", "rm", "-f", name])
        raise RuntimeError(
            f"capture sidecar for {point} exited immediately; "
            f"tcpdump said: {logs.strip()}")
    return name


def _stop_capture(name, dest: Path):
    sh(["docker", "kill", "-s", "INT", name])        
    for _ in range(20):
        _, st = sh(["docker", "inspect", "-f", "{{.State.Running}}", name])
        if st.strip() == "false":
            break
        time.sleep(0.5)
    time.sleep(0.5)                          

    try:
        sh(["docker", "cp", f"{name}:/cap.pcap", str(dest)], check=True)
    finally:
        sh(["docker", "rm", "-f", name])


def run_traffic(lab, behavior, out_dir: Path) -> dict:
    tester = lab["inject"]["node"]
    inj_iface = lab["inject"]["iface"]
    ing_point, egr_point = lab["capture"]["ingress"], lab["capture"]["egress"]

    src_mac = _mac(lab, tester, inj_iface)
    ing_node, ing_iface = ing_point.split(":")
    dst_mac = _mac(lab, ing_node, ing_iface)

    # craft every frame; each probe carries its own ICMP id
    frames, probes = [], {}
    for idx, probe in enumerate(behavior["probes"]):
        icmp_id = ICMP_ID_BASE + idx
        count = probe.get("count", 1)  # set per probe via `count:` in the behavior YAML
        probes[probe["name"]] = {"icmp_id": icmp_id, "count": count}
        for seq in range(1, count + 1):
            frames.append(_build(probe["packet"], src_mac, dst_mac,
                                 icmp_id, seq))
    inj_pcap = out_dir / "injected.pcap"
    wrpcap(str(inj_pcap), frames)

    ing_name = egr_name = None
    try:
        # capture -> send -> collect
        ing_name = _start_capture(lab, ing_point)
        egr_name = _start_capture(lab, egr_point)
        time.sleep(2)                                 # let tcpdump attach
        prefix = lab["lab_prefix"]
        sh(["docker", "exec", prefix + tester, "mkdir", "-p", CONTAINER_DIR])
        sh(["docker", "cp", str(SEND_SHIM),
            f"{prefix}{tester}:{CONTAINER_DIR}/_send.py"])
        sh(["docker", "cp", str(inj_pcap),
            f"{prefix}{tester}:{CONTAINER_DIR}/injected.pcap"])
        sh(["docker", "exec", prefix + tester, "python3",
            f"{CONTAINER_DIR}/_send.py", inj_iface,
            f"{CONTAINER_DIR}/injected.pcap", str(PPS)], check=True)
        time.sleep(2)                                 # drain in-flight
        _stop_capture(ing_name, out_dir / "ingress.pcap")
        _stop_capture(egr_name, out_dir / "egress.pcap")
        ing_name = egr_name = None                    # collected cleanly
    finally:
        for leftover in (ing_name, egr_name):
            if leftover:
                sh(["docker", "rm", "-f", leftover])

    return {"probes": probes}

def preflight(lab):
    """Fail fast, BEFORE deployment, if the rig cannot produce evidence:
    the tester must be able to send raw frames, the capture interfaces must
    exist on their nodes, and the sidecar image must provide tcpdump. A run
    that cannot yield pcaps must not start."""
    tester, iface = lab["inject"]["node"], lab["inject"]["iface"]
    problems = []

    rc, out = dexec(lab, tester, ["python3", "--version"])
    if rc != 0:
        problems.append(f"tester has no python3: {out.strip()}")
    rc, out = dexec(lab, tester, [
        "python3", "-c",
        "import socket; socket.socket(socket.AF_PACKET, "
        "socket.SOCK_RAW).close(); print('ok')"])
    if rc != 0 or "ok" not in out:
        problems.append(f"tester cannot open AF_PACKET raw socket "
                        f"(needs CAP_NET_RAW): {out.strip()}")

    for role in ("ingress", "egress"):
        point = lab["capture"][role]
        node, cap_iface = point.split(":")
        rc, out = dexec(lab, node, ["ip", "link", "show", cap_iface])
        if rc != 0:
            problems.append(f"capture {role} interface {point} missing: "
                            f"{out.strip()}")

    rc, out = sh(["docker", "run", "--rm", SIDECAR, "which", "tcpdump"])
    if rc != 0 or "tcpdump" not in out:
        problems.append(f"sidecar {SIDECAR} does not provide tcpdump: "
                        f"{out.strip()}")

    if problems:
        raise RuntimeError("preflight failed (aborting before deploy):\n  "
                           + "\n  ".join(problems))