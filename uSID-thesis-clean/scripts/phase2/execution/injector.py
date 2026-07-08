"""execution/injector.py — build packets, write pcaps, replay from tester.

One methodology stage in one file:
    1. craft Ethernet/IPv6[/SRH]/IPv6/ICMPv6 test frames,
    2. write per-vector pcap files,
    3. copy them into the tester container,
    4. replay them via AF_PACKET,
    5. record what was offered in injection.json.

`sender.py` stays separate because it is copied into the tester
container and executed there with the container's own python3.
"""

import ipaddress
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import node_exec, stamp, try_run, write_json
from observation.observers import interfaces

ETH_IPV6 = 0x86DD
NH_ROUTING, NH_IPV6, NH_ICMPV6 = 43, 41, 58
ECHO_REQUEST = 128
PAYLOAD = b"BVE-SRv6-BEHAVIOR-VERIFICATION--"  # 32 bytes, recognisable
REPLAY_PPS = 20
SENDER_SCRIPT = Path(__file__).resolve().parent / "sender.py"
CONTAINER_DIR = "/tmp/bve"


class InjectionError(RuntimeError):
    pass


def _addr(a: str) -> bytes:
    return ipaddress.IPv6Address(a).packed


def icmpv6_echo(src: str, dst: str, ident: int, seq: int,
                payload: bytes = PAYLOAD) -> bytes:
    body = struct.pack("!BBHHH", ECHO_REQUEST, 0, 0, ident, seq) + payload
    pseudo = _addr(src) + _addr(dst) + \
        struct.pack("!IBBBB", len(body), 0, 0, 0, NH_ICMPV6)
    csum, data = 0, pseudo + body
    if len(data) % 2:
        data += b"\x00"
    for i in range(0, len(data), 2):
        csum += (data[i] << 8) | data[i + 1]
    while csum >> 16:
        csum = (csum & 0xFFFF) + (csum >> 16)
    csum = ~csum & 0xFFFF
    return body[:2] + struct.pack("!H", csum) + body[4:]


def ipv6_header(src: str, dst: str, next_header: int, payload_len: int,
                hop_limit: int = 64) -> bytes:
    return struct.pack("!IHBB", 0x60000000, payload_len, next_header,
                       hop_limit) + _addr(src) + _addr(dst)


def srh(segments: list[str], segments_left: int,
        next_header: int = NH_IPV6) -> bytes:
    n = len(segments)
    hdr = struct.pack("!BBBBBBH", next_header, 2 * n, 4, segments_left,
                      n - 1, 0, 0)
    return hdr + b"".join(_addr(s) for s in segments)


def build_frame(src_mac: str, dst_mac: str, spec: dict,
                ident: int, seq: int) -> bytes:
    """spec = the experiment vector's `packet` object (resolved)."""
    inner_hdr = spec["inner"]
    icmp = icmpv6_echo(inner_hdr["src"], inner_hdr["dst"], ident, seq)
    inner = ipv6_header(inner_hdr["src"], inner_hdr["dst"], NH_ICMPV6,
                        len(icmp)) + icmp

    outer_spec = spec["outer"]
    if spec.get("srh"):
        s = srh(spec["srh"]["segments"], spec["srh"]["segments_left"])
        payload = s + inner
        outer_nh = NH_ROUTING
    else:
        payload = inner
        outer_nh = NH_IPV6
    outer = ipv6_header(outer_spec["src"], outer_spec["dst"], outer_nh,
                        len(payload), outer_spec.get("hop_limit", 64))

    eth = bytes.fromhex(dst_mac.replace(":", "")) + \
        bytes.fromhex(src_mac.replace(":", "")) + \
        struct.pack("!H", ETH_IPV6)
    return eth + outer + payload


def write_pcap(path, frames: list[bytes]):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            f.write(struct.pack("<IIII", i, 0, len(frame), len(frame)))
            f.write(frame)


def preflight_injection(lab_prefix: str, node: str, iface: str):
    """Fail fast, before any deployment or capture, if the tester cannot
    replay frames: python3 present, AF_PACKET raw socket permitted, and
    the injection interface present. Raises InjectionError with a full
    diagnostic."""
    problems = []
    rc, out = node_exec(lab_prefix, node, ["python3", "--version"])
    if rc != 0:
        problems.append(f"python3 not available in {node}: {out.strip()}")
    rc, out = node_exec(lab_prefix, node, [
        "python3", "-c",
        "import socket; s=socket.socket(socket.AF_PACKET, "
        "socket.SOCK_RAW); s.close(); print('ok')"])
    if rc != 0 or "ok" not in out:
        problems.append(
            f"AF_PACKET raw socket denied in {node} "
            f"(needs CAP_NET_RAW): {out.strip()}")
    rc, out = node_exec(lab_prefix, node,
                        ["ip", "-json", "link", "show", iface])
    if rc != 0:
        problems.append(f"injection interface {iface} missing in {node}: "
                        f"{out.strip()}")
    if problems:
        raise InjectionError(
            "injection preflight failed — aborting before deployment:\n  "
            + "\n  ".join(problems))


def _copy_in(lab_prefix: str, node: str, src: Path, dst: str):
    rc, out = try_run(["docker", "cp", str(src),
                       f"{lab_prefix}{node}:{dst}"])
    if rc != 0:
        raise InjectionError(f"docker cp {src} -> {node}:{dst}: "
                             f"{out.strip()}")


def inject_vectors(experiment: dict, run_dir: Path) -> dict:
    rig = experiment["rig"]
    prefix = rig["lab_prefix"]
    inj_node, inj_iface = (rig["injection"]["node"],
                           rig["injection"]["iface"])
    dut_node = rig["dut"]["node"]
    dut_ingress = rig["dut"]["ingress_iface"]

    tester_ifs = interfaces(prefix, inj_node)
    dut_ifs = interfaces(prefix, dut_node)
    src_mac = tester_ifs[inj_iface]["mac"]
    dst_mac = dut_ifs[dut_ingress]["mac"]

    inj_dir = run_dir / "injection"
    inj_dir.mkdir(parents=True, exist_ok=True)

    node_exec(prefix, inj_node, ["mkdir", "-p", CONTAINER_DIR])
    _copy_in(prefix, inj_node, SENDER_SCRIPT, f"{CONTAINER_DIR}/sender.py")

    record = {"node": inj_node, "iface": inj_iface,
              "src_mac": src_mac, "dst_mac": dst_mac,
              "replay_pps": REPLAY_PPS,
              "replay_method": "in-container AF_PACKET "
                               "(execution/sender.py)",
              "vectors": {}}

    for vec in experiment["vectors"]:
        frames = [build_frame(src_mac, dst_mac, vec["packet"],
                              vec["icmp_id"], seq)
                  for seq in range(1, vec["count"] + 1)]
        pcap = inj_dir / f"{vec['name']}.pcap"
        write_pcap(pcap, frames)
        _copy_in(prefix, inj_node, pcap, f"{CONTAINER_DIR}/{pcap.name}")

        started = stamp(inj_node)
        rc, out = node_exec(prefix, inj_node, [
            "python3", f"{CONTAINER_DIR}/sender.py", inj_iface,
            f"{CONTAINER_DIR}/{pcap.name}", str(REPLAY_PPS)], timeout=120)
        try:
            result = json.loads(out.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            result = {"unparsed": out.strip()}
        record["vectors"][vec["name"]] = {
            "icmp_id": vec["icmp_id"],
            "count": vec["count"],
            "seq_range": [1, vec["count"]],
            "pcap": pcap.name,
            "started": started, "finished": stamp(inj_node),
            "replay_rc": rc,
            "replay_result": result,
        }
        if rc != 0 or result.get("sent") != vec["count"]:
            record["all_rc_zero"] = False
            write_json(run_dir / "injection.json", record)
            raise InjectionError(
                f"vector '{vec['name']}' replay failed on {inj_node} "
                f"(rc={rc}, result={result}) — aborting before "
                f"characterization; partial record in injection.json")

    record["all_rc_zero"] = True
    write_json(run_dir / "injection.json", record)
    return record
