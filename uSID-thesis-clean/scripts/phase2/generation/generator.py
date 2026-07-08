"""generation/generator.py — behavior data + experiment + expected model.

One methodology stage in one file:
    1. keep the per-behavior vector data,
    2. generate experiments/generated/<BHxxx>.json,
    3. generate <run_dir>/expected.json.

Generated artifacts are never hand-edited; they carry provenance
(generator, git revision, timestamp) so a manual edit is always
detectable.

Usage:
    python3 -m generation.generator BH001
    python3 -m generation.generator BH001 <run_dir> --method iproute2
"""

import argparse
import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import (EXPERIMENTS_DIR, git_revision, read_json, sha256_file,
                    utc_now, write_json)
from registry.loader import load_registry
from generation.rig import RIG


class GenerationError(Exception):
    pass


# ICMPv6 Echo identifier base; vector k uses id BASE+k so that pcap packets
# are attributable to their vector without inspecting payload content.
ICMP_ID_BASE = 0xBE00

VECTOR_TEMPLATES = {
    # ── BH001  uN — NEXT-C-SID flavor of End (RFC 9800 §4.2) ────────────────
    "BH001": {
        "deployment": {
            "iproute2": [
                "ip -6 route replace {locator} encap seg6local action End "
                "flavors next-csid lblen {block_bits} nflen {usid_bits} "
                "dev {dut_ingress_iface}"
            ],
            "frr": [
                "configure terminal",
                "segment-routing",
                "srv6",
                "locators",
                "locator MAIN",
                "prefix {locator} block-len {block_bits} "
                "node-len {usid_bits} func-bits 16",
                "behavior usid",
                "exit", "exit", "exit", "exit", "exit",
            ],
            "cleanup": ["ip -6 route del {locator}"],
        },
        "installation": {
            "kernel_route_must_contain": [
                "seg6local", "action End", "next-csid",
                "lblen {block_bits}", "nflen {usid_bits}",
            ],
            "route_get_target": "@dut_container",
        },
        "vectors": [
            {
                "name": "shift",
                "description": "uSID shift: next uSID present in DA; "
                               "16-bit left shift, SRH untouched, no decap",
                "count": 10,
                "packet": {
                    "outer": {"src": "@tester", "dst": "@dut_container",
                              "hop_limit": 64},
                    "srh": None,
                    "inner": {"src": "@tester", "dst": "@sink"},
                },
                "checks": [
                    {"invariant": "pair_completeness",
                     "params": {"expected_pairs": 10}},
                    {"invariant": "da_shift",
                     "params": {"block_bits": "{block_bits}",
                                "shift_bits": "{usid_bits}",
                                "expected_da": "@next_sid"}},
                    {"invariant": "sa_unchanged", "params": {}},
                    {"invariant": "srh_state",
                     "params": {"ingress": "absent", "egress": "absent"}},
                    {"invariant": "hl_delta", "params": {"delta": -1}},
                    {"invariant": "payload_identical", "params": {}},
                    {"invariant": "counters_min_delta",
                     "params": {"rx_point": "dut:eth1",
                                "tx_point": "dut:eth2", "min_delta": 10}},
                ],
            },
            {
                "name": "end_of_container",
                "description": "argument zero: classic End fallback — "
                               "SL decrement, next SID copied from SRH",
                "count": 10,
                "packet": {
                    "outer": {"src": "@tester", "dst": "@dut_locator_base",
                              "hop_limit": 64},
                    "srh": {"segments": ["@next_sid"], "segments_left": 1},
                    "inner": {"src": "@tester", "dst": "@sink"},
                },
                "checks": [
                    {"invariant": "pair_completeness",
                     "params": {"expected_pairs": 10}},
                    {"invariant": "da_from_srh",
                     "params": {"expected_da": "@next_sid"}},
                    {"invariant": "sa_unchanged", "params": {}},
                    {"invariant": "srh_state",
                     "params": {"ingress": "present", "egress": "present"}},
                    {"invariant": "sl_delta", "params": {"delta": -1}},
                    {"invariant": "segment_list_unchanged", "params": {}},
                    {"invariant": "hl_delta", "params": {"delta": -1}},
                    {"invariant": "payload_identical", "params": {}},
                ],
            },
            {
                "name": "negative_no_srh",
                "description": "argument zero and no SRH: malformed for End "
                               "fallback — packet must be dropped",
                "count": 5,
                "packet": {
                    "outer": {"src": "@tester", "dst": "@dut_locator_base",
                              "hop_limit": 64},
                    "srh": None,
                    "inner": {"src": "@tester", "dst": "@sink"},
                },
                "checks": [
                    {"invariant": "dropped",
                     "params": {"min_ingress": 5, "expected_pairs": 0}},
                ],
            },
        ],
    },
}


def usid_index(prefix: str, block_bits: int, usid_bits: int) -> int:
    """Return the integer value of the first uSID immediately after the
    locator block."""
    net = ipaddress.IPv6Network(prefix, strict=False)
    shift = 128 - block_bits - usid_bits
    return (int(net.network_address) >> shift) & ((1 << usid_bits) - 1)


def locator_base(prefix: str) -> str:
    """Network address string of the locator."""
    return str(ipaddress.IPv6Network(prefix, strict=False).network_address)


def usid_container(block: str, usids: list[int],
                   block_bits: int, usid_bits: int) -> str:
    """Compose block + ordered uSID list into one IPv6 address."""
    block_int = int(ipaddress.IPv6Network(block, strict=False).network_address)
    value = block_int
    shift = 128 - block_bits - usid_bits
    for u in usids:
        value |= (u & ((1 << usid_bits) - 1)) << shift
        shift -= usid_bits
    return str(ipaddress.IPv6Address(value))


def _substitutions(behavior: dict, meta: dict) -> tuple[dict, dict]:
    """Build @address and {format} substitution maps for one behavior."""
    block = meta["locator_block"]                      # fcbb:3000::/32
    block_bits = ipaddress.IPv6Network(block).prefixlen
    locator = behavior["locator"]                      # fcbb:3000:1::/48
    usid_bits = ipaddress.IPv6Network(locator).prefixlen - block_bits
    dut_usid = usid_index(locator, block_bits, usid_bits)
    helper_locator = RIG["nodes"]["helper"]["loopback"]      # /128
    next_sid = helper_locator.split("/")[0]                  # fcbb:3000:2::
    next_usid = usid_index(next_sid + f"/{block_bits + usid_bits}",
                           block_bits, usid_bits)

    at = {
        "@tester": RIG["addresses"]["tester"],
        "@sink": RIG["addresses"]["sink"],
        "@helper_next_usid": RIG["addresses"]["helper_next_usid"],
        "@next_sid": next_sid,
        "@dut_locator_base": locator_base(locator),
        "@dut_container": usid_container(
            block, [dut_usid, next_usid], block_bits, usid_bits),
    }
    fmt = {
        "locator": locator,
        "block_bits": block_bits,
        "usid_bits": usid_bits,
        "dut_ingress_iface": RIG["dut"]["ingress_iface"],
    }
    return at, fmt


def _resolve(obj, at: dict, fmt: dict):
    """Recursively resolve @placeholders and {format} fields; numeric-
    looking results become ints so params stay typed."""
    if isinstance(obj, dict):
        return {k: _resolve(v, at, fmt) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_resolve(v, at, fmt) for v in obj]
    if isinstance(obj, str):
        if obj in at:
            return at[obj]
        out = obj.format(**fmt) if "{" in obj else obj
        return int(out) if out.isdigit() else out
    return obj


def generate_experiment(behavior_id: str, out_dir: Path = EXPERIMENTS_DIR):
    """Load the registry and build the runnable experiment file."""
    reg = load_registry()
    if behavior_id not in reg["behaviors"]:
        raise GenerationError(f"{behavior_id} not in registry")
    if behavior_id not in VECTOR_TEMPLATES:
        raise GenerationError(
            f"{behavior_id} has no vector template yet "
            f"(templates exist for {sorted(VECTOR_TEMPLATES)})")

    behavior = reg["behaviors"][behavior_id]
    template = VECTOR_TEMPLATES[behavior_id]
    at, fmt = _substitutions(behavior, reg["meta"])

    vectors = []
    for i, vec in enumerate(template["vectors"]):
        v = _resolve(vec, at, fmt)
        v["icmp_id"] = ICMP_ID_BASE + i
        vectors.append(v)

    experiment = {
        "meta": {
            "behavior_id": behavior_id,
            "generated_by": "generation/generator.py",
            "generated_at": utc_now(),
            "git_revision": git_revision(),
            "hand_edit_forbidden": True,
        },
        "behavior": {k: behavior[k] for k in (
            "behavior_id", "behavior", "full_name", "rfc", "locator",
            "linux_route_type", "frr_keyword", "expected_packet_action")},
        "sid_plan": {
            "locator_block": reg["meta"]["locator_block"],
            "block_bits": fmt["block_bits"],
            "usid_bits": fmt["usid_bits"],
            "dut_locator": fmt["locator"],
            "next_sid": at["@next_sid"],
            "container": at["@dut_container"],
        },
        "rig": RIG,
        "deployment": _resolve(template["deployment"], at, fmt),
        "installation": _resolve(template["installation"], at, fmt),
        "vectors": vectors,
    }
    out = out_dir / f"{behavior_id}.json"
    write_json(out, experiment)
    return out


def generate_expected(experiment_path: Path, run_dir: Path,
                      installation_method: str) -> Path:
    """Turn one generated experiment into the expected execution model."""
    exp = read_json(experiment_path)
    rig = exp["rig"]

    expected = {
        "meta": {
            "behavior_id": exp["meta"]["behavior_id"],
            "generated_by": "generation/generator.py",
            "generated_at": utc_now(),
            "git_revision": git_revision(),
            "experiment_file": str(experiment_path),
            "experiment_sha256": sha256_file(experiment_path),
            "installation_method": installation_method,
        },
        "installation": {
            "route_prefix": exp["behavior"]["locator"],
            "kernel_route_must_contain":
                exp["installation"]["kernel_route_must_contain"],
            "forbidden_dev": "lo",
            "route_get_target": exp["installation"]["route_get_target"],
            "required_sysctls": rig["required_sysctls"],
        },
        "vectors": {
            v["name"]: {
                "description": v["description"],
                "icmp_id": v["icmp_id"],
                "count": v["count"],
                "checks": v["checks"],
            } for v in exp["vectors"]
        },
        "environment": {
            "lab_prefix": rig["lab_prefix"],
            "dut": rig["dut"],
            "capture_points": rig["capture_points"],
        },
    }
    out = run_dir / "expected.json"
    write_json(out, expected)
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("behavior_id")
    ap.add_argument("run_dir", type=Path, nargs="?")
    ap.add_argument("--method", default="iproute2",
                    choices=["iproute2", "frr"])
    a = ap.parse_args()
    experiment_path = generate_experiment(a.behavior_id)
    if a.run_dir:
        out = generate_expected(experiment_path, a.run_dir, a.method)
        print(f"generated {experiment_path} and {out}")
    else:
        print(f"generated {experiment_path}")
