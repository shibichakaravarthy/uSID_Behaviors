"""common.py — shared plumbing for the SRv6 Observation framework.

Imported by both phases (Phase 4 adds this directory to sys.path):

  Phase 3 (evidence): loads the Phase 1 collected/ section files (the only
  knowledge source), assembles them — synthesizing the expected journeys
  from the current policies — into its `state`, generates ordinary probe
  traffic through the already-deployed lab, captures the packets at every
  expected hop, and reconstructs the observed facts. It never parses
  configs, never verifies deployment, and never modifies routing.

  Phase 4 (interpretation): reads Phase 3's stored evidence and turns it
  into validation, metrics, composite indicators, and thesis figures.

Toolchain: Python stdlib, plus scapy for pcap dissection (pcap_parser.py)
and matplotlib in Phase 4 reporting only. The FRR images carry no tcpdump,
so captures run in nicolaka/netshoot sidecars attached to each node's
network namespace.
"""

import hashlib
import json
import logging
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

FRAMEWORK_ROOT = Path(__file__).resolve().parent            # scripts/phase3
REPO_ROOT = FRAMEWORK_ROOT.parents[1]                       # repo root

# The knowledge source: Phase 1's collected section files (topology,
# routers, hosts, localsids, policies, experiment). Phase 3 assembles its
# `state` — including the synthesized expected_journeys — from these; see
# synthesize.py. No pre-baked expected_state.json is required.
PHASE1_COLLECTED_DIR = REPO_ROOT / "scripts" / "phase1" / "collected"

RESULTS_ROOT = FRAMEWORK_ROOT / "results"

LAB_NAME = "uSID-lab"
LAB_PREFIX = f"clab-{LAB_NAME}-"                            # containerlab names
SIDECAR_IMAGE = "nicolaka/netshoot"
SIDECAR_PREFIX = "p3cap-"

log = logging.getLogger("phase3")


def setup_logging(logfile: Path | None = None):
    handlers = [logging.StreamHandler()]
    if logfile:
        logfile.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(logfile))
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def run(argv, timeout=60, check=True, input=None):
    p = subprocess.run(argv, capture_output=True, text=True,
                       timeout=timeout, input=input)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, argv))}: {p.stderr.strip()}")
    return p.stdout


def try_run(argv, timeout=60):
    """Like run() but never raises; returns (rc, stdout+stderr)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return 124, "<timeout>"
    except Exception as e:  # noqa: BLE001 — evidence collection must not die
        return 125, f"<exec error: {e}>"


def node_exec(node: str, argv: list, timeout=30):
    return try_run(["docker", "exec", LAB_PREFIX + node] + argv, timeout)


def vtysh(node: str, *cmds: str, timeout=30):
    argv = ["vtysh"]
    for c in cmds:
        argv += ["-c", c]
    return node_exec(node, argv, timeout)


def write_json(path: Path, obj) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=False) + "\n")
    return path


def read_json(path: Path):
    return json.loads(Path(path).read_text())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_revision() -> str:
    rc, out = try_run(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"])
    return out.strip() if rc == 0 else "unknown"


def stamp(node: str | None = None) -> dict:
    """Observation timestamp convention (same contract as Phases 1-2):
    every collected artifact carries this stamp."""
    s = {"utc": utc_now(), "monotonic": time.monotonic()}
    if node:
        s["node"] = node
    return s


def provenance(generator: str, **extra) -> dict:
    """Every generated artifact records how it was produced (generated
    artifacts, never hand-edited)."""
    return {"generated_by": generator, "generated_at": utc_now(),
            "git_revision": git_revision(), **extra}


def load_pcap_parser():
    """Return the pcap dissector module (exposes parse_pcap()).

    Dissection is the scapy-based SRv6/ICMPv6 reader in pcap_parser.py (the
    same layers overhead.py uses), kept as a single Phase 3 implementation.
    """
    import pcap_parser
    return pcap_parser
