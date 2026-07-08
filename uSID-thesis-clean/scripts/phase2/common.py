"""common.py — shared plumbing for the SRv6 Behavior Verification Environment.

Stdlib only, by design: the framework follows the Phase 1 toolchain
philosophy (pure-Python parsing, docker/netshoot sidecars for anything the
FRR images lack). Nothing in here knows about behaviors or expectations.
"""

import hashlib
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

FRAMEWORK_ROOT = Path(__file__).resolve().parent          # scripts/phase2
REPO_ROOT = FRAMEWORK_ROOT.parents[1]                     # repo root
REGISTRY_PATH = REPO_ROOT / "behaviors" / "behaviors.json"
EXPERIMENTS_DIR = FRAMEWORK_ROOT / "experiments" / "generated"
RESULTS_ROOT = FRAMEWORK_ROOT / "results"
TOPOLOGY_FILE = FRAMEWORK_ROOT / "topology" / "behavior_lab.clab.yml"

SIDECAR_IMAGE = "nicolaka/netshoot"

PASS, FAIL, SKIP, ERROR = "PASS", "FAIL", "SKIP", "ERROR"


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
    except Exception as e:
        return 125, f"<exec error: {e}>"


def node_exec(lab_prefix: str, node: str, argv: list, timeout=30):
    return try_run(["docker", "exec", lab_prefix + node] + argv, timeout)


def node_sh(lab_prefix: str, node: str, cmd: str, timeout=30):
    return node_exec(lab_prefix, node, ["sh", "-c", cmd], timeout)


def vtysh(lab_prefix: str, node: str, *cmds: str, timeout=30):
    argv = ["vtysh"]
    for c in cmds:
        argv += ["-c", c]
    return node_exec(lab_prefix, node, argv, timeout)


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
    """Observation timestamp convention (observation layer contract):
    every collected artifact carries this stamp."""
    s = {"utc": utc_now(), "monotonic": time.monotonic()}
    if node:
        s["node"] = node
    return s
