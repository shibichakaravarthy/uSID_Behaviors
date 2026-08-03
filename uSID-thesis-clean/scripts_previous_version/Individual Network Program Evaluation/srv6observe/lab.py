"""lab.py — rig configuration + container command helpers.

Support code, not analysis: it loads the single lab description
(lab.yaml) and the per-behavior experiment files, and wraps the two
ways we talk to the rig (docker exec on a node, docker on the host).
Deliberately tiny — it holds plumbing every stage needs, nothing else.
"""

import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent      # phase2_redesign/
RESULTS = ROOT / "results"


def load_yaml(path) -> dict:
    return yaml.safe_load(Path(path).read_text())


def load_lab() -> dict:
    lab = load_yaml(ROOT / "lab.yaml")
    # Defaults for runtime, can be overridden in lab.yaml
    lab.setdefault("sidecar", "nicolaka/netshoot")
    lab.setdefault("container_dir", "/tmp/bve")
    lab.setdefault("pps", 20)
    lab.setdefault("icmp_id_base", 0xBE00)
    lab.setdefault("capture_timeout", 60)
    lab.setdefault("docker_ready_wait", 0.5)

    # Basic validation of required keys
    if "inject" not in lab or "node" not in lab["inject"]:
        raise RuntimeError("lab.yaml missing required `inject.node` configuration")
    if "capture" not in lab or "ingress" not in lab["capture"] or "egress" not in lab["capture"]:
        raise RuntimeError("lab.yaml missing required `capture.ingress`/`capture.egress` configuration")
    return lab


def sh(argv, timeout=60, check=False):
    """Run a host command; return (rc, stdout+stderr). Never raises unless
    check=True (used only where a failure must abort the experiment)."""
    p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        # include stdout for better diagnostics
        raise RuntimeError(f"command failed: {' '.join(map(str, argv))}\nstdout: {p.stdout.strip()}\nstderr: {p.stderr.strip()}")
    return p.returncode, p.stdout + p.stderr


def dexec(lab, node, argv, timeout=60):
    """Run a command inside a rig node's container."""
    return sh(["docker", "exec", lab["lab_prefix"] + node] + list(argv),
              timeout)


def dexec_sh(lab, node, cmd, timeout=60):
    return dexec(lab, node, ["sh", "-c", cmd], timeout)
