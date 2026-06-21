"""
policy_updater.py — reads usid_policy.json and applies the computed uSID
encapsulation route to the relevant ingress PE via docker exec.

Previously this file was an identical copy of usid_synthesizer.py and never
applied any routes to the network.  This version performs the actual push.
"""
import json
import logging
import subprocess
from datetime import datetime
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[3] / "data"
POLICY_FILE = DATA_DIR / "usid_policy.json"
STATE_FILE  = DATA_DIR / "policy_updater_state.json"

LAB_NAME = "uSID-lab"

# Per-ingress-PE configuration: which destination prefixes to steer and on
# which fabric-facing interface to attach the encapsulation route.
INGRESS_CONFIG = {
    "edge1": {
        "destinations": ["fc00:1000:1213::10/128", "fc00:1000:1213::20/128"],
        "dev": "eth2",
    },
    "edge2": {
        "destinations": ["fc00:1000:1213::/64"],
        "dev": "eth2",
    },
    "edge3": {
        "destinations": ["fc00:1000:1213::/64"],
        "dev": "eth2",
    },
}

logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)


class PolicyUpdater:

    def __init__(self):
        self.state = self._load_state()

    def _load_state(self):
        try:
            with open(STATE_FILE) as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def load_policy(self):
        with open(POLICY_FILE) as f:
            return json.load(f)

    def push_route(self, node, destination, segs, dev):
        """
        Install (or replace) an SRv6 encapsulation route on the given
        Containerlab node by running ip -6 route replace inside its container.
        """
        container = f"clab-{LAB_NAME}-{node}"
        cmd = [
            "docker", "exec", container,
            "ip", "-6", "route", "replace",
            destination,
            "encap", "seg6", "mode", "encap",
            "segs", segs,
            "dev", dev,
        ]
        log.info("Pushing route on %s: %s via %s dev %s", node, destination, segs, dev)
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(
                f"Route push failed on {node} (container {container}): "
                f"{result.stderr.strip()}"
            )
        return True

    def verify_route(self, node, destination):
        """Confirm the newly installed route appears in the kernel FIB."""
        container = f"clab-{LAB_NAME}-{node}"
        cmd = ["docker", "exec", container, "ip", "-6", "route", "show", destination]
        result = subprocess.run(cmd, capture_output=True, text=True)
        present = destination.split("/")[0] in result.stdout or "seg6" in result.stdout
        log.info("Route verification on %s for %s: %s", node, destination,
                 "OK" if present else "NOT FOUND")
        return present

    def apply_policy(self, policy):
        source = policy.get("source")
        usid   = policy.get("usid")

        if not usid:
            raise ValueError("Policy contains no uSID — synthesizer may have failed")

        config       = INGRESS_CONFIG.get(source, {})
        destinations = config.get("destinations", [])
        dev          = config.get("dev", "eth2")

        if not destinations:
            raise ValueError(f"No destination config for source node '{source}'")

        results = []
        for dest in destinations:
            self.push_route(source, dest, usid, dev)
            verified = self.verify_route(source, dest)
            results.append({
                "destination": dest,
                "usid":        usid,
                "dev":         dev,
                "verified":    verified,
            })

        return results

    def save_state(self, policy, results):
        state = {
            "last_update":   datetime.now().isoformat(),
            "active_policy": policy,
            "push_results":  results,
        }
        with open(STATE_FILE, "w") as f:
            json.dump(state, f, indent=2)
        return state


def run():
    updater = PolicyUpdater()
    policy  = updater.load_policy()
    results = updater.apply_policy(policy)
    state   = updater.save_state(policy, results)
    print(json.dumps(state, indent=2))


if __name__ == "__main__":
    run()
