import sys
import json
import ipaddress
from pathlib import Path
sys.path.insert(0, str(Path("src").resolve()))
from srv6obs import control
from srv6obs.pipeline import plan_run
from srv6obs.lab import run_in_node, container_name
from srv6obs.install import declared_segments, headend_policy_command, ENCAP_MODE

root = Path("/home/shibi/Networking/uSID_Behaviors/uSID-thesis-clean")
plan = plan_run("P01", "classic", root)
policy = plan["policy"]
topology = plan["topology"]
container = container_name(topology.lab_name, policy.headend)
result = run_in_node(container, ["ip", "-6", "route", "show", f"{policy.destination_address}/128"], check=True)
line = result.stdout.strip()
segments = declared_segments(plan["representation"], plan["encoding"])
segments_compressed = [ipaddress.ip_address(s).compressed for s in segments]
expected = [policy.destination_address, "encap", "seg6", "mode", ENCAP_MODE[plan["representation"]]]
passed = all(token in line for token in expected) and all(segment in line for segment in segments_compressed)
print("passed:", passed)
