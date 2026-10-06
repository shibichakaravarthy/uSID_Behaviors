import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path("src").resolve()))
from srv6obs import control
from srv6obs.pipeline import plan_run
from srv6obs.lab import run_in_node, container_name
from srv6obs.install import declared_segments, headend_policy_command

root = Path("/home/shibi/Networking/uSID_Behaviors/uSID-thesis-clean")
plan = plan_run("P01", "classic", root)
representation = "classic"
segments = declared_segments(representation, plan["encoding"])
command = headend_policy_command(
    plan["policy"].destination_address, representation, segments,
    plan["topology"].interface_toward(plan["policy"].headend, plan["path"]["nodes"][1]),
)
prefix = plan["topology"].lab_name
print(f"Running command: {command}")
run_in_node(container_name(prefix, plan["policy"].headend), command, check=True)
print(json.dumps(control._verify_headend(plan), indent=2))
