import json
import yaml
from pathlib import Path

repo_root = Path("/home/shibi/Networking/uSID_Behaviors/uSID-thesis-clean")
from srv6obs.experiments.exp2.excel_generator import build_tables
from srv6obs.experiments.exp2.orchestrator import _collect_results

results = _collect_results(repo_root)
tables = build_tables(results, repo_root=repo_root, inventory=[], missing=[],
                      rfc_validations=[], rfc_rules=[], programs=[], conditions=[],
                      population_audits=[], attribution_audits=[])

per_sid = tables.get("per_sid") or []
print(json.dumps(per_sid[:5], indent=2))
