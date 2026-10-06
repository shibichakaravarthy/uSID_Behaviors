"""Mandatory, auditable fiber-model stage for every live run.

The impairment calculation and tc commands remain in
``topology/apply_fiber_model.py``.  This adapter makes that one model part of
the common experiment lifecycle, records requested/observed qdisc state, and
fails closed when live state cannot be verified.  It is environment control
evidence only: callers must never use its result as SRv6 execution evidence.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import time
from pathlib import Path
from typing import Any


class FiberModelVerificationError(RuntimeError):
    """The configured impairment was not established on the live lab."""


def _model_module(repo_root: Path, representation: str):
    path = repo_root / "topology" / "apply_fiber_model.py"
    spec = importlib.util.spec_from_file_location("thesis_fiber_model", path)
    if spec is None or spec.loader is None:
        raise FiberModelVerificationError(f"cannot load fiber model: {path}")
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    lab = "srv6" if representation == "classic" else "usid"
    module.LAB_NAME, module.TOPOLOGY_FILE = module.LAB_TARGETS[lab]
    return module, lab


def _record_command(result) -> dict[str, Any]:
    return {"returncode": result.returncode, "stdout": result.stdout,
            "stderr": result.stderr}


def verify_fiber_model(expected: list[dict[str, Any]], observed: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare expected netem fields to live qdisc/interface observations.

    PASS requires an existing interface, a root netem qdisc, and the requested
    delay/jitter/loss semantics.  The comparison accepts tc's normal numeric
    formatting changes but never treats a successful application command alone
    as proof.
    """
    by_key = {(x["node"], x["interface"]): x for x in observed}
    checks = []
    for item in expected:
        actual = by_key.get((item["node"], item["interface"]), {})
        # ``tc qdisc show`` emits the root netem and its child qdisc.  Only the
        # root netem line carries the impairment under verification; accepting
        # the concatenated output makes both parsing and diagnostics ambiguous.
        qdisc_all = actual.get("qdisc", "")
        qdisc = next((line for line in qdisc_all.splitlines()
                      if "qdisc netem" in line and " root " in f" {line} "), "")
        iface = actual.get("interface_state", "")
        def _time_us(text: str, label: str | None = None) -> float | None:
            pattern = r"delay\s+([0-9.]+)(us|ms|s)" if label is None else r"delay\s+\S+\s+([0-9.]+)(us|ms|s)"
            match = re.search(pattern, text)
            if not match:
                return None
            value, unit = float(match.group(1)), match.group(2)
            return value * {"us": 1, "ms": 1000, "s": 1_000_000}[unit]
        observed_delay = _time_us(qdisc)
        observed_jitter = _time_us(qdisc, "jitter")
        # ``tc`` rounds milliseconds to two decimals on some kernels.  Five
        # microseconds accepts that presentation rounding while remaining far
        # below every configured jitter term; it is not a relaxation of the
        # requested impairment model.
        delay_ok = observed_delay is not None and abs(observed_delay - float(item["requested"]["delay_ms"]) * 1000) <= 5.0
        jitter_ok = observed_jitter is not None and abs(observed_jitter - float(item["requested"]["jitter_ms"]) * 1000) <= 5.0
        loss = item["requested"]["loss_pct"]
        loss_ok = (loss == 0 and "loss " not in qdisc) or (loss > 0 and "loss " in qdisc)
        present = actual.get("qdisc_returncode") == 0 and actual.get("interface_returncode") == 0
        passed = present and "netem" in qdisc and delay_ok and jitter_ok and loss_ok
        checks.append({**item, "observed_qdisc": qdisc, "observed_interface_state": iface,
                       "status": "PASS" if passed else "FAIL",
                       "reason": "verified live qdisc" if passed else "requested qdisc/interface state not established"})
    return {"schema": "fiber-model-verification-v1", "status": "PASS" if checks and all(c["status"] == "PASS" for c in checks) else "FAIL",
            "checks": checks, "note": "Configured emulation impairment, not measured packet behaviour or SRv6 execution evidence."}


def apply_and_verify(repo_root: Path, representation: str, output_dir: Path,
                     loss_scale: float = 1.0) -> dict[str, Any]:
    """Apply the canonical model and persist independent tc read-back evidence."""
    module, lab = _model_module(repo_root, representation)
    output_dir.mkdir(parents=True, exist_ok=True)
    config_hash=hashlib.sha256((repo_root / "topology" / "apply_fiber_model.py").read_bytes()).hexdigest()
    config={"schema":"fiber-model-config-v1","enabled":True,"version_sha256":config_hash,"profile":"canonical-fiber-model",
            "lab_target":lab,"loss_scale":loss_scale,"random_seed":None,
            "note":"No random seed is supplied by the existing netem model; configured values are not measured packet behaviour."}
    (output_dir / "fiber_model_config.json").write_text(json.dumps(config, indent=2, sort_keys=True))
    model = module.load_model(); module.validate_model(model)
    pairs = sorted(module._shaped_pairs(model))
    if not pairs:
        raise FiberModelVerificationError("FIBER_MODEL_VERIFICATION_FAILED: no shaped interfaces")
    if not module.preflight_netem([node for node, _ in pairs]):
        raise FiberModelVerificationError("FIBER_MODEL_VERIFICATION_FAILED: netem preflight")
    requested=[]; applied=[]
    for link in model.links:
        impairment=module.compute_impairments(link, loss_scale)
        for node, interface in module.shaped_endpoints(link, model.switches):
            if not module.is_container_running(node):
                applied.append({"node":node,"interface":interface,"link":f"{link.a}<->{link.b}",
                                "requested":dict(impairment),"application_success":False,
                                "error":"container not running"})
                (output_dir / "fiber_model_applied.json").write_text(json.dumps(applied, indent=2, sort_keys=True))
                raise FiberModelVerificationError(f"FIBER_MODEL_VERIFICATION_FAILED: {node}:{interface} container not running")
            record={"node":node,"interface":interface,"link":f"{link.a}<->{link.b}","requested":dict(impairment)}
            requested.append(record)
            ok=module.apply_tc(node, interface, dict(impairment), dry_run=False)
            applied.append({**record,"application_success":ok,"application_timestamp":time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            if not ok:
                q=module.exec_tc(node, f"tc qdisc show dev {interface}")
                i=module.exec_tc(node, f"ip link show dev {interface}")
                observed=[{"node":node,"interface":interface,"qdisc_returncode":q.returncode,
                           "interface_returncode":i.returncode,"qdisc":q.stdout.strip(),"interface_state":i.stdout.strip(),
                           "qdisc_stderr":q.stderr.strip(),"interface_stderr":i.stderr.strip()}]
                verification=verify_fiber_model([record], observed)
                (output_dir / "fiber_model_applied.json").write_text(json.dumps(applied, indent=2, sort_keys=True))
                (output_dir / "fiber_model_observed.json").write_text(json.dumps(observed, indent=2, sort_keys=True))
                (output_dir / "fiber_model_verification.json").write_text(json.dumps(verification, indent=2, sort_keys=True))
                raise FiberModelVerificationError(f"FIBER_MODEL_VERIFICATION_FAILED: apply {node}:{interface}")
    observed=[]
    for item in requested:
        q=module.exec_tc(item["node"], f"tc qdisc show dev {item['interface']}")
        i=module.exec_tc(item["node"], f"ip link show dev {item['interface']}")
        observed.append({"node":item["node"],"interface":item["interface"],"qdisc_returncode":q.returncode,
                         "interface_returncode":i.returncode,"qdisc":q.stdout.strip(),"interface_state":i.stdout.strip(),
                         "qdisc_stderr":q.stderr.strip(),"interface_stderr":i.stderr.strip()})
    verification=verify_fiber_model(requested, observed)
    (output_dir / "fiber_model_applied.json").write_text(json.dumps(applied, indent=2, sort_keys=True))
    (output_dir / "fiber_model_observed.json").write_text(json.dumps(observed, indent=2, sort_keys=True))
    (output_dir / "fiber_model_verification.json").write_text(json.dumps(verification, indent=2, sort_keys=True))
    if verification["status"] != "PASS":
        failures=[f"{c['node']}:{c['interface']} requested={c['requested']} observed={c['observed_qdisc']}" for c in verification["checks"] if c["status"] != "PASS"]
        raise FiberModelVerificationError("FIBER_MODEL_VERIFICATION_FAILED: " + "; ".join(failures))
    return {"fiber_model_enabled":True,"fiber_model_version":config_hash,"fiber_model_profile":config["profile"],
            "requested_impairments":len(requested),"verified_impairments":len(requested),
            "application_timestamp":applied[-1]["application_timestamp"],"verification_timestamp":time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "verification_status":"PASS","random_seed":None,"evidence_directory":str(output_dir)}
