"""report.py — evolution-first report + cross-behavior summary.

Writes three things per experiment:
    observation.json   the packet evolution + checks + verdict (machine)
    report.md          the human story — evolution table first, verdict last
    ../summary.md      one row per behavior across the whole phase

The report is deliberately ordered observation -> interpretation: the
packet-evolution table is the finding; the verdict is what follows when
the evolution matches the RFC.
"""

import json


def _table(headers, rows):
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


def _srh_str(srh):
    if not srh:
        return "absent"
    return f"present (SL={srh['segments_left']}, segs={srh['segments']})"


def _val(v):
    """Render a value that may be an {'inconsistent': [...]} marker."""
    if isinstance(v, dict) and "inconsistent" in v:
        return "INCONSISTENT " + str(v["inconsistent"])
    return v


def write(out_dir, lab, behavior, characterization, deployment, result, env,
          aggregate=None):
    # ---- observation.json (evolution-first) -----------------------------
    obs = {
        "behavior": behavior["id"],
        "name": behavior.get("name", ""),
        "rfc": behavior.get("rfc", ""),
        "installed": deployment["installed"],
        "installed_route": deployment["installed_route"],
        "install_checks": deployment.get("install_checks", []),
        "verdict": result["verdict"],
        "control_plane": behavior.get("frr", {}),
        "data_plane_install": {
            "method": deployment.get("method"),
            "installed": deployment.get("installed"),
            "not_supported": deployment.get("not_supported", False),
        },
        "env": env,
        "probes": {},
    }
    if aggregate:
        obs["aggregate"] = {
            "runs": aggregate["runs"],
            "aggregate_verdict": aggregate["aggregate_verdict"],
            "consistency_score": aggregate["consistency_score"],
            "consistency_detail": aggregate["consistency_detail"],
            "individual_verdicts": aggregate["individual_verdicts"],
        }
    for name, pr in characterization.items():
        obs["probes"][name] = {
            "observation_status": pr.get("observation_status"),
            "observation_quality": pr.get("observation_quality"),
            "anomalies": pr.get("anomalies", []),
            "evolution": pr["evolution"],
            "ingress_frames": pr["ingress_frames"],
            "egress_frames": pr["egress_frames"],
            "matched_pairs": pr["matched_pairs"],
            "egress_seen": pr["egress_seen"],
            "identity_selectors": pr.get("identity_selectors"),
            "decap_method": pr.get("decap_method"),
            "checks": result["probes"].get(name, {}).get("checks", {}),
        }
    (out_dir / "observation.json").write_text(json.dumps(obs, indent=2) + "\n")

    # ---- report.md ------------------------------------------------------
    L = [f"# {behavior['id']} — {behavior.get('name', '')}", "",
         f"RFC: {behavior.get('rfc', '')}  ",
         f"Environment: kernel `{env['kernel']}`, FRR `{env['frr']}`, "
         f"{env['date']}", "",
         f"Installed route: `{deployment['installed_route']}`", ""]

    # installation gate
    if obs["install_checks"]:
        L += ["## Installation gate", "",
              _table(["check", "result", "detail"],
                     [(c["name"], "✓" if c["ok"] else "✗", c["detail"])
                      for c in obs["install_checks"]]), ""]
    if not deployment["installed"]:
        L += [f"**Behavior did not install on this platform — verdict "
              f"{result['verdict']}.**",
              "A platform finding, not an error (installed != executed).", ""]

    for name, p in obs["probes"].items():
        evo = p["evolution"]
        L += [f"## Probe `{name}`", "", "### 1. Observed packet evolution", ""]
        rows = [
            ("outer DA", _val(evo["outer_dst"][0]), _val(evo["outer_dst"][1])),
            ("outer SA", _val(evo["outer_src"][0]), _val(evo["outer_src"][1])),
            ("hop limit", _val(evo["hop_limit"][0]), _val(evo["hop_limit"][1])),
            ("SRH", _srh_str(evo["srh_ingress"]), _srh_str(evo["srh_egress"])),
            ("decapsulated", "—", "yes" if evo.get("decapsulated") else "no"),
            ("inner payload", "—",
             "identical" if evo["payload_identical"] else "changed / absent"),
        ]
        L += [_table(["field", "ingress", "egress"], rows), "",
              f"Frames: {p['ingress_frames']} ingress, {p['egress_frames']} "
              f"egress, {p['matched_pairs']} matched pairs.", ""]
        
        # Displaying Observation Status, Quality, and Anomalies
        L += [f"Observation status: {p.get('observation_status', 'unknown')}  ",
              f"Quality: {p.get('observation_quality', 'unknown')}  "]
        
        anomalies = p.get("anomalies")
        if anomalies:
            L += ["Anomalies:"]
            for a in anomalies:
                L.append(f"- {a}")
            L.append("")
        else:
            L += ["Anomalies: none", ""]

        if p["matched_pairs"] and not evo.get("consistent", True):
            L += ["> ⚠ evolution was NOT consistent across the repeated "
                  "probes — see the packet_consistency check.", ""]
        L += ["### 2. RFC verification", ""]
        crows = [(k, v["result"], v["detail"]) for k, v in p["checks"].items()]
        L += ([_table(["check", "result", "detail"], crows), ""] if crows
              else ["_no checks evaluated (packet not observed at egress)_",
                    ""])

    L += ["## Verdict", "", f"**{result['verdict']}**", ""]

    if aggregate:
        L += ["## Repeatability", "",
              f"Aggregate over {aggregate['runs']} runs: "
              f"**{aggregate['aggregate_verdict']}** "
              f"(consistency {aggregate['consistency_score']:.0%}).  ",
              f"Per-run verdicts: "
              f"{', '.join(aggregate['individual_verdicts'])}.", "",
              aggregate["consistency_detail"], ""]

    # Appendix: Installation output
    install_output = deployment.get("install_output")
    if install_output:
        L += ["## Appendix: Installation Output", "", "```", install_output.strip(), "```", ""]

    (out_dir / "report.md").write_text("\n".join(L))

    _update_summary(out_dir.parent, behavior, result, env, aggregate=aggregate)


def _update_summary(results_dir, behavior, result, env, aggregate=None):
    verdict = aggregate["aggregate_verdict"] if aggregate else result["verdict"]
    sp = results_dir / "summary.json"
    data = json.loads(sp.read_text()) if sp.exists() else {}
    data[behavior["id"]] = {
        "name": behavior.get("name", ""),
        "verdict": verdict,
        "frr_installable": behavior.get("frr", {}).get("installable", False),
        "kernel_installed": verdict not in {"NOT_INSTALLED", "NOT_SUPPORTED"},
        "forwarding_correct": verdict == "VERIFIED",
        "kernel": env["kernel"],
        "date": env["date"],
    }
    sp.write_text(json.dumps(data, indent=2) + "\n")

    rows = [(k, v["name"], "yes" if v.get("frr_installable") else "no",
             "yes" if v.get("kernel_installed") else "no",
             "yes" if v.get("forwarding_correct") else "no",
             v["verdict"], v["kernel"], v["date"])
            for k, v in sorted(data.items())]
    md = ["# Phase 2 — Verified SRv6 Behaviors (summary)", "",
          _table(["behavior", "name", "FRR expressible", "kernel installed",
                  "forwarding correct", "verdict", "kernel", "date"], rows), ""]
    (results_dir / "summary.md").write_text("\n".join(md))
