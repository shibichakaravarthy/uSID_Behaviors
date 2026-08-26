#!/usr/bin/env python3
"""Experiment 2 — SRv6 Program Structure and Execution Signature.

This orchestrator manages the execution and analysis for Experiment 2.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
import yaml
from dataclasses import replace

REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import runlog, pipeline
from srv6obs.policy import load_policy as original_load_policy, Instruction, Policy
from srv6obs.pipeline import format_dry_run

EXP2_DIR = REPO_ROOT / "results" / "EXP2"
CONFIG_DIR = REPO_ROOT / "experiments" / "EXP2" / "config"

_current_representation = "classic"
_current_variant = None
_variant_config = None

def _load_variants():
    config_path = CONFIG_DIR / "program_variants.yaml"
    if not config_path.is_file():
        print(f"Error: Variants config not found at {config_path}")
        sys.exit(1)
    with config_path.open() as f:
        return yaml.safe_load(f)["variants"]

def exp2_run_directory(policy_id: str, run_number: int, repo_root: Path) -> Path:
    run_id = f"{policy_id}-{_current_representation}-{_current_variant}-run_{run_number:03d}"
    return EXP2_DIR / policy_id / _current_representation / _current_variant / run_id

pipeline.run_directory = exp2_run_directory

def exp2_load_policy(path: Path) -> Policy:
    policy = original_load_policy(path)
    if _current_variant and _variant_config:
        variant_data = _variant_config.get(_current_variant)
        if variant_data:
            new_instructions = []
            for instr in variant_data["instructions"]:
                new_instructions.append(Instruction(
                    node=instr["node"],
                    behaviour=instr["behaviour"],
                    arguments=instr.get("arguments", {})
                ))
            # replace is from dataclasses
            policy = replace(policy, instructions=tuple(new_instructions))
    return policy

pipeline.load_policy = exp2_load_policy

def do_validate() -> int:
    print("Validating experiment requirements...")
    variants = _load_variants()
    for variant_id, variant_data in variants.items():
        print(f"Validating variant {variant_id}: {variant_data['description']}")
        global _current_variant, _variant_config
        _current_variant = variant_id
        _variant_config = variants
        try:
            pipeline.plan_run(variant_data["policy"], "classic", REPO_ROOT)
        except Exception as e:
            print(f"  ✗ NOT READY: {e}")
            return 1
    print("READY")
    return 0

def do_list_variants() -> int:
    variants = _load_variants()
    print("Available variants:")
    for v_id, v_data in variants.items():
        print(f"  {v_id}: {v_data['description']} ({v_data['class']}) - Policy: {v_data['policy']}")
    return 0

def do_dry_run(variant_id: str, representation: str) -> int:
    global _current_representation, _current_variant, _variant_config
    _current_representation = representation
    _current_variant = variant_id
    variants = _load_variants()
    _variant_config = variants
    
    if variant_id not in variants:
        print(f"Error: Variant {variant_id} not found in config.")
        return 1
        
    policy_id = variants[variant_id]["policy"]
    plan = pipeline.plan_run(policy_id, representation, REPO_ROOT)
    
    print("=" * 78)
    print(f"VARIANT: {variant_id} | CLASS: {variants[variant_id]['class']}")
    print(f"DESCRIPTION: {variants[variant_id]['description']}")
    print("=" * 78)
    print(format_dry_run(plan))
    return 0

def run_condition(variant_id: str, representation: str, runs: int) -> list[dict]:
    global _current_representation, _current_variant, _variant_config
    _current_representation = representation
    _current_variant = variant_id
    variants = _load_variants()
    _variant_config = variants
    
    from srv6obs.run import execute_run
    
    if variant_id not in variants:
        print(f"Error: Variant {variant_id} not found in config.")
        sys.exit(1)
        
    policy_id = variants[variant_id]["policy"]
    
    summaries = []
    for i in range(1, runs + 1):
        run_label = f"{variant_id} [{policy_id} - {representation}] run {i}/{runs}"
        print(f"\n{'='*60}")
        print(f"  {run_label}")
        print(f"{'='*60}")
        try:
            summary = execute_run(policy_id, representation, REPO_ROOT, repetition=i)
            # Inject variant info into summary metadata for traceability
            summary_path = Path(summary["run_directory"]) / "processed" / "run_metadata.json"
            if summary_path.is_file():
                with summary_path.open() as f:
                    meta = json.load(f)
                meta["variant_id"] = variant_id
                meta["variant_class"] = variants[variant_id]["class"]
                meta["program_length"] = len(variants[variant_id]["instructions"])
                with summary_path.open("w") as f:
                    json.dump(meta, f, indent=2)
            
            print(f"  ✓ {summary['run_id']} complete")
            summaries.append(summary)
        except Exception as error:
            print(f"  ✗ {run_label} FAILED: {error}")
    return summaries

def do_analyse(variant_id: str) -> int:
    from srv6obs.experiments.exp2.analysis import analyse_exp2_run
    from srv6obs.experiments.exp2.excel import generate_exp2_workbook
    from srv6obs.experiments.exp2.figures import generate_exp2_figures
    from srv6obs.experiments.exp2.report import generate_exp2_report
    
    # Locate all run directories for the variant
    variant_dir = None
    runs_to_analyse = []
    for p in EXP2_DIR.rglob(variant_id):
        if p.is_dir():
            variant_dir = p
            # Collect all run_* dirs inside
            for run_dir in p.iterdir():
                if run_dir.is_dir() and run_dir.name.startswith("run_"):
                    runs_to_analyse.append(run_dir)
            break
            
    if not runs_to_analyse:
        print(f"Error: Could not find any run directories for variant {variant_id} in {EXP2_DIR}")
        return 1
        
    print(f"\nAnalysing {len(runs_to_analyse)} runs for variant {variant_id}")
    all_analysis_data = []
    for run_dir in runs_to_analyse:
        print(f" - {run_dir.name}")
        data = analyse_exp2_run(run_dir, variant_id)
        all_analysis_data.append(data)
    
    # Pass all variant data to the workbook for aggregation
    excel_path = EXP2_DIR / f"EXP2_Master_Analysis_{variant_id}.xlsx"
    print(f"Generating Excel: {excel_path}")
    generate_exp2_workbook(all_analysis_data, excel_path)
    
    fig_dir = EXP2_DIR / "figure_data"
    fig_dir.mkdir(parents=True, exist_ok=True)
    print(f"Generating Figure Data in {fig_dir}")
    generate_exp2_figures(all_analysis_data, fig_dir)
    
    report_path = EXP2_DIR / "reports" / f"EXP2_Report_{variant_id}.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"Generating Report: {report_path}")
    generate_exp2_report(all_analysis_data, report_path)
    
    print("\nAnalysis complete.")
    return 0

def do_all() -> int:
    variants = _load_variants()
    all_summaries = []
    for v_id in variants.keys():
        for r in ["classic", "usid"]:
            print(f"Running {v_id} in {r}")
            summaries = run_condition(v_id, r, 1)
            all_summaries.extend(summaries)
        do_analyse(v_id)
        
    print(f"Completed {len(all_summaries)} runs across all variants.")
    return 0

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    subparsers.add_parser("validate", help="Validate lab and variant configuration readiness")
    subparsers.add_parser("list-variants", help="List configured variants")
    
    run_parser = subparsers.add_parser("run", help="Run the experiment")
    run_parser.add_argument("--variant", required=True, help="Variant ID (e.g. V01)")
    run_parser.add_argument("--representation", default="classic", help="Representation (classic/usid)")
    run_parser.add_argument("--runs", type=int, default=1, help="Number of runs")
    
    dryrun_parser = subparsers.add_parser("dry-run", help="Print plan without running")
    dryrun_parser.add_argument("--variant", required=True, help="Variant ID (e.g. V01)")
    dryrun_parser.add_argument("--representation", default="classic", help="Representation (classic/usid)")
    
    analyse_parser = subparsers.add_parser("analyse", help="Analyse an existing variant's runs")
    analyse_parser.add_argument("--variant", dest="variant_id", required=True, help="Variant ID to analyse")
    
    subparsers.add_parser("all", help="Run and analyse all configured variants")
    
    args = parser.parse_args()
    runlog.start(log_path=None, verbose=False)
    
    if args.command == "validate":
        return do_validate()
    elif args.command == "list-variants":
        return do_list_variants()
    elif args.command == "dry-run":
        return do_dry_run(args.variant, args.representation)
    elif args.command == "run":
        run_condition(args.variant, args.representation, args.runs)
        return 0
    elif args.command == "analyse":
        return do_analyse(args.variant_id)
    elif args.command == "all":
        return do_all()

    return 1

if __name__ == "__main__":
    sys.exit(main())
