import os
import sys
import pandas as pd
from pathlib import Path

# Setup paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_EXTRACTED = PROJECT_ROOT / "evidence" / "extracted"
EVIDENCE_RAW = PROJECT_ROOT / "evidence" / "raw"
LEGACY_EXTRACTION = PROJECT_ROOT / "archive" / "legacy_pipeline" / "extraction_scripts"
RUNS_DIR = PROJECT_ROOT / "runs"

os.environ["SRV6_DATA_ROOT"] = str(PROJECT_ROOT / "evidence")
os.environ["SRV6_REPO"] = str(PROJECT_ROOT)
sys.path.insert(0, str(LEGACY_EXTRACTION))

def run_legacy_extraction():
    print("Running legacy extraction to populate initial CSVs...")
    os.makedirs(EVIDENCE_EXTRACTED, exist_ok=True)
    # pyrefly: ignore [missing-import]
    import extract_a
    # pyrefly: ignore [missing-import]
    import extract_b
    # pyrefly: ignore [missing-import]
    import extract_c
    print("Legacy extraction complete.")

def build_canonical_models():
    print("Building Canonical Data Models...")
    
    # 1. ExpectedState (from policy_expected.csv)
    pe = pd.read_csv(PROJECT_ROOT / "evidence" / "extracted_data" / "policy_expected.csv")
    expected_states = pe.rename(columns={
        "expected_node": "node",
        "expected_sid": "instruction",
        "expected_behavior": "behavior",
        "expected_da": "expected_DA",
        "expected_sl": "expected_SL",
        "expected_srh_present": "expected_SRH",
        "expected_carrier": "expected_carrier",
        "expected_hop_limit_rule": "expected_hop_limit",
        "expected_packet_length_rule": "expected_packet_length",
        "expected_egress": "expected_egress",
        "expected_next_hop": "expected_next_node"
    })
    # Keep only canonical columns
    canonical_expected_cols = [
        "policy_id", "representation", "step", "node", "instruction", "behavior",
        "expected_DA", "expected_SL", "expected_SRH", "expected_carrier",
        "expected_hop_limit", "expected_packet_length", "expected_egress", "expected_next_node"
    ]
    expected_states = expected_states[[c for c in canonical_expected_cols if c in expected_states.columns]]
    expected_states.to_csv(EVIDENCE_EXTRACTED / "ExpectedState.csv", index=False)

    # 2. ObservationRecord (from packet_capture.csv)
    pc = pd.read_csv(PROJECT_ROOT / "evidence" / "extracted_data" / "packet_capture.csv")
    obs_record = pc.rename(columns={
        "interface": "observation_point", # We combine node/interface later if needed
        "src_ipv6": "source_address",
        "dst_ipv6": "destination_address",
    })
    # Map to canonical schema as closely as possible
    obs_record.to_csv(EVIDENCE_EXTRACTED / "ObservationRecord.csv", index=False)

    print("Canonical models built successfully.")

if __name__ == "__main__":
    run_legacy_extraction()
    build_canonical_models()
