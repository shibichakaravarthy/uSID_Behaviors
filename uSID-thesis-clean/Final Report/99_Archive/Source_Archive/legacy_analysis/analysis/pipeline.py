import pandas as pd
from pathlib import Path
from models import RunMetadata, ExpectedState, ObservedState, TransitionRecord
from verification import analyze_run
from experiments import run_E1_baseline, run_E2_sufficiency, run_E3_comparison, run_E4_fault, run_E5_repeatability
import json

class CanonicalPipeline:
    def __init__(self, evidence_dir: Path, results_dir: Path):
        self.evidence_dir = evidence_dir
        self.results_dir = results_dir
        
        self.expected_states_path = self.evidence_dir / "ExpectedState.csv"
        self.observation_records_path = self.evidence_dir / "ObservationRecord.csv"
        self.run_metadata_path = self.evidence_dir.parent / "extracted_data" / "run_metadata.csv"
        
        self.runs = []
        self.transitions = []

    def load_metadata(self):
        df = pd.read_csv(self.run_metadata_path)
        for _, row in df.iterrows():
            # Extract standard variables mapping legacy metadata to explicit factors
            run_id = row['run_id']
            # We map observation_condition, fault_condition from metadata.
            # E.g. legacy uses 'none' for fault -> F0, 'fault' -> F1/F2
            fault = row.get('fault_condition', 'none')
            f_code = "F0" if fault == "none" else ("F1" if "fault" in fault else "F2")
            
            # Map single/multi to S1/S2/S3
            obs_cond = row.get('observation_condition', 'multi')
            s_code = "S3" if obs_cond == "multi" else ("S1" if obs_cond == "single" else "S2")
            
            meta = RunMetadata(
                run_id=run_id,
                experiment_id=f"E-{run_id}",
                program_id=row['policy_id'],
                representation=row['representation'],
                observation_condition=s_code,
                fault_condition=f_code,
                repetition=1
            )
            self.runs.append(meta)

    def process_all_runs(self):
        expected_df = pd.read_csv(self.expected_states_path)
        
        # We need a mapped observed trace Tobs. For now, we simulate this by reading packet_journey
        # from legacy extraction as it acts as Tobs.
        observed_df = pd.read_csv(self.evidence_dir.parent / "extracted_data" / "packet_journey.csv")
        
        # Normalize column names for verification logic
        observed_df = observed_df.rename(columns={
            "dst_ipv6": "observed_DA",
            "segments_left": "observed_SL",
            "srh_present": "observed_SRH",
            "usid_carrier": "observed_carrier",
            "hop_limit": "observed_hop_limit",
            "packet_length": "observed_packet_length"
        })

        all_transitions = []
        for run in self.runs:
            print(f"Analyzing run {run.run_id} ({run.program_id} {run.representation} {run.observation_condition} {run.fault_condition})")
            run_transitions = analyze_run(run.run_id, expected_df, observed_df)
            all_transitions.extend(run_transitions)
            
        self.transitions = all_transitions

    def generate_canonical_outputs(self):
        print(f"Generating canonical outputs to {self.results_dir}")
        self.results_dir.mkdir(parents=True, exist_ok=True)
        
        # Convert transitions to DataFrame
        data = []
        for t in self.transitions:
            data.append({
                "run_id": t.run_id,
                "step": t.expected.step,
                "expected_node": t.expected.node,
                "observed_node": t.observed.node if t.observed else None,
                "verdict": t.transition_verdict,
                "evidence_class": t.evidence_class,
                "reason": t.confidence_reason
            })
        
        df = pd.DataFrame(data)
        # Combine metadata with transitions
        metadata_df = pd.DataFrame([vars(r) for r in self.runs])
        df = df.merge(metadata_df, on="run_id", how="left")
        
        df.to_csv(self.results_dir / "transitions.csv", index=False)
        
        # Run Experiments E1-E5
        run_E1_baseline(df, self.results_dir)
        run_E2_sufficiency(df, self.results_dir)
        run_E3_comparison(df, self.results_dir)
        run_E4_fault(df, self.results_dir)
        run_E5_repeatability(df, self.results_dir)

if __name__ == "__main__":
    project_root = Path(__file__).resolve().parent.parent
    evidence_dir = project_root / "evidence" / "extracted"
    results_dir = project_root / "results" / "canonical"
    
    pipeline = CanonicalPipeline(evidence_dir, results_dir)
    pipeline.load_metadata()
    pipeline.process_all_runs()
    pipeline.generate_canonical_outputs()
