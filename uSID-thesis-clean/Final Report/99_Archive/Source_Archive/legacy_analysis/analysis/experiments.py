import pandas as pd
from pathlib import Path

def run_E1_baseline(df: pd.DataFrame, output_dir: Path):
    """
    E1: Baseline Execution Characterisation
    Determines whether execution can be reconstructed.
    """
    print("Running E1: Baseline Characterisation")
    e1_runs = df[df['fault_condition'] == 'F0']
    
    # Table A - Expected vs Observed
    table_a = e1_runs[['run_id', 'step', 'expected_node', 'observed_node', 'verdict', 'reason']].copy()
    table_a.to_csv(output_dir / "Table_A_Expected_vs_Observed.csv", index=False)

def run_E2_sufficiency(df: pd.DataFrame, output_dir: Path):
    """
    E2: Observation Sufficiency
    Evaluates S1, S2, S3 to find the minimum evidence required.
    """
    print("Running E2: Observation Sufficiency")
    
    # Calculate trace coverage per condition (S1, S2, S3)
    # Coverage = count of PASS / total steps
    summary = df.groupby(['run_id', 'observation_condition', 'verdict']).size().unstack(fill_value=0)
    summary['Total_Steps'] = summary.sum(axis=1)
    if 'PASS' not in summary.columns:
        summary['PASS'] = 0
    summary['Coverage_Pct'] = (summary['PASS'] / summary['Total_Steps']) * 100
    
    # Table B - Observability Matrix
    table_b = summary.reset_index()[['run_id', 'observation_condition', 'Coverage_Pct', 'PASS']]
    table_b.to_csv(output_dir / "Table_B_Observability_Matrix.csv", index=False)

def run_E3_comparison(df: pd.DataFrame, output_dir: Path):
    """
    E3: Classic vs uSID Observability
    Compares the same logical program across representations.
    """
    print("Running E3: Classic vs uSID")
    
    # We want to compare D/I/U rates for Classic vs uSID
    e3_runs = df[df['fault_condition'] == 'F0']
    comparison = e3_runs.groupby(['program_id', 'representation', 'evidence_class']).size().unstack(fill_value=0).reset_index()
    
    # Table E - Classic vs uSID
    comparison.to_csv(output_dir / "Table_E_Classic_vs_uSID.csv", index=False)

def run_E4_fault(df: pd.DataFrame, output_dir: Path):
    """
    E4: Controlled Fault and Evidence Discrimination
    Validates F0 -> PASS, F1 -> FAIL, F2 -> INCONCLUSIVE
    """
    print("Running E4: Controlled Fault Validation")
    
    # Check if the engine correctly identifies F1 as FAIL and F2 as INCONCLUSIVE
    table_f = df.groupby(['run_id', 'fault_condition', 'verdict']).size().unstack(fill_value=0).reset_index()
    table_f.to_csv(output_dir / "Table_F_Fault_Validation.csv", index=False)

def run_E5_repeatability(df: pd.DataFrame, output_dir: Path):
    """
    E5: Repeatability
    Determines if observation is reproducible under identical conditions.
    """
    print("Running E5: Repeatability")
    # Groups by exact conditions and checks variance in verdict distributions
    table_g = df.groupby(['program_id', 'representation', 'observation_condition', 'fault_condition', 'verdict']).size().unstack(fill_value=0).reset_index()
    table_g.to_csv(output_dir / "Table_G_Repeatability.csv", index=False)
