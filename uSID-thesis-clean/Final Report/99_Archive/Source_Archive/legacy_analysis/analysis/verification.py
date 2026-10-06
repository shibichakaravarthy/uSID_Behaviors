from models import ExpectedState, ObservedState, TransitionRecord
import pandas as pd

def verify_transition(expected: ExpectedState, observed: ObservedState | None, run_id: str) -> TransitionRecord:
    """
    Implements Principle 4 (Missing evidence is not failure) and
    Principle 5 (D/I/U classification must be evidence-based).
    """
    if observed is None:
        return TransitionRecord(
            run_id=run_id,
            expected=expected,
            observed=None,
            transition_verdict="INCONCLUSIVE",
            evidence_class="U",
            confidence_reason="No observed state available for this step."
        )

    # Simple matching logic for DA and Node (Can be expanded)
    da_match = str(expected.expected_DA).lower() == str(observed.observed_DA).lower()
    node_match = expected.node == observed.node

    if da_match and node_match:
        # Determine D vs I
        # If the observation point matches the node's egress, it's direct.
        # Otherwise, if we infer it from the next hop, it's indirect.
        # For now, base implementation:
        evidence_class = "D" if observed.observed_SRH else "I"
        verdict = "PASS"
        reason = "Expected state matches observed state."
    else:
        verdict = "FAIL"
        evidence_class = "D" # The contradiction is directly observed
        reason = f"Mismatch: expected node={expected.node}, DA={expected.expected_DA} | observed node={observed.node}, DA={observed.observed_DA}"

    return TransitionRecord(
        run_id=run_id,
        expected=expected,
        observed=observed,
        transition_verdict=verdict,
        evidence_class=evidence_class,
        confidence_reason=reason
    )

def analyze_run(run_id: str, expected_df: pd.DataFrame, observed_df: pd.DataFrame):
    """
    Compares the expected trace vs observed trace for a single run.
    """
    run_exp = expected_df[expected_df['run_id'] == run_id] if 'run_id' in expected_df.columns else expected_df
    run_obs = observed_df[observed_df['run_id'] == run_id] if 'run_id' in observed_df.columns else observed_df

    transitions = []
    
    # Process step by step
    for _, exp_row in run_exp.iterrows():
        # Build ExpectedState
        exp_state = ExpectedState(
            step=exp_row.get('step', -1),
            node=exp_row.get('node', ''),
            instruction=exp_row.get('instruction', ''),
            behavior=exp_row.get('behavior', ''),
            representation=exp_row.get('representation', ''),
            expected_DA=exp_row.get('expected_DA', ''),
            expected_SL=exp_row.get('expected_SL'),
            expected_SRH=exp_row.get('expected_SRH', False),
            expected_carrier=exp_row.get('expected_carrier'),
            expected_hop_limit=exp_row.get('expected_hop_limit'),
            expected_packet_length=exp_row.get('expected_packet_length'),
            expected_egress=exp_row.get('expected_egress'),
            expected_next_node=exp_row.get('expected_next_node')
        )
        
        # Find matching ObservedState based on step (or packet correlation)
        # Note: robust correlation logic should ideally map this cleanly.
        obs_matches = run_obs[run_obs['observation_step'] == exp_state.step]
        
        if len(obs_matches) == 0:
            obs_state = None
        else:
            obs_row = obs_matches.iloc[0]
            obs_state = ObservedState(
                observation_point=obs_row.get('observation_point', ''),
                node=obs_row.get('node', ''),
                packet_id=obs_row.get('packet_id', ''),
                timestamp=obs_row.get('timestamp', 0.0),
                observed_DA=obs_row.get('observed_DA', ''),
                observed_SL=obs_row.get('observed_SL'),
                observed_SRH=obs_row.get('observed_SRH', False),
                observed_carrier=obs_row.get('observed_carrier'),
                observed_hop_limit=obs_row.get('observed_hop_limit'),
                observed_packet_length=obs_row.get('observed_packet_length'),
                observed_fib=obs_row.get('observed_fib'),
                observed_egress=obs_row.get('observed_egress')
            )
        
        trans = verify_transition(exp_state, obs_state, run_id)
        transitions.append(trans)
        
    return transitions
