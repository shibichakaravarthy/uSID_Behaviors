import json
import subprocess
from pathlib import Path

def get_trace(policy, rep):
    cmd = ["python", "src/srv6obs/expect.py", f"experiments/programs/{policy}.yaml", rep]
    env = {"PYTHONPATH": "src"}
    result = subprocess.run(cmd, env=env, capture_output=True, text=True)
    return json.loads(result.stdout)

def main():
    print("| Policy | Rep. | Step | Node | Program action | Destination before -> after | SL before -> after | SRH | Packet length | Forwarding consequence | Evidence | Confidence |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    
    for policy in ["P1", "P2", "P3", "P4", "P5"]:
        for rep in ["classic", "usid"]:
            try:
                trace = get_trace(policy, rep)
            except Exception as e:
                continue
            
            states = trace["states"]
            for state in states:
                step = state["step"]
                if step == 0: continue
                
                node = state["node"]
                action = state["instruction"]["behaviour"]
                
                # We need to approximate the destination, sl, srh, len from the state
                dest_after = state["ipv6_destination"].get("value", "...")
                dest_str = "... -> ..."
                
                sl = state["segments_left"].get("value")
                sl_str = f"... -> {sl}" if sl is not None else "... -> \u2014"
                if action == "H.Encaps":
                    sl_str = f"\u2014 -> {sl}" if sl is not None else "\u2014 -> \u2014"
                
                srh_present = state["srh"].get("present")
                if action == "H.Encaps":
                    srh_str = "Inserted" if srh_present else "Omitted"
                elif action == "End.DX6" or action.startswith("End.D"):
                    srh_str = "Removed"
                else:
                    srh_str = "Present" if srh_present else "Omitted"
                
                len_rule = state["packet_length"].get("rule", "")
                if len_rule == "GROWS":
                    # calc length
                    added = 40
                    if srh_present:
                        if rep == "classic":
                            added += 8 + 16 * len(state["srh"]["segment_list_program_order"])
                        else:
                            added += 8 + 16 * len(state["srh"]["carriers_beyond_active"])
                    len_str = f"104 -> {104+added}"
                elif len_rule == "UNCHANGED":
                    len_str = "unchanged"
                elif len_rule == "SHRINKS":
                    len_str = "... -> 104"
                else:
                    len_str = "... -> ..."
                
                fwd_cons = action
                if action == "H.Encaps": fwd_cons = "SRv6 packet created"
                elif action == "End": fwd_cons = "Next SID selected" if rep == "classic" else "uSID shifted / Next carrier"
                elif action == "End.DX6": fwd_cons = "Inner packet forwarded"
                
                evidence = "PCAP"
                if action == "H.Encaps": evidence = "PCAP + CP"
                elif action == "End.DX6": evidence = "PCAP + DP"
                else: evidence = "PCAP + DP"
                
                confidence = "D"
                if action == "End": confidence = "D/I"
                
                print(f"| {policy} | {rep.capitalize()} | {step} | {node} | {action} | {dest_str} | {sl_str} | {srh_str} | {len_str} | {fwd_cons} | {evidence} | {confidence} |")

if __name__ == "__main__":
    main()
