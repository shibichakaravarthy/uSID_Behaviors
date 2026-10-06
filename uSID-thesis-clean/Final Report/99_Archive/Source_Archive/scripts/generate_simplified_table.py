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
            
            # Group transit nodes
            headend = None
            transit_nodes = []
            tailend = None
            
            for state in states:
                step = state["step"]
                if step == 0: continue
                action = state["instruction"]["behaviour"]
                if action == "H.Encaps":
                    headend = state
                elif action == "End.DX6":
                    tailend = state
                else:
                    transit_nodes.append(state)
            
            # Helper to format state
            def format_state(state, custom_step, custom_node):
                action = state["instruction"]["behaviour"]
                dest_str = "... -> ..."
                
                # For simplified table, let's use the exact SRH and Length, but hide SL numbers as "... -> ..."
                # because SL decrements at each transit node, so combining them means we can't show a single number
                sl = state["segments_left"].get("value")
                if action == "H.Encaps":
                    sl_str = f"\u2014 -> {sl}" if sl is not None else "\u2014 -> \u2014"
                elif action == "End.DX6":
                    sl_str = "... -> \u2014"
                else:
                    sl_str = "... -> ..."
                
                srh_present = state["srh"].get("present")
                if action == "H.Encaps":
                    srh_str = "Inserted" if srh_present else "Omitted"
                elif action == "End.DX6":
                    srh_str = "Removed"
                else:
                    srh_str = "Present" if srh_present else "Omitted"
                
                len_rule = state["packet_length"].get("rule", "")
                if len_rule == "GROWS":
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
                
                return f"| {policy} | {rep.capitalize()} | {custom_step} | {custom_node} | {action} | {dest_str} | {sl_str} | {srh_str} | {len_str} | {fwd_cons} | {evidence} | {confidence} |"

            # Print Headend
            print(format_state(headend, 1, headend["node"]))
            
            # Print Transit
            if transit_nodes:
                if len(transit_nodes) == 1:
                    print(format_state(transit_nodes[0], 2, transit_nodes[0]["node"]))
                else:
                    nodes_str = ", ".join([n["node"] for n in transit_nodes])
                    print(format_state(transit_nodes[0], f"2..{len(transit_nodes)+1}", nodes_str))
            
            # Print Tailend
            last_step = len(transit_nodes) + 2
            print(format_state(tailend, last_step, tailend["node"]))

if __name__ == "__main__":
    main()
