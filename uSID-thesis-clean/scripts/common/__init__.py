"""Code shared by more than one stage.

A module belongs here only when two stages must agree on its result. The first
and most important case is the NEXT-CSID carrier arithmetic in `usid.py`: if the
shift used to plan an experiment ever differed from the shift used to verify it,
Stage 3 would be confirming its own arithmetic rather than the router's, and the
divergence would present as a clean PASS.
"""
