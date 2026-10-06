"""Shared analytical core.

Only genuinely shared semantics live here: what a packet state IS, what a
direction IS, how a metric is DEFINED, and how evidence is GRADED. Anything
specific to one experiment stays inside that experiment.

Before this module existed, ``_compute_ptd`` was defined five times and
``_verify_event`` three times, over different field sets, so two experiments
could disagree about the same event without anything noticing.
"""
