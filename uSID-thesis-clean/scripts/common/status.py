"""The verdict vocabulary, and how verdicts combine.

Two vocabularies exist in this framework, deliberately:

`PASS / INCOMPLETE / FAIL` is the *verification* vocabulary. Its distinction
between FAIL and INCOMPLETE is the methodological point of Stage 3 - "the
evidence contradicts the plan" and "the evidence needed to decide was never
collected" are different claims, and collapsing them would let a run with no
data look like a run that disproved something.

`PASS / WARN / FAIL` is the *preflight* vocabulary. Preflight asks whether the
laboratory is worth observing at all; it has no evidence to be incomplete about,
and a WARN there means "answerable, answered, but not as declared".

They are kept apart because they mean different things. What they share, and
what lives here, is the ordering rule: a group of results is as good as its
worst member. Stage 3 and preflight each had their own copy of that rule and its
severity table, and Stage 4 re-declared Stage 3's constants a third time.
"""

PASS = "PASS"
FAIL = "FAIL"
INCOMPLETE = "INCOMPLETE"
WARN = "WARN"

# Stage 4 reads reports it did not write, including ones from older versions of
# the framework. A rule whose status it does not recognise is UNKNOWN rather
# than an error: Stage 4's job is to bound its interpretation by what Stage 3
# concluded, and "Stage 3 said something I cannot read" bounds it just as firmly
# as a FAIL does.
UNKNOWN = "UNKNOWN"


# Verification: INCOMPLETE outranks PASS because an undecided rule must not be
# reported as a passing one, and FAIL outranks INCOMPLETE because a
# contradiction is a stronger result than a gap.
VERIFICATION_SEVERITY = {PASS: 0, INCOMPLETE: 1, FAIL: 2}

# Preflight: a warning does not stop a run, a failure does.
PREFLIGHT_SEVERITY = {PASS: 0, WARN: 1, FAIL: 2}


def worst(statuses, severity=None):
    """The most severe status in a group; PASS only when everything passed.

    An empty group is PASS - there is nothing to object to. A status missing
    from the table is treated as the least severe, so an unrecognised verdict
    can never silently mask a real FAIL.
    """
    if severity is None:
        severity = VERIFICATION_SEVERITY

    worst_status = PASS
    worst_severity = -1
    for status in statuses:
        this_severity = severity.get(status, 0)
        if this_severity > worst_severity:
            worst_severity = this_severity
            worst_status = status
    return worst_status
