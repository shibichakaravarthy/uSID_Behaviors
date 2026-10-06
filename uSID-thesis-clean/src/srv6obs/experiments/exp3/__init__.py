"""Experiment 3 — Classic SRv6 against NEXT-CSID / uSID.

EXP3 transmits nothing. It is a comparative ANALYSIS of the corpus Experiment 1
acquired and Experiment 2 characterised: the same three logical programs
(P01, P02, P03), each represented twice, over the sixty runs frozen in
``runtime/corpus_frozen.json``.

The question is not whether uSID saves bytes. It is whether two representations
of the same SRv6 network program differ in

    A. structural overhead        — what the representation costs on the wire
    B. execution signature        — what one logical instruction is SEEN to do
    C. RFC semantic relationship  — whether both remain conformant
    D. observability              — how much of the executed program an
                                    external observer can reconstruct, and
                                    from how much evidence

and it starts from ``Decode(R_C(P)) = Decode(R_U(P)) = P``, which
:mod:`~srv6obs.experiments.exp3.equivalence` establishes before any comparison
is made.

Nothing here recomputes a quantity EXP1 or EXP2 already computed. The execution
events come from :func:`srv6obs.final.corpus.execution_events`; the RFC
correspondence comes from the published EXP2 dataset. What EXP3 adds is the
pairing of the two arms and the observability measurement, both of which are
derived from measured field values and never asserted.

    python -m srv6obs.experiments.exp3.build
"""
