"""Auditable SRv6 / uSID evidence-collection and characterisation workbench.

This package owns stages 1-11 of the pipeline described in
``docs/ANALYSIS_METHOD.md``: it declares a program, derives its expected
execution before any capture is opened, installs it in the laboratory, collects
raw evidence, and reconstructs the observed execution into each run's
``derived/`` tree.

It no longer owns reporting. Cross-run analysis and every reported result are
produced by the single analysis engine in ``srv6_analysis_tool/``, which reads
the derived evidence and writes Excel workbooks. The former ``report.py`` and
``thesis_report.py`` reporting stages, which generated Markdown tables and PNG
figures, are superseded and kept under ``archive/``.
"""

__all__ = ["collection"]
