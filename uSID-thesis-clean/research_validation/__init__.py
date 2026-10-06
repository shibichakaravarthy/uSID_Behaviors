"""Independent validation suite for the SRv6 observation pipeline.

This package audits the repository; it is not part of the research pipeline
and never writes into ``results/``. Everything it produces lands under
``research_validation/``.

    python -m research_validation.audit
"""

__all__ = ["registry"]
