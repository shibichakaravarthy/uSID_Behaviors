"""SRv6 / NEXT-CSID observability analysis engine.

One pipeline, one set of results. Stages:

    extraction -> correlation -> transition -> observability -> metrics
              -> quality -> figuredata -> excel_output

Every stage reads derived, immutable CSV evidence produced by the extraction
of ``runs/`` and writes only into ``results/``. No stage writes into the
evidence tree, and no stage produces a figure: the Excel workbook carries the
numbers from which figures are drawn by hand.
"""

__version__ = "2.0.0"
