"""The final thesis results package.

One authoritative computation path per metric:

    frozen run evidence -> corpus.py (canonical datasets, written as CSV)
                        -> figures.py  (plots the CSV, never the PCAPs)
                        -> workbook.py (reports the CSV, never recomputes)

``figures.py`` and ``workbook.py`` both read the CSV files ``corpus.py`` wrote.
Neither of them opens a capture, re-grades an event, or recalculates a metric.
"""
