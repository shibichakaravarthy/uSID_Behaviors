"""reporting — thesis deliverables: per-metric JSON artifacts, CSV
tables, 300 DPI figures, report.md, and the generated results/README.md
catalog. Everything renders from the run's JSON artifacts (metrics.json
first); nothing here touches the lab.

Layout contract: results/ always represents the latest execution. Every
metric is filed under its research dimension —

    results/<dimension>/json/<metric>.json
    results/<dimension>/tables/<metric>_summary.csv
    results/<dimension>/graphs/<figure>.png

— and no metric exists only as JSON: each one gets a CSV table and
(data permitting) a figure, every figure has a CSV source in the same
dimension directory, and re-running the framework overwrites all of it
in place (no run001/, no rtt(1).png)."""

from pathlib import Path

from reporting.catalog import new_catalog


def write_results(state: dict, metrics: dict, validation: dict,
                  summary: dict, observations: dict, root: Path):
    """Publish every deliverable for one execution; returns
    (report_path, catalog)."""
    from reporting.exports import (write_exports, write_observations_summary,
                                   write_validation_tables)
    from reporting.graphs import write_graphs
    from reporting.report import write_readme, write_report

    ctx = {"state": state, "metrics": metrics, "validation": validation,
           "summary": summary, "observations": observations, "root": root}
    cat = new_catalog()
    write_exports(ctx, cat)
    write_graphs(ctx, cat)
    write_validation_tables(validation, root / "observations")
    write_observations_summary(observations, root / "observations")
    report_path = write_report(ctx, cat)
    write_readme(ctx, cat)
    return report_path, cat
