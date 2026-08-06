# Observation reporting

Turns the Stage 2 evidence files into the four reports used in the thesis.

```
scripts/stage2/evidence/*.txt        (JSON Lines, written by Stage 2)
        |
        v
observation_reports.py
        |
        +-- Control Plane Report        configuration and forwarding state
        +-- Data Plane Report           packet-level execution
        +-- Observation Report          what the framework itself observed
        +-- Characterization Summary    the run summarised
        |
        v
results/  *.csv, *.xlsx and observation_reports.xlsx (all four as sheets)
```

## Run it

```bash
pip install -r requirements.txt
python3 observation_reports.py
```

Useful options:

| Option | Meaning |
| --- | --- |
| `--evidence-dir DIR` | Read evidence from another directory (default `scripts/stage2/evidence`). |
| `--results-dir DIR` | Write reports elsewhere (default `results/` next to this script). |
| `--max-rows N` | Rows printed per table; `0` prints every row. Exports always hold every row. |
| `--column-width N` | Width a printed cell is shortened to. |
| `--no-print` | Export only. |

## Files

| File | Responsibility |
| --- | --- |
| `observation_reports.py` | Command line, orchestration, terminal tables, CSV and Excel export. |
| `evidence_sources.py` | Reads JSON Lines files and detects which evidence family each one holds. |
| `report_sections.py` | Builds the four reports as pandas DataFrames. |

## How it stays generic

- **No file names.** A file is assigned to an evidence family by the keys its
  records carry (`SOURCE_SIGNATURES` in `evidence_sources.py`), so evidence can
  be renamed, split or merged.
- **No fixed field names.** Every column asks for a meaning through a list of
  candidate keys (the `*_KEYS` constants in `report_sections.py`); the first key
  present wins and a field that was never collected prints as `n/a`.
- **No node names.** Nodes, interfaces, locators and behaviours all come from
  the evidence.
- **Duplicates are dropped** per report, so an observation recorded twice is
  reported once.

## Extending it

- New evidence family: add a signature to `SOURCE_SIGNATURES` and a builder in
  `report_sections.py`, then list the report in `REPORT_ORDER`.
- New column: add a `*_KEYS` tuple with the names the field may have and use
  `pick()` in the relevant builder.
- New field name for an existing column: add it to that column's `*_KEYS` tuple.

## Two derived columns worth knowing about

- **`interface_in` / `interface_out`** (Data Plane). Stage 2 captures both ends
  of every link, so one transmission appears twice with an identical header
  microseconds apart; the earlier capture is the sending interface and the later
  one the receiving interface. Observations with no partner keep `n/a` rather
  than a guessed direction.
- **`locator`** (Control Plane). The SID masked to the block length the kernel
  reported (`lblen`); without a block length the announced prefix is used.
