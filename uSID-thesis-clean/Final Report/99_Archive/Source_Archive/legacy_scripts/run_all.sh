#!/bin/bash
set -e

echo "========================================"
echo " SRv6 Thesis Analysis Pipeline"
echo "========================================"

# Ensure we are using the python environment
PYTHON=".venv/bin/python"

if [ ! -f "$PYTHON" ]; then
    echo "Error: Python virtual environment not found at .venv"
    exit 1
fi

export PYTHONPATH="."

echo "[1/3] Extracting evidence into canonical models..."
$PYTHON analysis/extract.py

echo "[2/3] Running canonical analysis pipeline (E1-E5)..."
$PYTHON analysis/pipeline.py

echo "[3/3] Generating final thesis Excel results..."
$PYTHON analysis/excel_generator.py

echo "========================================"
echo " Pipeline Complete!"
echo " Results are stored in: results/excel/SRv6_Thesis_Results.xlsx"
echo "========================================"
