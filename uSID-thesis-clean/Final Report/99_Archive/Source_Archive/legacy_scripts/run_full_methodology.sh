#!/bin/bash
set -e

echo "=========================================================="
echo " SRv6 Thesis: Full End-to-End Methodology Execution"
echo "=========================================================="

echo "[1/2] Running Qualification Grid in Live Lab Environment..."
# Run the evidence generation process for all 10 policy configurations
./run_qualification.sh

echo "[2/2] Running Canonical Analysis Pipeline..."
# Run the extraction, analysis, and excel generation
./run_all.sh

echo "=========================================================="
echo " Complete Methodology Execution Finished!"
echo " All raw evidence is saved in runs/"
echo " All final results are saved in results/excel/SRv6_Thesis_Results.xlsx"
echo "=========================================================="
