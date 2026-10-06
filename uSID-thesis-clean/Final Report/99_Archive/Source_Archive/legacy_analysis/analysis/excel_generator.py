import pandas as pd
from pathlib import Path
import glob

def generate_excel_from_canonical(canonical_dir: Path, output_dir: Path):
    """
    Reads all CSVs from canonical_dir and writes them into Excel workbooks.
    This ensures Excel is purely a presentation layer derived from immutable canonical output.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    
    # Thesis Results Workbook
    thesis_workbook_path = output_dir / "SRv6_Thesis_Results.xlsx"
    print(f"Generating {thesis_workbook_path}")
    
    with pd.ExcelWriter(thesis_workbook_path, engine="openpyxl") as writer:
        csv_files = glob.glob(str(canonical_dir / "Table_*.csv")) + glob.glob(str(canonical_dir / "E1*.csv"))
        for csv_file in csv_files:
            csv_path = Path(csv_file)
            df = pd.read_csv(csv_path)
            sheet_name = csv_path.stem[:31]  # Excel limits sheet names to 31 chars
            df.to_excel(writer, sheet_name=sheet_name, index=False)
            
    print("Excel generation complete.")

if __name__ == "__main__":
    project_root = Path(__file__).resolve().parent.parent
    canonical_dir = project_root / "results" / "canonical"
    excel_dir = project_root / "results" / "excel"
    
    generate_excel_from_canonical(canonical_dir, excel_dir)
