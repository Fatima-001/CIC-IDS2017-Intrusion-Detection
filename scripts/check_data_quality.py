
import pandas as pd
from pathlib import Path

DATA_DIR = Path("data/raw")
files = sorted(DATA_DIR.glob("*.csv"))

reference_columns = None

print("=" * 65)
print("SCHEMA AND DUPLICATE CHECK")
print("=" * 65)

for file in files:
    print("\nFILE:", file.name)

    columns = pd.read_csv(file, nrows=0).columns
    cleaned_columns = columns.str.strip()

    print("Original columns:", len(columns))
    print("Columns after whitespace cleanup:", len(cleaned_columns))
    print("Unique cleaned columns:", cleaned_columns.nunique())

    duplicates = cleaned_columns[
        cleaned_columns.duplicated(keep=False)
    ].tolist()

    if duplicates:
        print("DUPLICATE COLUMN NAMES:", duplicates)
    else:
        print("Duplicate column names: None")

    if reference_columns is None:
        reference_columns = set(cleaned_columns)
        print("Reference schema established.")
    else:
        missing = reference_columns - set(cleaned_columns)
        extra = set(cleaned_columns) - reference_columns

        print("Missing compared with first file:", sorted(missing))
        print("Extra compared with first file:", sorted(extra))

    # Count duplicates within each file
    duplicate_count = 0
    rows = 0

    for chunk in pd.read_csv(
        file,
        chunksize=50000,
        low_memory=False
    ):
        chunk.columns = chunk.columns.str.strip()
        rows += len(chunk)

        duplicate_count += int(chunk.duplicated().sum())

    print("Total rows:", f"{rows:,}")
    print("Duplicates within individual chunks:", duplicate_count)

print("\nCHECK COMPLETED.")
