
import pandas as pd
from collections import Counter
from pathlib import Path

DATA_DIR = Path("data/raw")

files = sorted(DATA_DIR.glob("*.csv"))

print("=" * 75)
print("CIC-IDS2017: SIX-DATASET COMPARISON")
print("=" * 75)

overall_rows = 0

for file in files:
    print(f"\n{'=' * 60}")
    print("FILE:", file.name)

    rows = 0
    labels = Counter()
    missing = Counter()
    infinite = Counter()

    for chunk in pd.read_csv(
        file,
        chunksize=50000,
        low_memory=False
    ):
        chunk.columns = chunk.columns.str.strip()
        rows += len(chunk)

        labels.update(
            chunk["Label"].astype(str).str.strip().value_counts().to_dict()
        )

        missing.update(chunk.isna().sum().to_dict())

        numeric = chunk.select_dtypes(include="number")
        infinite.update(
            numeric.isin([float("inf"), float("-inf")])
            .sum().to_dict()
        )

    overall_rows += rows

    print("TOTAL ROWS:", f"{rows:,}")

    print("\nLABELS:")
    for label, count in labels.most_common():
        print(f"  {label}: {count:,}")

    print("\nMISSING VALUES:")
    for column, count in missing.items():
        if count:
            print(f"  {column}: {count:,}")

    print("\nINFINITE VALUES:")
    for column, count in infinite.items():
        if count:
            print(f"  {column}: {count:,}")

print("\n" + "=" * 75)
print("TOTAL RECORDS ACROSS ALL FILES:", f"{overall_rows:,}")
print("NUMBER OF FILES:", len(files))
print("INSPECTION COMPLETED")
