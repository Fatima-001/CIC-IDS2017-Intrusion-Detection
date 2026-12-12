
import pandas as pd
from collections import Counter

FILE = r"data\raw\Tuesday-WorkingHours.pcap_ISCX.csv"

print("=" * 60)
print("CIC-IDS2017 DATASET INSPECTION")
print("=" * 60)

header = pd.read_csv(FILE, nrows=0)
print("\nNUMBER OF ORIGINAL COLUMNS:", len(header.columns))

total_rows = 0
label_counts = Counter()
missing_counts = Counter()
infinity_counts = Counter()

print("\nInspecting dataset in chunks...")

for chunk in pd.read_csv(FILE, chunksize=50000, low_memory=False):

    # Remove accidental whitespace from column names
    chunk.columns = chunk.columns.str.strip()

    total_rows += len(chunk)

    if "Label" not in chunk.columns:
        raise ValueError("Label column not found!")

    labels = chunk["Label"].astype(str).str.strip()
    label_counts.update(labels.value_counts().to_dict())

    missing_counts.update(chunk.isna().sum().to_dict())

    numeric = chunk.select_dtypes(include="number")

    infinity_counts.update(
        numeric.isin([float("inf"), float("-inf")]).sum().to_dict()
    )

print("\nTOTAL ROWS:", f"{total_rows:,}")

print("\nLABEL DISTRIBUTION:")
for label, count in label_counts.most_common():
    print(f"{label}: {count:,}")

print("\nMISSING VALUES:")
for column, count in missing_counts.items():
    if count > 0:
        print(f"{column}: {count:,}")

print("\nINFINITE VALUES:")
for column, count in infinity_counts.items():
    if count > 0:
        print(f"{column}: {count:,}")

print("\nINSPECTION COMPLETED.")
