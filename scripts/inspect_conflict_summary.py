
import os
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
INPUT_PATH = os.path.join(
    BASE_DIR, "results", "conflicting_records.csv"
)

SUMMARY_PATH = os.path.join(
    BASE_DIR, "results", "conflict_summary.csv"
)

print("=" * 65)
print("DETAILED CONFLICT ANALYSIS")
print("=" * 65)

df = pd.read_csv(INPUT_PATH, low_memory=False)

feature_columns = [
    col for col in df.columns
    if col not in [
        "Source_File",
        "Source_Row",
        "Feature_Fingerprint",
        "Label"
    ]
]

# Count records for each fingerprint and label.
summary = (
    df.groupby(
        ["Feature_Fingerprint", "Label"]
    )
    .size()
    .reset_index(name="Record_Count")
)

# Count distinct original feature rows per fingerprint.
unique_features = (
    df.drop_duplicates(
        subset=["Feature_Fingerprint"] + feature_columns
    )
    .groupby("Feature_Fingerprint")
    .size()
    .rename("Distinct_Feature_Rows")
)

summary = summary.merge(
    unique_features,
    on="Feature_Fingerprint",
    how="left"
)

summary.to_csv(SUMMARY_PATH, index=False)

print(f"\nRecords examined: {len(df):,}")
print(
    "Conflicting fingerprints:",
    df["Feature_Fingerprint"].nunique()
)

print("\nLABEL COMBINATIONS AND RECORD COUNTS:")
for fingerprint, group in summary.groupby("Feature_Fingerprint"):
    if group["Label"].nunique() > 1:
        labels = ", ".join(
            f"{row.Label}: {row.Record_Count}"
            for row in group.itertuples()
        )
        print(f"\n{fingerprint}: {labels}")

print("\nFEATURE EQUALITY CHECK:")
print(
    "Fingerprints with more than one distinct feature row:",
    int((unique_features > 1).sum())
)

print(
    "Fingerprints with identical original feature values:",
    int((unique_features == 1).sum())
)

print(f"\nDetailed summary saved to: {SUMMARY_PATH}")
print("\nANALYSIS COMPLETED.")
