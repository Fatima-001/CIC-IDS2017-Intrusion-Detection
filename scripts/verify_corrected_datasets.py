
import os
import sqlite3
import pandas as pd
import numpy as np

from pathlib import Path
BASE = Path(__file__).resolve().parent.parent

TRAIN = os.path.join(
    BASE, "data", "processed", "train_binary_corrected.csv.gz"
)

TEST = os.path.join(
    BASE, "data", "processed", "test_binary_corrected.csv.gz"
)

DB = os.path.join(
    BASE, "results", "corrected_dataset_verification.sqlite"
)

CHUNK_SIZE = 50000

if os.path.exists(DB):
    os.remove(DB)

connection = sqlite3.connect(DB)

connection.execute("""
CREATE TABLE fingerprints (
    split TEXT,
    fingerprint TEXT,
    original_label TEXT,
    row_count INTEGER,
    conflict INTEGER DEFAULT 0,
    PRIMARY KEY (split, fingerprint)
)
""")

summary = {}

def verify_file(path, split):
    if not os.path.exists(path):
        raise FileNotFoundError(path)

    total_rows = 0
    benign = 0
    attacks = 0
    invalid_labels = 0
    feature_columns = None

    print(f"\nChecking {split} dataset...")

    for chunk in pd.read_csv(
        path,
        compression="gzip",
        chunksize=CHUNK_SIZE,
        low_memory=False
    ):
        columns = [
            c for c in chunk.columns
            if c not in ["Original_Label", "Label"]
        ]

        if feature_columns is None:
            feature_columns = columns

            if len(columns) != 78:
                raise ValueError(
                    f"Expected 78 features, found {len(columns)}"
                )

        elif columns != feature_columns:
            raise ValueError("Feature schema changed between chunks")

        labels = chunk["Original_Label"].astype(str).str.strip()
        binary = chunk["Label"]

        expected_binary = (labels != "BENIGN").astype("int8")

        invalid_labels += int(
            (binary.astype("int8") != expected_binary).sum()
        )

        benign += int((binary == 0).sum())
        attacks += int((binary == 1).sum())
        total_rows += len(chunk)

        X = chunk[feature_columns].copy()
        X = X.replace([np.inf, -np.inf], np.nan)

        for col in feature_columns:
            X[col] = pd.to_numeric(
                X[col], errors="coerce"
            ).astype("float64")

        hashes = (
            pd.util.hash_pandas_object(
                X, index=False
            )
            .astype("uint64")
            .astype(str)
        )

        grouped = pd.DataFrame({
            "fingerprint": hashes.values,
            "original_label": labels.values
        })

        grouped = (
            grouped.groupby(
                ["fingerprint", "original_label"],
                sort=False
            )
            .size()
            .reset_index(name="row_count")
        )

        for row in grouped.itertuples(index=False):
            connection.execute("""
                INSERT INTO fingerprints
                (split, fingerprint, original_label, row_count)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(split, fingerprint)
                DO UPDATE SET
                    row_count = row_count + excluded.row_count,
                    conflict = CASE
                        WHEN original_label != excluded.original_label
                        THEN 1
                        ELSE conflict
                    END
            """, (
                split,
                row.fingerprint,
                row.original_label,
                int(row.row_count)
            ))

        connection.commit()

    summary[split] = {
        "rows": total_rows,
        "benign": benign,
        "attacks": attacks,
        "invalid_labels": invalid_labels,
        "features": len(feature_columns)
    }

    print("Rows:", f"{total_rows:,}")
    print("Features:", len(feature_columns))
    print("Benign:", f"{benign:,}")
    print("Attacks:", f"{attacks:,}")
    print("Invalid binary labels:", invalid_labels)


verify_file(TRAIN, "TRAIN")
verify_file(TEST, "TEST")

train_conflicts = connection.execute("""
SELECT COUNT(*)
FROM fingerprints
WHERE split = 'TRAIN' AND conflict = 1
""").fetchone()[0]

test_conflicts = connection.execute("""
SELECT COUNT(*)
FROM fingerprints
WHERE split = 'TEST' AND conflict = 1
""").fetchone()[0]

overlap = connection.execute("""
SELECT COUNT(*)
FROM fingerprints t
JOIN fingerprints v
ON t.fingerprint = v.fingerprint
WHERE t.split = 'TRAIN'
AND v.split = 'TEST'
""").fetchone()[0]

connection.close()

print("\n" + "=" * 60)
print("CORRECTED DATASET VERIFICATION")
print("=" * 60)

print("Training conflicting fingerprints:", train_conflicts)
print("Testing conflicting fingerprints:", test_conflicts)
print("Train-test overlapping fingerprints:", overlap)

passed = (
    summary["TRAIN"]["features"] == 78
    and summary["TEST"]["features"] == 78
    and summary["TRAIN"]["invalid_labels"] == 0
    and summary["TEST"]["invalid_labels"] == 0
    and train_conflicts == 0
    and test_conflicts == 0
    and overlap == 0
)

if passed:
    print("\nRESULT: ALL CHECKS PASSED")
else:
    print("\nRESULT: SOME CHECKS FAILED")
    print("Review the results before model training.")

print("\nVerification database:", DB)
