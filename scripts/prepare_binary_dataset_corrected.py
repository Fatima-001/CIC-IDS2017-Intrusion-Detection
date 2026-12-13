
import os
import sqlite3
import numpy as np
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
PROCESSED_DIR = os.path.join(BASE_DIR, "data", "processed")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

AUDIT_DB = os.path.join(
    RESULTS_DIR, "corrected_feature_audits.sqlite"
)

TRAIN_OUTPUT = os.path.join(
    PROCESSED_DIR, "train_binary_corrected.csv.gz"
)

TEST_OUTPUT = os.path.join(
    PROCESSED_DIR, "test_binary_corrected.csv.gz"
)

CHUNK_SIZE = 50000
BENIGN_TRAIN_LIMIT = 300000
ORIGINAL_TRAIN_BENIGN_COUNT = 1328148
RANDOM_SEED = 42

TRAIN_FILES = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
]

TEST_FILES = [
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]

DROP_COLUMNS = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
}


def load_hashes(database, table, column):
    connection = sqlite3.connect(database)
    rows = connection.execute(
        f"SELECT {column} FROM {table}"
    ).fetchall()
    connection.close()

    return {str(row[0]) for row in rows}


def calculate_hashes(features):
    return (
        pd.util.hash_pandas_object(
            features,
            index=False
        )
        .astype("uint64")
        .astype(str)
    )


def main():
    os.makedirs(PROCESSED_DIR, exist_ok=True)

    for output_path in [TRAIN_OUTPUT, TEST_OUTPUT]:
        if os.path.exists(output_path):
            raise FileExistsError(
                f"Output already exists; refusing to overwrite: "
                f"{output_path}"
            )

    print("Loading corrected fingerprint indexes...")

    conflict_hashes = load_hashes(
        AUDIT_DB, "conflicts", "feature_hash"
    )

    train_hashes = load_hashes(
        AUDIT_DB, "train_features", "hash"
    )

    print(f"Conflicting fingerprints: {len(conflict_hashes):,}")
    print(f"Training fingerprints: {len(train_hashes):,}")

    rng = np.random.default_rng(RANDOM_SEED)

    benign_probability = (
        BENIGN_TRAIN_LIMIT / ORIGINAL_TRAIN_BENIGN_COUNT
    )

    counts = {
        "TRAIN_BENIGN": 0,
        "TRAIN_ATTACK": 0,
        "TEST_BENIGN": 0,
        "TEST_ATTACK": 0,
        "TRAIN_CONFLICT_REMOVED": 0,
        "TEST_CONFLICT_REMOVED": 0,
        "TEST_OVERLAP_REMOVED": 0,
    }

    feature_columns = None

    for split, files in [
        ("TRAIN", TRAIN_FILES),
        ("TEST", TEST_FILES)
    ]:
        output_path = (
            TRAIN_OUTPUT if split == "TRAIN"
            else TEST_OUTPUT
        )

        first_write = True

        for filename in files:
            path = os.path.join(RAW_DIR, filename)

            print(f"\nProcessing {split}: {filename}")

            if not os.path.exists(path):
                raise FileNotFoundError(path)

            for chunk in pd.read_csv(
                path,
                chunksize=CHUNK_SIZE,
                low_memory=False
            ):
                chunk.columns = chunk.columns.str.strip()

                labels = (
                    chunk["Label"]
                    .astype(str)
                    .str.strip()
                )

                candidates = [
                    col for col in chunk.columns
                    if col not in DROP_COLUMNS
                ]

                numeric = chunk[candidates].select_dtypes(
                    include=[np.number]
                )

                current_features = list(numeric.columns)

                if feature_columns is None:
                    feature_columns = current_features

                    if len(feature_columns) != 78:
                        raise ValueError(
                            f"Expected 78 features, found "
                            f"{len(feature_columns)}"
                        )

                    print(
                        f"Model features: {len(feature_columns)}"
                    )

                elif current_features != feature_columns:
                    raise ValueError(
                        f"Feature schema mismatch in {filename}"
                    )

                X = chunk[feature_columns].copy()

                # Match the corrected fingerprint audit exactly.
                X = X.replace([np.inf, -np.inf], np.nan)

                for col in feature_columns:
                    X[col] = pd.to_numeric(
                        X[col],
                        errors="coerce"
                    ).astype("float64")

                hashes = calculate_hashes(X)

                conflict_mask = hashes.isin(conflict_hashes)

                counts[f"{split}_CONFLICT_REMOVED"] += int(
                    conflict_mask.sum()
                )

                eligible = ~conflict_mask

                if split == "TEST":
                    overlap_mask = (
                        ~conflict_mask
                        & hashes.isin(train_hashes)
                    )

                    counts["TEST_OVERLAP_REMOVED"] += int(
                        overlap_mask.sum()
                    )

                    eligible &= ~hashes.isin(train_hashes)

                if not eligible.any():
                    continue

                X = X.loc[eligible]
                labels = labels.loc[eligible]

                binary_labels = (
                    labels != "BENIGN"
                ).astype("int8")

                output = X.copy()
                output["Original_Label"] = labels.values
                output["Label"] = binary_labels.values

                if split == "TRAIN":
                    benign_mask = output["Label"] == 0
                    attack_mask = output["Label"] == 1

                    benign = output.loc[benign_mask]

                    random_values = rng.random(len(benign))

                    sampled_benign = benign.loc[
                        random_values < benign_probability
                    ]

                    selected = pd.concat(
                        [
                            sampled_benign,
                            output.loc[attack_mask]
                        ],
                        ignore_index=True
                    )
                else:
                    selected = output

                if selected.empty:
                    continue

                selected.to_csv(
                    output_path,
                    index=False,
                    mode="wt" if first_write else "at",
                    header=first_write,
                    compression="gzip"
                )

                first_write = False

                counts[f"{split}_BENIGN"] += int(
                    (selected["Label"] == 0).sum()
                )

                counts[f"{split}_ATTACK"] += int(
                    (selected["Label"] == 1).sum()
                )

            print(f"Completed: {filename}")

    print("\n" + "=" * 65)
    print("CORRECTED DATASET PREPARATION COMPLETED")
    print("=" * 65)

    for key, value in counts.items():
        print(f"{key}: {value:,}")

    print("\nTRAIN TOTAL:", f"{counts['TRAIN_BENIGN'] + counts['TRAIN_ATTACK']:,}")
    print("TEST TOTAL:", f"{counts['TEST_BENIGN'] + counts['TEST_ATTACK']:,}")

    print("\nNew training dataset:", TRAIN_OUTPUT)
    print("New testing dataset:", TEST_OUTPUT)

    print("\nOriginal datasets were preserved.")


if __name__ == "__main__":
    main()
