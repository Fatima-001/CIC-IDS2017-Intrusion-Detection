
import os
import sqlite3
import numpy as np
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")
PROCESSED_DIR = os.path.join(BASE_DIR, "data", "processed")

CONFLICT_DB = os.path.join(
    RESULTS_DIR, "feature_label_audit.sqlite"
)

OVERLAP_DB = os.path.join(
    RESULTS_DIR, "boundary_overlap_audit.sqlite"
)

TRAIN_OUTPUT = os.path.join(
    PROCESSED_DIR, "train_binary.csv.gz"
)

TEST_OUTPUT = os.path.join(
    PROCESSED_DIR, "test_binary.csv.gz"
)

CHUNK_SIZE = 50000
BENIGN_TRAIN_LIMIT = 300000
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

DROP_COLUMNS = [
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
]


def load_hashes(database, query):
    connection = sqlite3.connect(database)
    rows = connection.execute(query).fetchall()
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

    for output in [TRAIN_OUTPUT, TEST_OUTPUT]:
        if os.path.exists(output):
            os.remove(output)

    conflict_hashes = load_hashes(
        CONFLICT_DB,
        "SELECT DISTINCT feature_hash FROM conflicts"
    )

    train_hashes = load_hashes(
        OVERLAP_DB,
        "SELECT hash FROM train_features"
    )

    print("=" * 70)
    print("BINARY DATASET PREPARATION")
    print("=" * 70)

    print(f"Conflicting fingerprints: {len(conflict_hashes):,}")
    print(f"Training fingerprints: {len(train_hashes):,}")

    rng = np.random.default_rng(RANDOM_SEED)

    benign_probability = (
        BENIGN_TRAIN_LIMIT / 1328148
    )

    train_counts = {"BENIGN": 0, "ATTACK": 0}
    test_counts = {"BENIGN": 0, "ATTACK": 0}

    feature_columns = None
    excluded_columns = None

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

            for chunk in pd.read_csv(
                path,
                chunksize=CHUNK_SIZE,
                low_memory=False
            ):
                chunk.columns = chunk.columns.str.strip()

                labels = (
                    chunk["Label"].astype(str).str.strip()
                )

                features = chunk.drop(columns=["Label"])

                hashes = calculate_hashes(features)

                # Remove ambiguous feature fingerprints.
                eligible = ~hashes.isin(conflict_hashes)

                # Test records must also be unseen in training.
                if split == "TEST":
                    eligible &= ~hashes.isin(train_hashes)

                chunk = chunk.loc[eligible].copy()
                labels = labels.loc[eligible]

                if chunk.empty:
                    continue

                # Select numeric features once and keep
                # the same feature schema for every file.
                if feature_columns is None:
                    candidates = [
                        col for col in chunk.columns
                        if col not in DROP_COLUMNS + ["Label"]
                    ]

                    numeric = chunk[candidates].select_dtypes(
                        include=[np.number]
                    )

                    feature_columns = list(numeric.columns)

                    excluded_columns = [
                        col for col in candidates
                        if col not in feature_columns
                    ]

                    print(
                        f"Numeric features retained: "
                        f"{len(feature_columns)}"
                    )
                    print(
                        f"Non-numeric features excluded: "
                        f"{excluded_columns}"
                    )

                X = chunk[feature_columns].copy()

                # Replace infinite values with missing values.
                X = X.replace([np.inf, -np.inf], np.nan)

                # Binary target: BENIGN = 0, ATTACK = 1.
                binary_labels = (
                    labels != "BENIGN"
                ).astype("int8")

                output = X.copy()
                output["Original_Label"] = labels.values
                output["Label"] = binary_labels.values

                if split == "TRAIN":
                    benign_mask = (
                        output["Label"] == 0
                    )
                    attack_mask = (
                        output["Label"] == 1
                    )

                    benign = output.loc[benign_mask]

                    # Randomly sample benign training traffic.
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

                counts = (
                    train_counts if split == "TRAIN"
                    else test_counts
                )

                counts["BENIGN"] += int(
                    (selected["Label"] == 0).sum()
                )

                counts["ATTACK"] += int(
                    (selected["Label"] == 1).sum()
                )

            print(f"Completed: {filename}")

    print("\n" + "=" * 70)
    print("BINARY DATASET PREPARATION COMPLETED")
    print("=" * 70)

    print("\nTRAINING DATA")
    print(f"Benign: {train_counts['BENIGN']:,}")
    print(f"Attack: {train_counts['ATTACK']:,}")
    print(
        f"Total: "
        f"{sum(train_counts.values()):,}"
    )

    print("\nTESTING DATA")
    print(f"Benign: {test_counts['BENIGN']:,}")
    print(f"Attack: {test_counts['ATTACK']:,}")
    print(
        f"Total: "
        f"{sum(test_counts.values()):,}"
    )

    print(f"\nTraining dataset: {TRAIN_OUTPUT}")
    print(f"Testing dataset: {TEST_OUTPUT}")

    print("\nOriginal CSV files were not modified.")


if __name__ == "__main__":
    main()
