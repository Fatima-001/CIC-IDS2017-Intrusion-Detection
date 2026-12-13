
import os
import sqlite3
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

DB_PATH = os.path.join(
    RESULTS_DIR, "boundary_overlap_audit.sqlite"
)

CHUNK_SIZE = 50000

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


def get_hashes(data):
    return (
        pd.util.hash_pandas_object(
            data,
            index=False
        )
        .astype("uint64")
        .astype(str)
    )


def add_training_hashes(connection, table_name, hashes):
    unique_hashes = pd.unique(hashes)

    connection.executemany(
        f"INSERT OR IGNORE INTO {table_name} (hash) VALUES (?)",
        ((value,) for value in unique_hashes)
    )


def add_test_hash_counts(connection, table_name, hashes):
    counts = pd.Series(hashes).value_counts(sort=False)

    connection.executemany(
        f"""
        INSERT INTO {table_name} (hash, row_count)
        VALUES (?, ?)
        ON CONFLICT(hash)
        DO UPDATE SET row_count = row_count + excluded.row_count
        """,
        (
            (value, int(count))
            for value, count in counts.items()
        )
    )


def process_files(connection, files, mode):
    total_rows = 0

    for filename in files:
        path = os.path.join(RAW_DIR, filename)

        print(f"\nProcessing: {filename}")

        file_rows = 0

        for chunk in pd.read_csv(
            path,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ):
            chunk.columns = chunk.columns.str.strip()

            if "Label" not in chunk.columns:
                raise ValueError(
                    f"Label column missing in {filename}"
                )

            chunk["Label"] = (
                chunk["Label"].astype(str).str.strip()
            )

            # Exact full-row fingerprints include the label.
            full_hashes = get_hashes(chunk)

            # Feature-only fingerprints exclude the label.
            features = chunk.drop(columns=["Label"])
            feature_hashes = get_hashes(features)

            if mode == "train":
                add_training_hashes(
                    connection,
                    "train_full",
                    full_hashes
                )

                add_training_hashes(
                    connection,
                    "train_features",
                    feature_hashes
                )

            elif mode == "test":
                add_test_hash_counts(
                    connection,
                    "test_full_counts",
                    full_hashes
                )

                add_test_hash_counts(
                    connection,
                    "test_feature_counts",
                    feature_hashes
                )

            rows = len(chunk)
            file_rows += rows
            total_rows += rows

        connection.commit()

        print(f"Rows processed: {file_rows:,}")

    return total_rows


def get_overlap(connection, train_table, test_table):
    query = f"""
        SELECT
            COALESCE(SUM(test.row_count), 0),
            COUNT(*)
        FROM {test_table} AS test
        INNER JOIN {train_table} AS train
            ON test.hash = train.hash
    """

    return connection.execute(query).fetchone()


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)

    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    connection = sqlite3.connect(DB_PATH)

    connection.execute("""
        CREATE TABLE train_full (
            hash TEXT PRIMARY KEY
        )
    """)

    connection.execute("""
        CREATE TABLE train_features (
            hash TEXT PRIMARY KEY
        )
    """)

    connection.execute("""
        CREATE TABLE test_full_counts (
            hash TEXT PRIMARY KEY,
            row_count INTEGER NOT NULL
        )
    """)

    connection.execute("""
        CREATE TABLE test_feature_counts (
            hash TEXT PRIMARY KEY,
            row_count INTEGER NOT NULL
        )
    """)

    print("=" * 70)
    print("TRAIN-TEST OVERLAP AUDIT")
    print("=" * 70)

    print("\nPHASE 1: INDEXING TRAINING DATA")

    train_rows = process_files(
        connection,
        TRAIN_FILES,
        "train"
    )

    print("\nPHASE 2: CHECKING TESTING DATA")

    test_rows = process_files(
        connection,
        TEST_FILES,
        "test"
    )

    exact_rows, exact_fingerprints = get_overlap(
        connection,
        "train_full",
        "test_full_counts"
    )

    feature_rows, feature_fingerprints = get_overlap(
        connection,
        "train_features",
        "test_feature_counts"
    )

    print("\n" + "=" * 70)
    print("OVERLAP AUDIT RESULTS")
    print("=" * 70)

    print(f"Training rows: {train_rows:,}")
    print(f"Testing rows: {test_rows:,}")

    print("\nEXACT FULL-ROW OVERLAP")
    print(f"Matching test records: {exact_rows:,}")
    print(f"Distinct matching fingerprints: {exact_fingerprints:,}")
    print(
        f"Percentage of test records: "
        f"{exact_rows / test_rows * 100:.4f}%"
    )

    print("\nFEATURE-ONLY OVERLAP")
    print(f"Matching test records: {feature_rows:,}")
    print(f"Distinct matching fingerprints: {feature_fingerprints:,}")
    print(
        f"Percentage of test records: "
        f"{feature_rows / test_rows * 100:.4f}%"
    )

    print("\n" + "=" * 70)
    print("AUDIT COMPLETED")
    print("=" * 70)
    print(f"Audit database: {DB_PATH}")

    connection.close()


if __name__ == "__main__":
    main()
