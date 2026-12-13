
import os
import sqlite3
import numpy as np
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

DB_PATH = os.path.join(
    RESULTS_DIR,
    "model_feature_fingerprint_audit.sqlite"
)

SUMMARY_PATH = os.path.join(
    RESULTS_DIR,
    "model_feature_fingerprint_audit.csv"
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

DROP_COLUMNS = {
    "Flow ID",
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Label",
}


def create_database():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    connection = sqlite3.connect(DB_PATH)

    connection.execute("""
        CREATE TABLE fingerprint_counts (
            split TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            label TEXT NOT NULL,
            row_count INTEGER NOT NULL,
            PRIMARY KEY (split, fingerprint, label)
        )
    """)

    connection.commit()
    return connection


def process_files(connection):
    expected_features = None
    total_rows = {"TRAIN": 0, "TEST": 0}

    for split, files in [
        ("TRAIN", TRAIN_FILES),
        ("TEST", TEST_FILES)
    ]:
        for filename in files:
            path = os.path.join(RAW_DIR, filename)

            if not os.path.exists(path):
                raise FileNotFoundError(path)

            print(f"\nProcessing {split}: {filename}")

            file_rows = 0

            for chunk in pd.read_csv(
                path,
                chunksize=CHUNK_SIZE,
                low_memory=False
            ):
                chunk.columns = chunk.columns.str.strip()

                if "Label" not in chunk.columns:
                    raise ValueError(
                        f"Label column missing: {filename}"
                    )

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

                feature_columns = list(numeric.columns)

                if expected_features is None:
                    expected_features = feature_columns

                    print(
                        "\nModel feature columns identified:",
                        len(expected_features)
                    )

                    if len(expected_features) != 78:
                        raise ValueError(
                            "Expected 78 numeric model features, "
                            f"but found {len(expected_features)}. "
                            "Stop and inspect the feature schema."
                        )

                elif feature_columns != expected_features:
                    raise ValueError(
                        f"Feature schema mismatch in {filename}"
                    )

                X = chunk[expected_features].copy()

                # Match preprocessing: infinities become missing.
                X = X.replace(
                    [np.inf, -np.inf],
                    np.nan
                )

                # Normalize feature values to numeric float64.
                for col in expected_features:
                    X[col] = pd.to_numeric(
                        X[col],
                        errors="coerce"
                    ).astype("float64")

                fingerprints = (
                    pd.util.hash_pandas_object(
                        X,
                        index=False
                    )
                    .astype("uint64")
                    .astype(str)
                )

                grouped = pd.DataFrame({
                    "fingerprint": fingerprints.values,
                    "label": labels.values
                })

                counts = (
                    grouped.groupby(
                        ["fingerprint", "label"],
                        sort=False
                    )
                    .size()
                    .reset_index(name="row_count")
                )

                connection.executemany(
                    """
                    INSERT INTO fingerprint_counts
                    (split, fingerprint, label, row_count)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(split, fingerprint, label)
                    DO UPDATE SET
                    row_count = row_count + excluded.row_count
                    """,
                    (
                        (
                            split,
                            row.fingerprint,
                            row.label,
                            int(row.row_count)
                        )
                        for row in counts.itertuples(index=False)
                    )
                )

                file_rows += len(chunk)
                total_rows[split] += len(chunk)

                connection.commit()

            print(f"Rows processed: {file_rows:,}")

    return expected_features, total_rows


def generate_summary(connection, feature_columns, total_rows):
    conflict_query = """
        SELECT
            COUNT(*),
            COALESCE(SUM(total_rows), 0)
        FROM (
            SELECT
                fingerprint,
                SUM(row_count) AS total_rows
            FROM fingerprint_counts
            GROUP BY fingerprint
            HAVING COUNT(DISTINCT label) > 1
        )
    """

    conflict_count, conflict_rows = (
        connection.execute(conflict_query).fetchone()
    )

    overlap_query = """
        SELECT
            COUNT(*),
            COALESCE(SUM(train_rows), 0),
            COALESCE(SUM(test_rows), 0)
        FROM (
            SELECT
                fingerprint,
                SUM(CASE WHEN split = 'TRAIN'
                    THEN row_count ELSE 0 END) AS train_rows,
                SUM(CASE WHEN split = 'TEST'
                    THEN row_count ELSE 0 END) AS test_rows
            FROM fingerprint_counts
            GROUP BY fingerprint
            HAVING
                SUM(CASE WHEN split = 'TRAIN'
                    THEN 1 ELSE 0 END) > 0
                AND
                SUM(CASE WHEN split = 'TEST'
                    THEN 1 ELSE 0 END) > 0
        )
    """

    overlap_count, train_overlap_rows, test_overlap_rows = (
        connection.execute(overlap_query).fetchone()
    )

    unique_query = """
        SELECT split, COUNT(DISTINCT fingerprint)
        FROM fingerprint_counts
        GROUP BY split
    """

    unique_counts = dict(
        connection.execute(unique_query).fetchall()
    )

    summary = pd.DataFrame([{
        "Numeric_Model_Features": len(feature_columns),
        "Training_Rows_Audited": total_rows["TRAIN"],
        "Testing_Rows_Audited": total_rows["TEST"],
        "Unique_Training_Fingerprints": unique_counts.get("TRAIN", 0),
        "Unique_Testing_Fingerprints": unique_counts.get("TEST", 0),
        "Conflicting_Fingerprints": conflict_count,
        "Rows_With_Conflicting_Labels": conflict_rows,
        "Train_Test_Overlapping_Fingerprints": overlap_count,
        "Training_Rows_In_Overlap": train_overlap_rows,
        "Testing_Rows_In_Overlap": test_overlap_rows
    }])

    summary.to_csv(SUMMARY_PATH, index=False)

    print("\n" + "=" * 65)
    print("CORRECTED MODEL-FEATURE FINGERPRINT AUDIT")
    print("=" * 65)

    print(f"Numeric features: {len(feature_columns)}")
    print(f"Training rows audited: {total_rows['TRAIN']:,}")
    print(f"Testing rows audited: {total_rows['TEST']:,}")
    print(f"Unique training fingerprints: {unique_counts.get('TRAIN', 0):,}")
    print(f"Unique testing fingerprints: {unique_counts.get('TEST', 0):,}")
    print(f"Conflicting fingerprints: {conflict_count:,}")
    print(f"Rows with conflicting labels: {conflict_rows:,}")
    print(f"Train-test overlapping fingerprints: {overlap_count:,}")
    print(f"Training rows in overlap: {train_overlap_rows:,}")
    print(f"Testing rows in overlap: {test_overlap_rows:,}")

    print(f"\nSummary saved: {SUMMARY_PATH}")
    print(f"Audit database saved: {DB_PATH}")


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)

    connection = create_database()

    try:
        features, total_rows = process_files(connection)

        generate_summary(
            connection,
            features,
            total_rows
        )

    finally:
        connection.close()

    print("\nCORRECTED AUDIT COMPLETED.")
    print("Original datasets and previous audit files were not modified.")


if __name__ == "__main__":
    main()
