
import os
import sqlite3
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

DB_PATH = os.path.join(
    RESULTS_DIR, "boundary_overlap_detail.sqlite"
)

OUTPUT_PATH = os.path.join(
    RESULTS_DIR, "boundary_overlap_by_label.csv"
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


def feature_hashes(chunk):
    features = chunk.drop(columns=["Label"])

    return (
        pd.util.hash_pandas_object(
            features,
            index=False
        )
        .astype("uint64")
        .astype(str)
    )


def process_file(connection, filename, split):
    path = os.path.join(RAW_DIR, filename)

    print(f"\nProcessing {split}: {filename}")

    total_rows = 0

    for chunk in pd.read_csv(
        path,
        chunksize=CHUNK_SIZE,
        low_memory=False
    ):
        chunk.columns = chunk.columns.str.strip()
        chunk["Label"] = (
            chunk["Label"].astype(str).str.strip()
        )

        hashes = feature_hashes(chunk)

        records = pd.DataFrame({
            "feature_hash": hashes,
            "label": chunk["Label"].values,
            "filename": filename
        })

        counts = (
            records.groupby(
                ["feature_hash", "label", "filename"]
            )
            .size()
            .reset_index(name="row_count")
        )

        connection.executemany(
            """
            INSERT INTO records
            (split, feature_hash, label, filename, row_count)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(split, feature_hash, label, filename)
            DO UPDATE SET
                row_count = row_count + excluded.row_count
            """,
            [
                (
                    split,
                    row.feature_hash,
                    row.label,
                    row.filename,
                    int(row.row_count)
                )
                for row in counts.itertuples(index=False)
            ]
        )

        total_rows += len(chunk)

    connection.commit()
    print(f"Rows processed: {total_rows:,}")


def main():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    connection = sqlite3.connect(DB_PATH)

    connection.execute("""
        CREATE TABLE records (
            split TEXT NOT NULL,
            feature_hash TEXT NOT NULL,
            label TEXT NOT NULL,
            filename TEXT NOT NULL,
            row_count INTEGER NOT NULL,
            PRIMARY KEY (
                split, feature_hash, label, filename
            )
        )
    """)

    print("=" * 70)
    print("DETAILED TRAIN-TEST OVERLAP ANALYSIS")
    print("=" * 70)

    for filename in TRAIN_FILES:
        process_file(connection, filename, "TRAIN")

    for filename in TEST_FILES:
        process_file(connection, filename, "TEST")

    query = """
        SELECT
            test.filename AS Test_File,
            test.label AS Test_Label,
            SUM(test.row_count) AS Test_Records,
            SUM(
                CASE WHEN EXISTS (
                    SELECT 1
                    FROM records AS train
                    WHERE train.split = 'TRAIN'
                    AND train.feature_hash = test.feature_hash
                )
                THEN test.row_count
                ELSE 0
                END
            ) AS Overlapping_Test_Records,
            SUM(
                CASE WHEN EXISTS (
                    SELECT 1
                    FROM records AS train
                    WHERE train.split = 'TRAIN'
                    AND train.feature_hash = test.feature_hash
                    AND train.label != test.label
                )
                THEN test.row_count
                ELSE 0
                END
            ) AS Records_With_Different_Training_Label
        FROM records AS test
        WHERE test.split = 'TEST'
        GROUP BY test.filename, test.label
        ORDER BY test.filename, test.label
    """

    result = pd.read_sql_query(query, connection)

    result["Overlap_Percentage"] = (
        result["Overlapping_Test_Records"]
        / result["Test_Records"]
        * 100
    ).round(4)

    result["Different_Label_Percentage"] = (
        result["Records_With_Different_Training_Label"]
        / result["Test_Records"]
        * 100
    ).round(4)

    result.to_csv(OUTPUT_PATH, index=False)

    print("\nOVERLAP BY TEST FILE AND CLASS")
    print("-" * 70)

    for row in result.itertuples(index=False):
        print(
            f"\n{row.Test_File}"
            f"\n  Label: {row.Test_Label}"
            f"\n  Test records: {row.Test_Records:,}"
            f"\n  Overlapping records: "
            f"{row.Overlapping_Test_Records:,}"
            f"\n  Different training label: "
            f"{row.Records_With_Different_Training_Label:,}"
            f"\n  Overlap percentage: "
            f"{row.Overlap_Percentage:.4f}%"
        )

    print("\n" + "=" * 70)
    print("DETAILED OVERLAP ANALYSIS COMPLETED")
    print("=" * 70)
    print(f"Report saved: {OUTPUT_PATH}")

    connection.close()


if __name__ == "__main__":
    main()
