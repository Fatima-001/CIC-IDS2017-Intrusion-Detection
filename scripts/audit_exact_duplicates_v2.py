
import os
import sqlite3
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

DB_PATH = os.path.join(
    RESULTS_DIR, "exact_duplicate_audit_v2.sqlite"
)

FILES = [
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]

CHUNK_SIZE = 50000


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)

    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE global_seen (
            row_hash TEXT PRIMARY KEY,
            first_file TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE current_file (
            row_hash TEXT PRIMARY KEY,
            row_count INTEGER NOT NULL
        )
    """)

    connection.commit()

    total_rows = 0
    global_unique = 0
    total_cross_file_duplicate_rows = 0
    total_within_file_repeats = 0
    total_within_repeats_on_new_hashes = 0

    print("=" * 70)
    print("CORRECTED GLOBAL DUPLICATE AUDIT")
    print("=" * 70)

    for filename in FILES:
        path = os.path.join(RAW_DIR, filename)

        cursor.execute("DELETE FROM current_file")
        connection.commit()

        file_rows = 0

        print(f"\nProcessing: {filename}")

        for chunk in pd.read_csv(
            path,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ):
            chunk.columns = chunk.columns.str.strip()
            chunk["Label"] = (
                chunk["Label"].astype(str).str.strip()
            )

            hashes = (
                pd.util.hash_pandas_object(
                    chunk,
                    index=False
                )
                .astype("uint64")
                .astype(str)
            )

            counts = hashes.value_counts()

            cursor.executemany("""
                INSERT INTO current_file (row_hash, row_count)
                VALUES (?, ?)
                ON CONFLICT(row_hash)
                DO UPDATE SET
                    row_count = row_count + excluded.row_count
            """, [
                (row_hash, int(count))
                for row_hash, count in counts.items()
            ])

            file_rows += len(chunk)

        connection.commit()

        cursor.execute("""
            SELECT
                COALESCE(SUM(c.row_count - 1), 0),
                COALESCE(SUM(
                    CASE WHEN g.row_hash IS NOT NULL
                    THEN c.row_count ELSE 0 END
                ), 0),
                COALESCE(SUM(
                    CASE WHEN g.row_hash IS NOT NULL
                    THEN 1 ELSE 0 END
                ), 0),
                COALESCE(SUM(
                    CASE WHEN g.row_hash IS NULL
                    THEN c.row_count - 1 ELSE 0 END
                ), 0),
                COALESCE(SUM(
                    CASE WHEN g.row_hash IS NULL
                    THEN 1 ELSE 0 END
                ), 0)
            FROM current_file c
            LEFT JOIN global_seen g
                ON c.row_hash = g.row_hash
        """)

        (
            within_file_repeats,
            cross_file_rows,
            cross_file_hashes,
            within_new_hash_repeats,
            new_unique_hashes
        ) = cursor.fetchone()

        cursor.execute("""
            INSERT OR IGNORE INTO global_seen
                (row_hash, first_file)
            SELECT row_hash, ?
            FROM current_file
        """, (filename,))

        connection.commit()

        total_rows += file_rows
        global_unique += new_unique_hashes
        total_within_file_repeats += within_file_repeats
        total_cross_file_duplicate_rows += cross_file_rows
        total_within_repeats_on_new_hashes += within_new_hash_repeats

        print(f"Rows: {file_rows:,}")
        print(f"Unique fingerprints first seen in this file: {new_unique_hashes:,}")
        print(f"Within-file repeated occurrences: {within_file_repeats:,}")
        print(f"Fingerprints already seen in earlier files: {cross_file_hashes:,}")
        print(f"Rows matching earlier files: {cross_file_rows:,}")

    print("\n" + "=" * 70)
    print("FINAL CORRECTED RESULTS")
    print("=" * 70)

    print(f"Total rows: {total_rows:,}")
    print(f"Globally unique fingerprints: {global_unique:,}")
    print(f"Global repeated occurrences: {total_rows - global_unique:,}")

    print(
        f"Within-file repeated occurrences "
        f"(including cross-file groups): {total_within_file_repeats:,}"
    )

    print(
        f"Cross-file duplicate occurrences: "
        f"{total_cross_file_duplicate_rows:,}"
    )

    print(
        f"Within-file repeats on fingerprints first seen "
        f"in that file: {total_within_repeats_on_new_hashes:,}"
    )

    print("\nCHECK:")
    print(
        "Disjoint duplicate total: "
        f"{total_cross_file_duplicate_rows + total_within_repeats_on_new_hashes:,}"
    )

    print(f"\nDatabase saved at: {DB_PATH}")

    connection.close()

    print("\nANALYSIS COMPLETED.")


if __name__ == "__main__":
    main()
