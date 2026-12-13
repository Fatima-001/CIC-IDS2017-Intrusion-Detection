
import os
import sqlite3
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

DB_PATH = os.path.join(
    RESULTS_DIR, "exact_duplicate_audit.sqlite"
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
        CREATE TABLE seen_rows (
            row_hash TEXT PRIMARY KEY,
            first_file TEXT NOT NULL,
            total_count INTEGER NOT NULL
        )
    """)

    connection.commit()

    grand_total = 0
    global_unique = 0
    global_within_file_repeats = 0
    global_cross_file_rows = 0

    print("=" * 70)
    print("EXACT FULL-ROW DUPLICATE AUDIT")
    print("=" * 70)

    for filename in FILES:
        path = os.path.join(RAW_DIR, filename)

        file_rows = 0
        file_unique = 0
        file_within_repeats = 0
        file_cross_rows = 0
        file_cross_hashes = 0

        print(f"\nFILE: {filename}")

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

            hashes = (
                pd.util.hash_pandas_object(
                    chunk,
                    index=False
                )
                .astype("uint64")
                .astype(str)
            )

            counts = hashes.value_counts()

            for row_hash, count in counts.items():
                count = int(count)

                cursor.execute(
                    """
                    SELECT first_file
                    FROM seen_rows
                    WHERE row_hash = ?
                    """,
                    (row_hash,)
                )

                result = cursor.fetchone()

                if result is None:
                    cursor.execute(
                        """
                        INSERT INTO seen_rows
                        VALUES (?, ?, ?)
                        """,
                        (row_hash, filename, count)
                    )

                    file_unique += 1
                    global_unique += 1

                else:
                    first_file = result[0]

                    cursor.execute(
                        """
                        UPDATE seen_rows
                        SET total_count = total_count + ?
                        WHERE row_hash = ?
                        """,
                        (count, row_hash)
                    )

                    if first_file != filename:
                        file_cross_hashes += 1
                        file_cross_rows += count

                file_within_repeats += count - 1

                file_rows += count

            connection.commit()

        grand_total += file_rows
        global_within_file_repeats += file_within_repeats
        global_cross_file_rows += file_cross_rows

        print(f"Rows: {file_rows:,}")
        print(f"Unique fingerprints first seen here: {file_unique:,}")
        print(f"Within-file repeated occurrences: {file_within_repeats:,}")
        print(f"Fingerprints previously seen in other files: {file_cross_hashes:,}")
        print(f"Rows matching earlier files: {file_cross_rows:,}")

    print("\n" + "=" * 70)
    print("FINAL EXACT DUPLICATE AUDIT")
    print("=" * 70)

    print(f"Total rows: {grand_total:,}")
    print(f"Globally unique row fingerprints: {global_unique:,}")
    print(
        f"Global repeated occurrences: "
        f"{grand_total - global_unique:,}"
    )
    print(
        f"Within-file repeated occurrences: "
        f"{global_within_file_repeats:,}"
    )
    print(
        f"Cross-file matching rows: "
        f"{global_cross_file_rows:,}"
    )

    print(f"\nAudit database saved at: {DB_PATH}")

    connection.close()

    print("\nANALYSIS COMPLETED.")


if __name__ == "__main__":
    main()
