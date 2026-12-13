
import os
import sqlite3
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")
DB_PATH = os.path.join(RESULTS_DIR, "feature_label_audit.sqlite")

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
        CREATE TABLE feature_labels (
            feature_hash TEXT PRIMARY KEY,
            first_label TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE conflicts (
            feature_hash TEXT,
            first_label TEXT,
            conflicting_label TEXT,
            source_file TEXT,
            PRIMARY KEY (feature_hash, conflicting_label)
        )
    """)

    connection.commit()

    total_rows = 0
    total_conflicting_pairs = 0

    print("=" * 65)
    print("FEATURE-LEVEL LABEL CONFLICT AUDIT")
    print("=" * 65)

    for filename in FILES:
        path = os.path.join(RAW_DIR, filename)

        print(f"\nFILE: {filename}")
        file_rows = 0
        file_conflicts = 0

        for chunk in pd.read_csv(path, chunksize=CHUNK_SIZE, low_memory=False):
            chunk.columns = chunk.columns.str.strip()

            if "Label" not in chunk.columns:
                raise ValueError(f"Label column not found in {filename}")

            labels = chunk["Label"].astype(str).str.strip()
            features = chunk.drop(columns=["Label"])

            hashes = pd.util.hash_pandas_object(
                features, index=False
            ).astype("uint64").astype(str)

            pairs = pd.DataFrame({
                "feature_hash": hashes,
                "label": labels
            }).drop_duplicates()

            for feature_hash, label in pairs.itertuples(index=False, name=None):
                cursor.execute(
                    "SELECT first_label FROM feature_labels WHERE feature_hash = ?",
                    (feature_hash,)
                )
                result = cursor.fetchone()

                if result is None:
                    cursor.execute(
                        "INSERT INTO feature_labels VALUES (?, ?)",
                        (feature_hash, label)
                    )
                elif result[0] != label:
                    cursor.execute("""
                        INSERT OR IGNORE INTO conflicts
                        VALUES (?, ?, ?, ?)
                    """, (feature_hash, result[0], label, filename))

                    if cursor.rowcount > 0:
                        file_conflicts += 1
                        total_conflicting_pairs += 1

            file_rows += len(chunk)
            total_rows += len(chunk)

        connection.commit()

        print(f"Rows checked: {file_rows:,}")
        print(f"New conflicting feature-label pairs: {file_conflicts:,}")

    cursor.execute("SELECT COUNT(*) FROM feature_labels")
    unique_features = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT feature_hash) FROM conflicts")
    conflicting_features = cursor.fetchone()[0]

    cursor.execute("""
        SELECT first_label, conflicting_label, COUNT(*)
        FROM conflicts
        GROUP BY first_label, conflicting_label
        ORDER BY COUNT(*) DESC
    """)
    conflict_summary = cursor.fetchall()

    print("\n" + "=" * 65)
    print("FINAL AUDIT RESULTS")
    print("=" * 65)
    print(f"Total rows checked: {total_rows:,}")
    print(f"Unique feature fingerprints: {unique_features:,}")
    print(f"Features with conflicting labels: {conflicting_features:,}")
    print(f"Conflicting label pairs: {total_conflicting_pairs:,}")

    if conflict_summary:
        print("\nCONFLICTING LABEL COMBINATIONS:")
        for first_label, other_label, count in conflict_summary:
            print(f"{first_label} -> {other_label}: {count:,}")
    else:
        print("\nNo conflicting labels were detected.")

    connection.close()

    print(f"\nAudit database saved at: {DB_PATH}")
    print("\nANALYSIS COMPLETED.")


if __name__ == "__main__":
    main()
