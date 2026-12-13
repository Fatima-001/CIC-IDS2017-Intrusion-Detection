
import os
import sqlite3
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

DB_PATH = os.path.join(RESULTS_DIR, "feature_label_audit.sqlite")
OUTPUT_PATH = os.path.join(RESULTS_DIR, "conflicting_records.csv")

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
    connection = sqlite3.connect(DB_PATH)

    conflicts = pd.read_sql_query(
        "SELECT DISTINCT feature_hash FROM conflicts",
        connection
    )
    connection.close()

    target_hashes = set(conflicts["feature_hash"].astype(str))

    print("=" * 65)
    print("VERIFYING CONFLICTING RECORDS")
    print("=" * 65)
    print(f"Fingerprints to investigate: {len(target_hashes):,}")

    if not target_hashes:
        print("No conflicting fingerprints found.")
        return

    if os.path.exists(OUTPUT_PATH):
        os.remove(OUTPUT_PATH)

    total_matches = 0
    output_created = False

    for filename in FILES:
        path = os.path.join(RAW_DIR, filename)
        file_matches = 0
        rows_processed = 0

        print(f"\nScanning: {filename}")

        for chunk in pd.read_csv(
            path,
            chunksize=CHUNK_SIZE,
            low_memory=False
        ):
            chunk.columns = chunk.columns.str.strip()

            labels = chunk["Label"].astype(str).str.strip()
            features = chunk.drop(columns=["Label"])

            hashes = pd.util.hash_pandas_object(
                features,
                index=False
            ).astype("uint64").astype(str)

            mask = hashes.isin(target_hashes)

            if mask.any():
                matched = chunk.loc[mask].copy()

                matched.insert(
                    0,
                    "Source_File",
                    filename
                )

                matched.insert(
                    1,
                    "Source_Row",
                    [i + 1 for i in range(rows_processed,
                                             rows_processed + len(chunk))
                     if mask.iloc[i - rows_processed]]
                )

                matched.insert(
                    2,
                    "Feature_Fingerprint",
                    hashes.loc[mask].values
                )

                matched["Label"] = labels.loc[mask].values

                matched.to_csv(
                    OUTPUT_PATH,
                    mode="a",
                    index=False,
                    header=not output_created
                )

                output_created = True
                file_matches += len(matched)
                total_matches += len(matched)

            rows_processed += len(chunk)

        print(f"Matching records found: {file_matches:,}")

    print("\n" + "=" * 65)
    print("VERIFICATION SCAN COMPLETED")
    print("=" * 65)
    print(f"Total matching records: {total_matches:,}")

    if output_created:
        print(f"Saved records to: {OUTPUT_PATH}")
    else:
        print("No matching records were recovered.")


if __name__ == "__main__":
    main()
