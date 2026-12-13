
import os
import sqlite3
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = os.path.join(BASE_DIR, "results")

CONFLICT_DB = os.path.join(
    RESULTS_DIR, "feature_label_audit.sqlite"
)

OVERLAP_DB = os.path.join(
    RESULTS_DIR, "boundary_overlap_audit.sqlite"
)

OUTPUT_FILE = os.path.join(
    RESULTS_DIR, "eligible_record_counts.csv"
)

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


def load_conflicts():
    con = sqlite3.connect(CONFLICT_DB)

    rows = con.execute(
        "SELECT DISTINCT feature_hash FROM conflicts"
    ).fetchall()

    con.close()

    return {str(row[0]) for row in rows}


def load_train_feature_hashes():
    con = sqlite3.connect(OVERLAP_DB)

    rows = con.execute(
        "SELECT hash FROM train_features"
    ).fetchall()

    con.close()

    return {str(row[0]) for row in rows}


def main():
    print("=" * 70)
    print("ELIGIBLE TRAINING AND TESTING RECORD COUNTS")
    print("=" * 70)

    conflicts = load_conflicts()
    train_hashes = load_train_feature_hashes()

    print(f"Conflicting fingerprints: {len(conflicts):,}")
    print(f"Training feature fingerprints: {len(train_hashes):,}")

    results = []

    for split, files in [
        ("TRAIN", TRAIN_FILES),
        ("TEST", TEST_FILES)
    ]:
        for filename in files:
            path = os.path.join(BASE_DIR, "data", "raw", filename)

            print(f"\nProcessing {split}: {filename}")

            counts = {}

            for chunk in pd.read_csv(
                path,
                chunksize=50000,
                low_memory=False
            ):
                chunk.columns = chunk.columns.str.strip()

                labels = (
                    chunk["Label"].astype(str).str.strip()
                )

                features = chunk.drop(columns=["Label"])

                hashes = (
                    pd.util.hash_pandas_object(
                        features,
                        index=False
                    )
                    .astype("uint64")
                    .astype(str)
                )

                conflict_mask = hashes.isin(conflicts)

                if split == "TRAIN":
                    eligible_mask = ~conflict_mask
                else:
                    overlap_mask = hashes.isin(train_hashes)
                    eligible_mask = (
                        ~conflict_mask & ~overlap_mask
                    )

                for label, count in labels[eligible_mask].value_counts().items():
                    counts[label] = (
                        counts.get(label, 0) + int(count)
                    )

            for label, count in sorted(counts.items()):
                results.append({
                    "Split": split,
                    "File": filename,
                    "Label": label,
                    "Eligible_Records": count
                })

                print(f"  {label}: {count:,}")

    result_df = pd.DataFrame(results)
    result_df.to_csv(OUTPUT_FILE, index=False)

    print("\n" + "=" * 70)
    print("ELIGIBLE RECORD SUMMARY")
    print("=" * 70)

    summary = (
        result_df.groupby(["Split", "Label"])["Eligible_Records"]
        .sum()
        .reset_index()
    )

    for split in ["TRAIN", "TEST"]:
        print(f"\n{split}")

        subset = summary[summary["Split"] == split]

        for row in subset.itertuples(index=False):
            print(f"  {row.Label}: {row.Eligible_Records:,}")

        print(
            "  TOTAL:",
            f"{subset['Eligible_Records'].sum():,}"
        )

    print(f"\nReport saved: {OUTPUT_FILE}")
    print("ANALYSIS COMPLETED.")


if __name__ == "__main__":
    main()
