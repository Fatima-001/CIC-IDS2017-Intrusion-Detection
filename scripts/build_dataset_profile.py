
import os
import sqlite3
import pandas as pd
import numpy as np

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

CONFLICT_DB = os.path.join(
    RESULTS_DIR, "feature_label_audit.sqlite"
)

CLASS_OUTPUT = os.path.join(
    RESULTS_DIR, "dataset_class_profile.csv"
)

QUALITY_OUTPUT = os.path.join(
    RESULTS_DIR, "dataset_quality_profile.csv"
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


def load_conflict_hashes():
    connection = sqlite3.connect(CONFLICT_DB)

    conflicts = pd.read_sql_query(
        "SELECT DISTINCT feature_hash FROM conflicts",
        connection
    )

    connection.close()

    return set(conflicts["feature_hash"].astype(str))


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)

    conflict_hashes = load_conflict_hashes()

    print("=" * 70)
    print("CIC-IDS2017 DATASET PROFILE")
    print("=" * 70)
    print(
        f"Conflicting feature fingerprints loaded: "
        f"{len(conflict_hashes):,}"
    )

    class_results = []
    quality_results = []

    for filename in FILES:
        path = os.path.join(RAW_DIR, filename)

        print(f"\nProcessing: {filename}")

        label_counts = {}
        missing_counts = {}
        infinite_counts = {}
        total_rows = 0
        conflicting_rows = 0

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

            total_rows += len(chunk)

            # Count labels.
            counts = chunk["Label"].value_counts()

            for label, count in counts.items():
                label_counts[label] = (
                    label_counts.get(label, 0) + int(count)
                )

            # Count missing values.
            missing = chunk.isna().sum()

            for column, count in missing.items():
                if count > 0:
                    missing_counts[column] = (
                        missing_counts.get(column, 0)
                        + int(count)
                    )

            # Count positive and negative infinity.
            numeric = chunk.select_dtypes(
                include=[np.number]
            )

            if not numeric.empty:
                infinite = np.isinf(numeric).sum()

                for column, count in infinite.items():
                    if count > 0:
                        infinite_counts[column] = (
                            infinite_counts.get(column, 0)
                            + int(count)
                        )

            # Identify rows associated with conflicting fingerprints.
            features = chunk.drop(columns=["Label"])

            hashes = (
                pd.util.hash_pandas_object(
                    features,
                    index=False
                )
                .astype("uint64")
                .astype(str)
            )

            conflicting_rows += int(
                hashes.isin(conflict_hashes).sum()
            )

        attack_count = total_rows - label_counts.get(
            "BENIGN", 0
        )

        # Save individual class counts.
        for label, count in sorted(label_counts.items()):
            class_results.append({
                "File": filename,
                "Label": label,
                "Count": count,
                "Percentage": round(
                    count / total_rows * 100, 4
                )
            })

        # Save data-quality summary.
        quality_results.append({
            "File": filename,
            "Total_Rows": total_rows,
            "Total_Classes": len(label_counts),
            "Benign_Rows": label_counts.get("BENIGN", 0),
            "Attack_Rows": attack_count,
            "Missing_Values": sum(missing_counts.values()),
            "Infinite_Values": sum(infinite_counts.values()),
            "Conflicting_Feature_Rows": conflicting_rows
        })

        print(f"Total rows: {total_rows:,}")
        print(f"Number of classes: {len(label_counts)}")
        print(f"BENIGN records: {label_counts.get('BENIGN', 0):,}")
        print(f"Attack records: {attack_count:,}")
        print(
            f"Conflicting feature rows: "
            f"{conflicting_rows:,}"
        )

        print("\nClass distribution:")

        for label, count in sorted(
            label_counts.items(),
            key=lambda item: item[1],
            reverse=True
        ):
            percentage = count / total_rows * 100

            print(
                f"  {label}: {count:,} "
                f"({percentage:.3f}%)"
            )

        print(
            f"\nTotal missing values: "
            f"{sum(missing_counts.values()):,}"
        )

        print(
            f"Total infinite values: "
            f"{sum(infinite_counts.values()):,}"
        )

        if missing_counts:
            print("Missing-value columns:", missing_counts)

        if infinite_counts:
            print("Infinite-value columns:", infinite_counts)

    class_df = pd.DataFrame(class_results)
    quality_df = pd.DataFrame(quality_results)

    class_df.to_csv(CLASS_OUTPUT, index=False)
    quality_df.to_csv(QUALITY_OUTPUT, index=False)

    print("\n" + "=" * 70)
    print("DATASET PROFILE COMPLETED")
    print("=" * 70)

    print(f"Class profile saved: {CLASS_OUTPUT}")
    print(f"Quality profile saved: {QUALITY_OUTPUT}")

    print("\nOVERALL CLASS COUNTS:")

    overall = (
        class_df.groupby("Label")["Count"]
        .sum()
        .sort_values(ascending=False)
    )

    for label, count in overall.items():
        print(f"{label}: {count:,}")

    print("\nANALYSIS COMPLETED.")


if __name__ == "__main__":
    main()
