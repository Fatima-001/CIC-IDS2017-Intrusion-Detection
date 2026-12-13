
import os
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = os.path.join(BASE_DIR, "results")

CONFLICT_FILE = os.path.join(
    RESULTS_DIR, "conflicting_records.csv"
)

CLASS_PROFILE_FILE = os.path.join(
    RESULTS_DIR, "dataset_class_profile.csv"
)

OUTPUT_BY_FILE = os.path.join(
    RESULTS_DIR, "conflict_impact_by_file_label.csv"
)

OUTPUT_BY_LABEL = os.path.join(
    RESULTS_DIR, "conflict_impact_by_label.csv"
)


def main():
    print("=" * 70)
    print("CONFLICTING LABEL IMPACT ANALYSIS")
    print("=" * 70)

    conflicts = pd.read_csv(
        CONFLICT_FILE,
        usecols=[
            "Source_File",
            "Feature_Fingerprint",
            "Label"
        ]
    )

    original = pd.read_csv(CLASS_PROFILE_FILE)

    # Count affected records and distinct conflicting fingerprints
    # for each file and label.
    by_file = (
        conflicts
        .groupby(["Source_File", "Label"])
        .agg(
            Conflicting_Records=("Label", "size"),
            Conflicting_Fingerprints=(
                "Feature_Fingerprint", "nunique"
            )
        )
        .reset_index()
        .rename(columns={"Source_File": "File"})
    )

    # Match affected records against original class totals.
    by_file = by_file.merge(
        original[["File", "Label", "Count"]],
        on=["File", "Label"],
        how="left"
    )

    by_file["Percentage_of_Class_Affected"] = (
        by_file["Conflicting_Records"]
        / by_file["Count"]
        * 100
    ).round(4)

    by_file = by_file.rename(
        columns={"Count": "Original_Class_Records"}
    )

    by_file.to_csv(OUTPUT_BY_FILE, index=False)

    # Overall impact across all six files.
    overall = (
        conflicts
        .groupby("Label")
        .agg(
            Conflicting_Records=("Label", "size"),
            Conflicting_Fingerprints=(
                "Feature_Fingerprint", "nunique"
            )
        )
        .reset_index()
    )

    original_totals = (
        original
        .groupby("Label")["Count"]
        .sum()
        .reset_index()
        .rename(columns={"Count": "Original_Class_Records"})
    )

    overall = overall.merge(
        original_totals,
        on="Label",
        how="left"
    )

    overall["Percentage_of_Class_Affected"] = (
        overall["Conflicting_Records"]
        / overall["Original_Class_Records"]
        * 100
    ).round(4)

    overall = overall.sort_values(
        "Conflicting_Records",
        ascending=False
    )

    overall.to_csv(OUTPUT_BY_LABEL, index=False)

    print("\nIMPACT BY ATTACK CATEGORY")
    print("-" * 70)

    for _, row in overall.iterrows():
        print(
            f"{row['Label']}: "
            f"{int(row['Conflicting_Records']):,} affected records; "
            f"{int(row['Original_Class_Records']):,} original records; "
            f"{row['Percentage_of_Class_Affected']:.4f}% affected; "
            f"{int(row['Conflicting_Fingerprints']):,} fingerprints"
        )

    print("\nIMPACT BY FILE AND LABEL")
    print("-" * 70)

    for _, row in by_file.iterrows():
        print(
            f"{row['File']} | {row['Label']}: "
            f"{int(row['Conflicting_Records']):,} records "
            f"({row['Percentage_of_Class_Affected']:.4f}% of class)"
        )

    print("\n" + "=" * 70)
    print("CONFLICT IMPACT ANALYSIS COMPLETED")
    print("=" * 70)
    print(f"Total conflicting records: {len(conflicts):,}")
    print(
        "Distinct conflicting fingerprints: "
        f"{conflicts['Feature_Fingerprint'].nunique():,}"
    )
    print(f"\nSaved: {OUTPUT_BY_FILE}")
    print(f"Saved: {OUTPUT_BY_LABEL}")


if __name__ == "__main__":
    main()
