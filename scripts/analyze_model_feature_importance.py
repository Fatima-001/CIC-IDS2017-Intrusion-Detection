
import os
import joblib
import numpy as np
import pandas as pd

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_FILE = os.path.join(
    BASE_DIR, "models", "logistic_regression.joblib"
)

TRAIN_FILE = os.path.join(
    BASE_DIR, "data", "processed", "train_binary.csv.gz"
)

SHIFT_FILE = os.path.join(
    BASE_DIR, "results", "distribution_shift_report.csv"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "results", "feature_shift_importance.csv"
)


def main():
    print("=" * 75)
    print("LOGISTIC REGRESSION: FEATURE IMPORTANCE VS DISTRIBUTION SHIFT")
    print("=" * 75)

    model = joblib.load(MODEL_FILE)

    # Recover the exact feature order used during training.
    train_columns = pd.read_csv(TRAIN_FILE, nrows=0).columns

    feature_names = [
        col for col in train_columns
        if col not in ["Label", "Original_Label"]
    ]

    # Extract the classifier from the saved pipeline.
    classifier = model.named_steps["classifier"]

    coefficients = classifier.coef_[0]

    if len(feature_names) != len(coefficients):
        raise ValueError(
            f"Feature mismatch: {len(feature_names)} names "
            f"but {len(coefficients)} coefficients."
        )

    importance = pd.DataFrame({
        "Feature": feature_names,
        "Coefficient": coefficients,
        "Absolute_Coefficient": np.abs(coefficients)
    })

    shift = pd.read_csv(SHIFT_FILE)

    report = importance.merge(
        shift[
            [
                "Feature",
                "KS_Statistic",
                "Train_Median",
                "Test_Median"
            ]
        ],
        on="Feature",
        how="inner"
    )

    if report.empty:
        raise ValueError("No matching features found.")

    report = report.sort_values(
        "Absolute_Coefficient",
        ascending=False
    )

    report.to_csv(OUTPUT_FILE, index=False)

    print("\nTOP 20 FEATURES BY ABSOLUTE COEFFICIENT")
    print("-" * 75)

    print(
        report.head(20)[
            [
                "Feature",
                "Coefficient",
                "Absolute_Coefficient",
                "KS_Statistic"
            ]
        ].to_string(index=False)
    )

    print("\nTOP 20 FEATURES BY DISTRIBUTION SHIFT")
    print("-" * 75)

    print(
        report.sort_values(
            "KS_Statistic",
            ascending=False
        ).head(20)[
            [
                "Feature",
                "KS_Statistic",
                "Absolute_Coefficient"
            ]
        ].to_string(index=False)
    )

    print("\nSaved:", OUTPUT_FILE)
    print("=" * 75)


if __name__ == "__main__":
    main()
