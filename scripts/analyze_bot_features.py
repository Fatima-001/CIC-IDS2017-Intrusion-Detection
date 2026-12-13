
import os
import numpy as np
import pandas as pd
import joblib

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

TRAIN_FILE = os.path.join(
    BASE_DIR, "data", "processed", "train_binary.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary.csv.gz"
)

MODEL_FILE = os.path.join(
    BASE_DIR, "models", "logistic_regression.joblib"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "results", "bot_feature_comparison.csv"
)

SAMPLE_SIZE = 20000
SEED = 42


def main():
    print("=" * 75)
    print("BOT VS BENIGN VS PORTSCAN FEATURE ANALYSIS")
    print("=" * 75)

    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    # Use the original model's strongest absolute coefficients.
    pipeline = joblib.load(MODEL_FILE)
    classifier = pipeline.named_steps["classifier"]

    columns = [
        c for c in train.columns
        if c not in ["Label", "Original_Label"]
    ]

    coefficients = pd.DataFrame({
        "Feature": columns,
        "Importance": np.abs(classifier.coef_[0])
    })

    top_features = (
        coefficients.sort_values(
            "Importance", ascending=False
        )
        .head(15)["Feature"]
        .tolist()
    )

    # Construct comparable groups.
    groups = {
        "Training_Benign": train[
            train["Original_Label"] == "BENIGN"
        ],
        "Friday_Benign": test[
            test["Original_Label"] == "BENIGN"
        ],
        "Friday_Bot": test[
            test["Original_Label"] == "Bot"
        ],
        "Friday_PortScan": test[
            test["Original_Label"] == "PortScan"
        ]
    }

    results = []

    for group_name, group in groups.items():

        sample = group.sample(
            n=min(SAMPLE_SIZE, len(group)),
            random_state=SEED
        )

        for feature in top_features:

            values = pd.to_numeric(
                sample[feature], errors="coerce"
            ).replace([np.inf, -np.inf], np.nan).dropna()

            results.append({
                "Group": group_name,
                "Feature": feature,
                "Sample_Size": len(sample),
                "Valid_Values": len(values),
                "Median": values.median(),
                "Mean": values.mean(),
                "Std": values.std(),
                "P95": values.quantile(0.95)
            })

    report = pd.DataFrame(results)

    report.to_csv(OUTPUT_FILE, index=False)

    print("\nTOP MODEL FEATURES:")
    print("-" * 75)

    print(
        coefficients.sort_values(
            "Importance", ascending=False
        ).head(15).to_string(index=False)
    )

    print("\nFEATURE COMPARISON:")
    print("-" * 75)

    for feature in top_features:
        print("\nFEATURE:", feature)

        subset = report[report["Feature"] == feature]

        print(
            subset[
                ["Group", "Median", "Mean", "Std", "P95"]
            ].to_string(index=False)
        )

    print("\nSaved:", OUTPUT_FILE)
    print("=" * 75)


if __name__ == "__main__":
    main()
