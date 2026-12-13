
import os
import numpy as np
import pandas as pd

from scipy.stats import ks_2samp

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

TRAIN_FILE = os.path.join(
    BASE_DIR, "data", "processed", "train_binary.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary.csv.gz"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "results", "distribution_shift_report.csv"
)

SAMPLE_SIZE = 20000
RANDOM_SEED = 42


def main():
    print("=" * 70)
    print("BENIGN TRAFFIC DISTRIBUTION SHIFT ANALYSIS")
    print("=" * 70)

    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    # Compare benign traffic only.
    train_benign = train[train["Label"] == 0]
    test_benign = test[test["Label"] == 0]

    train_sample = train_benign.sample(
        n=min(SAMPLE_SIZE, len(train_benign)),
        random_state=RANDOM_SEED
    )

    test_sample = test_benign.sample(
        n=min(SAMPLE_SIZE, len(test_benign)),
        random_state=RANDOM_SEED
    )

    features = [
        col for col in train.columns
        if col not in ["Label", "Original_Label"]
    ]

    results = []

    print(f"Training benign sample: {len(train_sample):,}")
    print(f"Testing benign sample: {len(test_sample):,}")
    print(f"Features examined: {len(features)}")

    for feature in features:
        a = pd.to_numeric(
            train_sample[feature], errors="coerce"
        ).replace([np.inf, -np.inf], np.nan).dropna()

        b = pd.to_numeric(
            test_sample[feature], errors="coerce"
        ).replace([np.inf, -np.inf], np.nan).dropna()

        if len(a) == 0 or len(b) == 0:
            continue

        ks = ks_2samp(a, b)

        results.append({
            "Feature": feature,
            "KS_Statistic": ks.statistic,
            "KS_P_Value": ks.pvalue,
            "Train_Median": a.median(),
            "Test_Median": b.median(),
            "Train_99th_Percentile": a.quantile(0.99),
            "Test_99th_Percentile": b.quantile(0.99),
            "Train_Missing_Percent": (
                train_sample[feature].isna().mean() * 100
            ),
            "Test_Missing_Percent": (
                test_sample[feature].isna().mean() * 100
            )
        })

    report = pd.DataFrame(results)

    report = report.sort_values(
        "KS_Statistic",
        ascending=False
    )

    report.to_csv(OUTPUT_FILE, index=False)

    print("\nTOP 20 FEATURES WITH THE LARGEST DISTRIBUTION DIFFERENCES")
    print("-" * 70)

    print(
        report.head(20)[
            [
                "Feature",
                "KS_Statistic",
                "Train_Median",
                "Test_Median",
                "Train_99th_Percentile",
                "Test_99th_Percentile"
            ]
        ].to_string(index=False)
    )

    print("\n" + "=" * 70)
    print("DISTRIBUTION SHIFT ANALYSIS COMPLETED")
    print("=" * 70)

    print(f"Report saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
