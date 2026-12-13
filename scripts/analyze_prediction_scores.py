
import os
import numpy as np
import pandas as pd

from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

TRAIN_FILE = os.path.join(
    BASE_DIR, "data", "processed", "train_binary.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary.csv.gz"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "results", "prediction_score_distribution.csv"
)


def main():
    print("=" * 75)
    print("PREDICTION SCORE DISTRIBUTION ANALYSIS")
    print("=" * 75)

    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    features = [
        c for c in train.columns
        if c not in ["Label", "Original_Label"]
    ]

    X = train[features].replace(
        [np.inf, -np.inf], np.nan
    )

    y = train["Label"]

    X_test = test[features].replace(
        [np.inf, -np.inf], np.nan
    )

    # Reproduce the threshold experiment's training split.
    X_fit, _, y_fit, _ = train_test_split(
        X, y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    imputer = SimpleImputer(strategy="median")
    X_fit = imputer.fit_transform(X_fit)
    X_test = imputer.transform(X_test)

    scaler = StandardScaler()
    X_fit = scaler.fit_transform(X_fit)
    X_test = scaler.transform(X_test)

    model = LogisticRegression(
        solver="saga",
        class_weight="balanced",
        max_iter=500,
        tol=0.001,
        random_state=42
    )

    print("Training model...")
    model.fit(X_fit, y_fit)

    test["Attack_Score"] = model.predict_proba(X_test)[:, 1]

    groups = {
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

    for name, group in groups.items():
        scores = group["Attack_Score"]

        results.append({
            "Group": name,
            "Records": len(scores),
            "Mean": scores.mean(),
            "Median": scores.median(),
            "P75": scores.quantile(0.75),
            "P90": scores.quantile(0.90),
            "P95": scores.quantile(0.95),
            "P99": scores.quantile(0.99),
            "Maximum": scores.max()
        })

    report = pd.DataFrame(results)

    report.to_csv(OUTPUT_FILE, index=False)

    print("\nSCORE DISTRIBUTIONS")
    print("-" * 75)
    print(report.to_string(index=False))

    print("\nSaved:", OUTPUT_FILE)
    print("=" * 75)


if __name__ == "__main__":
    main()
