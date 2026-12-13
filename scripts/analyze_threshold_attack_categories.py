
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
    BASE_DIR, "data", "processed", "train_binary_corrected.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary_corrected.csv.gz"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "results", "corrected_attack_category_thresholds.csv"
)

THRESHOLDS = [0.10, 0.20, 0.30, 0.40, 0.50, 0.542276]


def main():
    print("=" * 75)
    print("CORRECTED FRIDAY ATTACK CATEGORY THRESHOLD ANALYSIS")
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

    print("Iterations:", model.n_iter_[0])

    probabilities = model.predict_proba(X_test)[:, 1]

    test["Attack_Score"] = probabilities

    results = []

    for category in sorted(test["Original_Label"].unique()):
        subset = test[test["Original_Label"] == category]

        if category == "BENIGN":
            continue

        scores = subset["Attack_Score"].to_numpy()

        for threshold in THRESHOLDS:
            detected = scores >= threshold

            results.append({
                "Attack_Category": category,
                "Threshold": threshold,
                "Total_Records": len(subset),
                "Detected": int(detected.sum()),
                "Missed": int((~detected).sum()),
                "Recall": float(detected.mean()),
                "Mean_Attack_Score": float(scores.mean())
            })

    report = pd.DataFrame(results)
    report.to_csv(OUTPUT_FILE, index=False)

    print("\nATTACK CATEGORY RESULTS")
    print("-" * 75)
    print(report.to_string(index=False))

    print("\nSaved:", OUTPUT_FILE)
    print("=" * 75)


if __name__ == "__main__":
    main()
