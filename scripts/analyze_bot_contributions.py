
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
    BASE_DIR, "results", "bot_feature_contributions.csv"
)

SAMPLE_SIZE = 500


def main():
    print("=" * 75)
    print("BOT PREDICTION FEATURE CONTRIBUTION ANALYSIS")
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

    _, _, X_fit_y, _ = train_test_split(
        X, y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    X_fit, _, y_fit, _ = train_test_split(
        X, y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    imputer = SimpleImputer(strategy="median")
    X_fit_imp = imputer.fit_transform(X_fit)
    X_test_imp = imputer.transform(X_test)

    scaler = StandardScaler()
    X_fit_scaled = scaler.fit_transform(X_fit_imp)
    X_test_scaled = scaler.transform(X_test_imp)

    model = LogisticRegression(
        solver="saga",
        class_weight="balanced",
        max_iter=500,
        tol=0.001,
        random_state=42
    )

    print("Training model...")
    model.fit(X_fit_scaled, y_fit)

    bot_mask = test["Original_Label"].eq("Bot").to_numpy()
    benign_mask = test["Original_Label"].eq("BENIGN").to_numpy()

    bot_indices = np.flatnonzero(bot_mask)
    benign_indices = np.flatnonzero(benign_mask)

    rng = np.random.default_rng(42)

    bot_indices = rng.choice(
        bot_indices,
        size=min(SAMPLE_SIZE, len(bot_indices)),
        replace=False
    )

    benign_indices = rng.choice(
        benign_indices,
        size=min(SAMPLE_SIZE, len(benign_indices)),
        replace=False
    )

    bot_values = X_test_scaled[bot_indices]
    benign_values = X_test_scaled[benign_indices]

    coefficients = model.coef_[0]

    bot_contributions = bot_values * coefficients
    benign_contributions = benign_values * coefficients

    results = []

    for i, feature in enumerate(features):
        results.append({
            "Feature": feature,
            "Coefficient": coefficients[i],
            "Bot_Mean_Contribution": bot_contributions[:, i].mean(),
            "Benign_Mean_Contribution": benign_contributions[:, i].mean(),
            "Bot_Median_Contribution": np.median(bot_contributions[:, i]),
            "Benign_Median_Contribution": np.median(benign_contributions[:, i]),
            "Contribution_Difference": (
                bot_contributions[:, i].mean()
                - benign_contributions[:, i].mean()
            )
        })

    report = pd.DataFrame(results)

    report["Absolute_Difference"] = (
        report["Contribution_Difference"].abs()
    )

    report = report.sort_values(
        "Absolute_Difference",
        ascending=False
    )

    report.to_csv(OUTPUT_FILE, index=False)

    print("\nFEATURES WITH THE LARGEST CONTRIBUTION DIFFERENCES")
    print("-" * 75)

    print(
        report.head(20)[[
            "Feature",
            "Coefficient",
            "Bot_Mean_Contribution",
            "Benign_Mean_Contribution",
            "Contribution_Difference"
        ]].to_string(index=False)
    )

    print("\nSaved:", OUTPUT_FILE)
    print("=" * 75)


if __name__ == "__main__":
    main()
