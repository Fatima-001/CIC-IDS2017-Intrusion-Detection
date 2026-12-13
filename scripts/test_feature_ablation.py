
import os
import time
import numpy as np
import pandas as pd

from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix
)

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

TRAIN_FILE = os.path.join(
    BASE_DIR, "data", "processed", "train_binary.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary.csv.gz"
)

SHIFT_FILE = os.path.join(
    BASE_DIR, "results", "distribution_shift_report.csv"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "results", "feature_ablation_results.csv"
)


def evaluate(name, train, test, features):
    X_train = train[features].replace(
        [np.inf, -np.inf], np.nan
    )
    X_test = test[features].replace(
        [np.inf, -np.inf], np.nan
    )

    y_train = train["Label"]
    y_test = test["Label"]

    imputer = SimpleImputer(strategy="median")
    X_train = imputer.fit_transform(X_train)
    X_test = imputer.transform(X_test)

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test = scaler.transform(X_test)

    model = LogisticRegression(
        solver="saga",
        class_weight="balanced",
        max_iter=100,
        tol=0.001,
        random_state=42
    )

    start = time.time()
    model.fit(X_train, y_train)
    training_time = time.time() - start

    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, 1]

    tn, fp, fn, tp = confusion_matrix(
        y_test, predictions
    ).ravel()

    return {
        "Experiment": name,
        "Features": len(features),
        "Accuracy": accuracy_score(y_test, predictions),
        "Precision": precision_score(
            y_test, predictions, zero_division=0
        ),
        "Attack_Recall": recall_score(
            y_test, predictions, zero_division=0
        ),
        "Macro_F1": f1_score(
            y_test, predictions, average="macro",
            zero_division=0
        ),
        "ROC_AUC": roc_auc_score(y_test, probabilities),
        "PR_AUC": average_precision_score(y_test, probabilities),
        "FPR": fp / (fp + tn),
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "TP": tp,
        "Training_Seconds": training_time
    }


def main():
    print("=" * 70)
    print("LOGISTIC REGRESSION FEATURE ABLATION")
    print("=" * 70)

    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)
    shift = pd.read_csv(SHIFT_FILE)

    features = [
        col for col in train.columns
        if col not in ["Label", "Original_Label"]
    ]

    # Select the ten features with the largest benign distribution shifts.
    top_shifted = (
        shift.sort_values("KS_Statistic", ascending=False)
        ["Feature"]
        .head(10)
        .tolist()
    )

    remaining_features = [
        col for col in features
        if col not in top_shifted
    ]

    print("Training rows:", len(train))
    print("Testing rows:", len(test))
    print("Original features:", len(features))
    print("\nFeatures removed:")
    for feature in top_shifted:
        print("-", feature)

    results = []

    print("\nRunning original model...")
    results.append(
        evaluate("Original", train, test, features)
    )

    print("\nRunning reduced-feature model...")
    results.append(
        evaluate(
            "Without_Top_10_Shifted",
            train,
            test,
            remaining_features
        )
    )

    report = pd.DataFrame(results)
    report.to_csv(OUTPUT_FILE, index=False)

    print("\nRESULTS")
    print("-" * 70)

    print(
        report[
            [
                "Experiment",
                "Features",
                "Accuracy",
                "Precision",
                "Attack_Recall",
                "Macro_F1",
                "ROC_AUC",
                "PR_AUC",
                "FPR"
            ]
        ].to_string(index=False)
    )

    print("\nSaved:", OUTPUT_FILE)
    print("=" * 70)


if __name__ == "__main__":
    main()
