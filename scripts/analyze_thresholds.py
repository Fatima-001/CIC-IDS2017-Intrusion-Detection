
import os
import time
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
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
    BASE_DIR, "data", "processed", "train_binary_corrected.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary_corrected.csv.gz"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "results", "corrected_threshold_analysis.csv"
)

RANDOM_SEED = 42

THRESHOLDS = [0.10, 0.20, 0.30, 0.40, 0.50]


def calculate_metrics(y_true, probabilities, threshold):
    predictions = (probabilities >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    ).ravel()

    return {
        "Threshold": threshold,
        "Accuracy": accuracy_score(y_true, predictions),
        "Precision": precision_score(
            y_true, predictions, zero_division=0
        ),
        "Attack_Recall": recall_score(
            y_true, predictions, zero_division=0
        ),
        "Macro_F1": f1_score(
            y_true, predictions,
            average="macro",
            zero_division=0
        ),
        "FPR": fp / (fp + tn) if (fp + tn) else 0,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "TP": tp
    }


def main():
    print("=" * 75)
    print("CORRECTED LOGISTIC REGRESSION THRESHOLD ANALYSIS")
    print("=" * 75)

    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    features = [
        col for col in train.columns
        if col not in ["Label", "Original_Label"]
    ]

    X = train[features].replace(
        [np.inf, -np.inf], np.nan
    )

    y = train["Label"]

    X_test = test[features].replace(
        [np.inf, -np.inf], np.nan
    )

    y_test = test["Label"]

    X_fit, X_val, y_fit, y_val = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=RANDOM_SEED,
        stratify=y
    )

    print("Model-training rows:", len(X_fit))
    print("Validation rows:", len(X_val))
    print("Friday test rows:", len(X_test))
    print("Features:", len(features))

    imputer = SimpleImputer(strategy="median")

    X_fit = imputer.fit_transform(X_fit)
    X_val = imputer.transform(X_val)
    X_test = imputer.transform(X_test)

    scaler = StandardScaler()

    X_fit = scaler.fit_transform(X_fit)
    X_val = scaler.transform(X_val)
    X_test = scaler.transform(X_test)

    model = LogisticRegression(
        solver="saga",
        class_weight="balanced",
        max_iter=500,
        tol=0.001,
        random_state=42
    )

    print("\nTraining Logistic Regression...")
    start = time.time()

    model.fit(X_fit, y_fit)

    print("Training time:", round(time.time() - start, 2), "seconds")
    print("Iterations:", model.n_iter_[0])

    val_probabilities = model.predict_proba(X_val)[:, 1]
    test_probabilities = model.predict_proba(X_test)[:, 1]

    validation_results = []

    for threshold in THRESHOLDS:
        result = calculate_metrics(
            y_val, val_probabilities, threshold
        )
        validation_results.append(result)

    target_fpr = 0.05

    validation_table = pd.DataFrame(validation_results)

    selected_row = (
        validation_table
        .assign(FPR_Distance=lambda df: abs(df["FPR"] - target_fpr))
        .sort_values("FPR_Distance")
        .iloc[0]
    )

    selected_threshold = float(selected_row["Threshold"])

    benign_scores = val_probabilities[
        np.asarray(y_val) == 0
    ]

    fpr_threshold = float(
        np.quantile(benign_scores, 1 - target_fpr)
    )

    thresholds_to_test = sorted(
        set(THRESHOLDS + [selected_threshold, fpr_threshold])
    )

    friday_results = []

    for threshold in thresholds_to_test:
        result = calculate_metrics(
            y_test, test_probabilities, threshold
        )

        result["Validation_Selected"] = (
            "Yes" if threshold == selected_threshold
            or threshold == fpr_threshold else "No"
        )

        friday_results.append(result)

    friday_table = pd.DataFrame(friday_results)

    friday_table.to_csv(OUTPUT_FILE, index=False)

    print("\nVALIDATION RESULTS")
    print("-" * 75)

    print(
        validation_table[
            [
                "Threshold",
                "Precision",
                "Attack_Recall",
                "Macro_F1",
                "FPR"
            ]
        ].to_string(index=False)
    )

    print("\nSELECTED THRESHOLDS")
    print("-" * 75)
    print("Threshold closest to 5% validation FPR:", selected_threshold)
    print("Empirical 5% validation FPR threshold:", round(fpr_threshold, 6))

    print("\nFRIDAY TEST RESULTS")
    print("-" * 75)

    print(
        friday_table[
            [
                "Threshold",
                "Precision",
                "Attack_Recall",
                "Macro_F1",
                "FPR",
                "TP",
                "FP",
                "FN"
            ]
        ].to_string(index=False)
    )

    print("\nFriday ROC-AUC:",
          round(roc_auc_score(y_test, test_probabilities), 6))

    print("Friday PR-AUC:",
          round(average_precision_score(y_test, test_probabilities), 6))

    print("\nSaved:", OUTPUT_FILE)
    print("=" * 75)


if __name__ == "__main__":
    main()
