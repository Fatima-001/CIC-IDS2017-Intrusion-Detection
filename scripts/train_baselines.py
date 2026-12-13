
import os
import time
import warnings

import joblib
import numpy as np
import pandas as pd

from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    average_precision_score,
    roc_auc_score,
    classification_report
)

warnings.filterwarnings("default")

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

TRAIN_FILE = os.path.join(
    BASE_DIR, "data", "processed",
    "train_binary_corrected.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed",
    "test_binary_corrected.csv.gz"
)

MODEL_DIR = os.path.join(BASE_DIR, "models")
RESULTS_DIR = os.path.join(BASE_DIR, "results")

os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)


def load_datasets():
    print("Loading corrected training dataset...")
    train = pd.read_csv(TRAIN_FILE)

    print("Loading corrected testing dataset...")
    test = pd.read_csv(TEST_FILE)

    X_train = train.drop(columns=["Label", "Original_Label"])
    y_train = train["Label"].astype(int)

    X_test = test.drop(columns=["Label", "Original_Label"])
    y_test = test["Label"].astype(int)

    if list(X_train.columns) != list(X_test.columns):
        raise ValueError("Training and testing features do not match.")

    if X_train.shape[1] != 78:
        raise ValueError("Expected exactly 78 features.")

    X_train = X_train.replace([np.inf, -np.inf], np.nan)
    X_test = X_test.replace([np.inf, -np.inf], np.nan)

    print("\nCORRECTED DATASET INFORMATION")
    print(f"Training records: {len(X_train):,}")
    print(f"Testing records: {len(X_test):,}")
    print(f"Features: {X_train.shape[1]}")
    print(f"Training missing values: {X_train.isna().sum().sum():,}")
    print(f"Testing missing values: {X_test.isna().sum().sum():,}")

    print("\nTraining class distribution:")
    print(y_train.value_counts().sort_index())

    print("\nTesting class distribution:")
    print(y_test.value_counts().sort_index())

    return X_train, y_train, X_test, y_test


def evaluate_model(name, model, X_test, y_test):
    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, 1]

    tn, fp, fn, tp = confusion_matrix(
        y_test, predictions, labels=[0, 1]
    ).ravel()

    metrics = {
        "Model": name,
        "Accuracy": accuracy_score(y_test, predictions),
        "Precision": precision_score(
            y_test, predictions, zero_division=0
        ),
        "Attack_Recall": recall_score(
            y_test, predictions, zero_division=0
        ),
        "Macro_F1": f1_score(
            y_test, predictions, average="macro"
        ),
        "False_Positive_Rate": fp / (fp + tn),
        "PR_AUC": average_precision_score(y_test, probabilities),
        "ROC_AUC": roc_auc_score(y_test, probabilities)
    }

    print("\n" + "=" * 65)
    print(f"{name} RESULTS")
    print("=" * 65)

    for metric, value in metrics.items():
        if metric != "Model":
            print(f"{metric}: {value:.6f}")

    print("\nConfusion Matrix:")
    print(f"True Negatives:  {tn:,}")
    print(f"False Positives: {fp:,}")
    print(f"False Negatives: {fn:,}")
    print(f"True Positives:  {tp:,}")

    print("\nClassification Report:")
    print(classification_report(
        y_test,
        predictions,
        target_names=["BENIGN", "ATTACK"],
        zero_division=0
    ))

    return metrics


def main():
    print("=" * 65)
    print("CORRECTED CIC-IDS2017 BASELINE MODEL TRAINING")
    print("=" * 65)

    X_train, y_train, X_test, y_test = load_datasets()

    results = []
    training_times = []

    # MODEL 1: LOGISTIC REGRESSION

    print("\nTRAINING MODEL 1: LOGISTIC REGRESSION")

    logistic_model = Pipeline([
        ("imputer", SimpleImputer(
            strategy="median",
            keep_empty_features=True
        )),
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            solver="saga",
            class_weight="balanced",
            max_iter=500,
            tol=0.001,
            random_state=42
        ))
    ])

    start = time.time()
    logistic_model.fit(X_train, y_train)
    logistic_time = time.time() - start

    print(f"\nTraining time: {logistic_time:.2f} seconds")

    results.append(evaluate_model(
        "Logistic Regression",
        logistic_model,
        X_test,
        y_test
    ))

    training_times.append(logistic_time)

    joblib.dump(
        logistic_model,
        os.path.join(MODEL_DIR, "logistic_regression_corrected.joblib")
    )

    # MODEL 2: RANDOM FOREST

    print("\nTRAINING MODEL 2: RANDOM FOREST")

    random_forest = Pipeline([
        ("imputer", SimpleImputer(
            strategy="median",
            keep_empty_features=True
        )),
        ("classifier", RandomForestClassifier(
            n_estimators=30,
            max_depth=16,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=2
        ))
    ])

    start = time.time()
    random_forest.fit(X_train, y_train)
    forest_time = time.time() - start

    print(f"\nTraining time: {forest_time:.2f} seconds")

    results.append(evaluate_model(
        "Random Forest",
        random_forest,
        X_test,
        y_test
    ))

    training_times.append(forest_time)

    joblib.dump(
        random_forest,
        os.path.join(MODEL_DIR, "random_forest_corrected.joblib")
    )

    # SAVE CORRECTED RESULTS

    comparison = pd.DataFrame(results)
    comparison["Training_Time_Seconds"] = training_times

    comparison_file = os.path.join(
        RESULTS_DIR,
        "corrected_baseline_model_comparison.csv"
    )

    comparison.to_csv(comparison_file, index=False)

    print("\n" + "=" * 65)
    print("CORRECTED BASELINE EXPERIMENT COMPLETED")
    print("=" * 65)

    print(comparison.to_string(index=False))

    print(f"\nResults saved: {comparison_file}")
    print("Corrected models saved separately.")
    print("Original models and results preserved.")


if __name__ == "__main__":
    main()
