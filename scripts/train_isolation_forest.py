
import os
import time
import joblib
import numpy as np
import pandas as pd

from sklearn.impute import SimpleImputer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    roc_auc_score,
    average_precision_score,
    f1_score,
    confusion_matrix
)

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

RANDOM_SEED = 42
CALIBRATION_FPR = 0.05


def main():

    print("=" * 65)
    print("CORRECTED ISOLATION FOREST EXPERIMENT")
    print("=" * 65)

    print("\nLoading corrected datasets...")

    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    X_train = train.drop(
        columns=["Label", "Original_Label"]
    )

    y_train = train["Label"].astype(int)

    X_test = test.drop(
        columns=["Label", "Original_Label"]
    )

    y_test = test["Label"].astype(int)

    if list(X_train.columns) != list(X_test.columns):
        raise ValueError("Training and testing features do not match.")

    if X_train.shape[1] != 78:
        raise ValueError("Expected exactly 78 features.")

    X_train = X_train.replace([np.inf, -np.inf], np.nan)
    X_test = X_test.replace([np.inf, -np.inf], np.nan)

    # Select benign training traffic before fitting imputation.
    benign_mask = y_train.to_numpy() == 0
    X_benign_raw = X_train.loc[benign_mask]

    imputer = SimpleImputer(
        strategy="median",
        keep_empty_features=True
    )

    # Fit imputer using benign training traffic only.
    X_benign = imputer.fit_transform(X_benign_raw)

    # Transform test data using benign-fitted imputation.
    X_test = imputer.transform(X_test)

    rng = np.random.default_rng(RANDOM_SEED)
    indices = rng.permutation(len(X_benign))

    fit_indices = indices[:240000]
    calibration_indices = indices[240000:300000]

    X_fit = X_benign[fit_indices]
    X_calibration = X_benign[calibration_indices]

    print("\nDATASET INFORMATION")
    print(f"Benign training records: {len(X_benign):,}")
    print(f"Benign fitting records: {len(X_fit):,}")
    print(f"Benign calibration records: {len(X_calibration):,}")
    print(f"Testing records: {len(X_test):,}")

    print("\nTraining Isolation Forest...")

    model = IsolationForest(
        n_estimators=100,
        max_samples=256,
        contamination="auto",
        max_features=1.0,
        random_state=RANDOM_SEED,
        n_jobs=2
    )

    start = time.time()
    model.fit(X_fit)
    training_time = time.time() - start

    print(f"Training time: {training_time:.2f} seconds")

    # Lower score_samples values indicate greater abnormality.
    calibration_scores = model.score_samples(X_calibration)

    # Calibrate threshold using benign calibration data only.
    threshold = float(
        np.quantile(calibration_scores, CALIBRATION_FPR)
    )

    test_scores = model.score_samples(X_test)
    anomaly_scores = -test_scores

    predictions = (test_scores < threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    ).ravel()

    fpr = fp / (fp + tn)
    attack_recall = tp / (tp + fn)

    accuracy = accuracy_score(y_test, predictions)
    macro_f1 = f1_score(
        y_test, predictions, average="macro"
    )
    roc_auc = roc_auc_score(y_test, anomaly_scores)
    pr_auc = average_precision_score(y_test, anomaly_scores)

    print("\n" + "=" * 65)
    print("CORRECTED ISOLATION FOREST RESULTS")
    print("=" * 65)

    print(f"Calibration threshold: {threshold:.6f}")
    print(f"Accuracy: {accuracy:.6f}")
    print(f"Attack recall: {attack_recall:.6f}")
    print(f"False-positive rate: {fpr:.6f}")
    print(f"Macro-F1: {macro_f1:.6f}")
    print(f"ROC-AUC: {roc_auc:.6f}")
    print(f"PR-AUC: {pr_auc:.6f}")

    print("\nConfusion Matrix:")
    print(f"True Negatives: {tn:,}")
    print(f"False Positives: {fp:,}")
    print(f"False Negatives: {fn:,}")
    print(f"True Positives: {tp:,}")

    os.makedirs(MODEL_DIR, exist_ok=True)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    model_path = os.path.join(
        MODEL_DIR,
        "isolation_forest_corrected.joblib"
    )

    joblib.dump(
        {
            "model": model,
            "imputer": imputer,
            "threshold": threshold
        },
        model_path
    )

    result = pd.DataFrame([{
        "Model": "Isolation Forest",
        "Accuracy": accuracy,
        "Attack_Recall": attack_recall,
        "Macro_F1": macro_f1,
        "False_Positive_Rate": fpr,
        "ROC_AUC": roc_auc,
        "PR_AUC": pr_auc,
        "Calibration_Threshold": threshold,
        "Calibration_FPR_Target": CALIBRATION_FPR,
        "Training_Time_Seconds": training_time
    }])

    output_path = os.path.join(
        RESULTS_DIR,
        "corrected_isolation_forest_results.csv"
    )

    result.to_csv(output_path, index=False)

    print("\nCorrected model saved:", model_path)
    print("Corrected results saved:", output_path)
    print("\nCORRECTED EXPERIMENT COMPLETED.")


if __name__ == "__main__":
    main()
