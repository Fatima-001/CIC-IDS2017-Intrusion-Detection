
import os
import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import (
    roc_auc_score,
    average_precision_score,
    recall_score,
    f1_score
)

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

TRAIN_FILE = os.path.join(
    BASE_DIR, "data", "processed", "train_binary.csv.gz"
)

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary.csv.gz"
)

MODEL_DIR = os.path.join(BASE_DIR, "models")

SAMPLE_PER_CLASS = 20000
RANDOM_SEED = 42


def make_sample(data, label_column="Label"):
    parts = []

    for label in sorted(data[label_column].unique()):
        group = data[data[label_column] == label]

        parts.append(
            group.sample(
                n=min(SAMPLE_PER_CLASS, len(group)),
                random_state=RANDOM_SEED
            )
        )

    return pd.concat(parts).sample(
        frac=1,
        random_state=RANDOM_SEED
    )


def prepare(data):
    X = data.drop(columns=["Label", "Original_Label"])
    y = data["Label"].astype(int)

    X = X.replace([np.inf, -np.inf], np.nan)

    return X, y


def evaluate(model, name, split, X, y):
    probabilities = model.predict_proba(X)[:, 1]
    predictions = (probabilities >= 0.5).astype(int)

    print(f"\n{name} — {split}")
    print("-" * 55)
    print(f"ROC-AUC: {roc_auc_score(y, probabilities):.6f}")
    print(f"PR-AUC: {average_precision_score(y, probabilities):.6f}")
    print(f"Attack recall at 0.5: {recall_score(y, predictions):.6f}")
    print(f"Macro-F1 at 0.5: {f1_score(y, predictions, average='macro'):.6f}")
    print(f"Mean score for BENIGN: {probabilities[y.to_numpy() == 0].mean():.6f}")
    print(f"Mean score for ATTACK: {probabilities[y.to_numpy() == 1].mean():.6f}")

    return probabilities


def main():
    print("=" * 65)
    print("MODEL GENERALIZATION DIAGNOSTIC")
    print("=" * 65)

    print("\nLoading datasets...")
    train = pd.read_csv(TRAIN_FILE)
    test = pd.read_csv(TEST_FILE)

    train_sample = make_sample(train)
    test_sample = make_sample(test)

    X_train, y_train = prepare(train_sample)
    X_test, y_test = prepare(test_sample)

    print(f"Training diagnostic sample: {len(X_train):,}")
    print(f"Testing diagnostic sample: {len(X_test):,}")

    models = {
        "Logistic Regression": "logistic_regression.joblib",
        "Random Forest": "random_forest.joblib"
    }

    for name, filename in models.items():
        print("\n" + "=" * 65)
        print(name)
        print("=" * 65)

        model = joblib.load(
            os.path.join(MODEL_DIR, filename)
        )

        evaluate(
            model, name, "TRAINING SAMPLE", X_train, y_train
        )

        evaluate(
            model, name, "TESTING SAMPLE", X_test, y_test
        )

    print("\n" + "=" * 65)
    print("DIAGNOSTIC COMPLETED")
    print("=" * 65)


if __name__ == "__main__":
    main()
