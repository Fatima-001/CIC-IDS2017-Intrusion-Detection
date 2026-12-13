
import os
import joblib
import numpy as np
import pandas as pd

from sklearn.metrics import roc_auc_score

from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent.parent

TEST_FILE = os.path.join(
    BASE_DIR, "data", "processed", "test_binary.csv.gz"
)

MODEL_DIR = os.path.join(BASE_DIR, "models")
RESULTS_DIR = os.path.join(BASE_DIR, "results")


def main():
    print("=" * 70)
    print("ATTACK CATEGORY PERFORMANCE ANALYSIS")
    print("=" * 70)

    test = pd.read_csv(TEST_FILE)

    X_test = test.drop(
        columns=["Label", "Original_Label"]
    )

    y_test = test["Label"].astype(int)
    original_labels = test["Original_Label"]

    model_files = {
        "Logistic Regression": "logistic_regression.joblib",
        "Random Forest": "random_forest.joblib"
    }

    all_results = []

    for model_name, filename in model_files.items():

        print(f"\n{'=' * 70}")
        print(model_name)
        print("=" * 70)

        model = joblib.load(
            os.path.join(MODEL_DIR, filename)
        )

        probabilities = model.predict_proba(X_test)[:, 1]
        predictions = model.predict(X_test)

        print("Model class order:", model.classes_)

        print("\nProbability summary:")
        print(pd.Series(probabilities).describe(
            percentiles=[0.10, 0.25, 0.50, 0.75, 0.90, 0.99]
        ))

        print("\nPerformance by original attack category:")

        for label in sorted(original_labels.unique()):

            mask = original_labels == label

            count = int(mask.sum())
            detected = int(
                ((predictions == 1) & mask).sum()
            )

            recall = detected / count

            average_score = float(
                probabilities[mask].mean()
            )

            median_score = float(
                np.median(probabilities[mask])
            )

            print(
                f"{label}: "
                f"records={count:,}, "
                f"detected={detected:,}, "
                f"recall={recall:.4f}, "
                f"mean_attack_score={average_score:.4f}, "
                f"median_score={median_score:.4f}"
            )

            all_results.append({
                "Model": model_name,
                "Original_Label": label,
                "Records": count,
                "Detected": detected,
                "Recall": recall,
                "Mean_Attack_Score": average_score,
                "Median_Attack_Score": median_score
            })

        auc = roc_auc_score(y_test, probabilities)
        print(f"\nOverall ROC-AUC: {auc:.6f}")

    output = pd.DataFrame(all_results)

    output_path = os.path.join(
        RESULTS_DIR,
        "attack_category_performance.csv"
    )

    output.to_csv(output_path, index=False)

    print("\n" + "=" * 70)
    print("DIAGNOSTIC COMPLETED")
    print(f"Report saved: {output_path}")
    print("=" * 70)


if __name__ == "__main__":
    main()
