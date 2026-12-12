
import os
import pandas as pd
import matplotlib.pyplot as plt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
FIGURES = os.path.join(RESULTS, "figures")

os.makedirs(FIGURES, exist_ok=True)


def save_figure(filename):
    plt.tight_layout()
    plt.savefig(
        os.path.join(FIGURES, filename),
        dpi=300,
        bbox_inches="tight"
    )
    plt.close()
    print("Saved:", filename)


# --------------------------------------------------
# FIGURE 1: BASELINE MODEL COMPARISON
# --------------------------------------------------

baseline = pd.read_csv(
    os.path.join(RESULTS, "baseline_model_comparison.csv")
)

isolation = pd.read_csv(
    os.path.join(RESULTS, "isolation_forest_results.csv")
)

models = pd.concat([
    baseline[["Model", "Attack_Recall", "Macro_F1"]],
    isolation[["Model", "Attack_Recall", "Macro_F1"]]
], ignore_index=True)

plt.figure(figsize=(9, 5))

x = range(len(models))
width = 0.35

plt.bar(
    [i - width / 2 for i in x],
    models["Macro_F1"],
    width,
    label="Macro-F1"
)

plt.bar(
    [i + width / 2 for i in x],
    models["Attack_Recall"],
    width,
    label="Attack Recall"
)

plt.xticks(list(x), models["Model"], rotation=10)
plt.ylabel("Score")
plt.title("Baseline Model Performance")
plt.ylim(0, 1)
plt.legend()

save_figure("figure1_baseline_comparison.png")


# --------------------------------------------------
# FIGURE 2: TOP DISTRIBUTION-SHIFTED FEATURES
# --------------------------------------------------

shift = pd.read_csv(
    os.path.join(RESULTS, "distribution_shift_report.csv")
)

top_shift = shift.nlargest(15, "KS_Statistic").sort_values(
    "KS_Statistic"
)

plt.figure(figsize=(10, 7))

plt.barh(
    top_shift["Feature"],
    top_shift["KS_Statistic"]
)

plt.xlabel("Kolmogorov-Smirnov Statistic")
plt.ylabel("Feature")
plt.title("Top 15 Features by Benign Traffic Distribution Shift")

save_figure("figure2_distribution_shift.png")


# --------------------------------------------------
# FIGURE 3: THRESHOLD SENSITIVITY
# --------------------------------------------------

thresholds = pd.read_csv(
    os.path.join(RESULTS, "threshold_analysis.csv")
)

plt.figure(figsize=(8, 5))

plt.plot(
    thresholds["Threshold"],
    thresholds["Precision"],
    marker="o",
    label="Precision"
)

plt.plot(
    thresholds["Threshold"],
    thresholds["Attack_Recall"],
    marker="o",
    label="Attack Recall"
)

plt.plot(
    thresholds["Threshold"],
    thresholds["FPR"],
    marker="o",
    label="False Positive Rate"
)

plt.xlabel("Classification Threshold")
plt.ylabel("Score")
plt.title("Threshold Sensitivity on Friday Test Data")
plt.ylim(0, 1)
plt.legend()

save_figure("figure3_threshold_sensitivity.png")


# --------------------------------------------------
# FIGURE 4: BOT VS PORTSCAN DETECTION
# --------------------------------------------------

categories = pd.read_csv(
    os.path.join(RESULTS, "attack_category_thresholds.csv")
)

plt.figure(figsize=(8, 5))

for category in categories["Attack_Category"].unique():
    subset = categories[
        categories["Attack_Category"] == category
    ].sort_values("Threshold")

    plt.plot(
        subset["Threshold"],
        subset["Recall"],
        marker="o",
        label=category
    )

plt.xlabel("Classification Threshold")
plt.ylabel("Attack Recall")
plt.title("Detection Recall by Unseen Attack Category")
plt.ylim(0, 1)
plt.legend()

save_figure("figure4_attack_category_recall.png")


# --------------------------------------------------
# FIGURE 5: FEATURE ABLATION
# --------------------------------------------------

ablation = pd.read_csv(
    os.path.join(RESULTS, "feature_ablation_results.csv")
)

metrics = ["Attack_Recall", "Macro_F1", "ROC_AUC", "PR_AUC"]

plt.figure(figsize=(10, 5))

x = range(len(metrics))
width = 0.35

plt.bar(
    [i - width / 2 for i in x],
    [ablation.iloc[0][m] for m in metrics],
    width,
    label="Original 78 Features"
)

plt.bar(
    [i + width / 2 for i in x],
    [ablation.iloc[1][m] for m in metrics],
    width,
    label="Reduced 68 Features"
)

plt.xticks(list(x), metrics)
plt.ylabel("Score")
plt.title("Feature Ablation Comparison")
plt.ylim(0, 1)
plt.legend()

save_figure("figure5_feature_ablation.png")


print("\nAll research figures generated successfully.")
print("Figure directory:", FIGURES)
