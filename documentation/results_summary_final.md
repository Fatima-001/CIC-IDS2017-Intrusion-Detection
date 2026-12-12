# Research Results Summary

## Final corrected dataset

| Partition | Records | Benign | Attack |
|---|---:|---:|---:|
| Training | 563,464 | 299,942 | 263,522 |
| Friday test | 448,042 | 288,199 | 159,843 |

The corrected fingerprint audit used the exact 78 numerical model features. It found 690 conflicting fingerprints (6,979 raw rows). After excluding conflicts and test overlaps, verification reported zero within-split conflicting fingerprints and zero train-test fingerprint overlap.

## 1. Full-training baseline comparison

| Metric | Logistic Regression | Random Forest |
|---|---:|---:|
| Accuracy | 0.766140 | 0.642944 |
| Precision | 0.846716 | 0.347826 |
| Attack recall | 0.420638 | 0.000951 |
| Macro-F1 | 0.701266 | 0.392240 |
| FPR | 0.042235 | 0.000989 |
| PR-AUC | 0.710843 | 0.503459 |
| ROC-AUC | 0.844107 | 0.467504 |
| Training time (s) | 413.62 | 47.86 |

**Logistic Regression confusion matrix:** TN 276,027; FP 12,172; FN 92,607; TP 67,236.

**Random Forest confusion matrix:** TN 287,914; FP 285; FN 159,691; TP 152.

Logistic Regression was the strongest supervised baseline. Random Forest's very low FPR was accompanied by extremely low attack recall.

## 2. Isolation Forest

| Metric | Result |
|---|---:|
| Accuracy | 0.605881 |
| Attack recall | 0.000719 |
| Macro-F1 | 0.377900 |
| FPR | 0.058480 |
| ROC-AUC | 0.436682 |
| PR-AUC | 0.310211 |
| Training time (s) | 0.66 |

Confusion matrix: TN 271,345; FP 16,854; FN 159,728; TP 115.

The corrected Isolation Forest fitted its imputer on benign training traffic only. Its attack recall was approximately 0.072%.

## 3. Threshold sensitivity (separate 80/20 experiment)

| Threshold | Precision | Attack recall | Macro-F1 | FPR |
|---:|---:|---:|---:|---:|
| 0.100000 | 0.655107 | 0.514223 | 0.689099 | 0.150150 |
| 0.200000 | 0.717223 | 0.448234 | 0.684349 | 0.098016 |
| 0.300000 | 0.751142 | 0.443510 | 0.691271 | 0.081496 |
| 0.400000 | 0.789739 | 0.431517 | 0.694879 | 0.063720 |
| 0.500000 | 0.842567 | 0.420369 | 0.700322 | 0.043564 |
| 0.542276 | 0.856998 | 0.417028 | 0.701316 | 0.038595 |

Friday ROC-AUC = 0.840311; PR-AUC = 0.705692. The 0.542276 threshold was selected from validation benign scores to target approximately 5% validation FPR. These results must not be directly compared with the full-training baseline.

## 4. Attack-category performance

Friday test category totals: Bot 1,966; PortScan 157,877.

| Category | Threshold | Detected | Missed | Recall |
|---|---:|---:|---:|---:|
| Bot | 0.10 | 496 | 1,470 | 0.252289 |
| Bot | 0.20 | 2 | 1,964 | 0.001017 |
| Bot | 0.30 | 2 | 1,964 | 0.001017 |
| Bot | 0.40 | 0 | 1,966 | 0.000000 |
| Bot | 0.50 | 0 | 1,966 | 0.000000 |
| Bot | 0.542276 | 0 | 1,966 | 0.000000 |
| PortScan | 0.10 | 81,699 | 76,178 | 0.517485 |
| PortScan | 0.20 | 71,645 | 86,232 | 0.453803 |
| PortScan | 0.30 | 70,890 | 86,987 | 0.449020 |
| PortScan | 0.40 | 68,975 | 88,902 | 0.436891 |
| PortScan | 0.50 | 67,193 | 90,684 | 0.425603 |
| PortScan | 0.542276 | 66,659 | 91,218 | 0.422221 |

Mean attack scores: Bot 0.034132; PortScan 0.367399. These are descriptive score summaries, not causal explanations.

## 5. Benign distribution shift

Two samples of 20,000 benign records (training period and Friday) were compared using the two-sample KS statistic over 78 numerical features.

| Feature | KS statistic |
|---|---:|
| Fwd Packet Length Mean | 0.1024 |
| Fwd Packet Length Max | 0.1023 |
| Total Length of Fwd Packets | 0.1020 |
| Average Packet Size | 0.0960 |
| Packet Length Mean | 0.0947 |
| Flow Duration | 0.0923 |

These indicate sampled distributional differences. Correlation and overlap among features should be considered; the results do not establish that shift caused classification errors.

## 6. Exploratory ablation (not a primary result)

The earlier 78-versus-68-feature comparison used a different Logistic Regression configuration and is not a controlled rerun of the final corrected baseline. It is excluded from the primary evidence. The earlier metrics were: accuracy 0.7290 versus 0.7306; attack recall 0.3234 versus 0.3280; macro-F1 0.6395 versus 0.6425; ROC-AUC 0.7812 versus 0.7813; PR-AUC 0.6171 versus 0.6175; FPR 0.0461 versus 0.0461.

## Main interpretation

Logistic Regression provided the strongest baseline, but its attack recall remained limited. Bot detection was substantially weaker than PortScan detection. Threshold reduction recovered some Bot and PortScan records but raised the overall Friday FPR. The benign KS results establish observed distributional differences in the sampled traffic, not their causal role. The study cannot isolate cross-day shift from unseen attack-category effects because both occur in the single Friday holdout.


**Friday capture scope:** The study uses the Friday morning Bot capture and Friday afternoon PortScan capture. CIC-IDS2017 also provides a separate Friday afternoon DDoS capture, which was not included in the six selected CSV files used here.
