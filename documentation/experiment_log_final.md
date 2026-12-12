# Experiment Log

## Project
Cross-Day Generalization of Machine Learning Models for Network Intrusion Detection: An Evaluation of Distribution Shift and Unseen Attack Detection

## Dataset and split
- Dataset: CIC-IDS2017 CSV files obtained from third-party Hugging Face mirror `c01dsnap/CIC-IDS2017`.
- Training captures: Tuesday, Wednesday, Thursday morning, Thursday afternoon.
- Test captures: the selected Friday morning Bot capture and Friday afternoon PortScan capture.
- Raw training rows: 1,597,580.
- Raw test rows: 477,500.
- Model features: 78 numerical features.
- Binary task: BENIGN = 0; ATTACK = 1.

## Corrected fingerprint audit and preprocessing
An earlier fingerprint audit included columns outside the model feature space. The corrected audit uses exactly the 78 numerical features, after infinity-to-missing conversion and float64 casting.
- Conflicting fingerprints: 690.
- Raw rows associated with conflicting labels: 6,979.
- Conflicting training rows excluded: 5,910.
- Conflicting test rows excluded: 1,069.
- Additional overlapping test rows excluded after conflict removal: 28,389.
- Final train: 563,464 rows (299,942 benign; 263,522 attack).
- Final test: 448,042 rows (288,199 benign; 159,843 attack).
- Verification: zero within-split conflicting fingerprints and zero train-test fingerprint overlap.

## Completed corrected experiments

### 1. Baseline models
Final corrected Logistic Regression and Random Forest results:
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

### 2. Isolation Forest
Corrected implementation used benign-only imputer fitting, 240,000 benign fitting records, 59,942 benign calibration records, and a fifth-percentile calibration score threshold.
- Accuracy: 0.605881
- Attack recall: 0.000719
- Macro-F1: 0.377900
- FPR: 0.058480
- ROC-AUC: 0.436682
- PR-AUC: 0.310211
- Training time: 0.66 seconds
- Confusion matrix: TN 271,345; FP 16,854; FN 159,728; TP 115.

### 3. Benign traffic distribution comparison
Two samples of 20,000 benign records (training period and Friday) were compared over 78 features using the two-sample KS statistic. Largest observed statistics: Fwd Packet Length Mean 0.1024; Fwd Packet Length Max 0.1023; Total Length of Fwd Packets 0.1020; Average Packet Size 0.0960; Packet Length Mean 0.0947; Flow Duration 0.0923.

### 4. Threshold sensitivity
Separate stratified 80/20 train-validation experiment; threshold chosen using validation only. Empirical approximately 5% validation-FPR threshold: 0.542276. Friday results:
| Threshold | Precision | Attack recall | Macro-F1 | FPR |
|---:|---:|---:|---:|---:|
| 0.1 | 0.655107 | 0.514223 | 0.689099 | 0.150150 |
| 0.2 | 0.717223 | 0.448234 | 0.684349 | 0.098016 |
| 0.3 | 0.751142 | 0.443510 | 0.691271 | 0.081496 |
| 0.4 | 0.789739 | 0.431517 | 0.694879 | 0.063720 |
| 0.5 | 0.842567 | 0.420369 | 0.700322 | 0.043564 |
| 0.542276 | 0.856998 | 0.417028 | 0.701316 | 0.038595 |
- Friday ROC-AUC: 0.840311.
- Friday PR-AUC: 0.705692.

### 5. Friday attack-category threshold analysis
| Category | Threshold | Records | Detected | Missed | Recall |
|---|---:|---:|---:|---:|---:|
| Bot | 0.10 | 1,966 | 496 | 1,470 | 0.252289 |
| Bot | 0.20 | 1,966 | 2 | 1,964 | 0.001017 |
| Bot | 0.30 | 1,966 | 2 | 1,964 | 0.001017 |
| Bot | 0.40 | 1,966 | 0 | 1,966 | 0.000000 |
| Bot | 0.50 | 1,966 | 0 | 1,966 | 0.000000 |
| Bot | 0.542276 | 1,966 | 0 | 1,966 | 0.000000 |
| PortScan | 0.10 | 157,877 | 81,699 | 76,178 | 0.517485 |
| PortScan | 0.20 | 157,877 | 71,645 | 86,232 | 0.453803 |
| PortScan | 0.30 | 157,877 | 70,890 | 86,987 | 0.449020 |
| PortScan | 0.40 | 157,877 | 68,975 | 88,902 | 0.436891 |
| PortScan | 0.50 | 157,877 | 67,193 | 90,684 | 0.425603 |
| PortScan | 0.542276 | 157,877 | 66,659 | 91,218 | 0.422221 |

Mean score: Bot 0.034132; PortScan 0.367399.

## Exploratory result retained with caveat
An earlier feature-ablation experiment removed ten highly shifted features. It used an earlier Logistic Regression configuration and is not a controlled comparison with the final corrected baseline. It must remain labelled exploratory and should not be included as a primary result.

## Interpretation and limitations
- The final design uses one later-day holdout only.
- Temporal change and unseen attack categories are confounded.
- Benign downsampling changes training class proportions.
- KS statistics describe sampled distributions and do not establish causation.
- Feature-level contributions are diagnostic associations, not causal explanations.
- Threshold results use a separate 80/20 training-validation experiment and are not directly comparable with full-training baseline results.

## Status
Core experiments and corrected dataset verification are complete. The research paper, methodology, results summary, and experiment log have been consolidated. No additional model-training run is required to report the results currently documented.


**Friday capture scope:** The study uses the Friday morning Bot capture and Friday afternoon PortScan capture. CIC-IDS2017 also provides a separate Friday afternoon DDoS capture, which was not included in the six selected CSV files used here.
