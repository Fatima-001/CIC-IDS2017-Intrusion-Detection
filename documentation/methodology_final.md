# Research Methodology

## 1. Research title

**Cross-Day Generalization of Machine Learning Models for Network Intrusion Detection: An Evaluation of Distribution Shift and Unseen Attack Detection**

## 2. Objective and research questions

The study evaluates whether models trained on earlier CIC-IDS2017 capture days generalize to a later-day test period. It examines benign traffic distribution differences, unseen attack-category detection, and threshold sensitivity.

- **RQ1:** To what extent do models trained on earlier capture days detect attacks in the selected Friday Bot and PortScan captures?
- **RQ2:** What differences are observed between benign traffic distributions across the training and testing periods?
- **RQ3:** How effectively are attack categories absent as attacks during training detected?
- **RQ4:** How does the classification threshold affect attack recall and false-positive rate?

## 3. Dataset and provenance

Six CSV files were used: Tuesday, Wednesday, Thursday morning, Thursday afternoon, the selected Friday morning Bot capture and Friday afternoon PortScan capture. The files were obtained from the third-party Hugging Face mirror `c01dsnap/CIC-IDS2017`. The original dataset was introduced by Sharafaldin et al. (2018). The six selected files contained 2,075,080 raw records.

The model feature space consisted of 78 numerical features. `Flow ID`, source IP, destination IP, timestamp, and label were excluded from the model features.

## 4. Temporal design

Training data comprised Tuesday, Wednesday, and both Thursday captures. The selected Friday morning Bot capture and Friday afternoon PortScan capture were reserved for testing; the separate Friday afternoon DDoS capture was excluded. Raw training and test sizes were 1,597,580 and 477,500 records.

Friday contained Bot (1,966) and PortScan (157,877) records; these were not represented as attack categories in the training period. The design therefore evaluates temporal generalization and unseen attack categories together. It cannot identify their independent effects.

## 5. Preprocessing and fingerprint audit

An initial fingerprint audit included columns outside the model feature set. The corrected audit used exactly the 78 numerical model features, after replacing positive and negative infinity with missing values and casting values to `float64`.

The audit identified 690 fingerprints with conflicting labels, involving 6,979 raw rows. These conflicting rows were excluded. Test fingerprints also present in training were removed after conflict exclusion. Corrected preprocessing removed 5,910 conflicting training rows, 1,069 conflicting test rows, and 28,389 additional overlapping test rows.

The processed labels were mapped to `BENIGN = 0` and all attack categories to `ATTACK = 1`. Benign training records were downsampled with fixed random seed 42; attack records were retained. Median imputation was fitted on the applicable training data only.

| Partition | Records | Benign | Attack |
|---|---:|---:|---:|
| Training | 563,464 | 299,942 | 263,522 |
| Friday test | 448,042 | 288,199 | 159,843 |

The verification script confirmed 78 features, no invalid binary labels, no conflicting fingerprints within either processed split, and no fingerprint overlap between the processed training and test sets.

## 6. Models

- **Logistic Regression:** supervised binary baseline, final baseline rerun with maximum iterations set to 500.
- **Random Forest:** supervised binary baseline.
- **Isolation Forest:** separate anomaly-detection baseline trained on benign traffic. Its corrected implementation fitted median imputation on benign training traffic only, used 240,000 benign records for fitting, and used the remaining 59,942 benign records for calibration. The threshold was the fifth percentile of calibration `score_samples`, where lower scores indicate greater anomaly.

## 7. Evaluation metrics

Accuracy, precision, attack recall, macro-F1, false-positive rate, ROC-AUC, PR-AUC, and training time were recorded where applicable. Confusion matrices were also retained. ROC-AUC and PR-AUC describe ranking performance over thresholds; precision, recall, FPR, and macro-F1 depend on the selected operating threshold.

## 8. Benign distribution analysis

A sample of 20,000 benign records from the training period and 20,000 benign records from Friday was compared across the 78 numerical features using the two-sample Kolmogorov–Smirnov statistic. The statistic describes the maximum distance between the empirical cumulative distributions. It is interpreted as evidence of sampled distributional differences, not proof of a causal relationship with model errors.

## 9. Threshold and attack-category experiment

A separate Logistic Regression model used a stratified 80/20 split of the corrected training data. The model was fitted on the 80% training subset. Validation data were used to evaluate thresholds 0.1, 0.2, 0.3, 0.4, and 0.5 and to derive an empirical threshold intended to target 5% validation FPR. The empirical threshold was 0.542276. The model was then evaluated on the Friday test set.

The same split and model configuration were used to evaluate Bot and PortScan records separately. These results are separate from the full-training baseline comparison and must not be presented as a direct improvement over it.

## 10. Exploratory feature ablation

An earlier ablation removed the ten features with the largest observed benign distribution-shift statistics. Because that experiment used an earlier Logistic Regression configuration and was not rerun as a controlled comparison with the final corrected baseline, it is retained as exploratory context only and excluded from the primary results.

## 11. Limitations

- Only one later-day holdout (Friday) was used.
- Temporal shift and unseen attack categories are confounded in the test design.
- Benign training downsampling changes the training class distribution.
- The KS comparison used 20,000 benign records per period.
- Features may be correlated or redundant.
- The source files came from a third-party mirror.
- Threshold analysis used a separate 80/20 training-validation experiment.
- Feature contributions are diagnostic associations, not causal explanations.


**Friday capture scope:** The study uses the Friday morning Bot capture and Friday afternoon PortScan capture. CIC-IDS2017 also provides a separate Friday afternoon DDoS capture, which was not included in the six selected CSV files used here.
