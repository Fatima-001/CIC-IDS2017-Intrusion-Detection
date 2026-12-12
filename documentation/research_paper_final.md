# Cross-Day Generalization of Machine Learning Models for Network Intrusion Detection: An Evaluation of Distribution Shift and Unseen Attack Detection

## Abstract

Machine-learning-based network intrusion detection systems are often evaluated using randomly partitioned data, which may not reflect performance on traffic collected at a later time. This study evaluates cross-day generalization using CIC-IDS2017. Traffic from Tuesday through Thursday was used for training and the selected Friday morning Bot and Friday afternoon PortScan captures were held out for testing; the separate Friday afternoon DDoS capture was not included. After preprocessing and fingerprint-based overlap checks, the final datasets contained 563,464 training records and 448,042 Friday test records, represented by 78 numerical features. Logistic Regression, Random Forest, and Isolation Forest were evaluated. Benign traffic distribution differences were examined using the two-sample Kolmogorov–Smirnov (KS) statistic. Logistic Regression achieved the strongest supervised baseline results (macro-F1 = 0.7013; attack recall = 0.4206; ROC-AUC = 0.8441). Random Forest and Isolation Forest had very low attack recall under the evaluated configurations. Category-level evaluation showed a marked difference between the two Friday attack categories: at threshold 0.5, Bot recall was 0%, while PortScan recall was 42.56%. In a separate 80/20 training-validation experiment, reducing the threshold to 0.1 increased Bot recall to 25.23% and PortScan recall to 51.75%, but the overall Friday false-positive rate increased to 15.02%. The benign samples also showed measurable distributional differences across capture periods. These findings demonstrate that aggregate metrics can conceal poor detection of particular attack categories. Because the later-day test set also contains attack categories absent from training, the present design does not isolate temporal distribution shift from unseen-attack effects.

**Keywords:** network intrusion detection; cross-day generalization; CIC-IDS2017; distribution shift; unseen attacks; threshold sensitivity.

## 1. Introduction

Network intrusion detection systems (NIDS) seek to identify malicious activity within network traffic. Machine-learning methods can learn statistical patterns from labelled traffic and use those patterns to distinguish benign flows from attacks. Their practical usefulness, however, depends not only on performance within a development dataset but also on how reliably they behave when the traffic environment changes.

A random train-test split can place records from the same capture period, traffic conditions, or attack scenarios in both partitions. Such a split may not represent the challenge of applying a model to traffic collected later. A temporally separated evaluation provides a complementary test of generalization by training on earlier observations and evaluating on a later period.

A second challenge is the detection of attack categories that were not represented as attacks during training. A binary classifier trained on known attacks learns a decision boundary from the available benign and attack examples; this does not guarantee that a different attack category will receive a high attack score. Aggregate attack recall can therefore obscure substantial differences between attack types.

This study uses CIC-IDS2017, a labelled network-flow dataset introduced by Sharafaldin et al. (2018). The experiment trains on Tuesday, Wednesday, and Thursday captures and tests on Friday captures. It examines model performance, benign traffic distribution differences, threshold sensitivity, and category-specific detection for Bot and PortScan. The data were obtained from a third-party Hugging Face mirror; the original dataset description and citation are provided in the references.

The study addresses four research questions:

1. **RQ1:** To what extent do models trained on earlier capture days generalize to network traffic collected on a later day?
2. **RQ2:** What differences can be observed between benign traffic distributions across the training and testing periods?
3. **RQ3:** How effectively do the evaluated models detect attack categories not represented as attacks during training?
4. **RQ4:** How does classification threshold selection affect attack detection and false-positive rates?

The contribution is an empirical, day-separated evaluation combining overall model metrics with benign-distribution and attack-category analyses. The study is deliberately limited in its claims: the design evaluates temporal separation and unseen attack categories together and cannot attribute performance changes to either factor independently.

## 2. Related Work

Sharafaldin et al. (2018) introduced CIC-IDS2017 as a labelled flow dataset containing benign traffic and multiple attack families. Its daily capture structure makes it possible to construct temporally separated experiments rather than relying only on random record-level partitions. The official dataset description lists different attack activity across the weekdays and identifies separate Friday morning Bot, Friday afternoon PortScan, and Friday afternoon DDoS captures. This study uses the first two of those Friday capture files and excludes the separate DDoS file.

Subsequent work has highlighted that CIC-IDS2017 should be used with care. Engelen et al. (2021) examined the dataset's traffic generation, flow construction, feature extraction, and labelling pipeline and reported issues that affected dataset validity. Lanvin et al. (2023) likewise documented labelling and packet-capture problems, including packet duplication and attacks that were not correctly labelled. These studies motivate explicit data-quality checks and careful qualification of results. The present work conducts feature-space fingerprint conflict and train-test overlap checks on the 78 numerical features used by its models. These checks address duplicate feature vectors and inconsistent labels within the selected files; they do not constitute a full reconstruction or independent validation of the original packet captures and labels.

More broadly, cross-dataset generalization research emphasizes that high performance on one benchmark does not necessarily imply reliable performance on a different collection environment. Cantone et al. (2024) explicitly study cross-dataset generalization in network intrusion detection. The present study is narrower: it uses one dataset and a single later-day holdout, so it should be interpreted as a focused within-dataset temporal evaluation rather than a cross-dataset validation.

## 3. Dataset and Experimental Design

### 3.1 Dataset source and selected captures

The experiments use six CIC-IDS2017 CSV captures: Tuesday, Wednesday, Thursday morning, Thursday afternoon, Friday morning, and Friday afternoon. The dataset was obtained from the third-party Hugging Face mirror `c01dsnap/CIC-IDS2017`, rather than downloaded directly from the Canadian Institute for Cybersecurity. The original dataset was introduced by Sharafaldin et al. (2018).

The six selected files contained 2,075,080 raw records before preprocessing. The model feature space comprised 78 numerical traffic features. `Flow ID`, source and destination IP addresses, timestamp, and the label were not included as model features.

### 3.2 Temporal partition

Tuesday, Wednesday, and both Thursday captures were assigned to training. The selected Friday morning Bot capture and Friday afternoon PortScan capture were reserved for testing. The separate Friday afternoon DDoS capture was not included in this study. The raw training and test partitions contained 1,597,580 and 477,500 records, respectively.

The selected Friday test files included Bot (1,966 records) and PortScan (157,877 records) attack records. These categories were not represented as attack classes in the training period. Thus, the Friday evaluation jointly tests later-day traffic and attack categories absent from the training attack examples. It does not isolate the effect of day from the effect of attack novelty.

## 4. Preprocessing and Leakage Audit

### 4.1 Model-feature fingerprint audit

An initial audit had calculated fingerprints using columns beyond the model feature space. This was corrected so that duplicate and overlap checks used the exact 78 numerical features supplied to the models. Infinite values were converted to missing values and the features were represented as `float64` before hashing.

The corrected audit identified 690 feature fingerprints associated with conflicting labels, involving 6,979 raw rows. Conflicting rows were excluded. Test fingerprints also present in training were removed from the test partition after conflict exclusion. The corrected preprocessing removed 5,910 conflicting training rows, 1,069 conflicting test rows, and a further 28,389 overlapping test rows. Verification confirmed zero conflicting fingerprints within either processed partition and zero train-test fingerprint overlap.

### 4.2 Binary labels and class sampling

Original labels were mapped to a binary target: `BENIGN = 0` and all attack categories `= 1`. Benign training records were downsampled using a fixed random seed of 42; attack records were retained. Infinite values were treated as missing. Median imputation was applied within the model pipelines using training data only.

The final processed datasets were:

| Partition | Total records | Benign | Attack |
|---|---:|---:|---:|
| Training | 563,464 | 299,942 | 263,522 |
| Friday test | 448,042 | 288,199 | 159,843 |

The class distribution in this processed training set is a consequence of the downsampling procedure and should not be interpreted as the natural prevalence of attacks in an operational network.

## 5. Models and Evaluation

### 5.1 Supervised baselines

Logistic Regression and Random Forest were trained on the complete corrected training dataset and evaluated on the Friday test set. The final Logistic Regression baseline used a maximum of 500 iterations. The final displayed run completed without a convergence warning. Isolation Forest was evaluated separately as an anomaly-detection baseline, using benign training traffic for fitting and a benign calibration subset to set its anomaly-score threshold.

### 5.2 Metrics

Evaluation included accuracy, precision, attack recall, macro-F1, false-positive rate (FPR), ROC-AUC, PR-AUC, and training time where recorded. Attack recall is the proportion of attack records classified as attacks; FPR is the proportion of benign records incorrectly classified as attacks. Macro-F1 gives equal weight to the F1 scores of the two binary classes. ROC-AUC and PR-AUC assess score ranking across thresholds rather than performance at only one threshold.

### 5.3 Benign distribution comparison

A sample of 20,000 benign records from the training period and 20,000 benign records from Friday was compared across the 78 numerical features using the two-sample Kolmogorov–Smirnov statistic. The largest KS values identify features whose sampled empirical distributions differ most. These statistics are descriptive; they do not establish that the differences caused model errors. Correlated and overlapping features also mean that the largest values should not be treated as independent findings.

### 5.4 Threshold sensitivity and attack-category analysis

A separate Logistic Regression experiment used a stratified 80/20 split of the corrected training data. The model was fitted on the 80% subset; validation data were used for threshold selection; Friday remained the held-out test set. Thresholds of 0.1 to 0.5 were evaluated, together with an empirical threshold of 0.542276 selected from the validation benign-score distribution to target approximately 5% validation FPR.

This threshold model is a separate experiment from the full-training baseline. Its Friday metrics must not be presented as a direct improvement over the baseline model. The same 80/20 split and model configuration were used to score Friday attack categories separately.

## 6. Results

### 6.1 Baseline model comparison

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

Logistic Regression produced the strongest supervised baseline result. Its confusion matrix was TN = 276,027, FP = 12,172, FN = 92,607, and TP = 67,236. Random Forest produced TN = 287,914, FP = 285, FN = 159,691, and TP = 152. Its very low FPR therefore came with almost no attack detection.

![Figure 1. Corrected baseline performance on the selected Friday test set.](figures/figure1_corrected_baselines.png)

**Figure 1.** Corrected full-training baseline comparison using macro-F1 and attack recall.

### 6.2 Isolation Forest

| Metric | Isolation Forest |
|---|---:|
| Accuracy | 0.605881 |
| Attack recall | 0.000719 |
| Macro-F1 | 0.377900 |
| FPR | 0.058480 |
| ROC-AUC | 0.436682 |
| PR-AUC | 0.310211 |
| Training time (s) | 0.66 |

Isolation Forest detected only 115 of the 159,843 Friday attack records at its calibrated threshold. Its low attack recall and FPR above 5% indicate weak performance under this configuration. The corrected implementation fitted the imputer on benign training traffic only; this methodological detail should be retained when reproducing the experiment.

### 6.3 Benign traffic distribution differences

The largest observed KS statistics were:

| Feature | KS statistic |
|---|---:|
| Fwd Packet Length Mean | 0.1024 |
| Fwd Packet Length Max | 0.1023 |
| Total Length of Fwd Packets | 0.1020 |
| Average Packet Size | 0.0960 |
| Packet Length Mean | 0.0947 |
| Flow Duration | 0.0923 |

These values indicate differences between the sampled benign distributions. Several leading features describe related packet-length characteristics. The results are evidence of distributional differences in the sampled periods, not evidence that these differences alone explain the classifiers' Friday errors.

![Figure 2. Largest benign-traffic distribution differences.](figures/figure2_benign_distribution_shift.png)

**Figure 2.** Top 15 features with the largest observed benign traffic distribution differences between the training period and Friday.

### 6.4 Threshold sensitivity

| Threshold | Precision | Attack recall | Macro-F1 | FPR |
|---:|---:|---:|---:|---:|
| 0.100000 | 0.655107 | 0.514223 | 0.689099 | 0.150150 |
| 0.200000 | 0.717223 | 0.448234 | 0.684349 | 0.098016 |
| 0.300000 | 0.751142 | 0.443510 | 0.691271 | 0.081496 |
| 0.400000 | 0.789739 | 0.431517 | 0.694879 | 0.063720 |
| 0.500000 | 0.842567 | 0.420369 | 0.700322 | 0.043564 |
| 0.542276 | 0.856998 | 0.417028 | 0.701316 | 0.038595 |

The empirical validation threshold of 0.542276 produced a Friday FPR of 3.86%, compared with 4.36% at 0.5, while attack recall decreased slightly from 42.04% to 41.70%. Lowering the threshold to 0.1 raised attack recall to 51.42%, but increased FPR to 15.02%. This demonstrates a clear operating-point trade-off rather than a universally optimal threshold.

![Figure 3. Threshold sensitivity on the selected Friday test set.](figures/figure3_corrected_threshold_sensitivity.png)

**Figure 3.** Precision, attack recall, and false-positive rate across thresholds in the separate 80/20 experiment.

The threshold model's Friday ROC-AUC was 0.840311 and PR-AUC was 0.705692. These score-based metrics belong to the 80/20 threshold experiment.

### 6.5 Friday attack-category results

| Attack category | Records | Recall at 0.5 | Recall at 0.1 |
|---|---:|---:|---:|
| Bot | 1,966 | 0.000000 | 0.252289 |
| PortScan | 157,877 | 0.425603 | 0.517485 |

At threshold 0.5, the model detected none of the 1,966 Bot records and detected 67,193 of 157,877 PortScan records. At threshold 0.1, Bot recall increased to 25.23% (496 detections), while PortScan recall increased to 51.75% (81,699 detections). At threshold 0.542276, Bot recall remained zero and PortScan recall was 42.22%.

The Bot mean attack score was 0.034132, substantially below the PortScan mean score of 0.367399. This descriptive score difference is consistent with the observed recall gap. It does not establish why Bot records receive low scores.

![Figure 4. Bot and PortScan recall across thresholds.](figures/figure4_corrected_attack_category_recall.png)

**Figure 4.** Category-specific recall for the two selected Friday attack categories.

### 6.6 Exploratory feature ablation

An earlier exploratory experiment removed the ten features with the largest observed distribution-shift statistics. It reported only small changes in accuracy, attack recall, macro-F1, ROC-AUC, PR-AUC, and FPR. However, this experiment used an earlier Logistic Regression configuration with a different iteration limit and is not a controlled comparison against the final corrected baseline. It is therefore excluded from the primary evidence and should be treated only as exploratory context.

![Figure 5. Exploratory feature ablation.](figures/figure5_exploratory_ablation.png)

**Figure 5.** Exploratory ablation from the earlier model configuration; not a final controlled comparison and not part of the primary findings.

## 7. Discussion

The results show that the evaluated models behaved very differently on the later-day test set. Logistic Regression was the strongest supervised baseline by macro-F1, ROC-AUC, and PR-AUC, but its attack recall remained 42.06%. Random Forest's very low FPR did not represent useful attack detection: it identified only 152 attack records. Isolation Forest also had very low attack recall under the selected calibration procedure.

The category-level results reveal a weakness that aggregate metrics alone would not communicate. PortScan received materially higher scores and recall than Bot. At the conventional 0.5 threshold, Bot recall was zero, even though overall attack recall was approximately 42% in the separate threshold experiment. Lowering the threshold recovered some Bot records but increased false alarms across benign traffic. Thus, threshold adjustment alone did not resolve the unseen-category detection problem.

The benign KS analysis indicates that some traffic-feature distributions differed between the earlier and Friday periods. However, the design also changes attack composition: Bot and PortScan were not represented as attack categories during training. Since the study uses a single later-day holdout containing these categories, it cannot determine how much of the performance degradation is attributable to benign traffic drift, unseen attacks, or other differences in the Friday data. The feature ablation result does not provide evidence that removing the most shifted features materially solves the problem.

## 8. Limitations

Several limitations constrain interpretation:

1. **Single temporal holdout:** only Friday was used as the later-day test period. Results may not generalize to other days, network environments, or datasets.
2. **Confounded generalization factors:** temporal separation and unseen attack categories occur together. Their independent effects are not identified.
3. **Dataset provenance:** the CSV files were obtained from a third-party Hugging Face mirror, not downloaded directly from the original dataset provider. The source and file integrity should be disclosed.
4. **Training class sampling:** benign training records were downsampled, changing the class distribution relative to the raw captures.
5. **Sampled distribution analysis:** the KS analysis used 20,000 benign records per period and describes the sampled distributions.
6. **Feature dependence:** several leading KS features are correlated or represent overlapping traffic characteristics.
7. **Threshold experiment separation:** threshold-sensitivity results come from a model trained on 80% of the training data and should not be directly compared with the full-training baseline.
8. **Exploratory ablation:** the earlier feature-ablation experiment used a different model configuration and is not a final controlled result.
9. **No causal explanation:** coefficient-based feature contributions and score differences are diagnostic associations, not causal explanations.

## 9. Conclusion

This study evaluated three machine-learning approaches under a day-separated CIC-IDS2017 design. Logistic Regression achieved the strongest supervised baseline performance, but its Friday attack recall was limited. Random Forest and Isolation Forest detected very few attacks under their evaluated configurations. The separate threshold experiment showed that lowering the decision threshold improved overall and category-level attack recall at the cost of a higher false-positive rate. Most notably, Bot detection remained substantially weaker than PortScan detection, including zero Bot recall at thresholds of 0.5 and 0.542276.

The benign traffic analysis identified distributional differences between sampled training-period and Friday traffic, but the study does not establish that these differences caused the observed errors. Because Friday also contains attack categories absent from training, the experiment demonstrates limited cross-day and unseen-attack generalization under this specific design rather than isolating a single cause. Future work should use multiple temporal holdouts, separate experiments for known and unseen attack categories, and additional datasets or network environments to test whether these findings persist.

## References

1. Sharafaldin, I., Habibi Lashkari, A., & Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization. *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP)*, 108–116. https://doi.org/10.5220/0006639801080116
2. Engelen, G., Rimmer, V., & Joosen, W. (2021). Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study. *2021 IEEE Security and Privacy Workshops (SPW)*, 7–12. https://doi.org/10.1109/SPW53761.2021.00009
3. Lanvin, M., Gimenez, P. F., Han, Y., Majorczyk, F., Mé, L., & Totel, É. (2023). Errors in the CICIDS2017 Dataset and the Significant Differences in Detection Performances It Makes. In *Risks and Security of Internet and Systems* (LNCS 13857), 18–33. https://doi.org/10.1007/978-3-031-31108-6_2
4. Cantone, M., Marrocco, C., & Bria, A. (2024). Machine Learning in Network Intrusion Detection: A Cross-Dataset Generalization Study. *IEEE Access*. https://doi.org/10.1109/ACCESS.2024.3472907
5. Canadian Institute for Cybersecurity. (2017). *Intrusion Detection Evaluation Dataset (CIC-IDS2017).* University of New Brunswick. https://www.unb.ca/cic/datasets/ids-2017.html

**Dataset provenance note:** The experiments used the third-party Hugging Face mirror `c01dsnap/CIC-IDS2017`. The Canadian Institute for Cybersecurity page is cited for the original dataset description and capture schedule; it is not claimed as the direct download source for the files used here.
