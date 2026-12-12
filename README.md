# Cross-Day Generalization of Machine Learning Models for Network Intrusion Detection

**Research focus:** Distribution Shift and Unseen Attack Detection

## Overview

This research investigates how well machine learning models trained on earlier network traffic generalize to a later, unseen evaluation period using the CIC-IDS2017 intrusion detection dataset.

The study examines the impact of distribution differences between training and testing traffic, evaluates supervised and unsupervised learning approaches, and investigates how classification thresholds affect attack detection performance.

## Research Question

To what extent do machine learning models trained on earlier-day network traffic generalize to a later-day test set, particularly when the evaluation data contains attack categories absent from training?

## Dataset

This study uses the CIC-IDS2017 dataset.

The dataset files were obtained from a third-party Hugging Face mirror:

https://huggingface.co/datasets/c01dsnap/CIC-IDS2017

Original dataset reference:

Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.* ICISSP. https://doi.org/10.5220/0006639801080116

### Experimental split

- **Training:** Tuesday, Wednesday, and Thursday traffic.
- **Testing:** Friday morning Bot traffic and Friday afternoon PortScan traffic.
- **Features:** 78 numerical model features.
- **Task:** Binary classification (Benign vs. Attack).

The raw and processed datasets are not included in this repository. Users must obtain the dataset separately and follow its applicable terms of use.

## Data Quality and Leakage Auditing

A data-quality and leakage-auditing procedure was conducted before the final experiments.

The audit included:

- Duplicate-record investigation.
- Conflicting-label fingerprint detection.
- Train-test overlap investigation.
- Removal of conflicting records.
- Removal of overlapping test records.
- Verification of the corrected datasets.

The final corrected datasets contained:

| Split | Records |
|---|---:|
| Training | 563,464 |
| Testing | 448,042 |

The corrected datasets were verified to have no remaining within-split conflicting fingerprints and no train-test overlap under the applied fingerprinting procedure.

## Models Evaluated

The research evaluates three approaches:

1. Logistic Regression
2. Random Forest
3. Isolation Forest

The study also investigates classification threshold sensitivity and the detection performance of individual attack categories.

## Key Results

### Corrected baseline experiments

| Model | Accuracy | Attack Recall | Macro-F1 |
|---|---:|---:|---:|
| Logistic Regression | 0.7661 | 0.4206 | 0.7013 |
| Random Forest | 0.6429 | 0.0010 | 0.3922 |
| Isolation Forest | 0.6059 | 0.0007 | 0.3779 |

Logistic Regression achieved the strongest overall results among the evaluated baseline models.

However, the results also demonstrate that accuracy alone is insufficient for evaluating intrusion detection systems, particularly when attack detection and false-positive rates are important.

### Threshold analysis

A separate threshold experiment investigated the trade-off between attack recall, precision, and false-positive rate.

Lowering the classification threshold improved detection of some attack traffic but also increased false positives.

The Bot category remained particularly difficult to detect at higher thresholds.

## Distribution Shift Analysis

The study compares benign training and Friday test traffic across the 78 model features using the Kolmogorov-Smirnov statistic.

The analysis identifies differences in several network traffic characteristics, including forward packet lengths, total forward packet lengths, average packet size, and flow duration.

## Important Limitations

- The Friday test set contains attack categories not represented in the training data.
- The Friday holdout combines temporal separation and unseen attack categories.
- Consequently, performance degradation cannot be attributed solely to day-based distribution shift.
- The evaluation uses one Friday holdout and does not establish generalization across multiple independent temporal test periods.
- The feature-ablation experiment is exploratory and should not be interpreted as definitive evidence of feature causality.

These limitations are considered when interpreting the experimental findings.

## Repository Structure

```text
CIC_IDS2017_Project/
│
├── scripts/
│   ├── Data inspection and preprocessing
│   ├── Data quality and leakage auditing
│   ├── Model training and evaluation
│   └── Distribution shift and threshold analysis
│
├── documentation/
│   ├── research_paper_final.md
│   ├── methodology_final.md
│   ├── results_summary_final.md
│   ├── experiment_log_final.md
│   ├── reproducibility_checklist.md
│   └── figures/
│
├── results/
│   └── Selected experimental result tables
│
├── requirements.txt
└── README.md
```

## Reproducibility

The repository provides research scripts, experimental documentation, figures, and selected result tables.

Python dependencies are listed in `requirements.txt`.

The original and processed datasets, trained model binaries, and large audit databases are excluded from the public repository.

For methodological details, see:

- [Research Paper](documentation/research_paper_final.md)
- [Methodology](documentation/methodology_final.md)
- [Results Summary](documentation/results_summary_final.md)
- [Experiment Log](documentation/experiment_log_final.md)
- [Reproducibility Checklist](documentation/reproducibility_checklist.md)

## Research Status

This repository contains an academic research project and its experimental artifacts. The manuscript is a research draft and has not been presented as a peer-reviewed or published paper.

## License

A repository license has not yet been assigned. Dataset rights and redistribution conditions remain subject to the original dataset provider's terms.