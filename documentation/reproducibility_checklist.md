# Final Reproducibility and Submission Checklist

## Scope that must be stated consistently

The experiment uses six CSV files: Tuesday, Wednesday, Thursday morning, Thursday afternoon, Friday morning (Bot), and Friday afternoon (PortScan). The separate Friday afternoon DDoS capture available in CIC-IDS2017 was not included. Therefore, describe the test set as the **selected Friday Bot and PortScan captures**, not as every Friday capture in CIC-IDS2017.

The files came from the third-party Hugging Face mirror `c01dsnap/CIC-IDS2017`. Cite the original CIC-IDS2017 paper and official dataset page for dataset provenance, but do not say that the files were downloaded directly from UNB.

## Final processed data checks

- [ ] `data/processed/train_binary_corrected.csv.gz`
- [ ] `data/processed/test_binary_corrected.csv.gz`
- [ ] Training: 563,464 rows; 78 features; 299,942 benign and 263,522 attack.
- [ ] Test: 448,042 rows; 78 features; 288,199 benign and 159,843 attack.
- [ ] `results/corrected_dataset_verification.sqlite` reports no conflicting fingerprints within either processed split and no train-test fingerprint overlap.
- [ ] Preserve the original raw and processed files; do not overwrite them.

## Corrected experiment outputs to retain

- [ ] `results/corrected_baseline_model_comparison.csv`
- [ ] `results/corrected_isolation_forest_results.csv`
- [ ] `results/corrected_threshold_analysis.csv`
- [ ] `results/corrected_attack_category_thresholds.csv`
- [ ] `results/model_feature_fingerprint_audit.csv`
- [ ] `results/corrected_dataset_verification.sqlite`
- [ ] `results/distribution_shift_report.csv` (confirm it is the report from the documented 20,000-per-period benign sample)
- [ ] Corrected model files in `models/`.

The threshold and category results use a separate 80/20 stratified training-validation experiment. Do not compare them as if they were a rerun of the full-training baseline.

## Figures included in this package

1. `figure1_corrected_baselines.png` — corrected full-training baseline metrics.
2. `figure2_benign_distribution_shift.png` — top 15 KS statistics from the documented benign sample.
3. `figure3_corrected_threshold_sensitivity.png` — corrected Friday threshold results, including 0.542276.
4. `figure4_corrected_attack_category_recall.png` — Bot and PortScan recall at all six thresholds.
5. `figure5_exploratory_ablation.png` — appendix/exploratory only; not a primary controlled result.

Copy these figures to the project's `results/figures/` directory if you want the local project folder to mirror this package. Do not use the old `figure5_feature_ablation` as a main result.

## Script-to-output map

Use the corrected versions currently saved in the project:
- `scripts/audit_model_feature_fingerprints.py` → model-feature fingerprint audit CSV/SQLite.
- `scripts/prepare_binary_dataset_corrected.py` → corrected train/test CSV files.
- `scripts/verify_corrected_datasets.py` → corrected verification SQLite and terminal checks.
- `scripts/train_baselines.py` → corrected baseline CSV and model files.
- `scripts/train_isolation_forest.py` → corrected Isolation Forest CSV and model.
- `scripts/analyze_thresholds.py` → corrected threshold CSV.
- `scripts/analyze_threshold_attack_categories.py` → corrected attack-category CSV.

Before sharing code, verify these script files on the local machine still contain the corrected dataset and output paths. The older `research_audit.zip` contains earlier script versions and should not be treated as a complete archive of the corrected scripts.

## Project portability and environment

- All 27 Python scripts resolve the project root relative to their own file location using `Path(__file__).resolve().parent.parent`.
- The project can be placed in another directory without editing hardcoded Windows paths.
- Install the required Python dependencies using `pip install -r requirements.txt`.
- The raw and processed datasets are not included in the public GitHub repository. They must be obtained separately and placed in the documented local directories before running data-dependent scripts.
- Trained model files and local audit databases are also excluded from the public repository.
- Existing experiment outputs and reported numerical results are retained. The portability changes do not rerun experiments or modify research findings.
- Run `python -m compileall -q scripts` to check Python syntax without executing experiments.

## Interpretation guardrails

- The design has one later-day holdout.
- Time period and attack-category novelty are confounded.
- Benign distribution differences are descriptive; they do not establish causation.
- Feature contributions are not causal explanations.
- Isolation Forest results are specific to the stated benign-only fitting and calibration setup.
- The ablation result is exploratory because it used an earlier Logistic Regression configuration.
- This is a completed experimental project and manuscript draft, not evidence of peer-reviewed publication or acceptance.

## Literature and dataset references to include

- Sharafaldin et al. (2018), original CIC-IDS2017 dataset paper.
- Engelen et al. (2021), dataset pipeline and data-quality critique.
- Lanvin et al. (2023), CICIDS2017 labelling and capture error analysis.
- Cantone et al. (2024), cross-dataset generalization study.
- Canadian Institute for Cybersecurity, official CIC-IDS2017 dataset description.