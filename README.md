---
title: GHGuard
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: gradio
sdk_version: 6.33.0
python_version: "3.11"
app_file: app.py
pinned: false
---

# GHGuard — detecting compromised developer tokens from GitHub audit logs

Motivation: the Nov 2026 SAP incident (stolen employee tokens on GitHub). Common detections are fixed thresholds
(e.g. >2 ASNs / >2 user agents per token). GHGuard learns **per-token history**, adds a **GRU sequence model**
trained only on clean behavior, scores every (token, day), and explains each alert in plain language.

**Everything here was trained and evaluated on SYNTHETIC data** (no public labeled GitHub-token-attack dataset
exists). Treat all numbers as results on a benchmark I designed, not as real-world performance.

## Results (synthetic benchmark, time-based split: train strictly before the first attack)
| Model | PR-AUC | Attacks caught @ 2% alert budget | low-and-slow |
|---|---|---|---|
| Datadog-style rule (>2 ASN or UA / day) | – | recall 48%, precision 8% | – |
| IsolationForest, baseline features | 0.235 | 65% | 14% |
| + history-aware features (week 2) | 0.530 | 88% | 64% |
| + GRU sequence surprise (week 3, cross-fitted) | 0.615 | 95% | 86% |
| Deployed pipeline (final GRU + forest), held-out later period | 0.66 | 95% | 86% |

Across 3 fresh seeds the PR-AUC gain from sequence surprise was +0.04 to +0.09, but recall / low-and-slow gains
were inconsistent (0.57–0.86 low-and-slow). Do not over-read a single seed.

## Repo layout
```
app.py                    Gradio app (Hugging Face Space entry point)
requirements.txt
artifacts/                gru.pt, iso.joblib, meta.json   (produced by train_final.py)
data/                     audit.csv.gz, audit.csv.gz.attacks.csv, audit_repos.csv
scripts/
  synth_github_audit.py   synthetic audit-log generator (labeled attacks + hard negatives)
  baseline_eval.py        week 1: rule + IsolationForest baselines
  week2_eval.py           week 2: history-aware features
  seq_model.py            week 3: GRU sequence model, cross-fitted evaluation
  train_final.py          trains + saves the deployable model
  predict.py              inference + explanations
```

## Reproduce
```
pip install -r requirements.txt gradio
python scripts/synth_github_audit.py --out data/audit.csv.gz
python scripts/baseline_eval.py data/audit.csv.gz
python scripts/train_final.py --audit data/audit.csv.gz --repos data/audit_repos.csv --out artifacts   # uses GPU if present
python app.py
```

## Deploy to Hugging Face Spaces
1. huggingface.co → New → Space → SDK **Gradio** → hardware **CPU basic** → create.
2. Upload this whole folder (README.md with the YAML header at the top, app.py, requirements.txt,
   artifacts/, data/, scripts/) via the web "Upload files" button, or `git clone` the Space repo, copy the files in,
   `git add . && git commit -m init && git push`.
3. Wait for the build log to finish (first build downloads PyTorch CPU). Open the Space URL.

## Limitations
Synthetic data; assumed `api.request` events and ASN enrichment; daily (not real-time) windows; uploaded logs need a
baseline period; attack behaviors modeled on published patterns, not observed attacker tooling.
