---
title: GHGuard
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: gradio
sdk_version: 6.33.0
python_version: "3.12.12"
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

## Try the live demo (no files needed)
The web app is written for people with **no ML or security background**:
1. **See it in action:** a ranked list of suspicious days, each with plain-English reasons and a "how unusual" bar. Pick one to
   see a day-by-day chart of that key and what to do next.
2. **Try it on a file:** press **Try the sample data** (one click), or upload your own CSV (`sample/` shows the format).
3. **How it works & limits:** plain explanations, honest limitations, privacy note and a glossary.

Preview the interface without a browser (light + dark, with Gradio's real CSS applied): `python scripts/ui_preview.py` writes `preview/ui_light.png` and `preview/ui_dark.png`.

### UX decisions (and the rule behind each)
| Decision | Rule it follows |
|---|---|
| Hero explains the purpose in one sentence + "what is an access key?" | Match between system and real world; progressive disclosure |
| Step trail on each tab; one primary button | Recognition over recall; Hick's law (fewer choices) |
| Priority shown as text ("High priority") plus colour; all text/background pairs tested for WCAG AA contrast | Accessibility: never rely on colour alone |
| Progress messages, friendly error messages that say how to fix the problem, empty states | Visibility of system status; help users recover from errors |
| "What to do next" box; nothing is ever revoked automatically | User control and safety |
| Uploaded text is HTML-escaped; privacy note warns against uploading sensitive logs | Security and honest expectations |
| Separate light and dark palettes (dark grey surfaces, softened text, desaturated accents); styles reset against Gradio's own CSS; a test checks every piece of text against Gradio's real CSS in both themes | Accessibility; consistency across themes |

## Architecture
```mermaid
flowchart LR
    A["GitHub audit-log events"] --> B["Per-token-day features<br/>baseline + history rarity + 7-day windows"]
    A --> C["Event encoder<br/>categorical fields + per-token rarity buckets"]
    C --> D["GRU next-event model<br/>trained on clean data only"]
    D --> E["Surprise features<br/>mean/max NLL, count of unexpected events"]
    B --> F["Isolation Forest"]
    E --> F
    F --> G["Ranked token-days<br/>+ plain-language reasons"]
    G --> H["Gradio app<br/>Hugging Face Space"]
    G --> I["FastAPI /score"]
    I --> J["Webhook alert<br/>Slack or JSON"]
    I --> K["Dry-run revocation plan<br/>human approves"]
```
Key design choices: every feature compares an event with **that token's own earlier history** (strictly before the day, no
leakage); the sequence model is trained **only on clean pre-attack data** and evaluated with **token-fold cross-fitting**
so scores are out-of-sample; revocation is **dry-run only** on purpose.

## API (FastAPI)
```
pip install torch -r requirements-api.txt -r requirements.txt
GHGUARD_API_KEY=change-me uvicorn service.api:app --port 8000
GHGUARD_API_KEY=change-me python scripts/api_demo.py        # scores the bundled sample log
```
| Endpoint | What it does |
|---|---|
| `GET /health` | status, model baseline date, deployed eval metrics |
| `POST /score` | score events -> ranked alerts with reasons; optional `notify` (webhook) and `plan_revocation` (dry-run) |
| `POST /revoke/plan` | dry-run containment checklist for one hashed token |
| `POST /revoke/execute` | always `501`: automatic revocation is intentionally not implemented |

Security notes: requests need `X-API-Key` (server **fails closed** with 503 if no key is configured; dev-only override
`GHGUARD_ALLOW_NO_AUTH=1`); the webhook URL is **server-side config only** (`GHGUARD_WEBHOOK_URL`), never taken from a
request, so the API cannot be used for SSRF; webhook failures never break scoring. Docker: `docker build -t ghguard .`
(Dockerfile not yet built in my test environment).

## Tests and CI
```
pip install torch -r requirements-dev.txt && pytest -q      # 73 tests, ~1-2 min
```
Covers the data generator (determinism, clean burn-in, labels), leakage-sensitive feature code (verified to **fail** if a
leakage bug is injected), windowing, inference output contract, the API (auth, validation, webhook, dry-run) and the
safety properties above. GitHub Actions (`.github/workflows/ci.yml`) runs lint + tests on every push/PR.

## Repo layout
```
app.py                    Gradio app (Hugging Face Space entry point)
service/                  FastAPI scoring API (api.py) + webhook & dry-run revocation (response.py)
scripts/                  synth_github_audit.py, baseline_eval.py, week2_eval.py, seq_model.py,
                          train_final.py, predict.py, api_demo.py
artifacts/                gru.pt, iso.joblib, meta.json   (produced by train_final.py)
sample/                   small downloadable demo log + repo table (used by the app's example row)
data/                     sample synthetic audit log + attack metadata + repo table
tests/                    pytest suite       docs/DEMO_SCRIPT.md   2-minute demo script + interview Q&A
.github/workflows/ci.yml  Dockerfile  requirements*.txt  pytest.ini
```

## Reproduce
```
pip install torch gradio -r requirements.txt
python scripts/synth_github_audit.py --out data/audit.csv.gz
python scripts/baseline_eval.py data/audit.csv.gz
python scripts/train_final.py --audit data/audit.csv.gz --repos data/audit_repos.csv --out artifacts   # uses GPU if present
python app.py
```

## Deploy to Hugging Face Spaces (free tier = ZeroGPU)
On the free tier, Gradio Spaces run on **ZeroGPU** (CPU Basic needs PRO). ZeroGPU needs: a Hugging Face account with
verified email that is >30 days old (max 2 free ZeroGPU Spaces), the Gradio SDK, and at least one `@spaces.GPU`
function (this app has a small GPU self-test button for that). Scoring itself runs on CPU, so normal use spends no GPU
quota (free accounts get a few GPU minutes per day, only used by the self-test).
1. huggingface.co -> New -> Space -> SDK **Gradio** -> template **Blank** -> hardware **ZeroGPU** -> create.
2. Push this folder to the Space repo (`git push space main --force` the first time).
3. Do not add `torch` to requirements.txt (preinstalled on ZeroGPU). Check the build log; if it reports an
   incompatible package version, read the error text: it lists what is supported.

## Git LFS note
`artifacts/*.pt`, `artifacts/*.joblib` and `*.gz` are stored with Git LFS (required by Hugging Face). Install Git LFS
(`git lfs install`) before cloning. If a model file is only ~130 bytes, it is an LFS pointer: run `git lfs pull`.
The GitHub Actions workflow already uses `lfs: true`.

## Limitations
Synthetic data; assumed `api.request` events and ASN enrichment; daily (not real-time) windows; uploaded logs need a
baseline period; attack behaviors modeled on published patterns, not observed attacker tooling.
