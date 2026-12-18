# GHGuard: 2-minute demo script (record with OBS, Loom or your phone screen recorder)

Have these open before recording: the Hugging Face Space, the GitHub README (architecture diagram), a terminal in the project folder.

| Time | Show | Say (adapt to your own words) |
|---|---|---|
| 0:00-0:15 | GitHub README title | "Last month SAP confirmed attackers used stolen employee tokens on GitHub. Most detection I found is fixed thresholds, like more than two networks per token per day. I built a detector that learns each token's own behavior." |
| 0:15-0:35 | README "Results" table | "There is no public labeled dataset for this, so I built a synthetic audit-log generator with realistic noise: travel, new laptops, onboarding bursts, a backup bot. Everything you see is on synthetic data, and I say so in the README." |
| 0:35-1:10 | Space -> **See it in action** tab, read the first alert card, then pick alert #1 in the dropdown | "This is the ranked alert queue. Alert 1 is a token that cloned 153 repos outside the teams it normally works with, from a network it has rarely used. The chart shows its daily activity, and the table shows the raw events, so an analyst can verify it." |
| 1:10-1:35 | README architecture diagram | "Two signals: history features, meaning how rare is this network, client or repo-team for this token, and a GRU that predicts the next event and flags surprise. It trains only on clean data, and I evaluate with cross-fitting and time-based splits to avoid leakage." Point at the table: 0.235 -> 0.530 -> 0.615 PR-AUC. |
| 1:35-1:50 | Terminal: `python scripts/api_demo.py` | "The same model is a FastAPI service: key-protected, with webhook alerts and a dry-run revocation plan. I deliberately did not automate revocation, because a statistical score could lock out a legitimate engineer." |
| 1:50-2:00 | README "Limitations" | "Honest limits: synthetic data, daily windows, and gains varied across seeds. Next step is validating on real logs and moving to streaming." |

**If someone asks "what can I do in this demo?"** (no file needed):
1. *See it in action* tab: read the plain-English alert cards, then pick one in the dropdown to see the key's daily chart and what to do next.
2. *Try it on a file* tab: press **Try the sample data** and read the results.
3. Bring your own data: any CSV with the columns listed on that tab; the files in the repo's `sample/` folder show the format.
Say plainly that the data is synthetic, so the `ground_truth_attack` column is only possible in this demo.

Recording tips: do one dry run first; keep the browser zoom at 125%; don't show your tokens or terminal history; export as MP4 and put the link at the top of the README.

---

# Likely interview questions (honest answers)

**Why synthetic data?** I searched and found no public labeled dataset of GitHub token attacks. I wrote a generator based on the audit-log schema and published attack patterns, with hard negatives (travel, new devices, onboarding, a backup bot) so it isn't trivially easy. The main limitation is circularity: I designed both the attacks and the features, so real-world performance is unknown.

**Why Isolation Forest and a GRU, not a supervised classifier?** Real incidents are rare and labels are scarce. Both models learn what normal looks like from clean data and flag deviations, which doesn't require labeled attacks. A supervised model would be a good addition once labeled incidents exist.

**How did you prevent leakage?** Time-based split with training strictly before the first attack; rarity features use only events before the current day (tests fail if I inject a leak); the GRU is evaluated with token-fold cross-fitting so every score is out-of-sample.

**How much better than a simple rule?** On the benchmark, the rule (more than 2 networks or user agents per day) got 48% recall at 8% precision. The final pipeline caught 95% of attacks at a 2% alert budget. The caveat: one benchmark I created, and low-and-slow gains varied across seeds (57-86%).

**What would you change for real data?** Validate on real logs, calibrate thresholds per organization, move from daily windows to streaming windows, add drift monitoring, and use incident reports as labels.

**Why no automatic revocation?** False positives lock out engineers. The API produces a dry-run plan for a human; a real revoke call must be built against the current GitHub API for each token type.

**Why use a GPU?** Training is small, so the GPU mostly helps scale experiments. Inference runs on CPU in about 5 seconds for 139k events.

**What is the biggest weakness?** Everything is validated only on synthetic data that I designed. The honest next step is testing on real or third-party logs.
