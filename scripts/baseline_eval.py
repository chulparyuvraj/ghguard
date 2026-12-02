#!/usr/bin/env python3
"""
Baseline benchmark on the synthetic audit log.

Unit of detection: (token, day). Label = any attack event by that token that day.
Split: TIME-BASED (train on the first burn-in period only, test on later days). Never random-split.

Compares:
  1. Rule baseline  : >2 ASNs or >2 user agents for a token in a day (Datadog-style thresholds)
  2. Isolation Forest on per-token behavior features, with per-token history baselines

Usage: python baseline_eval.py data/audit.csv.gz
"""
import sys
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, precision_recall_curve


def build_features(df):
    df = df.copy()
    df["ts"] = pd.to_datetime(df["@timestamp"])
    df["day"] = df.ts.dt.floor("D")
    df["hour"] = df.ts.dt.hour
    df["is_clone"] = (df.action == "git.clone").astype(int)
    df["is_api"] = (df.action == "api.request").astype(int)
    df["is_persist"] = df.action.isin(["personal_access_token.create", "public_key.create", "integration_installation.create"]).astype(int)
    df["hosting"] = df.asn_kind.isin(["hosting", "vpn", "cloud"]).astype(int)
    df = df.sort_values("ts")

    # per-token history: "first time this token is seen on this ASN / UA" (online, no leakage)
    df["new_asn"] = (~df.duplicated(["hashed_token", "asn"])).astype(int)
    df["new_ua"] = (~df.duplicated(["hashed_token", "user_agent"])).astype(int)
    df["new_repo"] = (~df.duplicated(["hashed_token", "repo"]) & df.repo.notna()).astype(int)

    g = df.groupby(["hashed_token", "day"])
    f = pd.DataFrame({
        "n_events": g.size(),
        "n_clone": g.is_clone.sum(),
        "n_api": g.is_api.sum(),
        "n_persist": g.is_persist.sum(),
        "n_repos": g.repo.nunique(),
        "n_asn": g.asn.nunique(),
        "n_ua": g.user_agent.nunique(),
        "n_new_asn": g.new_asn.sum(),
        "n_new_ua": g.new_ua.sum(),
        "n_new_repo": g.new_repo.sum(),
        "frac_hosting": g.hosting.mean(),
        "frac_night": g.hour.apply(lambda s: ((s < 5) | (s > 22)).mean()),
        "label": g.is_attack.max(),
    }).reset_index()
    # relative-to-own-history features (rolling mean of the token's previous days)
    f = f.sort_values(["hashed_token", "day"])
    for c in ["n_events", "n_clone", "n_repos"]:
        prev = f.groupby("hashed_token")[c].transform(lambda s: s.shift(1).expanding().mean())
        f[f"{c}_ratio"] = (f[c] / (prev.fillna(f[c].median()) + 1)).clip(0, 50)
    return f


def best_f1(y, s):
    p, r, _ = precision_recall_curve(y, s)
    f1 = 2 * p * r / (p + r + 1e-9)
    i = int(np.nanargmax(f1))
    return p[i], r[i], f1[i]


def main(path):
    df = pd.read_csv(path, low_memory=False)
    f = build_features(df)
    split = f.loc[f.label == 1, "day"].min()      # train strictly BEFORE the first attack (clean burn-in)
    train, test = f[f.day < split], f[f.day >= split]
    feats = [c for c in f.columns if c not in ("hashed_token", "day", "label")]
    print(f"token-days: train={len(train):,} (attack days={int(train.label.sum())})  "
          f"test={len(test):,} (attack days={int(test.label.sum())}, {test.label.mean():.2%})")

    y = test.label.values
    rule = ((test.n_asn > 2) | (test.n_ua > 2)).astype(int).values
    p = rule[y == 1].mean()
    print(f"\n[1] Datadog-style rule (>2 ASN or >2 UA/day): recall={p:.2%}  "
          f"precision={(y[rule == 1].mean() if rule.sum() else 0):.2%}  alerts={rule.sum()}")

    iso = IsolationForest(n_estimators=300, contamination="auto", random_state=0).fit(train[feats])
    s = -iso.score_samples(test[feats])
    pr_auc = average_precision_score(y, s)
    bp, br, bf = best_f1(y, s)
    print(f"[2] IsolationForest: PR-AUC={pr_auc:.3f}  best-F1={bf:.3f} (precision={bp:.2%}, recall={br:.2%})")
    print(f"    random-guess PR-AUC would be ~{y.mean():.3f}")

    # per-scenario recall at the alert budget of the best-F1 threshold
    BUDGET = 0.02                                          # analysts can triage ~2% of token-days
    thr = np.quantile(s, 1 - BUDGET)
    rule_hit = test.assign(r=rule)[test.assign(r=rule).r == 1][["hashed_token", "day"]]
    ev = df[df.is_attack == 1].copy()
    ev["day"] = pd.to_datetime(ev["@timestamp"]).dt.floor("D")
    t = test.assign(score=s)
    hit = t[t.score >= thr][["hashed_token", "day"]].assign(hit=1)
    ev = ev.merge(hit, on=["hashed_token", "day"], how="left").fillna({"hit": 0})
    per = ev.groupby("scenario").apply(lambda g: g.groupby("attack_id").hit.max().mean(), include_groups=False)
    print(f"\nAttack-level recall (attack caught on >=1 day) at a {BUDGET:.0%} alert budget ({int(len(s)*BUDGET)} alerts), by scenario:")
    print(per.round(2).to_string())
    print(f"overall attack-level recall: {ev.groupby('attack_id').hit.max().mean():.2f}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "data/audit.csv.gz")
