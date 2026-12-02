#!/usr/bin/env python3
"""
Train the DEPLOYABLE model and save it to artifacts/.

Pipeline (same logic as the evaluated one):
  1. features: baseline + history-aware (week 2)
  2. sequence surprise features for the IsolationForest's training rows come from token-fold CROSS-FITTING
     (out-of-sample, like at test time)
  3. final GRU trained on all clean (pre-attack) data of all tokens  -> this is what gets deployed
  4. IsolationForest fit on clean token-days, features = week-2 features + sequence surprise
  5. honest end-to-end check: score the held-out LATER period with (final GRU + IsolationForest)
  6. save weights, forest, metadata, and reference quantiles used to explain alerts

Usage:
    python scripts/train_final.py --audit data/audit.csv.gz --repos data/audit_repos.csv --out artifacts
"""
import argparse
import json
import os
import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import IsolationForest

import baseline_eval as b
import week2_eval as w2
import seq_model as sm


def main(audit="data/audit.csv.gz", repos="data/audit_repos.csv", out="artifacts", epochs=12, folds=4,
         L=48, hid=128, device=None, seed=0):
    device = device or ("cuda" if torch.cuda.is_available() else "cpu")
    os.makedirs(out, exist_ok=True)
    df = pd.read_csv(audit, low_memory=False)
    repos_df = pd.read_csv(repos)

    f1 = b.build_features(df)
    f2 = w2.build_features_v2(df, repos_df)
    f = f1.merge(f2, on=["hashed_token", "day"], how="left").fillna(0)
    base = [c for c in f1.columns if c not in ("hashed_token", "day", "label")]
    new = [c for c in f2.columns if c not in ("hashed_token", "day")]
    split = f.loc[f.label == 1, "day"].min()
    print(f"clean/burn-in ends at {split.date()}; device={device}")

    maps = {"action": sorted(df.action.dropna().unique().tolist()),
            "asn_kind": sorted(df.asn_kind.dropna().unique().tolist())}
    d, X, vocab = sm.event_table(df, repos_df, maps)
    clean = (d.day < split).values

    print("1/3 cross-fitting surprise features for the forest's training rows ...")
    nll_cf = sm.crossfit_nll(d, X, vocab, split, L, L // 2, epochs, folds, device, hid, seed)
    sf_cf, hi = sm.aggregate_surprise(d, nll_cf, clean=clean)
    seqc = [c for c in sf_cf.columns if c not in ("hashed_token", "day")]
    feats = base + new + seqc
    f_cf = f.merge(sf_cf, on=["hashed_token", "day"], how="left").fillna(0)
    train = f_cf[f_cf.day < split]
    iso = IsolationForest(n_estimators=300, random_state=seed).fit(train[feats])
    s_train = -iso.score_samples(train[feats])

    print("2/3 training the final GRU on all clean data ...")
    model = sm.train_final(d, X, vocab, split, L, L // 2, epochs, device, hid, seed)

    print("3/3 end-to-end check on the held-out later period (final GRU + forest) ...")
    nll_fin = sm.score_all(model, d, X, L, device)
    sf_fin, _ = sm.aggregate_surprise(d, nll_fin, hi=hi)
    f_fin = f.merge(sf_fin, on=["hashed_token", "day"], how="left").fillna(0)
    test = f_fin[f_fin.day >= split]
    s_test = -iso.score_samples(test[feats])
    row = sm.report("DEPLOYED (final GRU + IsolationForest)", test, s_test, df)
    print("   ", row)

    # ---------------------------------------------------------------- save
    torch.save({k: v.cpu() for k, v in model.state_dict().items()}, f"{out}/gru.pt")
    joblib.dump(iso, f"{out}/iso.joblib")
    qs = np.arange(0, 101)
    meta = {
        "fields": sm.FIELDS, "vocab": vocab, "maps": maps, "L": L, "hid": hid, "hi": hi,
        "feats": feats, "split": str(split.date()),
        "ref_quantiles": {c: np.percentile(train[c].values, qs).tolist() for c in feats},
        "score_ref": np.percentile(s_train, np.r_[np.arange(0, 100, 1.0), 99.5, 99.9, 100]).tolist(),
        "score_ref_pcts": np.r_[np.arange(0, 100, 1.0), 99.5, 99.9, 100].tolist(),
        "eval": row,
        "note": "Trained on SYNTHETIC GitHub audit-log data; evaluate on real data before relying on it.",
    }
    json.dump(meta, open(f"{out}/meta.json", "w"))
    print(f"saved artifacts to {out}/ "
          f"({sum(os.path.getsize(f'{out}/{x}') for x in os.listdir(out)) / 1e6:.1f} MB)")
    return meta


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit", default="data/audit.csv.gz")
    ap.add_argument("--repos", default="data/audit_repos.csv")
    ap.add_argument("--out", default="artifacts")
    ap.add_argument("--epochs", type=int, default=12)
    ap.add_argument("--folds", type=int, default=4)
    ap.add_argument("--device", default=None)
    a = ap.parse_args()
    main(a.audit, a.repos, a.out, a.epochs, a.folds, device=a.device)
