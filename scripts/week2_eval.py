#!/usr/bin/env python3
"""
Week 2: history-aware features.

Idea: judge each event against the TOKEN'S OWN PAST (strictly before that day, so no leakage):
  - how rare is this ASN / user agent / repo-team in this token's history?
  - rolling 7-day sums, so slow attackers accumulate evidence across days.

Usage (notebook):  import week2_eval; week2_eval.main("data/audit.csv.gz", "data/audit_repos.csv")
"""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score
import baseline_eval as b


def prior_rarity(df, key, min_history=20):
    """-log10(share of this token's PRIOR events that used the same `key` value). 0 if little history."""
    c = (df.groupby(["hashed_token", key, "day"]).size().rename("n").reset_index()
           .sort_values("day"))
    c["prior"] = c.groupby(["hashed_token", key]).n.cumsum() - c.n
    t = df.groupby(["hashed_token", "day"]).size().rename("tn").reset_index().sort_values("day")
    t["tprior"] = t.groupby("hashed_token").tn.cumsum() - t.tn
    e = (df[["hashed_token", key, "day"]]
         .merge(c[["hashed_token", key, "day", "prior"]], on=["hashed_token", key, "day"], how="left")
         .merge(t[["hashed_token", "day", "tprior"]], on=["hashed_token", "day"], how="left"))
    share = e["prior"].fillna(0).values / np.maximum(e["tprior"].values, 1)
    rar = -np.log10(share + 1e-3)
    rar[(e["tprior"].values < min_history) | e[key].isna().values] = 0.0
    return rar


def build_features_v2(df, repos):
    df = df.copy()
    df["ts"] = pd.to_datetime(df["@timestamp"])
    df["day"] = df.ts.dt.floor("D")
    df = df.merge(repos[["repo", "team"]], on="repo", how="left").sort_values("ts").reset_index(drop=True)
    df["team"] = df["team"].astype("float")
    df["rar_asn"] = prior_rarity(df, "asn")
    df["rar_ua"] = prior_rarity(df, "user_agent")
    df["rar_team"] = prior_rarity(df, "team")
    df["is_clone"] = (df.action == "git.clone").astype(int)
    df["rare_team_clone"] = ((df.rar_team > 1.7) & (df.is_clone == 1)).astype(int)   # <2% of history
    df["rare_asn_ev"] = (df.rar_asn > 1.7).astype(int)
    df["rare_ua_ev"] = (df.rar_ua > 1.7).astype(int)

    g = df.groupby(["hashed_token", "day"])
    f2 = pd.DataFrame({
        "max_rar_asn": g.rar_asn.max(), "mean_rar_asn": g.rar_asn.mean(),
        "max_rar_ua": g.rar_ua.max(), "mean_rar_team": g.rar_team.mean(),
        "n_rare_team_clone": g.rare_team_clone.sum(),
        "n_rare_asn_ev": g.rare_asn_ev.sum(), "n_rare_ua_ev": g.rare_ua_ev.sum(),
    }).reset_index()

    # rolling 7-day evidence accumulation per token (dense calendar so windows are true days)
    for col in ["n_rare_team_clone", "n_rare_asn_ev", "n_rare_ua_ev"]:
        m = f2.pivot(index="day", columns="hashed_token", values=col).sort_index()
        m = m.reindex(pd.date_range(m.index.min(), m.index.max(), freq="D", tz=m.index.tz)).fillna(0)
        r = m.rolling(7, min_periods=1).sum()
        s = r.stack().rename(f"{col}_7d").reset_index()
        s.columns = ["day", "hashed_token", f"{col}_7d"]
        f2 = f2.merge(s, on=["day", "hashed_token"], how="left")
    return f2


def evaluate(f, feats, df, name, budget=0.02, seed=0):
    split = f.loc[f.label == 1, "day"].min()
    train, test = f[f.day < split], f[f.day >= split]
    y = test.label.values
    iso = IsolationForest(n_estimators=300, random_state=seed).fit(train[feats])
    s = -iso.score_samples(test[feats])
    thr = np.quantile(s, 1 - budget)
    ev = df[df.is_attack == 1].copy()
    ev["day"] = pd.to_datetime(ev["@timestamp"]).dt.floor("D")
    hit = test.assign(score=s)
    hit = hit[hit.score >= thr][["hashed_token", "day"]].assign(hit=1)
    ev = ev.merge(hit, on=["hashed_token", "day"], how="left").fillna({"hit": 0})
    per = ev.groupby(["scenario", "attack_id"]).hit.max().groupby("scenario").mean()
    print(f"\n=== {name} ({len(feats)} features) ===")
    print(f"PR-AUC={average_precision_score(y, s):.3f} | recall@{budget:.0%} budget: overall="
          f"{ev.groupby('attack_id').hit.max().mean():.2f}")
    print(per.round(2).to_string())
    return s


def main(audit="data/audit.csv.gz", repos="data/audit_repos.csv"):
    df = pd.read_csv(audit, low_memory=False)
    repos_df = pd.read_csv(repos)
    f1 = b.build_features(df)
    f2 = build_features_v2(df, repos_df)
    f = f1.merge(f2, on=["hashed_token", "day"], how="left").fillna(0)
    base = [c for c in f1.columns if c not in ("hashed_token", "day", "label")]
    new = [c for c in f2.columns if c not in ("hashed_token", "day")]
    evaluate(f, base, df, "baseline features")
    evaluate(f, base + new, df, "baseline + history-aware features")
    return f, base, new


if __name__ == "__main__":
    main()
