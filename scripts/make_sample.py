#!/usr/bin/env python3
"""Build a small, shareable sample log for the web demo: a subset of TOKENS with ALL of their events
(history features need each token's full timeline, so we sample whole tokens, not random rows).

  python scripts/make_sample.py            ->  sample/sample_audit_log.csv, sample/sample_repos.csv
"""
import os

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
df = pd.read_csv(os.path.join(HERE, "data", "audit.csv.gz"), low_memory=False)
repos = pd.read_csv(os.path.join(HERE, "data", "audit_repos.csv"))

per_token = df.groupby("hashed_token").agg(n=("action", "size"), attacked=("is_attack", "max"),
                                           bot=("actor", lambda s: s.iloc[0].endswith("[bot]")))
rng = np.random.default_rng(11)
small = per_token[(per_token.n <= 900) & (~per_token.bot)]                 # human tokens with a modest history
attacked = small[small.attacked == 1].index.to_numpy()
normal = small[small.attacked == 0].index.to_numpy()
pick = list(rng.choice(attacked, size=min(14, len(attacked)), replace=False)) + \
       list(rng.choice(normal, size=30, replace=False))
keep_cols = ["@timestamp", "action", "actor", "hashed_token", "programmatic_access_type", "user_agent", "asn", "asn_org",
             "asn_kind", "actor_country", "repo", "repository_public", "is_attack"]
sample = df[df.hashed_token.isin(pick)][keep_cols].sort_values("@timestamp")
os.makedirs(os.path.join(HERE, "sample"), exist_ok=True)
sample.to_csv(os.path.join(HERE, "sample", "sample_audit_log.csv"), index=False)
repos[["repo", "team"]].to_csv(os.path.join(HERE, "sample", "sample_repos.csv"), index=False)
print(f"{len(sample):,} events, {len(pick)} tokens ({int(sample.groupby('hashed_token').is_attack.max().sum())} attacked), "
      f"{os.path.getsize(os.path.join(HERE, 'sample', 'sample_audit_log.csv')) / 1e6:.1f} MB")
