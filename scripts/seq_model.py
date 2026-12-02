#!/usr/bin/env python3
"""
Week 3: unsupervised sequence model (GRU) over each token's event stream.

Idea
  Every event becomes a small tuple of categorical fields (what action, what network kind, and how RARE the
  network / user agent / repo-team / hour is in this token's OWN past -- the week-2 rarity signal -- plus the
  time gap since the previous event). A GRU reads a token's recent events and predicts the NEXT event's fields.
  It is trained ONLY on clean, pre-attack behavior. At test time, "surprise" (negative log-likelihood of what
  actually happened) is the anomaly signal. Attack patterns -- a recon burst followed by a clone burst, rare
  network + rare repo-team together, persistence actions in odd places -- are surprising in ORDER, not just in
  daily counts.

No leakage / fair evaluation
  * Training windows come only from days before the first attack.
  * Token-fold cross-fitting: for each fold of tokens, the model is trained on the OTHER tokens' clean data and
    scores the held-out tokens (every token-day gets an out-of-sample surprise score; also tests generalization
    to identities the model has never seen, e.g. new employees).

Usage (notebook):
    import seq_model
    res = seq_model.main("data/audit.csv.gz", "data/audit_repos.csv")      # auto-uses GPU if available
"""
import time
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as Fn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score

import baseline_eval as b
import week2_eval as w2

FIELDS = ["action", "asn_kind", "rar_asn", "rar_ua", "rar_team", "rar_hour", "gap"]
RAR_EDGES = [0.3, 1.0, 1.7, 2.5]          # -log10(share) buckets -> 0..4
GAP_EDGES = [10, 60, 600, 3600, 21600]    # seconds -> 0..5


# ----------------------------------------------------------------------------------------------- data
def _codes(series, vocab_list):
    """Fixed mapping for deployment; unseen values -> len(vocab_list) (an 'unknown' id)."""
    idx = {v: i for i, v in enumerate(vocab_list)}
    return series.map(idx).fillna(len(vocab_list)).astype(int)


def event_table(df, repos, maps=None):
    d = df.copy()
    d["ts"] = pd.to_datetime(d["@timestamp"])
    d["day"] = d.ts.dt.floor("D")
    d["hour4"] = d.ts.dt.hour // 4
    d = d.merge(repos[["repo", "team"]], on="repo", how="left")
    d["team"] = d["team"].astype("float")
    d = d.sort_values("ts").reset_index(drop=True)
    d["rar_asn"] = w2.prior_rarity(d, "asn")
    d["rar_ua"] = w2.prior_rarity(d, "user_agent")
    d["rar_team"] = w2.prior_rarity(d, "team")
    d["rar_hour"] = w2.prior_rarity(d, "hour4")
    d = d.sort_values(["hashed_token", "ts"]).reset_index(drop=True)
    gap = d.groupby("hashed_token").ts.diff().dt.total_seconds().fillna(1e9)
    X = pd.DataFrame({
        "action": d.action.astype("category").cat.codes if maps is None else _codes(d.action, maps["action"]),
        "asn_kind": d.asn_kind.astype("category").cat.codes if maps is None else _codes(d.asn_kind, maps["asn_kind"]),
        "rar_asn": np.digitize(d.rar_asn, RAR_EDGES),
        "rar_ua": np.digitize(d.rar_ua, RAR_EDGES),
        "rar_team": np.where(d.team.isna(), 5, np.digitize(d.rar_team, RAR_EDGES)),
        "rar_hour": np.digitize(d.rar_hour, RAR_EDGES),
        "gap": np.digitize(gap, GAP_EDGES),
    })[FIELDS].astype(np.int64)
    vocab = [int(X[c].max()) + 1 for c in FIELDS]
    if maps is not None:   # fixed vocab size regardless of what appears in this batch
        vocab[0], vocab[1] = len(maps["action"]) + 1, len(maps["asn_kind"]) + 1
        vocab[2:6] = [len(RAR_EDGES) + 1] * 4
        vocab[4] = len(RAR_EDGES) + 2
        vocab[6] = len(GAP_EDGES) + 1
    return d, X.values, vocab


def make_windows(n, L, stride):
    if n <= 1:
        return []
    if n <= L:
        return [(0, n)]
    starts = list(range(0, n - L + 1, stride))
    if starts[-1] != n - L:
        starts.append(n - L)
    return [(s, L) for s in starts]


def pack(X, spans, L):
    F = X.shape[1]
    W = np.zeros((len(spans), L, F), np.int64)
    M = np.zeros((len(spans), L), bool)
    for i, (s, l) in enumerate(spans):
        W[i, :l] = X[s:s + l]
        M[i, :l] = True
    return torch.from_numpy(W), torch.from_numpy(M)


# ----------------------------------------------------------------------------------------------- model
class SeqModel(nn.Module):
    def __init__(self, vocab, emb=16, hid=128, layers=2):
        super().__init__()
        self.embs = nn.ModuleList([nn.Embedding(v, emb) for v in vocab])
        self.gru = nn.GRU(emb * len(vocab), hid, layers, batch_first=True, dropout=0.1)
        self.heads = nn.ModuleList([nn.Linear(hid, v) for v in vocab])

    def forward(self, x):                                   # x: (B, T, F) int64
        e = torch.cat([m(x[..., i]) for i, m in enumerate(self.embs)], -1)
        h, _ = self.gru(e)
        return [hd(h) for hd in self.heads]                 # F tensors of (B, T, V_f)


def field_nll(model, x):
    """(B, T-1, F): -log p(field value at t+1 | events up to t)."""
    logits = model(x[:, :-1])
    return torch.stack([Fn.cross_entropy(lg.reshape(-1, lg.shape[-1]), x[:, 1:, i].reshape(-1), reduction="none")
                        .view(x.shape[0], -1) for i, lg in enumerate(logits)], -1)


def train_model(W, M, vocab, epochs, device, bs=64, lr=2e-3, hid=128, seed=0):
    torch.manual_seed(seed)
    model = SeqModel(vocab, hid=hid).to(device)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    n = len(W)
    for ep in range(epochs):
        model.train()
        perm = torch.randperm(n)
        tot = cnt = 0.0
        for i in range(0, n, bs):
            idx = perm[i:i + bs]
            x, m = W[idx].to(device), M[idx].to(device)[:, 1:]
            loss = (field_nll(model, x).sum(-1) * m).sum() / m.sum()
            opt.zero_grad(); loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step()
            tot += loss.item() * m.sum().item(); cnt += m.sum().item()
    return model


@torch.no_grad()
def score_events(model, X, spans, L, device, bs=256):
    """Per-event, per-field NLL; each event keeps the value from the EARLIEST window containing it
    (= the window where it has the most context)."""
    model.eval()
    out = np.full(X.shape, np.nan, np.float32)
    for i in range(0, len(spans), bs):
        sp = spans[i:i + bs]
        W, M = pack(X, sp, L)
        nll = field_nll(model, W.to(device)).cpu().numpy()
        for j, (s, l) in enumerate(sp):
            seg = out[s + 1:s + l]
            fresh = np.isnan(seg[:, 0])
            seg[fresh] = nll[j, :l - 1][fresh]
    return out


# ----------------------------------------------------------------------------------------------- pipeline
def _token_bounds(d):
    tok = d.hashed_token.values
    tokens = pd.unique(tok)
    cuts = np.flatnonzero(tok[1:] != tok[:-1]) + 1
    return tokens, dict(zip(tokens, zip(np.r_[0, cuts], np.r_[cuts, len(tok)])))


def crossfit_nll(d, X, vocab, split, L, stride, epochs, folds, device, hid, seed=0, verbose=True):
    """Out-of-sample per-event surprise via token-fold cross-fitting (see module docstring)."""
    tokens, bounds = _token_bounds(d)
    clean = (d.day < split).values
    rng = np.random.default_rng(seed)
    fold_of = dict(zip(tokens, rng.permutation(len(tokens)) % folds))
    nll = np.full(X.shape, np.nan, np.float32)
    for k in range(folds):
        t0 = time.time()
        tr_spans, te_spans = [], []
        for t in tokens:
            a, e = bounds[t]
            if fold_of[t] == k:
                te_spans += [(a + s, l) for s, l in make_windows(e - a, L, stride // 2 or 1)]
            else:
                m = int(clean[a:e].sum())                   # clean events are a time-ordered prefix
                tr_spans += [(a + s, l) for s, l in make_windows(m, L, stride)]
        W, M = pack(X, tr_spans, L)
        model = train_model(W, M, vocab, epochs, device, hid=hid, seed=seed + k)
        part = score_events(model, X, te_spans, L, device)
        sel = np.zeros(len(X), bool)
        for t in tokens:
            if fold_of[t] == k:
                a, e = bounds[t]; sel[a:e] = True
        nll[sel] = part[sel]
        if verbose:
            print(f"  fold {k + 1}/{folds}: trained on {len(tr_spans):,} windows, scored {int(sel.sum()):,} events "
                  f"({time.time() - t0:.0f}s, device={device})")
    return nll


def train_final(d, X, vocab, split, L, stride, epochs, device, hid, seed=0):
    """One model trained on the clean (pre-attack) prefix of EVERY token -- the model that gets deployed."""
    tokens, bounds = _token_bounds(d)
    clean = (d.day < split).values
    spans = []
    for t in tokens:
        a, e = bounds[t]
        spans += [(a + s, l) for s, l in make_windows(int(clean[a:e].sum()), L, stride)]
    W, M = pack(X, spans, L)
    return train_model(W, M, vocab, epochs, device, hid=hid, seed=seed)


def score_all(model, d, X, L, device):
    """Per-event surprise for every token's full sequence (used at inference time)."""
    tokens, bounds = _token_bounds(d)
    spans = []
    for t in tokens:
        a, e = bounds[t]
        spans += [(a + s, l) for s, l in make_windows(e - a, L, max(L // 2, 1))]
    return score_events(model, X, spans, L, device)


def aggregate_surprise(d, nll, hi=None, clean=None):
    """Per-event surprise -> per (token, day) features. `hi` = surprise threshold for 'highly unusual' events;
    if None it is the 99th percentile over clean events (training time). Returns (features, hi)."""
    ev = pd.DataFrame(nll, columns=[f"nll_{c}" for c in FIELDS])
    ev["nll_tot"] = ev.sum(axis=1, min_count=1)
    ev["hashed_token"] = d.hashed_token.values
    ev["day"] = d["day"].reset_index(drop=True)      # keep tz-aware dtype
    if hi is None:
        hi = float(np.nanquantile(ev.nll_tot[clean], 0.99))
    ev["hi"] = (ev.nll_tot > hi).astype(int)
    g = ev.groupby(["hashed_token", "day"])
    sf = pd.concat([g[[c for c in ev.columns if c.startswith("nll_")]].mean().add_prefix("mean_"),
                    g[[c for c in ev.columns if c.startswith("nll_")]].max().add_prefix("max_"),
                    g.hi.sum().rename("n_hi_surprise")], axis=1).reset_index()
    m = sf.pivot(index="day", columns="hashed_token", values="n_hi_surprise").sort_index()
    m = m.reindex(pd.date_range(m.index.min(), m.index.max(), freq="D", tz=m.index.tz)).fillna(0)
    s7 = m.rolling(7, min_periods=1).sum().stack().rename("n_hi_surprise_7d").reset_index()
    s7.columns = ["day", "hashed_token", "n_hi_surprise_7d"]
    return sf.merge(s7, on=["day", "hashed_token"], how="left"), hi


def surprise_features(d, X, vocab, split, L, stride, epochs, folds, device, hid, seed=0, verbose=True):
    nll = crossfit_nll(d, X, vocab, split, L, stride, epochs, folds, device, hid, seed, verbose)
    sf, _ = aggregate_surprise(d, nll, clean=(d.day < split).values)
    return sf


def fit_iso(f, feats, seed=0):
    split = f.loc[f.label == 1, "day"].min()
    train, test = f[f.day < split], f[f.day >= split]
    iso = IsolationForest(n_estimators=300, random_state=seed).fit(train[feats])
    return test, -iso.score_samples(test[feats])


def report(name, test, s, df, budget=0.02):
    y = test.label.values
    thr = np.quantile(s, 1 - budget)
    ev = df[df.is_attack == 1].copy()
    ev["day"] = pd.to_datetime(ev["@timestamp"]).dt.floor("D")
    hit = test.assign(score=s)
    hit = hit[hit.score >= thr][["hashed_token", "day"]].assign(hit=1)
    ev = ev.merge(hit, on=["hashed_token", "day"], how="left").fillna({"hit": 0})
    per = ev.groupby(["scenario", "attack_id"]).hit.max().groupby("scenario").mean()
    row = {"model": name, "PR-AUC": round(average_precision_score(y, s), 3),
           "recall@2%": round(ev.groupby("attack_id").hit.max().mean(), 2)}
    row.update({k: round(v, 2) for k, v in per.items()})
    return row


def rank01(x):
    return pd.Series(x).rank(pct=True).values


def main(audit="data/audit.csv.gz", repos="data/audit_repos.csv", epochs=12, folds=4, L=48, hid=128,
         device=None, seed=0):
    device = device or ("cuda" if torch.cuda.is_available() else "cpu")
    df = pd.read_csv(audit, low_memory=False)
    repos_df = pd.read_csv(repos)
    f1 = b.build_features(df)
    f2 = w2.build_features_v2(df, repos_df)
    f = f1.merge(f2, on=["hashed_token", "day"], how="left").fillna(0)
    base = [c for c in f1.columns if c not in ("hashed_token", "day", "label")]
    new = [c for c in f2.columns if c not in ("hashed_token", "day")]
    split = f.loc[f.label == 1, "day"].min()

    print(f"Building event table + training sequence model (device={device}) ...")
    d, X, vocab = event_table(df, repos_df)
    sf = surprise_features(d, X, vocab, split, L, L // 2, epochs, folds, device, hid, seed)
    f = f.merge(sf, on=["hashed_token", "day"], how="left").fillna(0)
    seqc = [c for c in sf.columns if c not in ("hashed_token", "day")]

    rows = []
    t_a, s_a = fit_iso(f, base + new)
    rows.append(report("A  IsolationForest: baseline+history (week 2)", t_a, s_a, df))
    t_b, s_b = fit_iso(f, seqc)
    rows.append(report("B  Sequence model surprise only", t_b, s_b, df))
    t_c, s_c = fit_iso(f, base + new + seqc)
    rows.append(report("C  IsolationForest: all features + surprise", t_c, s_c, df))
    rows.append(report("D  Rank-average of A and B", t_a, 0.5 * rank01(s_a) + 0.5 * rank01(s_b), df))
    rows.append(report("E  Rank-average of A and C", t_a, 0.5 * rank01(s_a) + 0.5 * rank01(s_c), df))
    res = pd.DataFrame(rows).set_index("model")
    print("\n", res.to_string())
    return f, res


if __name__ == "__main__":
    main()
