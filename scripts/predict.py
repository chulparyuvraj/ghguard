#!/usr/bin/env python3
"""
Inference: score a GitHub-audit-log DataFrame and return ranked, explained token-day alerts.

    det = Detector("artifacts")
    alerts = det.score(df, repos_df, alert_from="2026-10-15")

Required columns: @timestamp, action, hashed_token, asn, asn_kind, user_agent, repo
Optional:         repository_public, is_attack (ground truth, only for the synthetic demo)
The uploaded log must include a BASELINE period before the days you want alerts for: the model judges every
event against the token's own earlier behavior.
"""
import json
import numpy as np
import pandas as pd
import torch
import joblib

import baseline_eval as b
import week2_eval as w2
import seq_model as sm

REQUIRED = ["@timestamp", "action", "hashed_token", "asn", "asn_kind", "user_agent", "repo"]

# plain-language reason templates; every feature here is "higher = more suspicious"
REASONS = {
    "n_rare_team_clone_7d": "cloned {v:.0f} repos (7 days) outside the teams this token normally works with",
    "n_rare_team_clone": "cloned {v:.0f} repos today outside the teams this token normally works with",
    "n_rare_asn_ev_7d": "{v:.0f} events in 7 days from a network rarely seen for this token",
    "n_rare_asn_ev": "{v:.0f} events today from a network rarely seen for this token",
    "max_rar_asn": "uses a network that is very unusual for this token",
    "n_rare_ua_ev_7d": "{v:.0f} events in 7 days with a rarely-seen client/user agent",
    "n_rare_ua_ev": "{v:.0f} events today with a rarely-seen client/user agent",
    "max_rar_ua": "uses a client/user agent that is very unusual for this token",
    "n_clone": "{v:.0f} repository clones today",
    "n_api": "{v:.0f} API requests today",
    "n_persist": "created {v:.0f} new keys/tokens/app installations (possible persistence)",
    "n_repos": "touched {v:.0f} distinct repositories today",
    "n_new_asn": "{v:.0f} first-time network(s) for this token",
    "n_new_ua": "{v:.0f} first-time client(s) for this token",
    "n_new_repo": "{v:.0f} repositories this token has never touched before",
    "frac_hosting": "{v:.0%} of activity comes from hosting/VPN/cloud networks",
    "frac_night": "{v:.0%} of activity at night (UTC)",
    "n_clone_ratio": "{v:.1f}x its usual clone volume",
    "n_events_ratio": "{v:.1f}x its usual activity volume",
    "n_repos_ratio": "{v:.1f}x its usual number of repositories",
    "n_hi_surprise": "sequence model: {v:.0f} highly unexpected events today",
    "n_hi_surprise_7d": "sequence model: {v:.0f} highly unexpected events in 7 days",
    "max_nll_tot": "sequence model: a very unexpected event in its sequence",
}


def _check_not_lfs_pointer(path):
    """Git LFS leaves ~130-byte text 'pointer' files when the real file was not downloaded."""
    with open(path, "rb") as fh:
        if fh.read(60).startswith(b"version https://git-lfs"):
            raise RuntimeError(f"{path} is a Git LFS pointer, not the real file. Run `git lfs pull` "
                               f"(in CI: set `lfs: true` on actions/checkout).")


# Plain-English versions of the same reasons, written for people who do not know what an ASN or a user agent is.
REASONS_PLAIN = {
    "n_rare_team_clone_7d": "In the past week it copied {v:.0f} code projects that belong to teams it does not normally work with",
    "n_rare_team_clone": "It copied {v:.0f} code projects from teams it does not normally work with",
    "n_rare_asn_ev_7d": "{v:.0f} actions this week came from an internet connection this key rarely uses",
    "n_rare_asn_ev": "{v:.0f} actions came from an internet connection this key rarely uses",
    "max_rar_asn": "It connected from a very unusual place for this key",
    "n_rare_ua_ev_7d": "{v:.0f} actions this week used a program this key rarely uses",
    "n_rare_ua_ev": "{v:.0f} actions used a program or tool this key rarely uses",
    "max_rar_ua": "It used a very unusual program or tool for this key",
    "n_clone": "It copied (cloned) {v:.0f} code projects in a single day",
    "n_api": "It sent GitHub {v:.0f} information requests in a single day",
    "n_persist": "It created {v:.0f} new keys or app connections, which attackers use to keep their access",
    "n_repos": "It touched {v:.0f} different code projects in a single day",
    "n_new_asn": "{v:.0f} internet connection(s) this key had never used before",
    "n_new_ua": "{v:.0f} program(s) this key had never used before",
    "n_new_repo": "{v:.0f} code projects this key had never touched before",
    "frac_hosting": "{v:.0%} of its activity came from data-center or VPN connections rather than ordinary internet providers",
    "frac_night": "{v:.0%} of its activity happened at night (UTC)",
    "n_clone_ratio": "{v:.1f} times more copying than usual",
    "n_events_ratio": "{v:.1f} times more activity than usual",
    "n_repos_ratio": "{v:.1f} times more projects than usual",
    "n_hi_surprise": "The pattern-learning model found {v:.0f} very unexpected actions that day",
    "n_hi_surprise_7d": "The pattern-learning model found {v:.0f} very unexpected actions in the past week",
    "max_nll_tot": "The pattern-learning model saw an action that rarely follows the ones before it",
}


class Detector:
    def __init__(self, art_dir="artifacts", device="cpu"):
        for name in ("gru.pt", "iso.joblib"):
            _check_not_lfs_pointer(f"{art_dir}/{name}")
        self.meta = json.load(open(f"{art_dir}/meta.json"))
        self.device = device
        self.model = sm.SeqModel(self.meta["vocab"], hid=self.meta["hid"])
        self.model.load_state_dict(torch.load(f"{art_dir}/gru.pt", map_location="cpu"))
        self.model.to(device).eval()
        self.iso = joblib.load(f"{art_dir}/iso.joblib")
        self.feats = self.meta["feats"]
        self.ref = {k: np.asarray(v) for k, v in self.meta["ref_quantiles"].items()}
        self.score_ref = np.asarray(self.meta["score_ref"])
        self.score_pcts = np.asarray(self.meta["score_ref_pcts"])

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def validate(df):
        missing = [c for c in REQUIRED if c not in df.columns]
        if missing:
            raise ValueError(f"Missing required columns: {missing}. Required: {REQUIRED}")

    def _percentile(self, feat, v):
        return max(0, int(np.searchsorted(self.ref[feat], v, side="right")) - 1)

    def _top_reasons(self, row, k=3):
        """The k most unusual signals as (feature, value), most unusual first."""
        cands = []
        for feat in REASONS:
            if feat not in self.ref:
                continue
            v = float(row[feat])
            p = self._percentile(feat, v)
            if p >= 99 and v > 0:
                cands.append((p, v / (self.ref[feat][99] + 1e-9), feat, v))
        cands.sort(key=lambda t: (t[0], t[1]), reverse=True)
        return [(feat, v) for _, _, feat, v in cands[:k]]

    def _explain(self, row, k=3):
        top = self._top_reasons(row, k)
        if not top:
            return "no single dominant signal; combination of mildly unusual behaviors"
        return "; ".join(REASONS[f].format(v=v) for f, v in top)

    def _explain_plain(self, row, k=3):
        top = self._top_reasons(row, k)
        if not top:
            return ["No single thing stands out; several small oddities add up"]
        return [REASONS_PLAIN[f].format(v=v) for f, v in top]

    def _severity(self, s):
        pct = float(np.interp(s, self.score_ref, self.score_pcts, left=0, right=100))
        sev = "HIGH" if pct >= 99.9 or s > self.score_ref[-1] else "MEDIUM" if pct >= 99 else "LOW"
        return pct, sev

    # ------------------------------------------------------------------ main entry
    def score(self, df, repos_df=None, alert_from=None, top_k=None):
        self.validate(df)
        df = df.copy()
        if "is_attack" not in df.columns:
            df["is_attack"] = 0
        if repos_df is None or not {"repo", "team"} <= set(repos_df.columns):
            repos_df = pd.DataFrame({"repo": pd.Series(dtype=str), "team": pd.Series(dtype=float)})

        f1 = b.build_features(df)
        f2 = w2.build_features_v2(df, repos_df)
        d, X, _ = sm.event_table(df, repos_df, self.meta["maps"])
        nll = sm.score_all(self.model, d, X, self.meta["L"], self.device)
        sf, _ = sm.aggregate_surprise(d, nll, hi=self.meta["hi"])
        f = (f1.merge(f2, on=["hashed_token", "day"], how="left")
               .merge(sf, on=["hashed_token", "day"], how="left").fillna(0))
        f["score"] = -self.iso.score_samples(f[self.feats])

        if alert_from is not None:
            cut = pd.Timestamp(alert_from)
            cut = cut.tz_localize("UTC") if cut.tzinfo is None else cut
            f = f[f.day >= cut]
        f = f.sort_values("score", ascending=False)
        if top_k:
            f = f.head(top_k)
        sev = [self._severity(s) for s in f.score]
        out = pd.DataFrame({
            "rank": np.arange(1, len(f) + 1),
            "token": f.hashed_token.str[:10].values,
            "day": f.day.dt.strftime("%Y-%m-%d").values,
            "score": f.score.round(3).values,
            "percentile_vs_normal": [round(p, 2) for p, _ in sev],
            "severity": [s for _, s in sev],
            "why": [self._explain(r) for _, r in f.iterrows()],
            "why_plain": [self._explain_plain(r) for _, r in f.iterrows()],
            "events": f.n_events.astype(int).values,
            "token_full": f.hashed_token.values,
        })
        if df.is_attack.any():                       # synthetic demo only
            out["ground_truth_attack"] = f.label.astype(int).values
        return out, f
