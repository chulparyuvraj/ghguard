#!/usr/bin/env python3
"""
Synthetic GitHub organization audit-log generator (with labeled token-compromise attacks).

Schema mirrors fields documented for GitHub's audit log (action, actor, hashed_token,
programmatic_access_type, token_scopes, user_agent, actor_ip, ...). Two things are
SYNTHETIC EXTENSIONS and must be disclosed in any write-up:
  * `api.request` events: GitHub does not log API reads by default; we assume the org
    enabled API request logging (documented as requiring prior configuration).
  * ASN / country enrichment: derived offline from fake IP prefixes, not real GeoIP.

Design goals (what makes it "look real" and hard enough to be a fair benchmark):
  * human developers: timezone-aligned work hours, weekday/weekend rhythm, team-scoped repos
  * service/CI tokens: 24/7, cloud ASNs, high volume, deploy spikes
  * HARD NEGATIVES (benign but weird): travel, new laptop, onboarding clone bursts,
    corporate-VPN hopping, org-wide backup bot cloning every repo, on-call night work
  * ATTACKS (labeled with attack_id, scenario, stage): mass_clone (SAP-style), low_and_slow,
    persistence, ci_token_abuse. ~1/3 use obvious tooling UAs, the rest spoof normal git UAs.
  * A clean "burn-in" period with no attacks so models can learn baselines; attacks start later.

Usage:
  python synth_github_audit.py --users 150 --bots 20 --days 60 --attacks 40 --seed 7 --out data/audit.csv.gz
"""
import argparse
import hashlib
import numpy as np
import pandas as pd

ORG = "acme-corp"

# (asn, org name, kind, country)
ASN_TABLE = [
    (55836, "Reliance Jio", "residential", "IN"), (24560, "Bharti Airtel", "residential", "IN"),
    (9829, "BSNL", "residential", "IN"), (7922, "Comcast", "residential", "US"),
    (701, "Verizon", "residential", "US"), (3320, "Deutsche Telekom", "residential", "DE"),
    (2856, "BT", "residential", "GB"), (4134, "China Telecom", "residential", "CN"),
    (8075, "Microsoft Azure", "cloud", "US"), (16509, "Amazon AWS", "cloud", "US"),
    (15169, "Google Cloud", "cloud", "US"), (14061, "DigitalOcean", "hosting", "US"),
    (16276, "OVH", "hosting", "FR"), (24940, "Hetzner", "hosting", "DE"),
    (9009, "M247", "vpn", "RO"), (20473, "Choopa/Vultr", "hosting", "US"),
    (211252, "Delis LLC", "hosting", "NL"), (60068, "Datacamp CDN77", "vpn", "GB"),
    (64500, "Acme Corp VPN", "corpvpn", "IN"), (64501, "Acme Corp Office", "corpvpn", "IN"),
]
ASN = pd.DataFrame(ASN_TABLE, columns=["asn", "asn_org", "kind", "country"]).set_index("asn")
RES = [a for a in ASN.index if ASN.kind[a] == "residential"]
CLOUD = [a for a in ASN.index if ASN.kind[a] == "cloud"]
HOSTING = [a for a in ASN.index if ASN.kind in ("hosting", "vpn")] if False else \
          [a for a in ASN.index if ASN.kind[a] in ("hosting", "vpn")]
CORP = [64500, 64501]

HUMAN_UA = ["git/2.43.0", "git/2.39.2", "git/2.44.0 (Apple Git-146)", "GitHub Desktop/3.3.12",
            "JetBrains-IDE/2024.1 git/2.43.0", "Visual Studio Code/1.89 git/2.43.0", "git/2.34.1"]
BOT_UA = ["GitHub-Actions/2.316", "jenkins/2.452 git/2.39.2", "argocd/2.11", "renovate/37.3"]
OBVIOUS_ATTACK_UA = ["repo-dumper", "GitHub-Scraper-Tool/1.0", "OrgSearchAndInspect/1.1",
                     "python-requests/2.31.0", "curl/8.4.0", "Go-http-client/2.0"]

AUTH_TYPES = ["Personal access token (classic)", "Fine-grained personal access token", "OAuth access token"]
SCOPES = {"Personal access token (classic)": ["repo", "repo,workflow", "repo,read:org", "repo,admin:public_key"],
          "Fine-grained personal access token": ["contents:read", "contents:write", "contents:read,pull_requests:write"],
          "OAuth access token": ["repo", "repo,read:user"],
          "GitHub App installation": ["contents:read,metadata:read", "contents:write,actions:write"]}

NORMAL_ACTIONS = ["git.fetch", "git.push", "git.clone", "pull_request.create", "pull_request.merge",
                  "issue_comment.create", "api.request", "repo.download_zip"]
NORMAL_P = [0.40, 0.17, 0.05, 0.05, 0.04, 0.07, 0.20, 0.02]


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def fake_ip(asn, rng):
    base = (asn * 2654435761) % (2**32)
    return f"{(base >> 24) % 223 + 1}.{(base >> 16) & 255}.{rng.integers(0, 256)}.{rng.integers(1, 255)}"


def build_world(n_users, n_bots, n_teams, repos_per_team, rng):
    repos = []
    for t in range(n_teams):
        for r in range(repos_per_team):
            repos.append({"repo": f"{ORG}/team{t:02d}-svc{r:02d}", "team": t,
                          "public": rng.random() < 0.12,
                          "crown": (r == 0 and t < 4)})  # a few crown-jewel repos
    repos = pd.DataFrame(repos)
    users = []
    for u in range(n_users):
        home = rng.choice(["IN", "IN", "IN", "US", "DE", "GB"])
        res_pool = [a for a in RES if ASN.country[a] == home] or RES
        tz = {"IN": 5.5, "US": -6, "DE": 1, "GB": 0}[home]
        t = int(rng.integers(0, n_teams))
        n_tok = 1 if rng.random() < 0.75 else 2
        toks = []
        for k in range(n_tok):
            at = AUTH_TYPES[int(rng.integers(0, 3))]
            toks.append({"hash": h(f"user{u}-tok{k}"), "type": at, "scope": rng.choice(SCOPES[at])})
        users.append({"actor": f"dev{u:03d}", "team": t, "tz": tz, "home": home,
                      "home_asn": int(rng.choice(res_pool)), "office_asn": int(rng.choice(CORP)),
                      "wfh_p": rng.uniform(0.2, 0.9), "uas": list(rng.choice(HUMAN_UA, size=int(rng.integers(1, 3)), replace=False)),
                      "activity": float(rng.lognormal(2.6, 0.5)), "tokens": toks,
                      "other_team_p": rng.uniform(0.01, 0.08),
                      "oncall": rng.random() < 0.15})
    bots = []
    for b in range(n_bots):
        t = int(rng.integers(0, n_teams))
        at = "GitHub App installation"
        bots.append({"actor": f"svc-ci-{b:02d}[bot]", "team": t, "asn": int(rng.choice(CLOUD)),
                     "ua": str(rng.choice(BOT_UA)), "rate": float(rng.lognormal(3.3, 0.5)),
                     "tok": {"hash": h(f"bot{b}"), "type": at, "scope": rng.choice(SCOPES[at])},
                     "kind": "ci", "multi_team": rng.random() < 0.25})
    # one legit org-wide backup bot (hard negative): clones every repo weekly from cloud
    bots.append({"actor": "svc-backup[bot]", "team": -1, "asn": 16509, "ua": "backup-agent/1.2 git/2.39.2",
                 "rate": 0, "tok": {"hash": h("bot-backup"), "type": "GitHub App installation",
                                    "scope": "contents:read,metadata:read"}, "kind": "backup", "multi_team": True})
    return repos, pd.DataFrame(users), pd.DataFrame(bots)


def ev(ts, action, actor, tok, asn, ua, rng, repo=None, public=None, country=None, label=None):
    return {"@timestamp": ts, "action": action, "actor": actor, "hashed_token": tok["hash"],
            "programmatic_access_type": tok["type"], "token_scopes": tok["scope"], "user_agent": ua,
            "actor_ip": fake_ip(asn, rng), "asn": asn, "asn_org": ASN.asn_org[asn], "asn_kind": ASN.kind[asn],
            "actor_country": country or ASN.country[asn], "org": ORG, "repo": repo, "repository_public": public,
            **(label or {"is_attack": 0, "attack_id": "", "scenario": "", "stage": ""})}


def gen_normal(users, bots, repos, start, days, rng):
    rows = []
    by_team = {t: g for t, g in repos.groupby("team")}
    for _, u in users.iterrows():
        # benign anomalies scheduled per user
        trip = None
        if rng.random() < 0.35:
            d0 = int(rng.integers(5, max(6, days - 12)))
            trip = (d0, d0 + int(rng.integers(3, 10)), int(rng.choice([a for a in RES if ASN.country[a] != u.home])))
        new_laptop_day = int(rng.integers(8, days - 3)) if rng.random() < 0.3 else None
        onboard_day = int(rng.integers(3, days - 3)) if rng.random() < 0.08 else None
        for d in range(days):
            day = start + pd.Timedelta(days=d)
            wk = day.weekday() < 5
            if rng.random() > (0.93 if wk else (0.35 if u.oncall else 0.12)):
                continue
            n = max(1, int(rng.poisson(u.activity * (1.0 if wk else 0.4))))
            for i in range(n):
                tok = u.tokens[int(rng.integers(0, len(u.tokens)))]
                hour_local = float(np.clip(rng.normal(14, 3.2), 6, 23.5)) if rng.random() > 0.04 else float(rng.uniform(0, 6))
                ts = day + pd.Timedelta(hours=(hour_local - u.tz) % 24, seconds=float(rng.uniform(0, 60)))
                # network choice
                r = rng.random()
                if trip and trip[0] <= d <= trip[1]:
                    asn, ctry = (trip[2], ASN.country[trip[2]]) if r < 0.85 else (int(rng.choice(CORP)), None)
                elif r < 0.03:
                    asn, ctry = int(rng.choice([a for a in HOSTING if ASN.kind[a] == "vpn"])), None  # personal VPN
                else:
                    asn, ctry = (u.home_asn, None) if rng.random() < u.wfh_p else (u.office_asn, None)
                ua = u.uas[0] if not (new_laptop_day is not None and d >= new_laptop_day) else "GitHub Desktop/3.4.1"
                action = str(rng.choice(NORMAL_ACTIONS, p=NORMAL_P))
                team = u.team if rng.random() > u.other_team_p else int(rng.integers(0, len(by_team)))
                rp = by_team[team].sample(1, random_state=int(rng.integers(0, 2**31))).iloc[0]
                rows.append(ev(ts, action, u.actor, tok, asn, ua, rng, rp.repo, bool(rp.public), ctry))
            if new_laptop_day == d:  # fresh clone burst on new device
                for rp in by_team[u.team].sample(min(8, len(by_team[u.team])), random_state=int(rng.integers(0, 2**31))).itertuples():
                    rows.append(ev(day + pd.Timedelta(hours=float(rng.uniform(4, 9)), minutes=float(rng.uniform(0, 59))),
                                   "git.clone", u.actor, u.tokens[0], u.home_asn, "GitHub Desktop/3.4.1", rng, rp.repo, bool(rp.public)))
            if onboard_day == d:  # onboarding: lots of clones across teams
                for rp in repos.sample(25, random_state=int(rng.integers(0, 2**31))).itertuples():
                    rows.append(ev(day + pd.Timedelta(hours=float(rng.uniform(5, 10))), "git.clone", u.actor, u.tokens[0],
                                   u.office_asn, u.uas[0], rng, rp.repo, bool(rp.public)))
    for _, b in bots.iterrows():
        for d in range(days):
            day = start + pd.Timedelta(days=d)
            if b.kind == "backup":
                if day.weekday() == 6:  # weekly full clone of every repo at 02:00 UTC
                    t0 = day + pd.Timedelta(hours=2)
                    for k, rp in enumerate(repos.itertuples()):
                        rows.append(ev(t0 + pd.Timedelta(seconds=15 * k), "git.clone", b.actor, b.tok, b.asn, b.ua, rng, rp.repo, bool(rp.public)))
                continue
            pool = repos if b.multi_team else by_team[b.team]
            for hr in range(24):
                lam = b.rate / 24 * (1.6 if 8 <= hr <= 20 and day.weekday() < 5 else 0.5)
                if rng.random() < 0.02:
                    lam *= 6  # deploy spike
                for _ in range(rng.poisson(lam)):
                    rp = pool.sample(1, random_state=int(rng.integers(0, 2**31))).iloc[0]
                    act = str(rng.choice(["git.fetch", "git.clone", "api.request", "git.push"], p=[0.5, 0.2, 0.2, 0.1]))
                    rows.append(ev(day + pd.Timedelta(hours=hr, seconds=float(rng.uniform(0, 3600))), act, b.actor, b.tok,
                                   b.asn, b.ua, rng, rp.repo, bool(rp.public)))
    return rows


def gen_attacks(users, bots, repos, start, days, n_attacks, burn_in_frac, rng):
    rows, meta = [], []
    scen_names = ["mass_clone", "low_and_slow", "persistence", "ci_token_abuse"]
    p = [0.35, 0.30, 0.15, 0.20]
    for k in range(n_attacks):
        sc = str(rng.choice(scen_names, p=p))
        aid = f"A{k:03d}"
        d0 = int(rng.integers(int(days * burn_in_frac), days - 3))
        t0 = start + pd.Timedelta(days=d0, hours=float(rng.uniform(0, 24)))
        obvious = rng.random() < 0.33
        label = lambda stage: {"is_attack": 1, "attack_id": aid, "scenario": sc, "stage": stage}
        if sc == "ci_token_abuse":
            b = bots[bots.kind == "ci"].iloc[int(rng.integers(0, (bots.kind == "ci").sum()))]
            actor, tok, victim_team = b.actor, b.tok, b.team
            asn = int(rng.choice(HOSTING + RES))
            ua = str(rng.choice(OBVIOUS_ATTACK_UA)) if obvious else b.ua
            pool = repos[(repos.team != victim_team)]
            targets = pool.sample(min(len(pool), int(rng.integers(15, 60))), random_state=int(rng.integers(0, 2**31)))
        else:
            u = users.iloc[int(rng.integers(0, len(users)))]
            actor, victim_team = u.actor, u.team
            tok = u.tokens[int(rng.integers(0, len(u.tokens)))]
            if sc == "low_and_slow":   # same-country residential proxy, spoofed UA
                asn = int(rng.choice([a for a in RES if ASN.country[a] == u.home and a != u.home_asn] or RES))
                ua = u.uas[0] if not obvious else str(rng.choice(OBVIOUS_ATTACK_UA))
            else:
                asn = int(rng.choice(HOSTING + CLOUD))
                ua = str(rng.choice(OBVIOUS_ATTACK_UA)) if obvious else str(rng.choice(HUMAN_UA))
            n_t = {"mass_clone": (40, 220), "low_and_slow": (6, 30), "persistence": (5, 20)}[sc]
            pool = repos[repos.team != victim_team]
            targets = pool.sample(min(len(pool), int(rng.integers(*n_t))), random_state=int(rng.integers(0, 2**31)))
        meta.append({"attack_id": aid, "scenario": sc, "actor": actor, "hashed_token": tok["hash"], "start": t0,
                     "asn": asn, "obvious_ua": obvious})
        if sc == "mass_clone":
            for i in range(int(rng.integers(60, 300))):    # recon: enumerate org via API
                rows.append(ev(t0 + pd.Timedelta(seconds=float(rng.uniform(0, 1500))), "api.request", actor, tok, asn, ua, rng, label=label("recon")))
            t = t0 + pd.Timedelta(minutes=30)
            for rp in targets.itertuples():
                t += pd.Timedelta(seconds=float(rng.exponential(25)))
                rows.append(ev(t, "git.clone", actor, tok, asn, ua, rng, rp.repo, bool(rp.public), label=label("collection")))
                if rng.random() < 0.1:
                    rows.append(ev(t, "repo.download_zip", actor, tok, asn, ua, rng, rp.repo, bool(rp.public), label=label("exfil")))
        elif sc == "low_and_slow":
            for d in range(int(rng.integers(8, 25))):
                for rp in targets.sample(min(len(targets), int(rng.integers(0, 3))), random_state=int(rng.integers(0, 2**31))).itertuples() if len(targets) else []:
                    tt = t0 + pd.Timedelta(days=d, hours=float(rng.normal(0, 3)) % 24)
                    rows.append(ev(tt, "git.clone", actor, tok, asn, ua, rng, rp.repo, bool(rp.public), label=label("collection")))
                if rng.random() < 0.3:
                    rows.append(ev(t0 + pd.Timedelta(days=d, hours=float(rng.uniform(0, 24))), "api.request", actor, tok, asn, ua, rng, label=label("recon")))
        elif sc == "persistence":
            for j, act in enumerate(["personal_access_token.create", "public_key.create", "integration_installation.create"][: int(rng.integers(1, 4))]):
                rows.append(ev(t0 + pd.Timedelta(minutes=5 + 7 * j), act, actor, tok, asn, ua, rng, label=label("persistence")))
            for rp in targets.head(int(rng.integers(3, 12))).itertuples():
                rows.append(ev(t0 + pd.Timedelta(minutes=float(rng.uniform(30, 400))), "git.clone", actor, tok, asn, ua, rng, rp.repo, bool(rp.public), label=label("collection")))
        else:  # ci_token_abuse
            t = t0
            for rp in targets.itertuples():
                t += pd.Timedelta(seconds=float(rng.exponential(40)))
                rows.append(ev(t, "git.clone", actor, tok, asn, ua, rng, rp.repo, bool(rp.public), label=label("collection")))
    return rows, pd.DataFrame(meta)


def generate(users=150, bots=20, teams=20, repos_per_team=12, days=60, attacks=40, burn_in=0.4, seed=7):
    """Returns (events_df, attacks_meta_df, repos_df). Deterministic for a given seed."""
    rng = np.random.default_rng(seed)
    start = pd.Timestamp("2026-09-01", tz="UTC")
    repos, users_df, bots_df = build_world(users, bots, teams, repos_per_team, rng)
    rows = gen_normal(users_df, bots_df, repos, start, days, rng)
    arows, meta = gen_attacks(users_df, bots_df, repos, start, days, attacks, burn_in, rng)
    df = pd.DataFrame(rows + arows).sort_values("@timestamp").reset_index(drop=True)
    df["@timestamp"] = df["@timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return df, meta, repos


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--users", type=int, default=150)
    ap.add_argument("--bots", type=int, default=20)
    ap.add_argument("--teams", type=int, default=20)
    ap.add_argument("--repos-per-team", type=int, default=12)
    ap.add_argument("--days", type=int, default=60)
    ap.add_argument("--attacks", type=int, default=40)
    ap.add_argument("--burn-in", type=float, default=0.4, help="fraction of timeline guaranteed attack-free")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="data/audit.csv.gz")
    a = ap.parse_args()
    df, meta, repos = generate(a.users, a.bots, a.teams, a.repos_per_team, a.days, a.attacks, a.burn_in, a.seed)
    df.to_csv(a.out, index=False)
    meta.to_csv(a.out.replace(".csv.gz", "_attacks.csv").replace(".csv", "_attacks.csv") if a.out.endswith(".csv") else a.out + ".attacks.csv", index=False)
    repos.to_csv(a.out.split(".csv")[0] + "_repos.csv", index=False)
    print(f"events={len(df):,} attack_events={int(df.is_attack.sum()):,} ({df.is_attack.mean():.3%}) "
          f"attacks={len(meta)} tokens={df.hashed_token.nunique()}")
    print(meta.scenario.value_counts().to_string())


if __name__ == "__main__":
    main()
