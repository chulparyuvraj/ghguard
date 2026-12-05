#!/usr/bin/env python3
"""Call a running GHGuard API with the bundled sample log and print the top alerts.

  GHGUARD_API_KEY=change-me uvicorn service.api:app --port 8000        # terminal 1
  GHGUARD_API_KEY=change-me python scripts/api_demo.py                 # terminal 2
"""
import json
import os

import httpx
import pandas as pd

URL = os.environ.get("GHGUARD_URL", "http://127.0.0.1:8000")
KEY = os.environ.get("GHGUARD_API_KEY", "")

df = pd.read_csv("data/audit.csv.gz", low_memory=False).drop(columns=["is_attack", "attack_id", "scenario", "stage"])
repos = pd.read_csv("data/audit_repos.csv")[["repo", "team"]]
body = {"events": json.loads(df.to_json(orient="records")),      # NaN -> null (valid JSON)
        "repos": repos.to_dict("records"), "alert_from": "2026-09-25", "top_k": 5, "plan_revocation": True}
r = httpx.post(f"{URL}/score", json=body, headers={"X-API-Key": KEY}, timeout=120)
r.raise_for_status()
j = r.json()
print(f"scored {j['n_events']:,} events / {j['n_tokens']} tokens\n")
for a in j["alerts"]:
    print(f"#{a['rank']} [{a['severity']}] token {a['token']}.. {a['day']} score={a['score']}\n    why: {a['why']}")
print("\nfirst dry-run plan:", json.dumps(j["revocation_plans"][0], indent=2)[:600])
