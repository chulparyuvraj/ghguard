import json
import os

import pytest

import synth_github_audit as gen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SMALL = dict(users=30, bots=4, teams=20, repos_per_team=12, days=30, attacks=6, burn_in=0.4, seed=3)


@pytest.fixture(scope="session")
def small_data():
    """Small, fast synthetic audit log: (events_df, attacks_meta, repos_df)."""
    return gen.generate(**SMALL)


@pytest.fixture(scope="session")
def detector():
    from predict import Detector
    return Detector(os.path.join(ROOT, "artifacts"))


@pytest.fixture(scope="session")
def payload(small_data):
    """JSON-safe request body (NaN -> null) built from the small dataset, labels removed."""
    df, _, repos = small_data
    events = json.loads(df.drop(columns=["is_attack", "attack_id", "scenario", "stage"]).to_json(orient="records"))
    return {"events": events, "repos": repos[["repo", "team"]].to_dict("records"), "alert_from": "2026-09-14"}


@pytest.fixture()
def client(monkeypatch):
    from fastapi.testclient import TestClient
    from service import api
    monkeypatch.setenv("GHGUARD_API_KEY", "test-key")
    monkeypatch.delenv("GHGUARD_ALLOW_NO_AUTH", raising=False)
    monkeypatch.setenv("GHGUARD_WEBHOOK_URL", "https://hooks.example.invalid/x")
    with TestClient(api.app) as c:
        c.headers.update({"X-API-Key": "test-key"})
        yield c
