import json

from service import response as resp


def test_health(client):
    j = client.get("/health").json()
    assert j["status"] == "ok" and "synthetic" in j["warning"].lower()


def test_requires_api_key(client):
    assert client.post("/score", headers={"X-API-Key": "wrong"}, json={"events": [{}]}).status_code == 401
    assert client.post("/score", headers={"X-API-Key": ""}, json={"events": [{}]}).status_code == 401


def test_fails_closed_when_no_key_is_configured(monkeypatch, client):
    monkeypatch.delenv("GHGUARD_API_KEY")
    assert client.post("/score", json={"events": [{}]}).status_code == 503


def test_allow_no_auth_flag_is_explicit_dev_mode(monkeypatch, client):
    monkeypatch.delenv("GHGUARD_API_KEY")
    monkeypatch.setenv("GHGUARD_ALLOW_NO_AUTH", "1")
    assert client.post("/score", headers={"X-API-Key": ""}, json={"events": [{"action": "x"}]}).status_code == 422


def test_rejects_missing_fields_and_bad_inputs(client, payload):
    assert client.post("/score", json={"events": [{"action": "git.clone"}]}).status_code == 422
    assert client.post("/score", json={**payload, "top_k": 0}).status_code == 422
    assert client.post("/score", json={**payload, "min_severity": "LOW"}).status_code == 422
    assert client.post("/score", json={**payload, "alert_from": "not-a-date"}).status_code == 422
    assert client.post("/score", json={"events": []}).status_code == 422


def test_score_returns_ranked_alerts(client, payload):
    r = client.post("/score", json={**payload, "top_k": 15})
    assert r.status_code == 200
    j = r.json()
    assert len(j["alerts"]) == 15 and j["notified"] == 0 and j["revocation_plans"] == []
    assert "ground_truth_attack" not in j["alerts"][0]
    assert [a["rank"] for a in j["alerts"]] == list(range(1, 16))


def test_notify_sends_only_requested_severity_to_server_configured_url(client, payload, monkeypatch):
    seen = {}

    def fake(url, fmt, alerts, timeout=5.0):
        seen.update(url=url, fmt=fmt, alerts=alerts)
        return True

    monkeypatch.setattr(resp, "send_webhook", fake)
    j = client.post("/score", json={**payload, "top_k": 30, "notify": True, "min_severity": "HIGH"}).json()
    assert seen["url"] == "https://hooks.example.invalid/x"                 # from env, not from the request
    assert seen["alerts"] and all(a["severity"] == "HIGH" for a in seen["alerts"])
    assert j["notified"] == len(seen["alerts"])


def test_request_cannot_choose_the_webhook_url(client, payload, monkeypatch):
    seen = {}
    monkeypatch.setattr(resp, "send_webhook", lambda url, *a, **k: seen.setdefault("url", url) or True)
    client.post("/score", json={**payload, "notify": True, "webhook_url": "http://169.254.169.254/"})
    assert seen["url"] == "https://hooks.example.invalid/x"


def test_webhook_failure_does_not_break_scoring(client, payload, monkeypatch):
    monkeypatch.setattr(resp, "send_webhook", lambda *a, **k: False)
    j = client.post("/score", json={**payload, "notify": True}).json()
    assert j["notified"] == 0 and len(j["alerts"]) > 0


def test_revocation_plans_are_dry_run(client, payload):
    j = client.post("/score", json={**payload, "plan_revocation": True, "top_k": 5}).json()
    assert j["revocation_plans"] and all(p["dry_run"] and not p["executed"] for p in j["revocation_plans"])
    p = client.post("/revoke/plan", json={"hashed_token": "ab" * 32, "reason": "test"}).json()
    assert p["dry_run"] is True
    assert client.post("/revoke/execute").status_code == 501


def test_response_is_json_serializable(client, payload):
    json.dumps(client.post("/score", json={**payload, "top_k": 5}).json())
