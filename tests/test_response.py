import httpx
import pytest

from service import response as r

ALERTS = [{"severity": "HIGH", "token": "abc", "day": "2026-10-01", "score": 0.9, "why": "w1"},
          {"severity": "MEDIUM", "token": "def", "day": "2026-10-01", "score": 0.7, "why": "w2"},
          {"severity": "LOW", "token": "ghi", "day": "2026-10-01", "score": 0.5, "why": "w3"}]


def test_select_alerts_by_severity():
    assert [a["token"] for a in r.select_alerts(ALERTS, "HIGH")] == ["abc"]
    assert [a["token"] for a in r.select_alerts(ALERTS, "MEDIUM")] == ["abc", "def"]


def test_plan_revocation_is_dry_run_only():
    p = r.plan_revocation("deadbeef" * 8, "why", "2026-10-01")
    assert p["dry_run"] is True and p["executed"] is False and len(p["recommended_steps"]) >= 4


def test_execute_revocation_is_disabled():
    with pytest.raises(NotImplementedError):
        r.execute_revocation("anything")


def test_webhook_formats_and_failure_handling(monkeypatch):
    sent = {}

    def fake_post(url, content, headers, timeout):
        sent.update(url=url, body=content)
        return httpx.Response(200)

    monkeypatch.setattr(r.httpx, "post", fake_post)
    assert r.send_webhook("https://x.invalid", "slack", ALERTS[:1]) is True
    assert list(__import__("json").loads(sent["body"]).keys()) == ["text"]              # slack: text only
    assert r.send_webhook("https://x.invalid", "json", ALERTS[:1]) is True
    assert "alerts" in __import__("json").loads(sent["body"])

    def boom(*a, **k):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(r.httpx, "post", boom)
    assert r.send_webhook("https://x.invalid", "json", ALERTS) is False                 # never raises
    assert r.send_webhook("", "json", ALERTS) is False                                  # no URL configured
    monkeypatch.setattr(r.httpx, "post", lambda *a, **k: httpx.Response(500))
    assert r.send_webhook("https://x.invalid", "json", ALERTS) is False
