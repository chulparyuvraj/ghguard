"""
GHGuard scoring API (FastAPI).

Run:   GHGUARD_API_KEY=change-me uvicorn service.api:app --host 0.0.0.0 --port 8000
Env:   GHGUARD_API_KEY          required (requests need header X-API-Key) unless GHGUARD_ALLOW_NO_AUTH=1 (dev only)
       GHGUARD_WEBHOOK_URL      optional, where to POST alerts (server-side only)
       GHGUARD_WEBHOOK_FORMAT   json | slack          (default json)
       GHGUARD_MAX_EVENTS       max events per request (default 200000)
       ARTIFACTS_DIR            model folder (default ./artifacts)
"""
import logging
import os
import secrets
import sys
import threading
from contextlib import asynccontextmanager
from typing import Any, Literal, Optional

import pandas as pd
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from predict import Detector, REQUIRED  # noqa: E402
from service import response as resp  # noqa: E402

log = logging.getLogger("ghguard")
MAX_EVENTS = int(os.environ.get("GHGUARD_MAX_EVENTS", "200000"))
STATE: dict = {}
_LOCK = threading.Lock()


@asynccontextmanager
async def lifespan(app):
    STATE["det"] = Detector(os.environ.get("ARTIFACTS_DIR", os.path.join(ROOT, "artifacts")))
    yield
    STATE.clear()


# Newer FastAPI releases ship built-in OpenTelemetry hooks that, combined with some opentelemetry-api versions,
# crash every request ("TypeError: get_logger() takes 1 positional argument..."). This service does not use
# OpenTelemetry, so switch it off. Older FastAPI versions simply ignore the unknown `telemetry` argument.
app = FastAPI(title="GHGuard API", version="0.1.0", lifespan=lifespan,
              telemetry={"tracing": False, "metrics": False, "logs": False},
              description="Score GitHub audit-log events for compromised-token behavior. Research prototype trained on "
                          "synthetic data.")


def require_key(x_api_key: Optional[str] = Header(default=None)):
    expected = os.environ.get("GHGUARD_API_KEY", "")
    if not expected:
        if os.environ.get("GHGUARD_ALLOW_NO_AUTH") == "1":
            return
        raise HTTPException(503, "Server has no API key configured (set GHGUARD_API_KEY).")   # fail closed
    if not x_api_key or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(401, "Invalid or missing X-API-Key.")


class RepoRow(BaseModel):
    repo: str
    team: float


class ScoreRequest(BaseModel):
    events: list[dict[str, Any]] = Field(min_length=1, max_length=MAX_EVENTS,
                                         description=f"Audit-log events. Required keys: {REQUIRED}")
    repos: Optional[list[RepoRow]] = None
    alert_from: Optional[str] = Field(default=None, description="YYYY-MM-DD; earlier days are baseline only. "
                                                              "Default: last 7 days of the data.")
    top_k: int = Field(default=25, ge=1, le=500)
    notify: bool = Field(default=False, description="POST HIGH/MEDIUM alerts to the server-configured webhook")
    min_severity: Literal["MEDIUM", "HIGH"] = "HIGH"
    plan_revocation: bool = Field(default=False, description="Attach DRY-RUN containment plans to notified alerts")


class RevokePlanRequest(BaseModel):
    hashed_token: str = Field(min_length=8, max_length=128)
    reason: str = Field(default="", max_length=500)
    day: Optional[str] = None


@app.get("/health")
def health():
    det = STATE.get("det")
    return {"status": "ok" if det else "loading", "model_baseline_ends": det.meta["split"] if det else None,
            "deployed_eval": det.meta["eval"] if det else None,
            "warning": "Trained on synthetic data; validate on real logs before relying on it."}


@app.post("/score", dependencies=[Depends(require_key)])
def score(req: ScoreRequest):
    df = pd.DataFrame(req.events)
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise HTTPException(422, f"Missing required event fields: {missing}")
    try:
        ts = pd.to_datetime(df["@timestamp"], utc=True)
    except (ValueError, TypeError):
        raise HTTPException(422, "Could not parse '@timestamp' (use ISO-8601).")
    df["@timestamp"] = ts.dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    cut = req.alert_from or str((ts.max() - pd.Timedelta(days=7)).date())
    try:
        pd.Timestamp(cut)
    except ValueError:
        raise HTTPException(422, "alert_from must be YYYY-MM-DD.")
    repos = pd.DataFrame([r.model_dump() for r in req.repos]) if req.repos else None
    with _LOCK:                                   # one scoring job at a time (shared torch model)
        alerts, _ = STATE["det"].score(df, repos, alert_from=cut, top_k=req.top_k)
    records = alerts.drop(columns=["ground_truth_attack"], errors="ignore").to_dict(orient="records")

    notified, plans = 0, []
    if req.notify or req.plan_revocation:
        chosen = resp.select_alerts(records, req.min_severity)
        if req.notify and chosen:
            url, fmt = resp.webhook_config()
            notified = len(chosen) if resp.send_webhook(url, fmt, chosen) else 0
        if req.plan_revocation:
            plans = [resp.plan_revocation(a["token_full"], a["why"], a["day"]) for a in chosen]
    return {"n_events": len(df), "n_tokens": int(df.hashed_token.nunique()), "alert_from": cut,
            "alerts": records, "notified": notified, "revocation_plans": plans}


@app.post("/revoke/plan", dependencies=[Depends(require_key)])
def revoke_plan(req: RevokePlanRequest):
    return resp.plan_revocation(req.hashed_token, req.reason, req.day)


@app.post("/revoke/execute", dependencies=[Depends(require_key)])
def revoke_execute():
    raise HTTPException(501, "Automatic revocation is intentionally not implemented; plans are dry-run only.")
