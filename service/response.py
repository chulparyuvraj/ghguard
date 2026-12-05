"""
Alert delivery + response planning.

SAFETY DESIGN (deliberate):
  * The webhook URL comes ONLY from server configuration (env var), never from a request  -> no SSRF via the API.
  * Revocation is DRY-RUN ONLY. `plan_revocation` describes what a human/automation WOULD do; `execute_revocation`
    is intentionally not implemented. Auto-revoking developer credentials on a statistical score can lock out
    legitimate engineers, so a human approves; wire a verified GitHub API call here only after reviewing the
    current GitHub docs for your token type (PAT classic / fine-grained / OAuth / GitHub App).
  * Our logs only contain HASHED tokens; mapping a hash to a real credential id needs the org's credential inventory.
"""
import json
import logging
import os

import httpx

log = logging.getLogger("ghguard")

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def webhook_config():
    """(url, format). format: 'json' (full payload) or 'slack' (just {"text": ...})."""
    return os.environ.get("GHGUARD_WEBHOOK_URL", "").strip(), os.environ.get("GHGUARD_WEBHOOK_FORMAT", "json").lower()


def select_alerts(alerts, min_severity="HIGH"):
    lvl = SEVERITY_ORDER[min_severity]
    return [a for a in alerts if SEVERITY_ORDER.get(a["severity"], 0) >= lvl]


def format_text(alerts, limit=5):
    lines = [f":rotating_light: GHGuard: {len(alerts)} suspicious token-day(s)"]
    for a in alerts[:limit]:
        lines.append(f"- [{a['severity']}] token {a['token']}... on {a['day']} (score {a['score']}): {a['why']}")
    if len(alerts) > limit:
        lines.append(f"... and {len(alerts) - limit} more")
    return "\n".join(lines)


def send_webhook(url, fmt, alerts, timeout=5.0):
    """POST alerts to the configured webhook. Never raises: returns True on 2xx, False otherwise."""
    if not url:
        return False
    body = {"text": format_text(alerts)} if fmt == "slack" else {"source": "ghguard", "alerts": alerts,
                                                                "text": format_text(alerts)}
    try:
        r = httpx.post(url, content=json.dumps(body), headers={"Content-Type": "application/json"}, timeout=timeout)
        ok = 200 <= r.status_code < 300
        if not ok:
            log.warning("webhook returned HTTP %s", r.status_code)
        return ok
    except httpx.HTTPError as e:                       # network problems must never break scoring
        log.warning("webhook failed: %s", type(e).__name__)
        return False


def plan_revocation(hashed_token, reason="", day=None):
    """DRY-RUN: describe the containment steps; performs no network calls."""
    return {
        "dry_run": True,
        "hashed_token": hashed_token,
        "reason": reason,
        "day": day,
        "recommended_steps": [
            "1. Resolve the hash to the real credential via your org's credential inventory (owner + token type).",
            "2. Confirm with the token owner out-of-band (is this travel / new device / CI change?).",
            "3. If unconfirmed: revoke the credential and rotate any secrets it could read.",
            "4. Review audit-log activity for this token since the alert day (clones, key/app creation).",
            "5. Check for persistence: new deploy keys, PATs, OAuth/App installations created by this token.",
        ],
        "executed": False,
        "note": "No action was taken. Automatic revocation is intentionally not implemented.",
    }


def execute_revocation(*_a, **_k):
    raise NotImplementedError("Automatic revocation is intentionally disabled; a human must approve and perform it.")
