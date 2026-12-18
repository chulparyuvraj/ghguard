"""Plain-English wording for the web interface (no ML or security jargon on screen)."""
import datetime as _dt

ACTION_PLAIN = {
    "git.clone": "Copied a whole code project (clone)",
    "git.fetch": "Downloaded the latest updates (fetch)",
    "git.push": "Uploaded changes (push)",
    "api.request": "Asked GitHub for information (API request)",
    "repo.download_zip": "Downloaded a project as a ZIP file",
    "personal_access_token.create": "Created a new access key",
    "public_key.create": "Added a new login key (SSH key)",
    "integration_installation.create": "Connected a new app",
    "pull_request.create": "Proposed a change (pull request)",
    "pull_request.merge": "Accepted a proposed change (merge)",
    "issue_comment.create": "Wrote a comment",
}
NETWORK_KIND_PLAIN = {
    "residential": "Home internet", "corpvpn": "Company network", "cloud": "Cloud server",
    "hosting": "Data center", "vpn": "VPN service",
}
PRIORITY = {"HIGH": ("High priority", "Look at this first"),
            "MEDIUM": ("Medium priority", "Worth a look"),
            "LOW": ("Low priority", "Probably fine")}


def friendly_action(code):
    return ACTION_PLAIN.get(code, str(code).replace(".", " ").replace("_", " ").capitalize())


def friendly_network_kind(kind):
    return NETWORK_KIND_PLAIN.get(kind, str(kind).capitalize())


def friendly_date(iso_day):
    """'2026-09-30' -> '30 Sep 2026'."""
    try:
        return _dt.date.fromisoformat(str(iso_day)[:10]).strftime("%d %b %Y").lstrip("0")
    except ValueError:
        return str(iso_day)


def unusualness_text(pct):
    if pct >= 99.95:
        return "More unusual than almost every normal day it learned from"
    return f"More unusual than {pct:.1f}% of normal days"
