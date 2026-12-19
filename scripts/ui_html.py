"""
HTML building blocks for the GHGuard web interface.

Design rules (tests/test_ui_html.py checks the ones that can be checked automatically):
  * Plain language first: no ML / security jargon in the main views (jargon lives only in the "how it works" tab).
  * Theme-aware: light AND dark palettes. In dark mode surfaces are dark grey (lighter than the page), text is soft
    off-white, accents are desaturated (Material Design dark-theme guidance). Every text/background pair is
    contrast-tested for BOTH themes.
  * Survives the host page: Gradio wraps gr.HTML in a `.prose` container that forces text colours, list styles,
    margins and table borders (`.prose * {color: var(--body-text-color)}`). Our rules therefore reset those with
    !important and colour text from the component root downwards (`.gh * {color: inherit !important}`).
  * Accessibility: severity is shown with an icon and words, not colour alone; semantic HTML; visible focus ring.
  * Safety: every value that comes from an uploaded file is HTML-escaped.
  * Layout uses flexbox (no media queries needed): blocks wrap on narrow screens.
"""
import html

import plain_language as pl

esc = html.escape

# ------------------------------------------------------------------ palettes
LIGHT = dict(
    page_fg="#0f172a", page_muted="#475569", fg="#0f172a", muted="#475569", card="#ffffff", line="#d7dee8", surface="#f1f5f9",
    chip_bg="#e2e8f0", chip_fg="#1e293b", blue="#1d4ed8", track="#e2e8f0",
    hi_stripe="#dc2626", hi_bg="#b91c1c", hi_fg="#ffffff",
    me_stripe="#d97706", me_bg="#fde68a", me_fg="#78350f",
    lo_stripe="#64748b", lo_bg="#e2e8f0", lo_fg="#1e293b",
    ok_bg="#dcfce7", ok_fg="#14532d", no_bg="#fee2e2", no_fg="#7f1d1d",
    next_bg="#ecfdf5", next_fg="#064e3b", next_line="#6ee7b7",
    info_bg="#eff6ff", info_fg="#1e3a8a", info_line="#bfdbfe",
    shadow="0 1px 2px rgba(15,23,42,.06),0 6px 16px rgba(15,23,42,.07)")
DARK = dict(
    page_fg="#e2e8f0", page_muted="#a3b1c6", fg="#e2e8f0", muted="#a3b1c6", card="#151d2e", line="#2b3752", surface="#1b2539",
    chip_bg="#2a3855", chip_fg="#cbd5e1", blue="#93c5fd", track="#2b3752",
    hi_stripe="#f87171", hi_bg="#7f1d1d", hi_fg="#fecaca",
    me_stripe="#fbbf24", me_bg="#713f12", me_fg="#fde68a",
    lo_stripe="#94a3b8", lo_bg="#334155", lo_fg="#e2e8f0",
    ok_bg="#14532d", ok_fg="#bbf7d0", no_bg="#7f1d1d", no_fg="#fecaca",
    next_bg="#0f2a22", next_fg="#a7f3d0", next_line="#166534",
    info_bg="#16264a", info_fg="#bfdbfe", info_line="#1e3a8a",
    shadow="0 1px 2px rgba(0,0,0,.4)")
HERO = dict(a="#1e3a8a", b="#4338ca", fg="#ffffff", lead="#e0e7ff", chip_bg="#fde68a", chip_fg="#422006")

# (description, fg key, bg key, minimum ratio) - tested for both palettes
CONTRAST_PAIRS = [
    ("body text on card", "fg", "card", 7.0), ("muted text on card", "muted", "card", 4.5),
    ("body text on panel", "fg", "surface", 7.0), ("muted text on panel", "muted", "surface", 4.5),
    ("big numbers on panel", "blue", "surface", 4.5), ("key id chip", "chip_fg", "chip_bg", 4.5),
    ("high-priority badge", "hi_fg", "hi_bg", 4.5), ("medium-priority badge", "me_fg", "me_bg", 4.5),
    ("low-priority badge", "lo_fg", "lo_bg", 4.5), ("answer key: attack", "ok_fg", "ok_bg", 4.5),
    ("answer key: false alarm", "no_fg", "no_bg", 4.5), ("what-to-do panel", "next_fg", "next_bg", 4.5),
    ("explainer panel", "info_fg", "info_bg", 4.5),
    ("high stripe vs card (graphics)", "hi_stripe", "card", 3.0), ("medium stripe vs card (graphics)", "me_stripe", "card", 3.0),
    ("low stripe vs card (graphics)", "lo_stripe", "card", 3.0),
]
PAGE_BGS = {"light": ["#ffffff", "#f8fafc"], "dark": ["#020617", "#0b0f19", "#111827"]}
PAGE_PAIRS = [("page text", "page_fg", 7.0), ("page secondary text", "page_muted", 4.5)]
HERO_PAIRS = [("hero title on gradient start", "fg", "a", 4.5), ("hero title on gradient end", "fg", "b", 4.5),
              ("hero text on gradient start", "lead", "a", 4.5), ("hero text on gradient end", "lead", "b", 4.5),
              ("hero chip", "chip_fg", "chip_bg", 4.5)]


def _lum(hex_color):
    c = hex_color.lstrip("#")
    r, g, b = (int(c[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda v: v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4   # noqa: E731
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast_ratio(fg, bg):
    """WCAG 2 contrast ratio between two #rrggbb colours."""
    a, b = sorted((_lum(fg), _lum(bg)), reverse=True)
    return (a + 0.05) / (b + 0.05)


def _vars(p):
    return ";".join(f"--{k.replace('_', '-')}:{v}" for k, v in p.items())


CSS_TEXT = (
    f".gh{{{_vars(LIGHT)}}}.dark .gh{{{_vars(DARK)}}}"
    + """
/* ---- reset against Gradio's .prose rules: colour flows down from component roots, lists/margins neutralised ---- */
.gh,.gh *{box-sizing:border-box}
.gh *{color:inherit!important}
.gh{color:var(--page-fg)!important;font-family:var(--font,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif);
  font-size:15.5px;line-height:1.55}
.gh ul,.gh ol{list-style:none!important;margin:0!important;padding:0!important}
.gh li{margin:0!important}
.gh p{margin:0!important}
.gh h1,.gh h2,.gh h3{margin:0!important;line-height:1.2!important}
.gh svg{display:inline-block;vertical-align:-3px;flex:none}
.gh .gh-hero svg{stroke:#ffffff}
.gh .gh-badge svg{stroke:currentColor}
.gh .gh-safe svg{stroke:var(--next-fg)}
.gh :focus-visible{outline:3px solid #60a5fa;outline-offset:2px}

/* ---- hero ---- */
.gh .gh-hero{background:linear-gradient(135deg,""" + HERO["a"] + " 0%," + HERO["b"] + """ 100%);color:#fff!important;border-radius:20px;padding:30px 32px 26px;
  box-shadow:0 8px 24px rgba(30,58,138,.28)}
.gh .gh-hero *{color:inherit!important}
.gh .gh-hero .gh-lead{color:""" + HERO["lead"] + """!important}
.gh .gh-hero .gh-desc{color:""" + HERO["lead"] + """!important}
.gh .gh-brand{display:flex;align-items:center;gap:12px;margin:2px 0 6px}
.gh .gh-hero h1{font-size:40px!important;font-weight:800!important;letter-spacing:-.8px;margin:0!important}
.gh .gh-chip{display:inline-block;background:""" + HERO["chip_bg"] + """;color:""" + HERO["chip_fg"] + """!important;border-radius:999px;padding:4px 13px;font-size:13px;font-weight:700;margin-bottom:10px}
.gh .gh-lead{font-size:18.5px;max-width:62ch;margin-top:6px!important}
.gh .gh-start{margin-top:14px!important;font-weight:700;font-size:15px}
.gh .gh-feats{display:flex;flex-wrap:wrap;gap:12px;margin-top:20px}
.gh .gh-feat{flex:1 1 220px;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.28);border-radius:14px;padding:14px 16px}
.gh .gh-feat b{display:flex;align-items:center;gap:9px;font-size:16.5px;margin-bottom:4px}
.gh .gh-desc{display:block;font-size:14.5px}
.gh .gh-explain{margin-top:12px;background:var(--info-bg);color:var(--info-fg)!important;border:1px solid var(--info-line);border-radius:14px;padding:12px 18px}
.gh .gh-explain *{color:var(--info-fg)!important}
.gh .gh-explain summary{cursor:pointer;font-weight:700}
.gh .gh-explain p{margin-top:10px!important}

/* ---- step trail ---- */
.gh .gh-trail{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:4px 0 2px}
.gh .gh-pill{display:block;background:var(--card);color:var(--fg)!important;border:1px solid var(--line);
  border-radius:999px;padding:6px 15px 6px 7px;font-weight:600;font-size:14.5px;white-space:nowrap}
.gh .gh-pill *{color:var(--fg)!important}
.gh .gh-sep{color:var(--muted)!important;font-weight:700}
.gh .gh-num{display:inline-block;width:24px;height:24px;line-height:24px;text-align:center;vertical-align:middle;margin-right:9px;border-radius:50%;background:#2563eb;color:#fff!important;font-weight:800;font-size:13px}
.gh .gh-hero .gh-num{background:#fff;color:#1e3a8a!important}

/* ---- headings on the page itself (follow the host theme) ---- */
.gh .gh-h2{font-size:23px!important;font-weight:800!important;margin:8px 0 2px!important;padding-left:12px;border-left:5px solid #4f46e5;color:var(--page-fg)!important}
.gh .gh-sub{margin:2px 0 10px!important;padding-left:17px;color:var(--page-muted)!important}

/* ---- summary tiles ---- */
.gh .gh-tiles{display:flex;flex-wrap:wrap;gap:12px;margin:8px 0}
.gh .gh-tile{flex:1 1 170px;background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:14px 18px}
.gh .gh-tile b{display:block;font-size:32px;line-height:1.1;color:var(--blue)!important;font-variant-numeric:tabular-nums}
.gh .gh-tile span{display:block;margin-top:3px;color:var(--muted)!important;font-size:14px}
.gh .gh-tile.gh-hot b{color:var(--hi-stripe)!important}
.gh .gh-callout{background:var(--surface);border:1px solid var(--line);border-left:6px solid #4f46e5;border-radius:12px;padding:12px 16px;margin:8px 0}
.gh .gh-callout p+p{margin-top:5px!important}
.gh .gh-callout .gh-note{color:var(--muted)!important;font-size:14px}
.gh .gh-truth{font-weight:700}

/* ---- alert cards ---- */
.gh .gh-card{background:var(--card);color:var(--fg)!important;border:1px solid var(--line);border-left:8px solid var(--stripe);border-radius:16px;
  padding:18px 22px;margin:12px 0;box-shadow:var(--shadow)}
.gh .gh-high{--stripe:var(--hi-stripe)}.gh .gh-medium{--stripe:var(--me-stripe)}.gh .gh-low{--stripe:var(--lo-stripe)}
.gh .gh-body{display:flex;flex-wrap:wrap;gap:14px 30px}
.gh .gh-main{flex:1 1 360px;min-width:0}
.gh .gh-side{flex:0 1 230px;min-width:200px}
.gh .gh-top{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.gh .gh-badge{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:3px 13px 3px 9px;font-weight:800;font-size:13px;white-space:nowrap}
.gh .gh-badge-high{background:var(--hi-bg);color:var(--hi-fg)!important}
.gh .gh-badge-medium{background:var(--me-bg);color:var(--me-fg)!important}
.gh .gh-badge-low{background:var(--lo-bg);color:var(--lo-fg)!important}
.gh .gh-badge *{color:inherit!important}
.gh .gh-rank{color:var(--muted)!important;font-weight:600;font-size:14px}
.gh .gh-ans-ok,.gh .gh-ans-no{border-radius:999px;padding:2px 11px;font-size:12.5px;font-weight:700}
.gh .gh-ans-ok{background:var(--ok-bg);color:var(--ok-fg)!important}.gh .gh-ans-no{background:var(--no-bg);color:var(--no-fg)!important}
.gh .gh-title{font-size:19.5px!important;font-weight:800!important;margin:10px 0 0!important;color:var(--fg)!important}
.gh .gh-code{background:var(--chip-bg);color:var(--chip-fg)!important;border-radius:7px;padding:1px 8px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.88em;font-weight:600}
.gh .gh-label{font-size:12px;font-weight:800;letter-spacing:.07em;text-transform:uppercase;color:var(--muted)!important;margin:14px 0 6px!important}
.gh .gh-reasons li{position:relative;padding-left:20px;margin:6px 0!important;color:var(--fg)!important}
.gh .gh-reasons li:before{content:"";position:absolute;left:3px;top:.62em;width:8px;height:8px;border-radius:50%;background:var(--stripe)}
.gh .gh-big{font-size:34px;font-weight:800;line-height:1.1;font-variant-numeric:tabular-nums;color:var(--fg)!important}
.gh .gh-bigcap{color:var(--muted)!important;font-size:14px}
.gh .gh-meter{height:10px;background:var(--track);border-radius:999px;overflow:hidden;margin:6px 0 5px}
.gh .gh-meter i{display:block;height:100%;background:var(--stripe);border-radius:999px}
.gh .gh-mtext{color:var(--muted)!important;font-size:13.5px}

/* ---- panels ---- */
.gh .gh-panel{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:14px 20px;margin:10px 0;color:var(--fg)!important}
.gh .gh-panel li{margin:5px 0!important;padding-left:18px;position:relative}
.gh .gh-panel li:before{content:"";position:absolute;left:2px;top:.62em;width:7px;height:7px;border-radius:50%;background:#4f46e5}
.gh .gh-next{background:var(--next-bg);border:1px solid var(--next-line);border-radius:16px;padding:18px 24px;margin:10px 0}
.gh .gh-next,.gh .gh-next *{color:var(--next-fg)!important}
.gh .gh-next h3{font-size:19px!important;font-weight:800!important;margin-bottom:8px!important}
.gh .gh-next ol{counter-reset:n}
.gh .gh-next li{counter-increment:n;position:relative;padding-left:34px;margin:9px 0!important}
.gh .gh-next li:before{content:counter(n);position:absolute;left:0;top:0;width:24px;height:24px;border-radius:50%;background:var(--next-fg);color:var(--next-bg)!important;
  font-weight:800;font-size:13px;text-align:center;line-height:24px}
.gh .gh-next .gh-safe{margin-top:12px!important;font-weight:800;display:flex;align-items:center;gap:8px}
.gh .gh-empty{border:2px dashed var(--muted);border-radius:16px;padding:28px 22px;text-align:center;background:var(--surface);color:var(--fg)!important}
.gh .gh-empty b{display:block;font-size:18px;margin-bottom:4px}
.gh .gh-empty span{color:var(--muted)!important}

/* ---- about / help ---- */
.gh .gh-sec{background:var(--card);color:var(--fg)!important;border:1px solid var(--line);border-radius:14px;padding:4px 22px;margin:10px 0;box-shadow:var(--shadow)}
.gh .gh-sec summary{cursor:pointer;font-weight:800;font-size:17px;padding:12px 0}
.gh .gh-sec p,.gh .gh-sec dd{margin:0 0 10px!important}
.gh .gh-sec ul{margin-bottom:10px!important}
.gh .gh-sec li{position:relative;padding-left:18px;margin:6px 0!important}
.gh .gh-sec li:before{content:"";position:absolute;left:2px;top:.62em;width:7px;height:7px;border-radius:50%;background:#4f46e5}
.gh .gh-sec dt{font-weight:800;margin-top:10px}
.gh .gh-sec dd{color:var(--muted)!important}
.gh .gh-note{color:var(--page-muted)!important;font-size:14px}
.gh .gh-sec .gh-note,.gh .gh-callout .gh-note{color:var(--muted)!important}
.gh .gh-cols{border:1px solid var(--line);border-radius:12px;overflow:hidden;margin:10px 0;background:var(--card)}
.gh .gh-row{display:flex;flex-wrap:wrap;gap:4px 16px;padding:9px 14px;border-top:1px solid var(--line);color:var(--fg)!important}
.gh .gh-row:first-child{border-top:0;background:var(--surface);font-weight:800;font-size:13px;letter-spacing:.05em;text-transform:uppercase}
.gh .gh-row>span:nth-child(1){flex:0 0 150px}.gh .gh-row>span:nth-child(2){flex:1 1 220px}.gh .gh-row>span:nth-child(3){flex:1 1 200px;color:var(--muted)!important}
.gh .gh-foot{color:var(--page-muted)!important;font-size:13.5px;margin-top:14px!important;text-align:center}
""")

ICONS = {
    "shield": '<path d="M12 3 4 6v6c0 4.5 3.2 7.6 8 9 4.8-1.4 8-4.5 8-9V6l-8-3z"/>',
    "bars": '<path d="M5 20V11M12 20V4M19 20v-6"/>',
    "search": '<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>',
    "chat": '<path d="M4 5h16v11H9l-5 4V5z"/>',
    "alert": '<path d="M12 4 3 20h18L12 4z"/><path d="M12 10v4M12 17.4v.1"/>',
    "check": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    "hand": '<path d="M12 3v9M12 3a2 2 0 0 0-2 2v6M12 3a2 2 0 0 1 2 2v5M8 11 6.5 9.5A2 2 0 0 0 4 12l3 6a5 5 0 0 0 4.5 3h2A5 5 0 0 0 18 16v-4a2 2 0 0 0-4 0"/>',
}


def icon(name, size=20, color="currentColor"):
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="2" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>')


def block(inner):
    return f"<style>{CSS_TEXT}</style><div class='gh'>{inner}</div>"


# ------------------------------------------------------------------ static sections
def hero():
    return block(f"""
<div class="gh-hero">
  <span class="gh-chip">Research prototype &middot; the demo uses made-up (synthetic) data</span>
  <div class="gh-brand">{icon("shield", 38, "#ffffff")}<h1>GHGuard</h1></div>
  <p class="gh-lead">Spots GitHub access keys that may have been stolen, by noticing when a key starts behaving
  differently from the way it normally behaves.</p>
  <div class="gh-feats">
    <div class="gh-feat"><b>{icon("bars", 20, "#ffffff")}Learn what is normal</b>
      <span class="gh-desc">For every key: its usual working hours, internet connections and code projects.</span></div>
    <div class="gh-feat"><b>{icon("search", 20, "#ffffff")}Spot what is different</b>
      <span class="gh-desc">Each day is compared with that key's own history, not with a fixed rule.</span></div>
    <div class="gh-feat"><b>{icon("chat", 20, "#ffffff")}Explain in plain words</b>
      <span class="gh-desc">Every flag comes with reasons a person can check.</span></div>
  </div>
  <p class="gh-start">Start here: scroll down to see the most suspicious days, or open the &ldquo;Try it on a file&rdquo; tab.</p>
</div>
<details class="gh-explain"><summary>New here? What is an &ldquo;access key&rdquo; and why does this matter?</summary>
  <p>An <b>access key</b> (also called a token) works like a password that programs and developers use to log in to
  GitHub, the website where companies keep their code. If a key is stolen, the thief can act as that developer: copy
  private code with no password prompt and no alarm.</p>
  <p>GitHub records every action in an <b>activity log</b>. GHGuard reads that log and points a human to the few days
  that look most suspicious, so they can check them.</p>
</details>""")


def trail(labels):
    parts = []
    for i, t in enumerate(labels, 1):
        if i > 1:
            parts.append('<span class="gh-sep" aria-hidden="true">&rsaquo;</span>')
        parts.append(f'<span class="gh-pill"><span class="gh-num">{i}</span>{esc(t)}</span>')
    return block(f'<div class="gh-trail" role="list" aria-label="Steps">{"".join(parts)}</div>')


def heading(title, sub=""):
    return block(f'<h2 class="gh-h2">{esc(title)}</h2>' + (f'<p class="gh-sub">{esc(sub)}</p>' if sub else ""))


def empty(title, text):
    return block(f'<div class="gh-empty" role="status"><b>{esc(title)}</b><span>{esc(text)}</span></div>')


def data_help():
    rows = [("@timestamp", "When it happened", "2026-09-30T10:12:00Z"),
            ("action", "What was done", "git.clone"),
            ("hashed_token", "An anonymous ID for the access key (never the real key)", "3e61de2b96..."),
            ("asn", "A number that identifies the internet provider", "55836"),
            ("asn_kind", "The kind of connection", "residential, cloud, vpn, hosting, corpvpn"),
            ("user_agent", "The program that was used", "git/2.43.0"),
            ("repo", "The code project it touched (empty is fine for some actions)", "acme-corp/payments")]
    body = "".join(f"<div class='gh-row'><span><span class='gh-code'>{esc(a)}</span></span><span>{esc(b)}</span><span>{esc(c)}</span></div>"
                   for a, b, c in rows)
    return block(
        "<p>Your file needs these columns (one row per action). Not sure about the format? "
        "Press <b>Try the sample data</b> above to see a working example.</p>"
        f"<div class='gh-cols'><div class='gh-row'><span>Column</span><span>Meaning</span><span>Example</span></div>{body}</div>"
        "<p class='gh-note'>Optional: a second file with two columns, <span class='gh-code'>repo</span> and "
        "<span class='gh-code'>team</span>, tells GHGuard which team each project belongs to.</p>")


# ------------------------------------------------------------------ dynamic sections (escape everything from data)
def summary(n_keys, n_days, shown, n_high, cut_day, truth_hits=None):
    truth = (f"<p class='gh-truth'>Because this data is made up, we know the answers: "
             f"<b>{truth_hits} of these {shown}</b> days really are attacks.</p>") if truth_hits is not None else ""
    return block(
        "<div class='gh-tiles' role='status'>"
        f"<div class='gh-tile'><b>{n_keys:,}</b><span>access keys checked</span></div>"
        f"<div class='gh-tile'><b>{n_days:,}</b><span>days of activity analysed</span></div>"
        f"<div class='gh-tile gh-hot'><b>{shown}</b><span>days flagged for review ({n_high} high priority)</span></div></div>"
        f"<div class='gh-callout'>{truth}<p class='gh-note'>The learning period ends {esc(pl.friendly_date(cut_day))}; "
        "only later days are judged. A flag is a lead to check, not proof of theft.</p></div>")


def _reasons(row):
    why = row.get("why_plain")
    if not isinstance(why, (list, tuple)):
        why = [w.strip() for w in str(row.get("why", "")).split(";") if w.strip()]
    return why


def cards(alerts, show_truth=False):
    if alerts is None or len(alerts) == 0:
        return empty("Nothing to show", "No days matched. Try an earlier start date.")
    out = []
    for _, r in alerts.iterrows():
        sev = str(r.severity).upper()
        sev_c = sev.lower() if sev in pl.PRIORITY else "low"
        label, hint = pl.PRIORITY.get(sev, pl.PRIORITY["LOW"])
        pct = max(0.0, min(100.0, float(r.percentile_vs_normal)))
        truth = ""
        if show_truth and "ground_truth_attack" in alerts.columns:
            truth = ("<span class='gh-ans-ok'>Answer key: real attack</span>" if int(r.ground_truth_attack) == 1
                     else "<span class='gh-ans-no'>Answer key: false alarm</span>")
        lis = "".join(f"<li>{esc(str(w))}</li>" for w in _reasons(r))
        out.append(
            f"<article class='gh-card gh-{sev_c}' aria-label='Alert {int(r['rank'])}'><div class='gh-body'>"
            f"<div class='gh-main'><div class='gh-top'><span class='gh-badge gh-badge-{sev_c}'>{icon('alert', 16)}{esc(label)}</span>"
            f"<span class='gh-rank'>Alert #{int(r['rank'])} &middot; {esc(hint)}</span>{truth}</div>"
            f"<h3 class='gh-title'>Access key <span class='gh-code'>{esc(str(r.token))}</span> &middot; "
            f"{esc(pl.friendly_date(r.day))}</h3>"
            f"<div class='gh-label'>What looks wrong</div><ul class='gh-reasons'>{lis}</ul></div>"
            f"<div class='gh-side'><div class='gh-label' style='margin-top:2px!important'>Activity that day</div>"
            f"<div class='gh-big'>{int(r.events):,}</div><div class='gh-bigcap'>actions</div>"
            f"<div class='gh-label'>How unusual</div>"
            f"<div class='gh-meter' role='img' aria-label='{esc(pl.unusualness_text(pct))}'><i style='width:{pct:.1f}%'></i></div>"
            f"<div class='gh-mtext'>{esc(pl.unusualness_text(pct))}</div></div></div></article>")
    return block("".join(out))


def detail_header(row):
    lis = "".join(f"<li>{esc(str(w))}</li>" for w in _reasons(row))
    label, _ = pl.PRIORITY.get(str(row.severity).upper(), pl.PRIORITY["LOW"])
    return block(
        f"<h2 class='gh-h2'>Alert #{int(row['rank'])}: key <span class='gh-code'>{esc(str(row.token))}</span> "
        f"&middot; {esc(pl.friendly_date(row.day))}</h2>"
        f"<p class='gh-sub'>{esc(label)}. The red band in the chart marks the flagged day.</p>"
        f"<div class='gh-panel'><b>What looks wrong</b><ul style='margin-top:6px!important'>{lis}</ul></div>")


def next_steps():
    return block(
        f"<div class='gh-next'><h3>What to do next</h3><ol>"
        "<li><b>Ask the key's owner.</b> Was this them (travel, a new laptop, a new tool)?</li>"
        "<li><b>If they cannot confirm it,</b> cancel (revoke) the key and replace any secrets it could read.</li>"
        "<li><b>Review what the key did</b> since the flagged day.</li>"
        "<li><b>Look for new keys or app connections</b> it created; attackers use them to keep access.</li></ol>"
        f"<p class='gh-safe'>{icon('hand', 20)}GHGuard never cancels a key by itself. A person makes that decision.</p></div>")


def about(eval_note=""):
    def sec(title, body, open_=False):
        return f"<details class='gh-sec'{' open' if open_ else ''}><summary>{esc(title)}</summary>{body}</details>"
    dev = f"<p class='gh-note'>Technical note: {esc(eval_note)}</p>" if eval_note else ""
    return block(
        sec("What problem does this solve?",
            "<p>When an access key is stolen, the thief looks exactly like a real developer, so nothing breaks and no "
            "alarm goes off. The only clue is that the key's <b>behavior changes</b>: new locations, new tools, "
            "copying projects it never touched. GHGuard looks for those changes.</p>", True)
        + sec("How does it decide?",
              "<ul><li><b>It remembers each key's normal.</b> Which internet connections, programs and code projects "
              "that key usually uses.</li><li><b>It checks the order of actions.</b> A pattern-learning model, trained "
              "only on normal activity, notices sequences that do not fit.</li><li><b>It ranks the days.</b> The most "
              "unusual days come first, each with reasons.</li></ul>"
              "<p class='gh-note'>For the curious: history features + a GRU sequence model, combined by an Isolation "
              "Forest.</p>")
        + sec("How well does it work?",
              "<p>On <b>made-up test data</b>, reviewing <b>116</b> flagged days found <b>95%</b> of the attacks. A simple "
              "rule (&ldquo;more than 2 connections or programs in a day&rdquo;) needed <b>1,355</b> flagged days and "
              "found <b>70%</b>. An attack counts as found if at least one of its days is flagged.</p>"
              "<p><b>Important:</b> this has never been tested on real company logs.</p>" + dev)
        + sec("What it cannot do",
              "<ul><li>It is a <b>prototype</b>, not a security product.</li><li>It works day by day, so it is not "
              "real-time.</li><li>It needs some history (ideally 3+ weeks) before it can tell what is unusual.</li>"
              "<li>It can raise false alarms (travel, new laptops). Always check with the key's owner.</li>"
              "<li>It does not block or cancel anything.</li></ul>")
        + sec("Your data and privacy",
              "<p>This demo does not keep your files on purpose, but it is a public demo: <b>do not upload real, "
              "sensitive logs</b>. Use the sample data or anonymized files.</p>")
        + sec("Glossary",
              "<dl><dt>Access key (token)</dt><dd>A password-like secret that programs use to log in to GitHub.</dd>"
              "<dt>Activity log (audit log)</dt><dd>GitHub's record of who did what and when.</dd>"
              "<dt>Learning period (baseline)</dt><dd>The earlier days used to learn what is normal.</dd>"
              "<dt>Clone</dt><dd>Making a full copy of a code project.</dd>"
              "<dt>VPN / data center</dt><dd>Internet connections that are not ordinary home or office providers.</dd>"
              "<dt>Synthetic data</dt><dd>Made-up data generated by a program, used because no public data of this "
              "kind exists.</dd></dl>")
        + "<p class='gh-foot'>GHGuard is a research prototype. Results on synthetic data do not guarantee real-world "
          "performance.</p>")
