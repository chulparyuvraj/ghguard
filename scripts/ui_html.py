"""
HTML building blocks for the GHGuard web interface.

Design rules this module follows (and tests/test_ui_html.py checks):
  * Plain language first: no ML / security jargon in the main views (jargon lives only in the "how it works" tab).
  * Visibility of status & clear next steps: step trail, summary banner, "what to do next" box, friendly empty states.
  * Accessibility: text/background pairs meet WCAG AA contrast (>= 4.5:1); priority is shown with TEXT, not colour alone;
    semantic HTML (article, ul, details/summary, role=status); visible keyboard focus.
  * Theme independence: every block draws its own background, so it reads the same in light or dark mode.
  * Safety: every value that comes from an uploaded file is HTML-escaped (an uploaded repo name cannot inject markup).
"""
import html
from string import Template

import plain_language as pl

esc = html.escape

# ------------------------------------------------------------------ palette (all text/background pairs are tested)
P = dict(ink="#0f172a", muted="#475569", white="#ffffff", page="#f8fafc", line="#cbd5e1",
         blue_d="#1e3a8a", indigo="#4338ca", blue="#2563eb", lead="#e0e7ff",
         red="#b91c1c", red_l="#fee2e2", red_d="#7f1d1d",
         amber="#d97706", amber_l="#fde68a", amber_d="#78350f", chip_d="#422006",
         slate_l="#e2e8f0", slate_d="#1e293b", slate="#64748b",
         green_l="#dcfce7", green_d="#14532d", mint="#ecfdf5", mint_d="#064e3b", mint_line="#6ee7b7",
         sky="#eff6ff", sky_line="#bfdbfe")

# (description, foreground, background, min_ratio) - used by the accessibility test
CONTRAST_PAIRS = [
    ("hero title on gradient start", P["white"], P["blue_d"], 4.5),
    ("hero title on gradient end", P["white"], P["indigo"], 4.5),
    ("hero lead text on gradient start", P["lead"], P["blue_d"], 4.5),
    ("hero lead text on gradient end", P["lead"], P["indigo"], 4.5),
    ("body text on white", P["ink"], P["white"], 4.5),
    ("muted text on white", P["muted"], P["white"], 4.5),
    ("body text on summary panel", P["ink"], P["page"], 4.5),
    ("muted text on summary panel", P["muted"], P["page"], 4.5),
    ("HIGH badge", P["white"], P["red"], 4.5),
    ("MEDIUM badge", P["amber_d"], P["amber_l"], 4.5),
    ("LOW badge", P["slate_d"], P["slate_l"], 4.5),
    ("info chip", P["chip_d"], P["amber_l"], 4.5),
    ("answer-key chip: attack", P["green_d"], P["green_l"], 4.5),
    ("answer-key chip: false alarm", P["red_d"], P["red_l"], 4.5),
    ("explainer panel", P["blue_d"], P["sky"], 4.5),
    ("next-steps panel", P["mint_d"], P["mint"], 4.5),
]


def _lum(hex_color):
    c = hex_color.lstrip("#")
    r, g, b = (int(c[i:i + 2], 16) / 255 for i in (0, 2, 4))
    f = lambda v: v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4   # noqa: E731
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast_ratio(fg, bg):
    """WCAG 2 contrast ratio between two #rrggbb colours."""
    a, b = sorted((_lum(fg), _lum(bg)), reverse=True)
    return (a + 0.05) / (b + 0.05)


CSS = Template("""
.gh{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;line-height:1.55;color:var(--body-text-color,$ink)}
.gh *{box-sizing:border-box}
.gh h1,.gh h2,.gh h3{margin:0}
.gh a{color:$blue}
.gh :focus-visible{outline:3px solid $blue;outline-offset:2px}
.gh-hero{background:linear-gradient(135deg,$blue_d 0%,$indigo 100%);color:$white;border-radius:18px;padding:30px 30px 26px}
.gh-hero h1{font-size:38px;line-height:1.1;color:$white;letter-spacing:-.5px}
.gh-lead{margin:10px 0 0;font-size:18px;max-width:64ch;color:$lead}
.gh-chip{display:inline-block;background:$amber_l;color:$chip_d;border-radius:999px;padding:4px 13px;font-size:13px;font-weight:700;margin-bottom:12px}
.gh-steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin-top:22px}
.gh-step{background:rgba(255,255,255,.13);border:1px solid rgba(255,255,255,.3);border-radius:14px;padding:14px 16px}
.gh-step b{display:block;font-size:16px;color:$white}
.gh-step .gh-desc{display:block;font-size:14.5px;color:$lead}
.gh-num{display:inline-block;width:26px;height:26px;line-height:26px;text-align:center;border-radius:50%;background:$white;color:$blue_d;font-weight:800;font-size:14px;margin-right:8px}
.gh-explain{margin-top:12px;background:$sky;border:1px solid $sky_line;border-radius:14px;padding:12px 18px;color:$blue_d}
.gh-explain summary{cursor:pointer;font-weight:700}
.gh-explain p{margin:10px 0 4px;color:$blue_d}
.gh-trail{display:flex;flex-wrap:wrap;gap:10px;list-style:none;margin:6px 0 2px;padding:0}
.gh-trail li{background:$white;color:$ink;border:1px solid $line;border-radius:999px;padding:6px 14px 6px 8px;font-weight:600;font-size:14.5px}
.gh-trail .gh-num{background:$blue;color:$white}
.gh-h2{font-size:22px;font-weight:800;margin:6px 0 4px;color:var(--body-text-color,$ink)}
.gh-sub{margin:0 0 8px;color:var(--body-text-color-subdued,$muted)}
.gh-summary{background:$page;color:$ink;border:1px solid $line;border-left:6px solid $blue;border-radius:12px;padding:14px 18px;margin:10px 0}
.gh-summary p{margin:4px 0;color:$ink}
.gh-truth{font-weight:700}
.gh-note{color:var(--body-text-color-subdued,$muted);font-size:14px}
.gh-summary .gh-note,.gh-sec .gh-note{color:$muted}
.gh-card{background:$white;color:$ink;border:1px solid $line;border-left:8px solid var(--c);border-radius:14px;padding:16px 20px;margin:12px 0}
.gh-high{--c:$red}.gh-medium{--c:$amber}.gh-low{--c:$slate}
.gh-card-top{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.gh-badge{display:inline-block;border-radius:999px;padding:3px 13px;font-weight:800;font-size:13px;letter-spacing:.03em}
.gh-badge-high{background:$red;color:$white}.gh-badge-medium{background:$amber_l;color:$amber_d}.gh-badge-low{background:$slate_l;color:$slate_d}
.gh-rank{color:$muted;font-weight:700;font-size:14px}
.gh-ans-ok,.gh-ans-no{border-radius:999px;padding:2px 11px;font-size:12.5px;font-weight:700}
.gh-ans-ok{background:$green_l;color:$green_d}.gh-ans-no{background:$red_l;color:$red_d}
.gh-title{font-size:20px;font-weight:800;margin:8px 0 0;color:$ink}
.gh-code{background:$slate_l;color:$slate_d;border-radius:6px;padding:1px 7px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.9em}
.gh-meta{color:$muted;font-size:14.5px;margin-top:2px}
.gh-label{font-size:12px;font-weight:800;letter-spacing:.07em;text-transform:uppercase;color:$muted;margin:14px 0 4px}
.gh-card ul{margin:0;padding-left:20px}.gh-card li{margin:4px 0;color:$ink}
.gh-meter{height:10px;background:$slate_l;border-radius:999px;overflow:hidden;margin:4px 0}
.gh-meter i{display:block;height:100%;background:var(--c);border-radius:999px}
.gh-mtext{color:$muted;font-size:14px}
.gh-next{background:$mint;color:$mint_d;border:1px solid $mint_line;border-radius:14px;padding:16px 22px;margin:10px 0}
.gh-next h3{font-size:18px;color:$mint_d;margin-bottom:6px}
.gh-next ol{margin:6px 0 8px;padding-left:22px}.gh-next li{margin:5px 0;color:$mint_d}
.gh-next p{margin:6px 0 0;font-weight:700;color:$mint_d}
.gh-empty{border:2px dashed $slate;border-radius:14px;padding:26px;text-align:center;background:$page;color:$ink}
.gh-empty b{display:block;font-size:18px;margin-bottom:4px;color:$ink}
.gh-empty span{color:$muted}
.gh-sec{background:$white;color:$ink;border:1px solid $line;border-radius:14px;padding:6px 20px;margin:10px 0}
.gh-sec summary{cursor:pointer;font-weight:800;font-size:17px;padding:10px 0;color:$ink}
.gh-sec p,.gh-sec li,.gh-sec dd{color:$ink}
.gh-sec dt{font-weight:800;margin-top:10px;color:$ink}.gh-sec dd{margin:0 0 4px 0}
.gh-table{border-collapse:collapse;width:100%;font-size:14.5px;background:$white;color:$ink}
.gh-table th,.gh-table td{border:1px solid $line;padding:7px 10px;text-align:left;vertical-align:top;color:$ink}
.gh-table th{background:$slate_l;color:$slate_d}
.gh-foot{color:var(--body-text-color-subdued,$muted);font-size:13.5px;margin-top:14px;text-align:center}
""")
CSS_TEXT = CSS.substitute(P)


def block(inner):
    return f"<style>{CSS_TEXT}</style><div class='gh'>{inner}</div>"


# ------------------------------------------------------------------ static sections
def hero():
    return block("""
<div class="gh-hero">
  <span class="gh-chip">Research prototype &middot; the demo uses made-up (synthetic) data</span>
  <h1>GHGuard</h1>
  <p class="gh-lead">Spots GitHub access keys that may have been stolen, by noticing when a key starts behaving
  differently from the way it normally behaves.</p>
  <div class="gh-steps">
    <div class="gh-step"><b><span class="gh-num">1</span>Learn what is normal</b>
      <span class="gh-desc">For every key: its usual working hours, internet connections and code projects.</span></div>
    <div class="gh-step"><b><span class="gh-num">2</span>Spot what is different</b>
      <span class="gh-desc">Each day is compared with that key's own history, not with a fixed rule.</span></div>
    <div class="gh-step"><b><span class="gh-num">3</span>Explain in plain words</b>
      <span class="gh-desc">Every flag comes with reasons a person can check.</span></div>
  </div>
</div>
<details class="gh-explain"><summary>New here? What is an &ldquo;access key&rdquo; and why does this matter?</summary>
  <p>An <b>access key</b> (also called a token) works like a password that programs and developers use to log in to
  GitHub, the website where companies keep their code. If a key is stolen, the thief can act as that developer: copy
  private code with no password prompt and no alarm.</p>
  <p>GitHub records every action in an <b>activity log</b>. GHGuard reads that log and points a human to the few days
  that look most suspicious, so they can check them.</p>
</details>""")


def trail(labels):
    items = "".join(f'<li><span class="gh-num">{i}</span>{esc(t)}</li>' for i, t in enumerate(labels, 1))
    return block(f'<ol class="gh-trail" aria-label="Steps">{items}</ol>')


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
    body = "".join(f"<tr><td><span class='gh-code'>{esc(a)}</span></td><td>{esc(b)}</td><td>{esc(c)}</td></tr>"
                   for a, b, c in rows)
    return block(
        "<p>Your file needs these columns (one row per action). Not sure about the format? "
        "Press <b>Try the sample data</b> above to see a working example.</p>"
        f"<table class='gh-table'><tr><th>Column</th><th>Meaning</th><th>Example</th></tr>{body}</table>"
        "<p class='gh-note'>Optional: a second file with two columns, <span class='gh-code'>repo</span> and "
        "<span class='gh-code'>team</span>, tells GHGuard which team each project belongs to.</p>")


# ------------------------------------------------------------------ dynamic sections (escape everything from data)
def summary(n_keys, n_days, shown, n_high, cut_day, truth_hits=None):
    truth = (f"<p class='gh-truth'>Because this data is made up, we know the answers: "
             f"<b>{truth_hits} of these {shown}</b> days really are attacks.</p>") if truth_hits is not None else ""
    return block(
        "<div class='gh-summary' role='status'>"
        f"<p>We looked at <b>{n_keys:,}</b> access keys, day by day (<b>{n_days:,}</b> days of activity after the learning "
        f"period that ends {esc(pl.friendly_date(cut_day))}).</p>"
        f"<p>Below are the <b>{shown}</b> most unusual days. <b>{n_high}</b> of them are high priority.</p>"
        f"{truth}<p class='gh-note'>A flag is a lead to check, not proof of theft.</p></div>")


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
            f"<article class='gh-card gh-{sev_c}' aria-label='Alert {int(r['rank'])}'>"
            f"<div class='gh-card-top'><span class='gh-badge gh-badge-{sev_c}'>{esc(label)}</span>"
            f"<span class='gh-rank'>Alert #{int(r['rank'])} &middot; {esc(hint)}</span>{truth}</div>"
            f"<h3 class='gh-title'>Access key <span class='gh-code'>{esc(str(r.token))}</span> on "
            f"{esc(pl.friendly_date(r.day))}</h3>"
            f"<div class='gh-meta'>{int(r.events):,} actions that day</div>"
            f"<div class='gh-label'>What looks wrong</div><ul>{lis}</ul>"
            f"<div class='gh-label'>How unusual</div>"
            f"<div class='gh-meter' role='img' aria-label='{esc(pl.unusualness_text(pct))}'><i style='width:{pct:.1f}%'></i></div>"
            f"<div class='gh-mtext'>{esc(pl.unusualness_text(pct))}</div></article>")
    return block("".join(out))


def detail_header(row):
    lis = "".join(f"<li>{esc(str(w))}</li>" for w in _reasons(row))
    label, _ = pl.PRIORITY.get(str(row.severity).upper(), pl.PRIORITY["LOW"])
    return block(
        f"<h2 class='gh-h2'>Alert #{int(row['rank'])}: key <span class='gh-code'>{esc(str(row.token))}</span> "
        f"on {esc(pl.friendly_date(row.day))}</h2>"
        f"<p class='gh-sub'>{esc(label)}. The red band in the chart marks the flagged day.</p>"
        f"<div class='gh-sec' style='padding:10px 20px'><b>What looks wrong</b><ul>{lis}</ul></div>")


def next_steps():
    return block(
        "<div class='gh-next'><h3>What to do next</h3><ol>"
        "<li><b>Ask the key's owner.</b> Was this them (travel, a new laptop, a new tool)?</li>"
        "<li><b>If they cannot confirm it,</b> cancel (revoke) the key and replace any secrets it could read.</li>"
        "<li><b>Review what the key did</b> since the flagged day.</li>"
        "<li><b>Look for new keys or app connections</b> it created; attackers use them to keep access.</li></ol>"
        "<p>GHGuard never cancels a key by itself. A person makes that decision.</p></div>")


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
