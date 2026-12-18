#!/usr/bin/env python3
"""Render the LinkedIn carousel for GHGuard: 7 slides (1080x1350) as PNGs plus one PDF.

    python scripts/make_carousel.py          ->  linkedin/slide_1.png ... slide_7.png, linkedin/ghguard_carousel.pdf

Every number on the slides comes from the held-out evaluation in this repo (synthetic benchmark). Edit the constants
below if you retrain and your numbers change. Fonts: Inter (falls back to DejaVu if Inter is not installed).
"""
import os

from PIL import Image, ImageDraw, ImageFont

W, H, M = 1080, 1350, 84
TOTAL = 7
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "linkedin")

# ---- numbers (held-out later days, synthetic benchmark; same days for both methods) ----
HAS_VIDEO = False          # set True once your 2-minute walkthrough exists
HAS_CI_BADGE = False       # set True once GitHub Actions shows a green check
RULE_ALERTS, MODEL_ALERTS = 1355, 116
RULE_CAUGHT, MODEL_CAUGHT = 70, 95            # % of attacks flagged on at least one day
ALERT = dict(rank=1, level="HIGH", token="3e61de2b96", day="2026-09-30", score="0.815", events=262,
             why=["256 events with a rarely-seen client / user agent",
                  "cloned 153 repos outside the teams this token normally works with",
                  "256 events from a network rarely seen for this token"])

BG, CARD, BORDER = "#0B1220", "#131C31", "#25324F"
TEXT, MUTED = "#F1F5F9", "#94A3B8"
TEAL, AMBER, RED = "#2DD4BF", "#F59E0B", "#F87171"

FONT_DIR = "/usr/share/fonts/opentype/inter/"
FILES = {"xb": "Inter-ExtraBold.otf", "b": "Inter-Bold.otf", "sb": "Inter-SemiBold.otf", "m": "Inter-Medium.otf",
         "r": "Inter-Regular.otf"}
FALLBACK = {"xb": "DejaVuSans-Bold.ttf", "b": "DejaVuSans-Bold.ttf", "sb": "DejaVuSans-Bold.ttf",
            "m": "DejaVuSans.ttf", "r": "DejaVuSans.ttf"}


def font(weight, size):
    try:
        return ImageFont.truetype(FONT_DIR + FILES[weight], size)
    except OSError:
        return ImageFont.truetype(FALLBACK[weight], size)


def wrap(d, text, fnt, max_w):
    lines, cur = [], ""
    for word in text.split():
        trial = (cur + " " + word).strip()
        if d.textlength(trial, font=fnt) <= max_w:
            cur = trial
        else:
            lines.append(cur)
            cur = word
    return lines + [cur] if cur else lines


def paragraph(d, x, y, text, fnt, fill, max_w, gap=1.32):
    """Draw wrapped text; returns the y below it."""
    for line in wrap(d, text, fnt, max_w):
        d.text((x, y), line, font=fnt, fill=fill)
        y += int(fnt.size * gap)
    return y


def new_slide(n):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 10], fill=TEAL)                                   # top accent bar
    d.text((M, H - 72), "GHGuard", font=font("b", 28), fill=MUTED)
    t = f"{n} / {TOTAL}"
    d.text((W - M - d.textlength(t, font=font("m", 28)), H - 72), t, font=font("m", 28), fill=MUTED)
    return img, d


def card(d, box, fill=CARD, outline=BORDER, r=28):
    d.rounded_rectangle(box, radius=r, fill=fill, outline=outline, width=2)


def text_card(d, y, head, sub, left, head_f, sub_f, pad=40, gap=10):
    """Card whose height fits its text; returns (top, height)."""
    w = W - 2 * M - left - 40
    hl, sl = wrap(d, head, head_f, w), wrap(d, sub, sub_f, w)
    h = pad + int(len(hl) * head_f.size * 1.2) + gap + int(len(sl) * sub_f.size * 1.32) + pad - 6
    card(d, [M, y, W - M, y + h])
    yy = y + pad
    for line in hl:
        d.text((M + left, yy), line, font=head_f, fill=TEXT)
        yy += int(head_f.size * 1.2)
    yy += gap
    for line in sl:
        d.text((M + left, yy), line, font=sub_f, fill=MUTED)
        yy += int(sub_f.size * 1.32)
    return y, h


def check(d, x, y, color=TEAL, s=1.0):
    d.line([(x, y + 20 * s), (x + 12 * s, y + 32 * s), (x + 36 * s, y + 6 * s)], fill=color, width=9, joint="curve")


def pill(d, x, y, text, fg, bg, fnt):
    w = int(d.textlength(text, font=fnt)) + 44
    d.rounded_rectangle([x, y, x + w, y + fnt.size + 24], radius=(fnt.size + 24) // 2, fill=bg)
    d.text((x + 22, y + 11), text, font=fnt, fill=fg)
    return w


def s1():
    img, d = new_slide(1)
    pill(d, M, 110, "ML  x  SECURITY  PROJECT", TEAL, "#0F2A2C", font("sb", 26))
    y = 300
    for text, col in [("A stolen", TEXT), ("GitHub token", TEXT), ("sets off", TEXT), ("no alarm.", RED)]:
        d.text((M, y), text, font=font("xb", 118), fill=col)
        y += 140
    d.text((M, y + 50), "I built an ML system to catch it.", font=font("m", 50), fill=MUTED)
    d.text((M, H - 190), "Swipe  \u2192", font=font("b", 40), fill=TEAL)
    return img


def s2():
    img, d = new_slide(2)
    d.text((M, 110), "Why it is hard to catch", font=font("xb", 70), fill=TEXT)
    items = [("1", "The attacker looks like a real developer.", "A stolen token is a valid identity. Nothing breaks, nothing alerts."),
             ("2", "Normal people look suspicious too.", "Travel, a new laptop, onboarding clone bursts."),
             ("3", "Attackers copy and go slow.", "Same tools as the victim, a few clones a day, spread over weeks.")]
    y = 270
    for num, head, sub in items:
        top, h = text_card(d, y, head, sub, 148, font("b", 42), font("r", 33), pad=44)
        d.ellipse([M + 36, top + 40, M + 112, top + 116], fill="#0F2A2C", outline=TEAL, width=3)
        d.text((M + 74 - d.textlength(num, font=font("xb", 40)) / 2, top + 52), num, font=font("xb", 40), fill=TEAL)
        y += h + 34
    paragraph(d, M, y + 16, "The usual defense is a fixed rule, like \u201cmore than 2 networks per token per day\u201d.",
              font("m", 34), AMBER, W - 2 * M)
    return img


def bars(d, y, title, note, rows, maxv, fmt):
    d.text((M, y), title, font=font("b", 38), fill=TEXT)
    d.text((M, y + 52), note, font=font("r", 28), fill=MUTED)
    y += 120
    x0, bw = M + 190, W - 2 * M - 190 - 190
    for label, val, col in rows:
        d.text((M, y + 12), label, font=font("sb", 32), fill=TEXT)
        d.rounded_rectangle([x0, y, x0 + bw, y + 64], radius=14, fill="#18233D")
        d.rounded_rectangle([x0, y, x0 + max(int(bw * val / maxv), 30), y + 64], radius=14, fill=col)
        d.text((x0 + max(int(bw * val / maxv), 30) + 18, y + 8), fmt(val), font=font("xb", 40), fill=col)
        y += 92
    return y


def s3():
    img, d = new_slide(3)
    paragraph(d, M, 100, "Same held-out days. Fewer alerts, more attacks caught.", font("xb", 56), TEXT, W - 2 * M, 1.15)
    y = bars(d, 330, "Alerts an analyst must review", "lower is better",
             [("Fixed rule", RULE_ALERTS, AMBER), ("GHGuard", MODEL_ALERTS, TEAL)], RULE_ALERTS, lambda v: f"{v:,}")
    y = bars(d, y + 40, "Attacks caught", "higher is better",
             [("Fixed rule", RULE_CAUGHT, AMBER), ("GHGuard", MODEL_CAUGHT, TEAL)], 100, lambda v: f"{v}%")
    card(d, [M, y + 25, W - M, y + 215], fill="#0F2A2C", outline=TEAL)
    d.text((M + 36, y + 55), f"~{round(RULE_ALERTS / MODEL_ALERTS)}x fewer alerts, +{MODEL_CAUGHT - RULE_CAUGHT} points of attacks caught",
           font=font("b", 36), fill=TEAL)
    paragraph(d, M + 36, y + 115, "Synthetic benchmark. An attack counts as caught if flagged on at least one day.",
              font("r", 26), MUTED, W - 2 * M - 72)
    return img


def s4():
    img, d = new_slide(4)
    d.text((M, 110), "How it works", font=font("xb", 76), fill=TEXT)
    steps = [("History features", "Is this network, client or repo-team rare for THIS token? Uses only earlier days, never the future."),
             ("Sequence model (GRU)", "Learns the normal order of events from clean data only. Flags surprising sequences."),
             ("Isolation Forest + reasons", "Ranks every token-day and explains each alert in plain English.")]
    y = 270
    for i, (head, sub) in enumerate(steps, 1):
        top, h = text_card(d, y, head, sub, 170, font("b", 42), font("r", 33), pad=40)
        d.text((M + 40, top + 36), f"0{i}", font=font("xb", 64), fill=TEAL)
        if i < 3:
            d.polygon([(W // 2 - 16, top + h + 12), (W // 2 + 16, top + h + 12), (W // 2, top + h + 32)], fill=TEAL)
        y += h + 52
    return img


def s5():
    img, d = new_slide(5)
    d.text((M, 110), "What an analyst sees", font=font("xb", 70), fill=TEXT)
    card(d, [M, 250, W - M, 960])
    pill(d, M + 40, 290, f"ALERT #{ALERT['rank']}   {ALERT['level']}", "#1A0B0B", RED, font("xb", 30))
    d.text((M + 40, 390), f"token {ALERT['token']}\u2026", font=font("b", 44), fill=TEXT)
    d.text((M + 40, 456), f"{ALERT['day']}  \u00b7  score {ALERT['score']}  \u00b7  {ALERT['events']} events",
           font=font("m", 30), fill=MUTED)
    d.line([(M + 40, 520), (W - M - 40, 520)], fill=BORDER, width=2)
    d.text((M + 40, 548), "WHY IT WAS FLAGGED", font=font("sb", 26), fill=TEAL)
    y = 610
    for line in ALERT["why"]:
        d.ellipse([M + 40, y + 14, M + 56, y + 30], fill=AMBER)
        y = paragraph(d, M + 82, y, line, font("m", 34), TEXT, W - 2 * M - 160, 1.25) + 16
    paragraph(d, M, 1020, "Each reason comes from the model's own signals, so an analyst can check an alert against the raw events.",
              font("r", 34), MUTED, W - 2 * M)
    paragraph(d, M, 1160, "Synthetic data. Revoking a token stays a human decision.", font("sb", 30), AMBER, W - 2 * M)
    return img


def s6():
    img, d = new_slide(6)
    paragraph(d, M, 100, "Built like a product, tested like a skeptic", font("xb", 62), TEXT, W - 2 * M, 1.12)
    items = ["Time-based evaluation: no peeking at the future",
             "A test fails if I inject data leakage",
             "70+ automated tests" + (" + CI" if HAS_CI_BADGE else ""),
             "FastAPI with auth, webhook alerts, dry-run revocation",
             "Live demo on Hugging Face Spaces"]
    y = 360
    for it in items:
        check(d, M, y + 4)
        y = max(paragraph(d, M + 66, y, it, font("m", 37), TEXT, W - 2 * M - 70, 1.2), y + 52) + 24
    card(d, [M, y + 25, W - M, y + 240], fill="#2A1F0A", outline=AMBER)
    d.text((M + 36, y + 55), "Honest limit", font=font("xb", 36), fill=AMBER)
    paragraph(d, M + 36, y + 115, "I found no public dataset for this problem, so every result is on synthetic data I generated. Next step: real logs.",
              font("r", 31), TEXT, W - 2 * M - 72)
    return img


def s7():
    img, d = new_slide(7)
    d.text((M, 150), "Try it.", font=font("xb", 120), fill=TEXT)
    lines = ["Live demo, code and a 2-min", "walkthrough: links in the comments."] if HAS_VIDEO else \
            ["Live demo and code:", "links in the comments."]
    for i, line in enumerate(lines):
        d.text((M, 300 + 60 * i), line, font=font("m", 46), fill=MUTED)
    card(d, [M, 520, W - M, 900], fill="#0F2A2C", outline=TEAL)
    d.text((M + 40, 560), "Open to roles in", font=font("m", 34), fill=MUTED)
    y = paragraph(d, M + 40, 620, "ML  \u00b7  Applied AI  \u00b7  Security-ML", font("xb", 46), TEAL, W - 2 * M - 80, 1.2)
    d.line([(M + 40, y + 28), (W - M - 40, y + 28)], fill=TEAL, width=2)
    paragraph(d, M + 40, y + 60, "M.Tech, Computer Engineering", font("b", 36), TEXT, W - 2 * M - 80)
    d.text((M + 40, y + 112), "NIT Kurukshetra", font=font("b", 36), fill=TEXT)
    d.text((M, 980), "What would you need to see before trusting", font=font("sb", 38), fill=TEXT)
    d.text((M, 1032), "a tool like this on real logs?", font=font("sb", 38), fill=TEXT)
    d.text((M, 1100), "I'd love to hear it in the comments.", font=font("r", 34), fill=MUTED)
    return img


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    slides = [f() for f in (s1, s2, s3, s4, s5, s6, s7)]
    for i, im in enumerate(slides, 1):
        im.save(os.path.join(OUT, f"slide_{i}.png"))
    slides[0].save(os.path.join(OUT, "ghguard_carousel.pdf"), "PDF", resolution=150, save_all=True, append_images=slides[1:])
    print(f"wrote {len(slides)} slides + PDF to {OUT}")
