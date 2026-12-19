#!/usr/bin/env python3
"""
Developer tool: preview the custom HTML blocks the way Gradio really shows them, in light AND dark mode.

Gradio wraps every gr.HTML block in a `.prose` container whose CSS forces text colours, list styles, margins and table
borders. A preview that ignores those rules hides real bugs (we shipped one: white text on white cards in dark mode).
This script copies Gradio's own `.prose` rules and theme variables from the installed package into a test page and
renders it with WeasyPrint (no browser needed).

    pip install weasyprint pypdfium2 pillow
    python scripts/ui_preview.py            ->  preview/ui_light.png, preview/ui_dark.png
"""
import glob
import os
import re
import sys

import gradio as gr

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ASSETS = os.path.join(os.path.dirname(gr.__file__), "templates", "frontend", "assets")
THEME = gr.themes.Soft(primary_hue="indigo", neutral_hue="slate")


def host_css():
    """Gradio's real `.prose` rules (re-scoped to a plain .gradio-container class) + the theme's CSS variables."""
    prefix = f".gradio-container-{gr.__version__.replace('.', '-')}"
    for path in glob.glob(os.path.join(ASSETS, "index-*.css")):
        css = open(path, encoding="utf-8").read()
        if ".prose *" in css:
            rules = re.findall(r"([^{}]*\.prose[^{}]*)\{([^{}]*)\}", css)
            prose = "".join(f"{sel.strip()}{{{body}}}" for sel, body in rules).replace(prefix, ".gradio-container")
            break
    else:
        raise RuntimeError("could not find Gradio's .prose rules")
    theme = re.sub(r"@import[^;]*;", "", THEME._get_theme_css())      # no network in the preview
    return theme + prose


def page_html(blocks, dark, width):
    body = "".join(f"<div class='prose'>{b}</div>" for b in blocks)
    return (f"<html><head><style>@page{{size:{width}px 4200px;margin:0}}{host_css()}"
            "body{margin:0;padding:22px;background:var(--body-background-fill);color:var(--body-text-color);"
            "font-family:var(--font)} .prose{margin-bottom:14px}</style></head>"
            f"<body class='{'dark' if dark else ''}'><div class='gradio-container'>{body}</div></body></html>")


def render(blocks, path, dark=False, width=980, scale=1.3333):
    import pypdfium2
    import weasyprint
    from PIL import Image
    pdf = weasyprint.HTML(string=page_html(blocks, dark, width)).write_pdf()
    doc = pypdfium2.PdfDocument(pdf)
    pages = [doc[i].render(scale=scale).to_pil() for i in range(len(doc))]
    # drop trailing empty (all-background) pages, then stack
    bg = pages[0].getpixel((2, 2))
    keep = [p for p in pages if any(p.getpixel((x, y)) != bg for x in range(0, p.width, 40) for y in range(0, p.height, 40))]
    keep = keep or pages[:1]
    sheet = Image.new("RGB", (keep[0].width, sum(p.height for p in keep)), bg)
    y = 0
    for p in keep:
        sheet.paste(p, (0, y))
        y += p.height
    os.makedirs(os.path.dirname(path), exist_ok=True)
    sheet.save(path)
    return path


def sample_blocks():
    import pandas as pd
    import ui_html as ui
    from predict import Detector
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    det = Detector(os.path.join(root, "artifacts"))
    df = pd.read_csv(os.path.join(root, "data", "audit.csv.gz"), low_memory=False)
    repos = pd.read_csv(os.path.join(root, "data", "audit_repos.csv"))
    alerts, f = det.score(df, repos, alert_from=det.meta["split"])
    top = alerts.head(4)
    return [ui.hero(), ui.trail(["Review the list", "Pick one alert to investigate", "Decide what to do"]),
            ui.heading("Step 1: the most suspicious days", "These are the days GHGuard would send to a person to check."),
            ui.summary(df.hashed_token.nunique(), len(f), len(top), int((top.severity == "HIGH").sum()), det.meta["split"],
                       int(top.ground_truth_attack.sum())),
            ui.cards(top, show_truth=True), ui.detail_header(top.iloc[0]), ui.next_steps(),
            ui.empty("Results will appear here", "Press \u201cTry the sample data\u201d to see a working example."),
            ui.data_help(), ui.about("PR-AUC 0.66; 95% of attacks found at a 2% alert budget.")]


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "preview")
    blocks = sample_blocks()
    for mode in ("light", "dark"):
        print("wrote", render(blocks, os.path.join(out, f"ui_{mode}.png"), dark=(mode == "dark")))
