"""GHGuard - Hugging Face Space app (Gradio). Works on ZeroGPU (free tier) and on plain CPU.

Interface goals: a first-time visitor with no ML or security background should understand what the page is for, what
to click, what the results mean and what to do next (see scripts/ui_html.py for the design rules).
"""
# ZeroGPU requires `spaces` to be imported BEFORE torch (predict.py imports torch below).
try:
    import spaces
    GPU = spaces.GPU
except ImportError:                       # local machine / non-ZeroGPU: the decorator becomes a no-op
    def GPU(*args, **kwargs):
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda f: f

import os
import sys
import tempfile

import gradio as gr
import pandas as pd
from matplotlib.figure import Figure

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "scripts"))
import plain_language as pl  # noqa: E402
import ui_html as ui  # noqa: E402
from demo_data import load_demo_data  # noqa: E402
from predict import Detector, REQUIRED  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
THEME = gr.themes.Soft(primary_hue="indigo", neutral_hue="slate",
                       font=[gr.themes.GoogleFont("Inter"), "ui-sans-serif", "system-ui", "sans-serif"])
DET = Detector(os.path.join(HERE, "artifacts"))
META = DET.meta
DEMO_DF, DEMO_REPOS = load_demo_data(HERE)
DEMO_ALERTS, DEMO_F = DET.score(DEMO_DF, DEMO_REPOS, alert_from=META["split"])
SAMPLE_AUDIT = os.path.join(HERE, "sample", "sample_audit_log.csv")
SAMPLE_REPOS = os.path.join(HERE, "sample", "sample_repos.csv")
SAMPLE_FROM = "2026-09-25"
MAX_ROWS = 1_000_000

COLUMN_HELP = {"@timestamp": "when it happened", "action": "what was done", "hashed_token": "an anonymous ID for the key",
               "asn": "the internet provider number", "asn_kind": "the kind of connection",
               "user_agent": "the program used", "repo": "the code project"}


@GPU(duration=15)
def gpu_selftest():
    """Optional developer diagnostic. Scoring runs on CPU; this only proves the GPU path works (ZeroGPU needs one)."""
    import time
    import torch
    if not torch.cuda.is_available():
        return "No GPU visible: running on CPU (expected on a plain-CPU machine)."
    x = torch.randn(4096, 4096, device="cuda")
    torch.cuda.synchronize(); t = time.time()
    for _ in range(10):
        y = x @ x
    torch.cuda.synchronize()
    return f"GPU OK: {torch.cuda.get_device_name(0)} | 10 matmuls (4096x4096) in {time.time() - t:.3f}s"


# ----------------------------------------------------------------------------------------------- presentation helpers
def _choices(shown):
    return [(f"#{int(r['rank'])}  \u00b7  {pl.PRIORITY[str(r.severity).upper()][0]}  \u00b7  key {r.token}  \u00b7  "
             f"{pl.friendly_date(r.day)}", int(r["rank"])) for _, r in shown.iterrows()]


def _present(alerts, n_days, n_keys, cut, top_k, show_truth):
    shown = alerts.head(int(top_k))
    hits = int(shown.ground_truth_attack.sum()) if show_truth and "ground_truth_attack" in shown.columns else None
    n_high = int((shown.severity == "HIGH").sum())
    first = int(shown["rank"].iloc[0]) if len(shown) else None
    return (ui.summary(n_keys, n_days, len(shown), n_high, cut, hits), ui.cards(shown, show_truth),
            gr.update(choices=_choices(shown), value=first))


def demo_view(top_k):
    return _present(DEMO_ALERTS, len(DEMO_F), DEMO_DF.hashed_token.nunique(), META["split"], top_k, True)


def timeline_fig(df, token_full, day_str):
    """Day-by-day activity of one key, with the flagged day marked and labelled directly on the chart."""
    d = df[df.hashed_token == token_full].copy()
    d["day"] = pd.to_datetime(d["@timestamp"], utc=True).dt.floor("D")
    days = pd.date_range(d.day.min(), d.day.max(), freq="D", tz="UTC")
    total = d.groupby("day").size().reindex(days, fill_value=0)
    copies = d[d.action == "git.clone"].groupby("day").size().reindex(days, fill_value=0)
    flagged = pd.Timestamp(day_str).tz_localize("UTC")
    fig = Figure(figsize=(9, 3.8), dpi=110)
    ax = fig.subplots()
    ax.bar(days, total.values, width=0.8, color="#93c5fd", label="All actions")
    ax.bar(days, copies.values, width=0.8, color="#f59e0b", label="Copied whole code projects")
    ax.axvspan(flagged - pd.Timedelta(hours=14), flagged + pd.Timedelta(hours=14), color="#dc2626", alpha=0.18)
    if flagged in total.index:
        top = float(total.max()) or 1.0
        ax.annotate(f"Flagged day\n{int(total[flagged]):,} actions", xy=(flagged, float(total[flagged])),
                    xytext=(0.72, 0.86), textcoords="axes fraction", ha="center", fontsize=11, color="#7f1d1d",
                    fontweight="bold", arrowprops=dict(arrowstyle="->", color="#7f1d1d"))
        ax.set_ylim(0, top * 1.12)
    ax.set_title("How active this key was, day by day", fontsize=13, loc="left", fontweight="bold")
    ax.set_ylabel("Actions per day", fontsize=11)
    ax.tick_params(labelsize=10)
    ax.legend(loc="upper left", fontsize=10, frameon=False)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    fig.autofmt_xdate()
    fig.tight_layout()
    return fig


def events_table(df, token_full, day_str, limit=30):
    d = df[df.hashed_token == token_full].copy()
    ts = pd.to_datetime(d["@timestamp"], utc=True)
    d = d[ts.dt.strftime("%Y-%m-%d") == day_str].assign(_ts=ts).sort_values("_ts")
    g = lambda c: d[c] if c in d.columns else pd.Series([""] * len(d), index=d.index)   # noqa: E731
    out = pd.DataFrame({"Time (UTC)": d["_ts"].dt.strftime("%H:%M:%S"),
                        "What it did": d["action"].map(pl.friendly_action),
                        "Internet connection": g("asn_org").fillna("").astype(str),
                        "Connection type": d["asn_kind"].map(pl.friendly_network_kind),
                        "Program used": d["user_agent"].astype(str),
                        "Code project": d["repo"].fillna("").astype(str)})
    return out.head(limit)


def investigate(rank, alerts, df):
    if alerts is None or df is None or rank is None:
        return "", None, pd.DataFrame(), ""
    row = alerts[alerts["rank"] == int(rank)].iloc[0]
    return (ui.detail_header(row), timeline_fig(df, row.token_full, row.day),
            events_table(df, row.token_full, row.day), ui.next_steps())


def on_demo_select(rank):
    return investigate(rank, DEMO_ALERTS, DEMO_DF)


def _export_csv(alerts):
    out = pd.DataFrame({
        "Alert #": alerts["rank"], "Priority": alerts.severity.map(lambda s: pl.PRIORITY[s][0]), "Date": alerts.day,
        "Access key (short ID)": alerts.token, "Actions that day": alerts.events,
        "What looks wrong": alerts.why_plain.map(lambda w: " | ".join(w)),
        "More unusual than (% of normal days)": alerts.percentile_vs_normal})
    fd, path = tempfile.mkstemp(suffix=".csv", prefix="ghguard_results_")
    os.close(fd)
    out.head(200).to_csv(path, index=False)
    return path


# ----------------------------------------------------------------------------------------------- analysis (upload / sample)
def _read_csv(path, what):
    try:
        return pd.read_csv(path, low_memory=False)
    except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError, ValueError, OSError, EOFError):
        raise gr.Error(f"We could not read the {what} as a table. Please save it as a CSV file (comma-separated) and try again, "
                       "or press \u201cTry the sample data\u201d to see a working example.")


def _no_results():
    return (gr.update(visible=True), gr.update(visible=False), "", "", None, None,
            gr.update(choices=[], value=None), None)


def _analyze(df, repos, alert_from, top_k, progress):
    if len(df) > MAX_ROWS:
        raise gr.Error(f"This file has {len(df):,} rows. The free demo accepts up to {MAX_ROWS:,}. Please upload a smaller slice.")
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise gr.Error("Your file is missing these columns: " + ", ".join(f"{c} ({COLUMN_HELP[c]})" for c in missing) +
                       ". Open \u201cOr upload your own file\u201d to see what the file should look like.")
    try:
        ts = pd.to_datetime(df["@timestamp"], utc=True)
    except (ValueError, TypeError):
        raise gr.Error("We could not read the dates in the \u201c@timestamp\u201d column. Please use a format like 2026-09-30T10:12:00Z.")
    df = df.copy()
    df["@timestamp"] = ts.dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    span = (ts.max() - ts.min()).days
    if span < 14:
        gr.Warning(f"This file covers only {span} days. The system needs some history (ideally 3+ weeks) to learn what is normal, so results may be weak.")
    cut = (alert_from or "").strip() or str((ts.max() - pd.Timedelta(days=7)).date())
    try:
        pd.Timestamp(cut)
    except ValueError:
        raise gr.Error("The start date must look like 2026-09-25 (year-month-day), or leave the box empty.")
    progress(0.35, desc="Learning what is normal for each key and checking every day (a few seconds)...")
    alerts, f = DET.score(df, repos, alert_from=cut)
    if len(f) == 0:
        gr.Warning(f"No days found on or after {cut}. Your data ends on {ts.max().date()}. Try an earlier start date or leave the box empty.")
        return _no_results()
    progress(0.9, desc="Writing the results...")
    show_truth = "is_attack" in df.columns and bool(pd.to_numeric(df["is_attack"], errors="coerce").fillna(0).any())
    summary_html, cards_html, dd = _present(alerts, len(f), df.hashed_token.nunique(), cut, top_k, show_truth)
    return (gr.update(visible=False), gr.update(visible=True), summary_html, cards_html, alerts, df, dd, _export_csv(alerts))


def run_sample(top_k, progress=gr.Progress()):
    progress(0.05, desc="Loading the sample data...")
    if os.path.exists(SAMPLE_AUDIT) and os.path.exists(SAMPLE_REPOS):
        df, repos = pd.read_csv(SAMPLE_AUDIT, low_memory=False), pd.read_csv(SAMPLE_REPOS)
    else:
        df, repos = DEMO_DF, DEMO_REPOS
    return _analyze(df, repos, SAMPLE_FROM, top_k, progress)


def run_upload(audit_file, repos_file, alert_from, top_k, progress=gr.Progress()):
    if audit_file is None:
        raise gr.Error("Please choose a file first, or press \u201cTry the sample data\u201d to see how it works.")
    progress(0.05, desc="Reading your file...")
    df = _read_csv(audit_file, "activity log")
    repos = _read_csv(repos_file, "project/team list") if repos_file else None
    return _analyze(df, repos, alert_from, top_k, progress)


def clear_results():
    return _no_results()


# ----------------------------------------------------------------------------------------------- layout
with gr.Blocks(title="GHGuard: spot stolen GitHub access keys") as demo:
    gr.HTML(ui.hero())
    with gr.Tabs():
        # ---------------------------------------------------------------- tab 1: guided demo
        with gr.Tab("See it in action"):
            gr.HTML(ui.trail(["Review the list", "Pick one alert to investigate", "Decide what to do"]))
            gr.HTML(ui.heading("Step 1: the most suspicious days", "These are the days GHGuard would send to a person to check."))
            msg = gr.HTML()
            cards = gr.HTML()
            with gr.Accordion("Options: show more or fewer alerts", open=False):
                top_k = gr.Slider(3, 30, value=6, step=1, label="Number of alerts to show")
            gr.HTML(ui.heading("Step 2: investigate one alert", "Choose an alert to see what that key did, day by day."))
            sel = gr.Dropdown(label="Choose an alert", choices=[], interactive=True)
            dhead = gr.HTML()
            plot = gr.Plot(label="Daily activity of the selected key")
            table = gr.Dataframe(label="What the key did on the flagged day (first 30 actions)", interactive=False, wrap=True)
            gr.HTML(ui.heading("Step 3: decide what to do"))
            nxt = gr.HTML()
            top_k.change(demo_view, top_k, [msg, cards, sel])
            sel.change(on_demo_select, sel, [dhead, plot, table, nxt])
            demo.load(demo_view, top_k, [msg, cards, sel])

        # ---------------------------------------------------------------- tab 2: sample or own file
        with gr.Tab("Try it on a file"):
            gr.HTML(ui.trail(["Choose some data", "Press the button", "Read the results"]))
            gr.HTML(ui.heading("Step 1: choose some data", "No file? Use the sample: it is made-up data, safe to share."))
            sample_btn = gr.Button("Try the sample data", variant="primary", size="lg")
            with gr.Accordion("Or upload your own file", open=False):
                gr.HTML(ui.data_help())
                f_audit = gr.File(label="Activity log (.csv or .csv.gz)", file_types=[".csv", ".gz"])
                f_repos = gr.File(label="Project/team list (optional .csv)", file_types=[".csv"])
                alert_from = gr.Textbox(label="Look for suspicious days starting from (optional)", placeholder="2026-09-25",
                                        info="Year-month-day. Leave empty to check the last 7 days of your file.")
                go = gr.Button("Analyze my file", variant="primary")
            k2 = gr.Slider(3, 30, value=8, step=1, label="Number of alerts to show")
            gr.HTML(ui.heading("Step 2: read the results"))
            placeholder = gr.HTML(ui.empty("Results will appear here", "Press \u201cTry the sample data\u201d to see a working example."))
            with gr.Column(visible=False) as res_col:
                sum2 = gr.HTML()
                cards2 = gr.HTML()
                dl2 = gr.File(label="Download the results (CSV, top 200)")
                gr.HTML(ui.heading("Investigate one alert", "Choose an alert to see what that key did, day by day."))
                sel2 = gr.Dropdown(label="Choose an alert", choices=[], interactive=True)
                dhead2 = gr.HTML()
                plot2 = gr.Plot(label="Daily activity of the selected key")
                table2 = gr.Dataframe(label="What the key did on the flagged day (first 30 actions)", interactive=False, wrap=True)
                nxt2 = gr.HTML()
                clear_btn = gr.Button("Clear results and start over")
            st_alerts, st_df = gr.State(), gr.State()
            outs = [placeholder, res_col, sum2, cards2, st_alerts, st_df, sel2, dl2]
            sample_btn.click(run_sample, k2, outs)
            go.click(run_upload, [f_audit, f_repos, alert_from, k2], outs)
            clear_btn.click(clear_results, None, outs)
            sel2.change(investigate, [sel2, st_alerts, st_df], [dhead2, plot2, table2, nxt2])

        # ---------------------------------------------------------------- tab 3: explanations
        with gr.Tab("How it works & limits"):
            _e = META["eval"]
            gr.HTML(ui.about(f"on the held-out later days of the synthetic benchmark, the deployed model scored "
                             f"PR-AUC {_e['PR-AUC']} and found {float(_e['recall@2%']):.0%} of attacks at a 2% alert budget."))
            with gr.Accordion("For developers: hardware check", open=False):
                gr.Markdown("Scoring runs on CPU. This button only checks the GPU path (used by the free ZeroGPU hosting).")
                gpu_btn = gr.Button("Run GPU self-test")
                gpu_out = gr.Textbox(label="Result", interactive=False)
                gpu_btn.click(gpu_selftest, None, gpu_out)

if __name__ == "__main__":
    demo.launch(theme=THEME)
