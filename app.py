"""GHGuard - Hugging Face Space app (Gradio). Works on ZeroGPU (free tier) and on plain CPU."""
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

import gradio as gr
import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "scripts"))
from demo_data import load_demo_data  # noqa: E402
from predict import Detector, REQUIRED  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DET = Detector(os.path.join(HERE, "artifacts"))
META = DET.meta
DEMO_DF, DEMO_REPOS = load_demo_data(HERE)
DEMO_ALERTS, _ = DET.score(DEMO_DF, DEMO_REPOS, alert_from=META["split"])
MAX_ROWS = 1_000_000
SHOW = ["rank", "token", "day", "score", "percentile_vs_normal", "severity", "why", "events"]


@GPU(duration=15)
def gpu_selftest():
    """Optional diagnostic. Scoring itself runs on CPU (fast enough); this only proves the GPU path works.
    Uses a few seconds of the visitor's daily ZeroGPU quota when clicked."""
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


def _show(alerts, top_k):
    cols = SHOW + (["ground_truth_attack"] if "ground_truth_attack" in alerts.columns else [])
    return alerts.head(int(top_k))[cols]


def demo_view(top_k):
    a = _show(DEMO_ALERTS, top_k)
    prec = a.ground_truth_attack.mean()
    msg = (f"**Synthetic demo.** Showing the {int(top_k)} highest-scoring token-days after the clean baseline period "
           f"({META['split']}). Precision in this list: **{prec:.0%}** (the `ground_truth_attack` column exists only "
           f"because the data is synthetic).")
    return msg, a, gr.update(choices=[int(r) for r in a["rank"]], value=int(a["rank"].iloc[0]))


def drill(rank, alerts, df):
    """Timeline of the chosen token + that day's raw events."""
    if alerts is None or rank is None:
        return None, pd.DataFrame()
    row = alerts[alerts["rank"] == int(rank)].iloc[0]
    d = df[df.hashed_token == row.token_full].copy()
    d["ts"] = pd.to_datetime(d["@timestamp"])
    d["day"] = d.ts.dt.floor("D")
    daily = d.groupby("day").agg(events=("action", "size"), clones=("action", lambda s: (s == "git.clone").sum()))
    fig, ax = plt.subplots(figsize=(8, 3.2))
    ax.bar(daily.index, daily.events, color="#9bb7d4", label="all events", width=0.8)
    ax.bar(daily.index, daily.clones, color="#e07b39", label="git.clone", width=0.8)
    alert_day = pd.Timestamp(row.day).tz_localize("UTC")
    ax.axvline(alert_day, color="crimson", ls="--", lw=1.5, label=f"alert day ({row.day})")
    ax.set_title(f"token {row.token}...  |  severity {row.severity}  |  score {row.score}", fontsize=10)
    ax.set_ylabel("events per day")
    ax.legend(fontsize=8)
    fig.autofmt_xdate()
    fig.tight_layout()
    ev = d[d.day == alert_day].sort_values("ts")
    cols = [c for c in ["@timestamp", "action", "asn_org", "asn_kind", "actor_country", "user_agent", "repo"] if c in ev.columns]
    return fig, ev[cols].head(25)


def on_drill_demo(rank):
    return drill(rank, DEMO_ALERTS, DEMO_DF)


def score_upload(audit_file, repos_file, alert_from, top_k):
    if audit_file is None:
        raise gr.Error("Please upload an audit-log CSV (or .csv.gz).")
    df = pd.read_csv(audit_file, low_memory=False)
    if len(df) > MAX_ROWS:
        raise gr.Error(f"File has {len(df):,} rows; the free demo accepts up to {MAX_ROWS:,}.")
    try:
        DET.validate(df)
    except ValueError as e:
        raise gr.Error(str(e))
    repos = pd.read_csv(repos_file) if repos_file else None
    ts = pd.to_datetime(df["@timestamp"])
    cut = alert_from.strip() if alert_from and alert_from.strip() else str((ts.max() - pd.Timedelta(days=7)).date())
    alerts, _ = DET.score(df, repos, alert_from=cut)
    a = _show(alerts, top_k)
    note = (f"Scored {len(df):,} events from {df.hashed_token.nunique():,} tokens. Alerts cover days on/after **{cut}**; "
            f"earlier days serve as each token's baseline.")
    return note, a, alerts, df, gr.update(choices=[int(r) for r in a["rank"]], value=int(a["rank"].iloc[0]) if len(a) else None)


ABOUT = f"""
### What this is
GHGuard flags **compromised developer tokens** from GitHub audit-log activity (the attack class behind incidents such as
stolen employee tokens on GitHub). Each token-day is scored by combining
1. **per-token history features** (how rare is this network / client / repo-team *for this token*, rolling 7-day evidence), and
2. a **GRU sequence model** trained only on clean behavior; its *surprise* at the actual event order is an extra signal.

Every alert comes with plain-language reasons, and the app is meant to be read by a human triaging a queue.

### Held-out result on the synthetic benchmark
`{META['eval']}`

### Limitations (read before trusting it)
- **Trained and evaluated on SYNTHETIC data** generated from published attack patterns; real-world performance is unknown.
- `api.request` events and ASN/country enrichment are assumed inputs; real GitHub audit logs need API-request logging enabled.
- Scores token-days (daily windows), so detection is not real-time.
- Uploaded logs need a baseline period before the days you want alerts for.
- Required columns: `{', '.join(REQUIRED)}`.
"""

with gr.Blocks(title="GHGuard - compromised GitHub token detection") as demo:
    gr.Markdown("# 🛡️ GHGuard\nDetect compromised developer tokens from GitHub audit logs (research prototype, synthetic data).")
    with gr.Tab("Live demo"):
        top_k = gr.Slider(5, 100, value=25, step=5, label="How many top alerts to show")
        msg = gr.Markdown()
        table = gr.Dataframe(interactive=False, wrap=True)
        sel = gr.Dropdown(label="Inspect alert #", choices=[])
        plot = gr.Plot(label="Token activity")
        events = gr.Dataframe(label="Raw events on the alert day", interactive=False)
        top_k.change(demo_view, top_k, [msg, table, sel])
        sel.change(on_drill_demo, sel, [plot, events])
        demo.load(demo_view, top_k, [msg, table, sel])
    with gr.Tab("Score your own log"):
        gr.Markdown(f"Upload a CSV with columns: `{', '.join(REQUIRED)}` (optional: `is_attack`). "
                    "Optionally upload a repo→team CSV with columns `repo,team`. Nothing is stored.")
        f_audit = gr.File(label="Audit log (.csv / .csv.gz)", file_types=[".csv", ".gz"])
        f_repos = gr.File(label="Repo→team CSV (optional)", file_types=[".csv"])
        alert_from = gr.Textbox(label="Alert from (YYYY-MM-DD, blank = last 7 days)", value="")
        k2 = gr.Slider(5, 100, value=25, step=5, label="Top alerts")
        go = gr.Button("Score", variant="primary")
        _sa, _sr = os.path.join(HERE, "sample", "sample_audit_log.csv"), os.path.join(HERE, "sample", "sample_repos.csv")
        if os.path.exists(_sa) and os.path.exists(_sr):
            gr.Examples(examples=[[_sa, _sr, "2026-09-25", 25]], inputs=[f_audit, f_repos, alert_from, k2],
                        label="No file? Click this row to load a sample log (44 tokens, synthetic), then press Score")
        msg2 = gr.Markdown()
        table2 = gr.Dataframe(interactive=False, wrap=True)
        st_alerts, st_df = gr.State(), gr.State()
        sel2 = gr.Dropdown(label="Inspect alert #", choices=[])
        plot2 = gr.Plot()
        events2 = gr.Dataframe(interactive=False)
        go.click(score_upload, [f_audit, f_repos, alert_from, k2], [msg2, table2, st_alerts, st_df, sel2])
        sel2.change(drill, [sel2, st_alerts, st_df], [plot2, events2])
    with gr.Tab("About & limitations"):
        gr.Markdown(ABOUT)
        gr.Markdown("**Hardware self-test** (scoring runs on CPU; this only checks the GPU path, "
                    "and spends a few seconds of GPU quota if you are on ZeroGPU):")
        gpu_btn = gr.Button("Run GPU self-test")
        gpu_out = gr.Textbox(label="Result", interactive=False)
        gpu_btn.click(gpu_selftest, None, gpu_out)

if __name__ == "__main__":
    demo.launch()
