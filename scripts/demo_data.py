"""Load the bundled demo log; if the sample files are missing or unreadable, regenerate them deterministically.

The shipped sample is exactly generate() with default arguments (seed 7), so the fallback gives identical data.
This keeps the Space from crashing if a packaging rule, Git LFS or an upload step loses a data file.
"""
import io
import os

import pandas as pd


def load_demo_data(here, gen_kwargs=None):
    """Returns (events_df, repos_df)."""
    audit = os.path.join(here, "data", "audit.csv.gz")
    repos = os.path.join(here, "data", "audit_repos.csv")
    try:
        return pd.read_csv(audit, low_memory=False), pd.read_csv(repos)
    except (OSError, EOFError, ValueError, pd.errors.ParserError) as e:   # missing file, LFS pointer, corrupt gzip
        print(f"[ghguard] sample data unavailable ({type(e).__name__}); regenerating with the bundled generator ...",
              flush=True)
        import synth_github_audit as gen
        df, _, repos_df = gen.generate(**(gen_kwargs or {}))
        # round-trip through CSV so dtypes match exactly what reading the shipped file gives
        return (pd.read_csv(io.StringIO(df.to_csv(index=False)), low_memory=False),
                pd.read_csv(io.StringIO(repos_df.to_csv(index=False))))
