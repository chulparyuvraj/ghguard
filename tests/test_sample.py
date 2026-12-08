import os

import pandas as pd

from conftest import ROOT


def test_sample_files_exist_and_score(detector):
    audit, repos = f"{ROOT}/sample/sample_audit_log.csv", f"{ROOT}/sample/sample_repos.csv"
    assert os.path.exists(audit) and os.path.exists(repos)
    df, rp = pd.read_csv(audit, low_memory=False), pd.read_csv(repos)
    detector.validate(df)
    alerts, _ = detector.score(df, rp, alert_from="2026-09-25", top_k=25)
    assert len(alerts) == 25 and alerts.ground_truth_attack.sum() >= 15      # measured 21/25; loose on purpose
