import pytest


def test_validate_reports_missing_columns(detector, small_data):
    df, _, _ = small_data
    with pytest.raises(ValueError, match="asn_kind"):
        detector.validate(df.drop(columns=["asn_kind"]))


def test_score_output_contract(detector, small_data):
    df, _, repos = small_data
    alerts, f = detector.score(df, repos, alert_from="2026-09-14", top_k=20)
    assert list(alerts["rank"]) == list(range(1, len(alerts) + 1))
    assert alerts.score.is_monotonic_decreasing and alerts.score.notna().all()
    assert set(alerts.severity) <= {"LOW", "MEDIUM", "HIGH"}
    assert alerts.why.str.len().min() > 0
    assert {"token", "token_full", "day", "percentile_vs_normal", "events"} <= set(alerts.columns)


def test_known_attacks_rank_near_the_top(detector, small_data):
    df, _, repos = small_data
    alerts, _ = detector.score(df, repos, alert_from="2026-09-14", top_k=10)
    assert alerts.ground_truth_attack.sum() >= 5            # measured 10/10 on this fixture; loose to avoid flakiness


def test_alert_from_filters_days(detector, small_data):
    df, _, repos = small_data
    alerts, _ = detector.score(df, repos, alert_from="2026-09-25")
    assert alerts.day.min() >= "2026-09-25"


def test_scoring_without_repo_table_still_works(detector, small_data):
    df, _, _ = small_data
    alerts, _ = detector.score(df.drop(columns=["is_attack", "attack_id", "scenario", "stage"]), None,
                               alert_from="2026-09-25", top_k=5)
    assert len(alerts) == 5 and "ground_truth_attack" not in alerts.columns


def test_lfs_pointer_files_give_a_clear_error(tmp_path):
    import shutil
    import pytest
    from conftest import ROOT
    from predict import Detector
    art = tmp_path / "artifacts"
    shutil.copytree(f"{ROOT}/artifacts", art)
    (art / "gru.pt").write_text("version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 1\n")
    with pytest.raises(RuntimeError, match="LFS"):
        Detector(str(art))
