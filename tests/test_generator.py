import pandas as pd

import synth_github_audit as gen
from conftest import SMALL

REQUIRED_COLS = {"@timestamp", "action", "actor", "hashed_token", "programmatic_access_type", "token_scopes",
                 "user_agent", "actor_ip", "asn", "asn_kind", "repo", "is_attack", "attack_id", "scenario", "stage"}


def test_schema(small_data):
    df, meta, repos = small_data
    assert REQUIRED_COLS <= set(df.columns)
    assert len(meta) == SMALL["attacks"] and {"repo", "team", "public"} <= set(repos.columns)


def test_deterministic_for_a_seed(small_data):
    df2, _, _ = gen.generate(**SMALL)
    pd.testing.assert_frame_equal(small_data[0], df2)


def test_different_seed_differs(small_data):
    df2, _, _ = gen.generate(**{**SMALL, "seed": 4})
    assert not small_data[0].equals(df2)


def test_burn_in_period_is_attack_free(small_data):
    df, _, _ = small_data
    first_attack = pd.to_datetime(df.loc[df.is_attack == 1, "@timestamp"]).min()
    start = pd.Timestamp("2026-09-01", tz="UTC")
    assert first_attack >= start + pd.Timedelta(days=int(SMALL["days"] * SMALL["burn_in"]))


def test_attack_rows_are_labeled_consistently(small_data):
    df, meta, _ = small_data
    atk = df[df.is_attack == 1]
    assert (atk.attack_id != "").all() and (atk.scenario != "").all()
    assert set(atk.attack_id) <= set(meta.attack_id)
    assert set(atk.scenario) <= {"mass_clone", "low_and_slow", "persistence", "ci_token_abuse"}
    assert (df[df.is_attack == 0].attack_id.fillna("") == "").all()


def test_hard_negatives_exist(small_data):
    """Benign-but-weird behavior must be present, otherwise the benchmark is too easy."""
    df, _, _ = small_data
    backup = df[(df.actor == "svc-backup[bot]")]
    assert (backup.is_attack == 0).all()
