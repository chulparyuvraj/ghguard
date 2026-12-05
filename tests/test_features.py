import numpy as np
import pandas as pd
import pytest

import seq_model as sm
import week2_eval as w2


def _events(asn_by_day, per_day=5, token="t1"):
    rows = []
    for d, asn in enumerate(asn_by_day):
        for i in range(per_day):
            rows.append({"hashed_token": token, "asn": asn, "day": pd.Timestamp("2026-09-01", tz="UTC") + pd.Timedelta(days=d),
                         "ts": pd.Timestamp("2026-09-01", tz="UTC") + pd.Timedelta(days=d, minutes=i)})
    return pd.DataFrame(rows)


def test_rarity_flags_a_never_seen_network():
    d = _events([1] * 6 + [2])                       # 30 prior events on ASN 1, then ASN 2 appears
    r = w2.prior_rarity(d, "asn")
    assert r[d.asn == 1].max() == 0.0 or r[d.asn == 1].max() < 0.1   # familiar network -> ~0
    assert np.allclose(r[d.asn == 2], 3.0)                           # share 0 -> -log10(1e-3)


def test_rarity_ignores_same_day_events():
    """An attacker flooding today must not make today's network look 'familiar' (no leakage from the present)."""
    few = w2.prior_rarity(_events([1] * 6 + [2], per_day=5), "asn")
    many = w2.prior_rarity(_events([1] * 6 + [2], per_day=5).pipe(
        lambda x: pd.concat([x, _events([2] * 7, per_day=50).tail(250).assign(day=x.day.max(), ts=x.ts.max())])), "asn")
    assert np.allclose(few[-5:], 3.0) and np.allclose(many[many.shape[0] - 250:], 3.0)


def test_rarity_not_affected_by_the_future():
    base = _events([1] * 8)
    changed = base.copy()
    changed.loc[changed.day == changed.day.max(), "asn"] = 99          # alter ONLY the last day
    a, b = w2.prior_rarity(base, "asn"), w2.prior_rarity(changed, "asn")
    earlier = (base.day < base.day.max()).values
    assert np.allclose(a[earlier], b[earlier])


def test_rarity_is_zero_without_enough_history():
    d = _events([1, 2], per_day=3)                                    # 3 prior events < min_history
    assert (w2.prior_rarity(d, "asn") == 0).all()


@pytest.mark.parametrize("n,L,stride", [(0, 8, 4), (1, 8, 4), (5, 8, 4), (8, 8, 4), (9, 8, 4), (100, 48, 24), (101, 48, 24)])
def test_windows_cover_every_event_and_respect_length(n, L, stride):
    spans = sm.make_windows(n, L, stride)
    if n <= 1:
        assert spans == []
        return
    covered = set()
    for s, l in spans:
        assert 1 <= l <= L and s + l <= n
        covered |= set(range(s, s + l))
    assert covered == set(range(n))


def test_event_table_fixed_vocab_and_unknown_values(small_data):
    df, _, repos = small_data
    maps = {"action": ["git.clone", "git.fetch"], "asn_kind": ["residential", "cloud"]}
    d, X, vocab = sm.event_table(df.head(2000), repos, maps)
    assert vocab[0] == 3 and vocab[1] == 3                              # known values + one 'unknown' id
    assert X[:, 0].max() <= 2 and X[:, 1].max() <= 2
    assert (X[(d.action == "git.push").values, 0] == 2).all()           # unseen action -> unknown id
    assert X.shape == (len(d), len(sm.FIELDS))
