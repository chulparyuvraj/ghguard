import pandas as pd

from conftest import ROOT, SMALL
from demo_data import load_demo_data


def test_loads_the_shipped_sample_when_present():
    df, repos = load_demo_data(ROOT)
    assert len(df) > 100_000 and {"repo", "team"} <= set(repos.columns)


def test_regenerates_when_files_are_missing(tmp_path):
    df, repos = load_demo_data(str(tmp_path), gen_kwargs=SMALL)          # empty folder: no data/ at all
    assert len(df) > 1000 and "hashed_token" in df.columns and {"repo", "team"} <= set(repos.columns)


def test_regenerates_when_file_is_an_lfs_pointer(tmp_path):
    (tmp_path / "data").mkdir()
    for name in ("audit.csv.gz", "audit_repos.csv"):
        (tmp_path / "data" / name).write_text("version https://git-lfs.github.com/spec/v1\noid sha256:ab\nsize 1\n")
    df, _ = load_demo_data(str(tmp_path), gen_kwargs=SMALL)
    assert isinstance(df, pd.DataFrame) and len(df) > 1000


def test_regenerated_data_matches_the_shipped_sample_schema(tmp_path):
    shipped, _ = load_demo_data(ROOT)
    regen, _ = load_demo_data(str(tmp_path), gen_kwargs=SMALL)
    assert list(shipped.columns) == list(regen.columns)
