import gradio as gr
import pytest


@pytest.fixture(scope="module")
def app_module():
    import app
    return app


def test_demo_view_and_drilldown(app_module):
    summary, cards, dd = app_module.demo_view(5)
    assert cards.count("<article") == 5 and "we know the answers" in summary
    assert dd["choices"][0][1] == 1 and "High priority" in dd["choices"][0][0]
    head, fig, table, nxt = app_module.on_demo_select(1)
    assert "Alert #1" in head and fig is not None and len(table) > 0 and "What to do next" in nxt
    assert "Time (UTC)" in table.columns and not any(c.startswith("git.") for c in table["What it did"])


def test_sample_run_returns_results_and_csv(app_module):
    out = app_module.run_sample(6)
    assert out[1]["visible"] is True and out[0]["visible"] is False and out[3].count("<article") == 6
    assert out[7].endswith(".csv")


@pytest.mark.parametrize("args,needle", [((None, None, "", 8), "choose a file"),
                                         (("sample/sample_audit_log.csv", None, "banana", 8), "start date")])
def test_friendly_error_messages(app_module, args, needle):
    from conftest import ROOT
    args = tuple(f"{ROOT}/{a}" if isinstance(a, str) and a.startswith("sample/") else a for a in args)
    with pytest.raises(gr.Error) as e:
        app_module.run_upload(*args)
    assert needle in str(e.value)


def test_missing_columns_error_explains_each_column(app_module, tmp_path):
    p = tmp_path / "bad.csv"
    p.write_text("a,b\n1,2\n")
    with pytest.raises(gr.Error) as e:
        app_module.run_upload(str(p), None, "", 8)
    assert "(when it happened)" in str(e.value)
