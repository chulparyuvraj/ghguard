import pandas as pd
import pytest

import plain_language as pl
import ui_html as ui
from predict import REASONS, REASONS_PLAIN

JARGON = ["token-day", "percentile", "ground_truth", "GRU", "Isolation", "ASN", "PR-AUC", "anomaly", "NLL", "hashed", "cross-fit"]


def _alerts(n=3, **over):
    rows = []
    for i in range(1, n + 1):
        rows.append({"rank": i, "token": f"abc{i}def", "token_full": f"abc{i}def" * 8, "day": "2026-09-30", "score": 0.8,
                     "percentile_vs_normal": 99.99, "severity": ["HIGH", "MEDIUM", "LOW"][(i - 1) % 3], "events": 262,
                     "why_plain": ["It copied 153 code projects from teams it does not normally work with"],
                     "ground_truth_attack": i % 2, **over})
    return pd.DataFrame(rows)


@pytest.mark.parametrize("name,fg,bg,minimum", ui.CONTRAST_PAIRS)
def test_text_colours_meet_wcag_aa(name, fg, bg, minimum):
    assert ui.contrast_ratio(fg, bg) >= minimum, f"{name}: {ui.contrast_ratio(fg, bg):.2f}"


def test_contrast_function_known_values():
    assert ui.contrast_ratio("#000000", "#ffffff") == pytest.approx(21, rel=1e-3)
    assert ui.contrast_ratio("#777777", "#ffffff") < 4.5            # the classic failing grey


def test_uploaded_text_is_html_escaped():
    evil = "<script>alert(1)</script>"
    a = _alerts(1, token=evil)
    a.at[0, "why_plain"] = ['<img src=x onerror="alert(2)">']
    html_out = ui.cards(a) + ui.detail_header(a.iloc[0]) + ui.summary(3, 100, 1, 1, "<b>2026-09-25</b>")
    assert "<script>" not in html_out and "<img src=x" not in html_out
    assert "&lt;script&gt;" in html_out and "&lt;img" in html_out


def test_main_views_contain_no_jargon():
    views = [ui.hero(), ui.cards(_alerts(), show_truth=True), ui.summary(214, 5803, 6, 4, "2026-09-25", 4),
             ui.next_steps(), ui.empty("Results will appear here", "Press the button."), ui.detail_header(_alerts(1).iloc[0])]
    text = " ".join(views)
    for word in JARGON:
        assert word not in text, f"jargon '{word}' appears in a main view"


def test_priority_is_shown_in_words_not_only_colour():
    out = ui.cards(_alerts())
    for label in ("High priority", "Medium priority", "Low priority"):
        assert label in out


def test_answer_key_chip_only_when_requested():
    assert "Answer key" not in ui.cards(_alerts(), show_truth=False)
    assert "Answer key: real attack" in ui.cards(_alerts(), show_truth=True)


def test_empty_and_next_steps_states():
    assert "Nothing to show" in ui.cards(_alerts(0))
    assert "never cancels a key by itself" in ui.next_steps()
    assert 'role="status"' in ui.empty("a", "b") or "role='status'" in ui.empty("a", "b")


def test_every_technical_reason_has_a_plain_english_version():
    assert set(REASONS_PLAIN) == set(REASONS)
    for k, tpl in REASONS_PLAIN.items():
        assert "ASN" not in tpl and "user agent" not in tpl.lower(), k


def test_plain_language_helpers():
    assert pl.friendly_date("2026-09-30") == "30 Sep 2026" and pl.friendly_date("2026-10-01") == "1 Oct 2026"
    assert pl.friendly_date("garbage") == "garbage"
    assert pl.friendly_action("git.clone").startswith("Copied")
    assert pl.friendly_action("some.new_action") == "Some new action"
    assert "almost every normal day" in pl.unusualness_text(99.99) and "97.5%" in pl.unusualness_text(97.5)
