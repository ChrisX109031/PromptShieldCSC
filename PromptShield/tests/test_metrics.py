"""Component tests: metric code, checked against hand-worked examples."""
import math

from eval_detector import auc, confusion, metrics


def test_confusion_counts():
    y = [1, 1, 0, 0, 1]
    s = [0.9, 0.2, 0.6, 0.1, 0.5]
    assert confusion(y, s, 0.5) == (2, 1, 1, 1)  # TP, FP, TN, FN


def test_metrics_hand_worked():
    m = metrics([1, 1, 0, 0, 1], [0.9, 0.2, 0.6, 0.1, 0.5])
    assert m["precision"] == 2 / 3
    assert m["recall"] == 2 / 3
    assert math.isclose(m["f1"], 2 / 3)
    assert m["false_positive_rate"] == 0.5
    assert m["accuracy"] == 3 / 5


def test_auc_perfect_and_reversed():
    assert auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]) == 1.0
    assert auc([0, 0, 1, 1], [0.9, 0.8, 0.2, 0.1]) == 0.0


def test_auc_ties_count_half():
    assert auc([0, 1], [0.5, 0.5]) == 0.5


def test_reported_deepset_numbers():
    """The confusion counts in Table 2 give the reported F1 0.33 and recall 0.20."""
    y = [1] * 263 + [0] * 399
    s = [1.0] * 52 + [0.0] * 211 + [1.0] * 2 + [0.0] * 397
    m = metrics(y, s)
    assert round(m["f1"], 2) == 0.33 and round(m["recall"], 2) == 0.20
