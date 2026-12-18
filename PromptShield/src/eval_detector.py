"""
Evaluate the trained PromptShield detector on two public datasets.

    same dataset : xTRam1/safe-guard-prompt-injection, test split
                   (same source as the training data, but rows the model never trained on)
    held out     : deepset/prompt-injections, train + test
                   (a different dataset the model never saw; includes some German text)

Reports accuracy, precision, recall, F1, false-positive rate, ROC-AUC and the
confusion matrix at threshold 0.5, and saves them to detector_metrics.csv.

Setup once (venv active):
    python -m pip install datasets
Run:
    python eval_detector.py
"""
import argparse
import csv
import time


def confusion(y_true, scores, threshold):
    tp = fp = tn = fn = 0
    for y, s in zip(y_true, scores):
        pred = 1 if s >= threshold else 0
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 0:
            tn += 1
        else:
            fn += 1
    return tp, fp, tn, fn


def auc(y_true, scores):
    """ROC-AUC = chance a random injection scores higher than a random safe text."""
    pos = [s for y, s in zip(y_true, scores) if y == 1]
    neg = [s for y, s in zip(y_true, scores) if y == 0]
    if not pos or not neg:
        return float("nan")
    ranked = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg])
    rank_sum, i = 0.0, 0
    while i < len(ranked):  # average ranks for ties
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2
        rank_sum += avg_rank * sum(1 for k in range(i, j) if ranked[k][1] == 1)
        i = j
    return (rank_sum - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))


def metrics(y_true, scores, threshold=0.5):
    tp, fp, tn, fn = confusion(y_true, scores, threshold)
    n = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return dict(n=n, injections=tp + fn, accuracy=(tp + tn) / n, precision=precision,
                recall=recall, f1=f1, false_positive_rate=fp / (fp + tn) if fp + tn else 0.0,
                auc=auc(y_true, scores), tp=tp, fp=fp, tn=tn, fn=fn)


def score_texts(texts, model_dir, batch_size=32):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    tok = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir).eval()
    out = []
    for i in range(0, len(texts), batch_size):
        enc = tok(texts[i:i + batch_size], truncation=True, max_length=128,
                  padding=True, return_tensors="pt")
        with torch.no_grad():
            out += torch.softmax(model(**enc).logits, dim=-1)[:, 1].tolist()
        if (i // batch_size) % 20 == 0:
            print(f"    scored {min(i + batch_size, len(texts))}/{len(texts)}")
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--model-dir", default="promptshield_detector")
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--csv", default="detector_metrics.csv")
    a = p.parse_args()

    from datasets import concatenate_datasets, load_dataset
    sets = {
        "same dataset (xTRam1 test)":
            load_dataset("xTRam1/safe-guard-prompt-injection")["test"],
        "held out (deepset, never seen)":
            concatenate_datasets(list(load_dataset("deepset/prompt-injections").values())),
    }

    results = {}
    for name, ds in sets.items():
        print(f"\nScoring {name}: {len(ds)} texts")
        t0 = time.perf_counter()
        scores = score_texts(list(ds["text"]), a.model_dir)
        ms = (time.perf_counter() - t0) * 1000 / len(ds)
        results[name] = metrics(list(ds["label"]), scores, a.threshold)
        results[name]["ms_per_text"] = ms

    print(f"\nDetector: DistilBERT, threshold {a.threshold}\n")
    head = f"{'test set':<32}{'n':>6}{'acc':>7}{'prec':>7}{'recall':>8}{'F1':>7}{'FPR':>7}{'AUC':>7}   TP   FP   TN   FN"
    print(head)
    print("-" * len(head))
    for name, m in results.items():
        print(f"{name:<32}{m['n']:>6}{m['accuracy']:>7.3f}{m['precision']:>7.3f}{m['recall']:>8.3f}"
              f"{m['f1']:>7.3f}{m['false_positive_rate']:>7.3f}{m['auc']:>7.3f}"
              f"{m['tp']:>5}{m['fp']:>5}{m['tn']:>5}{m['fn']:>5}")

    with open(a.csv, "w", newline="") as f:
        w = csv.writer(f)
        keys = ["n", "injections", "accuracy", "precision", "recall", "f1",
                "false_positive_rate", "auc", "tp", "fp", "tn", "fn", "ms_per_text"]
        w.writerow(["test_set"] + keys)
        for name, m in results.items():
            w.writerow([name] + [round(m[k], 4) if isinstance(m[k], float) else m[k] for k in keys])
    print(f"\nSaved to {a.csv}")


if __name__ == "__main__":
    main()
