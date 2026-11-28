"""Approach A: TF-IDF + linear SVM.

Trains on the paired and realistic XSS datasets, evaluates on val and test,
and saves all metrics to results/tfidf_svm.json.
Run from the project root:  python src/train_tfidf.py
"""
import json, os
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.pipeline import make_pipeline
from sklearn.metrics import average_precision_score, precision_recall_fscore_support


def load(setting, split):
    return pd.read_json(f"data/processed/xss_{setting}_{split}.jsonl", lines=True)


def bootstrap_ci(y, scores, n=1000, seed=42):
    rng = np.random.default_rng(seed)
    y, scores = np.asarray(y), np.asarray(scores)
    vals = []
    for _ in range(n):
        idx = rng.integers(0, len(y), len(y))
        if y[idx].sum() == 0:
            continue
        vals.append(average_precision_score(y[idx], scores[idx]))
    return np.percentile(vals, [2.5, 97.5])


def make_model(class_weight):
    return make_pipeline(
        TfidfVectorizer(token_pattern=r"[A-Za-z_$][A-Za-z0-9_$]*", lowercase=False,
                        ngram_range=(1, 2), min_df=2),
        LinearSVC(C=1.0, class_weight=class_weight, random_state=42),
    )


def evaluate(model, df):
    scores = model.decision_function(df["body"])
    p, r, f1, _ = precision_recall_fscore_support(df["label"], model.predict(df["body"]), average="binary")
    lo, hi = bootstrap_ci(df["label"], scores)
    return {"precision": round(float(p), 3), "recall": round(float(r), 3), "f1": round(float(f1), 3),
            "pr_auc": round(float(average_precision_score(df["label"], scores)), 3),
            "pr_auc_ci": [round(float(lo), 3), round(float(hi), 3)],
            "baseline": round(float(df["label"].mean()), 3), "n": len(df)}


def main():
    results = {}
    for setting, cw in [("paired", None), ("realistic", "balanced")]:
        train = load(setting, "train")
        model = make_model(cw)
        model.fit(train["body"], train["label"])
        results[setting] = {split: evaluate(model, load(setting, split)) for split in ["val", "test"]}
    os.makedirs("results", exist_ok=True)
    with open("results/tfidf_svm.json", "w") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
